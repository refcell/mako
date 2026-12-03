"""100% formal machine-code proofs for src/common/rlp/validate.S."""

from typing import List, Tuple
import z3

from aarch64_sem import (
    MemRegion,
    SymState,
    bv64,
    check_mem_access,
    load_le,
    store_le,
)
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_SYNTAX = bv64(-5)
_ERR_CANON = bv64(-6)
_ERR_OVF = bv64(-8)
_HDR_SIZE = 32
_SLICE_SIZE = 16


def _disjoint(a: z3.BitVecRef, alen: z3.BitVecRef,
              b: z3.BitVecRef, blen: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + alen, b), z3.ULE(b + blen, a))


def _reg_covers(st: SymState, ptr: z3.BitVecRef, n: z3.BitVecRef, write: bool) -> z3.BoolRef:
    choices = []
    for reg in st.regions:
        if write and not reg.writable:
            continue
        choices.append(z3.And(
            z3.UGE(ptr, reg.base),
            z3.ULE(ptr - reg.base, reg.length),
            z3.ULE(n, reg.length - (ptr - reg.base)),
        ))
    return z3.Or(*choices) if choices else z3.BoolVal(False)


def _saved_frame(
    e: SymState, st: SymState, frame_sz: int, saved_regs: Tuple[int, ...]
) -> z3.BoolRef:
    conds = [
        st.sp == e.sp - bv64(frame_sz),
        st.regs[29] == e.sp - bv64(frame_sz),
        load_le(st.mem, st.sp, 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    off = 16
    for r in saved_regs:
        conds.append(load_le(st.mem, st.sp + bv64(off), 8) == e.regs[r])
        off += 8
    return z3.And(*conds)


def _emit_obl(
    st: SymState,
    obligations: List[Tuple[str, z3.BoolRef]],
    name: str,
    cond: z3.BoolRef,
) -> None:
    guard = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((name, z3.Implies(guard, cond)))


def _handle_decode_header(
    st: SymState, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    out, src, slen = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, out, _HDR_SIZE, True, obligations, f"dh_o_{st.pc:x}")
    _emit_obl(st, obligations, f"dh_s_{st.pc:x}", _reg_covers(st, src, slen, False))
    rv = z3.BitVec(f"dh_rv_{st.steps}", 64)
    is_list = z3.BitVec(f"dh_lst_{st.steps}", 64)
    hlen = z3.BitVec(f"dh_hl_{st.steps}", 64)
    plen = z3.BitVec(f"dh_pl_{st.steps}", 64)
    ok_cond = z3.And(
        rv == bv64(0),
        z3.Or(is_list == bv64(0), is_list == bv64(1)),
        z3.ULE(hlen, bv64(9)),
        z3.Implies(is_list == bv64(1), z3.UGE(hlen, bv64(1))),
        z3.UGE(slen, bv64(1)),
        z3.ULE(hlen, slen),
        z3.ULE(plen, slen - hlen),
        z3.UGE(hlen + plen, bv64(1)),
    )
    err_cond = z3.Or(rv == _ERR_SYNTAX, rv == _ERR_CANON)
    st.path_conds.append(z3.Or(ok_cond, err_cond))
    st.mem = store_le(st.mem, out, is_list, 8)
    st.mem = store_le(st.mem, out + bv64(8), hlen, 8)
    st.mem = store_le(st.mem, out + bv64(16), plen, 8)
    st.mem = store_le(st.mem, out + bv64(24), src + hlen, 8)
    clobber_caller_saved(st, f"dh_{st.steps}")
    st.regs[0] = rv


# ==============================================================================
# 1. mako_rlp_skip_item(Slice *cur) -> MAKO_OK or err
# ==============================================================================
def _si_setup(st: SymState) -> None:
    cur = st.regs[0]
    p = load_le(st.mem, cur, 8)
    n = load_le(st.mem, cur + bv64(8), 8)
    st.regions.append(MemRegion("cur", cur, bv64(_SLICE_SIZE), writable=True))
    st.regions.append(MemRegion("buf", p, n, writable=False))
    st.path_conds.append(z3.ULE(n, bv64(0x10000000)))
    st.path_conds.append(_disjoint(cur, bv64(_SLICE_SIZE), p, n))


def _si_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rlp_decode_header":
        _handle_decode_header(st, obligations)
        return
    raise AssertionError(f"unexpected call target {target}")


def _si_post(e: SymState, r: SymState) -> z3.BoolRef:
    cur = e.regs[0]
    p0 = load_le(e.mem, cur, 8)
    n0 = load_le(e.mem, cur + bv64(8), 8)
    p1 = load_le(r.mem, cur, 8)
    n1 = load_le(r.mem, cur + bv64(8), 8)
    return z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULT(n1, n0),
            p1 - p0 == n0 - n1,
        ),
        z3.And(
            z3.Or(r.regs[0] == _ERR_SYNTAX, r.regs[0] == _ERR_CANON),
            p1 == p0,
            n1 == n0,
        ),
    )


register_spec(ProofSpec(
    name="mako_rlp_skip_item",
    setup=_si_setup,
    call_handler=_si_call,
    postcond=_si_post,
))


# ==============================================================================
# 2. mako_rlp_item_count(const u8 *pay, u64 pay_len, u64 *out_count)
# ==============================================================================
def _ic_setup(st: SymState) -> None:
    pay, plen, outc = st.regs[0], st.regs[1], st.regs[2]
    st.regions.append(MemRegion("pay", pay, plen, writable=False))
    st.regions.append(MemRegion("outc", outc, bv64(8), writable=True))
    st.path_conds.append(z3.ULE(plen, bv64(0x10000000)))
    st.path_conds.append(_disjoint(outc, bv64(8), pay, plen))


def _ic_inv(e: SymState, st: SymState) -> z3.BoolRef:
    pay, plen, outc = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        _saved_frame(e, st, 80, (19, 20, 21, 22)),
        st.regs[21] == outc,
        z3.ULE(st.regs[20], plen),
        st.regs[19] == pay + (plen - st.regs[20]),
        z3.ULE(st.regs[22], plen - st.regs[20]),
    )


register_spec(ProofSpec(
    name="mako_rlp_item_count",
    setup=_ic_setup,
    call_handler=_si_call,
    loops=(LoopInvariant(
        label=".Lic_loop",
        invariant=_ic_inv,
        variant=lambda e, st: st.regs[20],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                    19, 20, 21, 22, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[2], 8), e.regs[1]),
        ),
        r.regs[0] == _ERR_SYNTAX,
        r.regs[0] == _ERR_CANON,
    ),
))


# ==============================================================================
# 3. mako_rlp_validate_list_body(const u8 *buf, u64 len, u64 start, u64 max_depth)
# ==============================================================================
def _lb_setup(st: SymState) -> None:
    buf, n = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("buf", buf, n, writable=False))
    st.path_conds.append(z3.ULE(n, bv64(0x10000000)))


def _lb_inv(e: SymState, st: SymState) -> z3.BoolRef:
    buf, total = e.regs[0], e.regs[1]
    pos, cur_end, depth, max_d = st.regs[21], st.regs[22], st.regs[23], st.regs[24]
    return z3.And(
        _saved_frame(e, st, 608, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == buf,
        st.regs[20] == total,
        z3.UGE(max_d, bv64(1)),
        z3.ULE(max_d, bv64(64)),
        z3.ULT(depth, max_d),
        z3.ULE(pos, cur_end),
        z3.ULE(cur_end, total),
    )


def _lb_variant(e: SymState, st: SymState) -> z3.BitVecRef:
    total, pos, depth = e.regs[1], st.regs[21], st.regs[23]
    return ((total - pos) << 1) + depth


register_spec(ProofSpec(
    name="mako_rlp_validate_list_body",
    stack_limit=1024,
    setup=_lb_setup,
    call_handler=_si_call,
    loops=(LoopInvariant(
        label=".Llb_loop",
        invariant=_lb_inv,
        variant=_lb_variant,
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                    19, 20, 21, 22, 23, 24, 29),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == _ERR_SYNTAX,
        r.regs[0] == _ERR_CANON,
        r.regs[0] == _ERR_OVF,
    ),
))


# ==============================================================================
# 4. mako_rlp_validate_tree(const u8 *buf, u64 len, u64 max_depth)
# ==============================================================================
def _vt_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rlp_decode_header":
        _handle_decode_header(st, obligations)
        return
    if target == "mako_rlp_validate_list_body":
        _emit_obl(st, obligations, f"vt_lb_{st.pc:x}",
                  _reg_covers(st, st.regs[0], st.regs[1], False))
        rv = z3.BitVec(f"vt_lb_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            rv == bv64(0), rv == _ERR_SYNTAX, rv == _ERR_CANON, rv == _ERR_OVF
        ))
        clobber_caller_saved(st, f"vt_lb_{st.steps}")
        st.regs[0] = rv
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_rlp_validate_tree",
    setup=_lb_setup,
    call_handler=_vt_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == _ERR_SYNTAX,
        r.regs[0] == _ERR_CANON,
        r.regs[0] == _ERR_OVF,
    ),
))


# ==============================================================================
# 5. mako_rlp_validate_item(const u8 *buf, u64 len)
# ==============================================================================
def _vi_call(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rlp_validate_tree":
        _emit_obl(st, obligations, f"vi_vt_{st.pc:x}",
                  _reg_covers(st, st.regs[0], st.regs[1], False))
        _emit_obl(st, obligations, f"vi_md_{st.pc:x}", st.regs[2] == bv64(64))
        rv = z3.BitVec(f"vi_vt_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            rv == bv64(0), rv == _ERR_SYNTAX, rv == _ERR_CANON, rv == _ERR_OVF
        ))
        clobber_caller_saved(st, f"vi_vt_{st.steps}")
        st.regs[0] = rv
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_rlp_validate_item",
    setup=_lb_setup,
    call_handler=_vi_call,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == _ERR_SYNTAX,
        r.regs[0] == _ERR_CANON,
        r.regs[0] == _ERR_OVF,
    ),
))
