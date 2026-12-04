"""100% formal machine-code proofs for src/batcher/compress/deflate_dyn.S (RFC 1951 BTYPE=2)."""

from typing import List, Tuple
import z3

from aarch64_sem import (
    BV64,
    BV8,
    MemRegion,
    SymMem,
    SymState,
    bv64,
    load_le,
)
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

DYN_WS_LIT_TAB = 0
DYN_WS_DIST_TAB = 608
DYN_WS_CL_TAB = 704
DYN_WS_LENS = 784
DYN_WS_OFFS = 1104
DYN_WS_CL_LENS = 1136
DYN_WS_DST = 1168
DYN_WS_SIZE = 1200

_CL_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)


def _disjoint(p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _rem_bits(slen: z3.BitVecRef, bpos: z3.BitVecRef, bnb: z3.BitVecRef) -> z3.BitVecRef:
    return ((slen - bpos) << bv64(3)) + bnb


def _bs_ok(slen: z3.BitVecRef, bpos: z3.BitVecRef, bnb: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.ULE(bpos, slen),
        z3.ULE(bnb, bv64(48)),
        z3.ULE(z3.LShR(bnb, bv64(3)), bpos),
    )


def _check_region_contained(
    st: SymState,
    ptr: z3.BitVecRef,
    length: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    allowed = []
    if st.stack_limit > 0:
        sb = st.stack_top - bv64(st.stack_limit)
        sl = bv64(st.stack_limit)
        allowed.append(z3.And(z3.UGE(ptr, sb), z3.ULE(length, sl), z3.ULE(ptr - sb, sl - length)))
    for reg in st.regions:
        if (not writable) or reg.writable:
            allowed.append(z3.And(
                z3.UGE(ptr, reg.base),
                z3.ULE(length, reg.length),
                z3.ULE(ptr - reg.base, reg.length - length),
            ))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"call_bounds_{tag}", z3.Implies(pcond, z3.Or(*allowed))))


def _havoc_heap_keep_frame(st: SymState, frame_size: int) -> None:
    stack_writes = []
    covered = set()
    for wa, wv, wl in st.mem.writes:
        diff = z3.simplify(st.stack_top - wa)
        if z3.is_bv_value(diff) and 0 < diff.as_long() <= frame_size:
            stack_writes.append((wa, wv, wl))
            if wl == 8:
                covered.add(diff.as_long())
    base_only = SymMem(st.mem.base, (), st.mem.bv_conds)
    saved = []
    for off in range(8, frame_size + 1, 8):
        if off not in covered:
            addr = st.stack_top - bv64(off)
            saved.append((addr, base_only.load(addr, 8), 8))
    fresh_writes = tuple(saved) + tuple(stack_writes)
    st.mem = SymMem(z3.Array(f"mem_dyn_{st.steps}", BV64, BV8), fresh_writes, st.mem.bv_conds)


def _frame_saved_eqs(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    base = e.sp - bv64(frame)
    eqs = [
        st.sp == base,
        load_le(st.mem, base + bv64(0), 8) == e.regs[29],
        load_le(st.mem, base + bv64(8), 8) == e.regs[30],
    ]
    for idx, r in enumerate(regs):
        eqs.append(load_le(st.mem, base + bv64(16 + idx * 8), 8) == e.regs[r])
    return eqs


# ---------------------------------------------------------------------------
# Reusable call-contract helpers
# ---------------------------------------------------------------------------
def _br_read_contract(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    src_p, slen, bpos, bnb, cnt = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
    _check_region_contained(st, src_p, slen, False, obs, f"br_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((
        f"br_pre_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(_bs_ok(slen, bpos, bnb), z3.ULE(cnt, bv64(16)))),
    ))
    rem0 = _rem_bits(slen, bpos, bnb)
    clobber_caller_saved(st, f"br_{st.steps}")
    ok = z3.Bool(f"br_ok_{st.steps}")
    val = z3.BitVec(f"br_v_{st.steps}", 64)
    p1 = z3.BitVec(f"br_p_{st.steps}", 64)
    b1 = z3.BitVec(f"br_b_{st.steps}", 64)
    n1 = z3.BitVec(f"br_n_{st.steps}", 64)
    st.path_conds.append(z3.And(
        z3.ULT(val, bv64(1) << cnt),
        _bs_ok(slen, p1, n1),
        z3.ULE(_rem_bits(slen, p1, n1), rem0),
        z3.Implies(cnt > bv64(0), z3.ULT(_rem_bits(slen, p1, n1), rem0)),
    ))
    st.regs[0] = z3.If(ok, val, bv64(-3))
    st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1


def _huff_dec_contract(st: SymState, obs: List[Tuple[str, z3.BoolRef]]) -> None:
    src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
    tab_p, max_s = st.regs[5], st.regs[6]
    _check_region_contained(st, src_p, slen, False, obs, f"hd_s_0x{st.pc:x}")
    tlen = bv64(32) + (max_s << bv64(1))
    _check_region_contained(st, tab_p, tlen, False, obs, f"hd_t_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obs.append((
        f"hd_pre_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(_bs_ok(slen, bpos, bnb), z3.ULE(max_s, bv64(288)))),
    ))
    rem0 = _rem_bits(slen, bpos, bnb)
    clobber_caller_saved(st, f"hd_{st.steps}")
    ok = z3.Bool(f"hd_ok_{st.steps}")
    sym = z3.BitVec(f"hd_sy_{st.steps}", 64)
    p1 = z3.BitVec(f"hd_p_{st.steps}", 64)
    b1 = z3.BitVec(f"hd_b_{st.steps}", 64)
    n1 = z3.BitVec(f"hd_n_{st.steps}", 64)
    st.path_conds.append(z3.And(
        z3.ULT(sym, bv64(65536)),
        _bs_ok(slen, p1, n1),
        z3.ULT(_rem_bits(slen, p1, n1), rem0),
    ))
    st.regs[0] = z3.If(ok, sym, bv64(-1))
    st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1


# ---------------------------------------------------------------------------
# 1. mako_deflate_cl_order
# ---------------------------------------------------------------------------
def _post_cl_order(e: SymState, r: SymState) -> z3.BoolRef:
    idx = e.regs[0]
    expected = bv64(0)
    for k in range(18, -1, -1):
        expected = z3.If(idx == bv64(k), bv64(_CL_ORDER[k]), expected)
    return z3.And(r.regs[0] == expected, z3.ULT(r.regs[0], bv64(19)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_deflate_cl_order", postcond=_post_cl_order))


# ---------------------------------------------------------------------------
# 2. mako_huff_fill_u8
# ---------------------------------------------------------------------------
def _setup_fill_u8(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1] + st.regs[2], writable=True))


def _pre_fill_u8(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[1], bv64(1 << 20)), z3.ULE(st.regs[2], bv64(1 << 20)))


_HF_K = z3.BitVec("hf_k_probe", 64)


def _dup16(b8: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*([b8] * 16))


def _inv_fill_u8_64(e: SymState, st: SymState) -> z3.BoolRef:
    done = e.regs[2] - st.regs[5]
    b = z3.Extract(7, 0, e.regs[3])
    v = _dup16(b)
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        z3.ULE(st.regs[5], e.regs[2]),
        st.regs[4] == e.regs[0] + e.regs[1] + done,
        st.vregs[0] == v,
        st.vregs[1] == v,
        st.vregs[2] == v,
        st.vregs[3] == v,
        z3.Implies(z3.ULT(_HF_K, done), load_le(st.mem, e.regs[0] + e.regs[1] + _HF_K, 1) == b),
    )


def _inv_fill_u8_16(e: SymState, st: SymState) -> z3.BoolRef:
    done = e.regs[2] - st.regs[5]
    b = z3.Extract(7, 0, e.regs[3])
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        z3.ULE(st.regs[5], e.regs[2]),
        st.regs[4] == e.regs[0] + e.regs[1] + done,
        st.vregs[0] == _dup16(b),
        z3.Implies(z3.ULT(_HF_K, done), load_le(st.mem, e.regs[0] + e.regs[1] + _HF_K, 1) == b),
    )


def _inv_fill_u8_tail(e: SymState, st: SymState) -> z3.BoolRef:
    done = e.regs[2] - st.regs[5]
    b = z3.Extract(7, 0, e.regs[3])
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        z3.ULE(st.regs[5], e.regs[2]),
        st.regs[4] == e.regs[0] + e.regs[1] + done,
        z3.Implies(z3.ULT(_HF_K, done), load_le(st.mem, e.regs[0] + e.regs[1] + _HF_K, 1) == b),
    )


def _post_fill_u8(e: SymState, r: SymState) -> z3.BoolRef:
    b = z3.Extract(7, 0, e.regs[3])
    return z3.Implies(
        z3.ULT(_HF_K, e.regs[2]),
        load_le(r.mem, e.regs[0] + e.regs[1] + _HF_K, 1) == b,
    )


register_spec(ProofSpec(
    name="mako_huff_fill_u8",
    setup=_setup_fill_u8,
    precond=_pre_fill_u8,
    loops=(
        LoopInvariant(
            ".Lhf_64", _inv_fill_u8_64, lambda e, st: st.regs[5], (4, 5), havoc_mem=True,
        ),
        LoopInvariant(
            ".Lhf_16", _inv_fill_u8_16, lambda e, st: st.regs[5], (4, 5), havoc_mem=True,
        ),
        LoopInvariant(
            ".Lhf_tail", _inv_fill_u8_tail, lambda e, st: st.regs[5], (4, 5), havoc_mem=True,
        ),
    ),
    postcond=_post_fill_u8,
))


# ---------------------------------------------------------------------------
# 3. mako_huff_zero_counts
# ---------------------------------------------------------------------------
def _setup_zero_counts(st: SymState) -> None:
    st.regions.append(MemRegion("tab", st.regs[0], bv64(32), writable=True))


def _post_zero_counts(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(*[load_le(r.mem, e.regs[0] + bv64(i * 8), 8) == bv64(0) for i in range(4)])


register_spec(ProofSpec(
    name="mako_huff_zero_counts",
    setup=_setup_zero_counts,
    postcond=_post_zero_counts,
))


# ---------------------------------------------------------------------------
# 4. mako_huff_count_lens
# ---------------------------------------------------------------------------
def _setup_count_lens(st: SymState) -> None:
    st.regions.extend([
        MemRegion("lens", st.regs[0], st.regs[1], writable=False),
        MemRegion("tab", st.regs[2], bv64(32), writable=True),
    ])


def _pre_count_lens(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(288)),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(32)),
    )


def _inv_count_lens(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        z3.ULE(st.regs[3], e.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_huff_count_lens",
    setup=_setup_count_lens,
    precond=_pre_count_lens,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)),
    loops=(LoopInvariant(
        label=".Lhcl_loop",
        invariant=_inv_count_lens,
        variant=lambda e, st: e.regs[1] - st.regs[3],
        havoc_regs=(3, 4, 5, 6),
        havoc_mem=True,
    ),),
))


# ---------------------------------------------------------------------------
# 5. mako_huff_check_and_offs
# ---------------------------------------------------------------------------
def _setup_check_offs(st: SymState) -> None:
    st.regions.extend([
        MemRegion("tab", st.regs[0], bv64(32), writable=False),
        MemRegion("offs", st.regs[1], bv64(32), writable=True),
    ])


def _pre_check_offs(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(32))


def _inv_check_offs(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        z3.UGE(st.regs[4], bv64(1)),
        z3.ULE(st.regs[4], bv64(16)),
    )


register_spec(ProofSpec(
    name="mako_huff_check_and_offs",
    setup=_setup_check_offs,
    precond=_pre_check_offs,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-1)
    ),
    loops=(LoopInvariant(
        label=".Lhco_loop",
        invariant=_inv_check_offs,
        variant=lambda e, st: bv64(16) - st.regs[4],
        havoc_regs=(2, 3, 4, 5, 6),
        havoc_mem=True,
    ),),
))


# ---------------------------------------------------------------------------
# 6. mako_huff_scatter
# ---------------------------------------------------------------------------
def _setup_scatter(st: SymState) -> None:
    st.regions.extend([
        MemRegion("lens", st.regs[0], st.regs[1], writable=False),
        MemRegion("tab", st.regs[2], bv64(32) + (st.regs[1] << bv64(1)), writable=True),
        MemRegion("offs", st.regs[3], bv64(32), writable=True),
    ])


def _pre_scatter(st: SymState) -> z3.BoolRef:
    tlen = bv64(32) + (st.regs[1] << bv64(1))
    return z3.And(
        z3.ULE(st.regs[1], bv64(288)),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], tlen),
        _disjoint(st.regs[0], st.regs[1], st.regs[3], bv64(32)),
        _disjoint(st.regs[2], tlen, st.regs[3], bv64(32)),
    )


def _inv_scatter(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        z3.ULE(st.regs[4], e.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_huff_scatter",
    setup=_setup_scatter,
    precond=_pre_scatter,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)),
    loops=(LoopInvariant(
        label=".Lhsc_loop",
        invariant=_inv_scatter,
        variant=lambda e, st: e.regs[1] - st.regs[4],
        havoc_regs=(4, 5, 6, 7, 8, 9, 10),
        havoc_mem=True,
    ),),
))


# ---------------------------------------------------------------------------
# 7. mako_huff_build
# ---------------------------------------------------------------------------
def _huff_build_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_huff_zero_counts":
        _check_region_contained(st, st.regs[0], bv64(32), True, obs, f"hb_zc_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"hbzc_{st.steps}")
    elif target == "mako_huff_count_lens":
        _check_region_contained(st, st.regs[0], st.regs[1], False, obs, f"hb_cl1_0x{st.pc:x}")
        _check_region_contained(st, st.regs[2], bv64(32), True, obs, f"hb_cl2_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"hbcl_{st.steps}")
        ok = z3.Bool(f"hbcl_ok_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
    elif target == "mako_huff_check_and_offs":
        _check_region_contained(st, st.regs[0], bv64(32), False, obs, f"hb_co1_0x{st.pc:x}")
        _check_region_contained(st, st.regs[1], bv64(32), True, obs, f"hb_co2_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"hbco_{st.steps}")
        rc = z3.BitVec(f"hbco_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(-1)))
        st.regs[0] = rc
    elif target == "mako_huff_scatter":
        tlen = bv64(32) + (st.regs[1] << bv64(1))
        _check_region_contained(st, st.regs[0], st.regs[1], False, obs, f"hb_sc1_0x{st.pc:x}")
        _check_region_contained(st, st.regs[2], tlen, True, obs, f"hb_sc2_0x{st.pc:x}")
        _check_region_contained(st, st.regs[3], bv64(32), True, obs, f"hb_sc3_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 64)
        clobber_caller_saved(st, f"hbsc_{st.steps}")
        ok = z3.Bool(f"hbsc_ok_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_huff_build",
    setup=_setup_scatter,
    precond=_pre_scatter,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-1)
    ),
    call_handler=_huff_build_call_handler,
))


# ---------------------------------------------------------------------------
# 8. mako_huff_decode
# ---------------------------------------------------------------------------
def _setup_huff_decode(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("tab", st.regs[5], bv64(32) + (st.regs[6] << bv64(1)), writable=False),
    ])


def _pre_huff_decode(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _bs_ok(st.regs[1], st.regs[2], st.regs[4]),
        z3.ULE(st.regs[6], bv64(288)),
    )


def _inv_huff_decode(e: SymState, st: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem = _rem_bits(e.regs[1], st.regs[2], st.regs[4])
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[5] == e.regs[5],
        st.regs[6] == e.regs[6],
        z3.UGE(st.regs[7], bv64(1)),
        z3.ULE(st.regs[7], bv64(16)),
        _bs_ok(e.regs[1], st.regs[2], st.regs[4]),
        z3.ULE(rem, rem0),
        z3.Implies(z3.UGT(st.regs[7], bv64(1)), z3.ULT(rem, rem0)),
    )


def _post_huff_decode(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.And(
        r.mem.eq_mem(e.mem),
        z3.Or(
            r.regs[0] < bv64(0),
            z3.And(
                z3.ULT(r.regs[0], bv64(65536)),
                _bs_ok(e.regs[1], r.regs[1], r.regs[3]),
                z3.ULT(rem1, rem0),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_huff_decode",
    setup=_setup_huff_decode,
    precond=_pre_huff_decode,
    postcond=_post_huff_decode,
    loops=(LoopInvariant(
        label=".Lhd_loop",
        invariant=_inv_huff_decode,
        variant=lambda e, st: bv64(16) - st.regs[7],
        havoc_regs=(2, 3, 4, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        havoc_mem=False,
    ),),
))


# ---------------------------------------------------------------------------
# 9. mako_deflate_dyn_read_cl_lens
# ---------------------------------------------------------------------------
def _setup_read_cl(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("cl_lens", st.regs[6], bv64(32), writable=True),
    ])


def _pre_read_cl(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[6], bv64(32)),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _bs_ok(st.regs[1], st.regs[2], st.regs[4]),
        z3.UGE(st.regs[5], bv64(4)),
        z3.ULE(st.regs[5], bv64(19)),
    )


def _read_cl_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_huff_fill_u8":
        n = st.regs[1] + st.regs[2]
        _check_region_contained(st, st.regs[0], n, True, obs, f"rcl_f_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"rclf_{st.steps}")
    elif target == "mako_br_read_bits":
        _br_read_contract(st, obs)
    elif target == "mako_deflate_cl_order":
        clobber_caller_saved(st, f"rclo_{st.steps}")
        slot = z3.BitVec(f"rclo_s_{st.steps}", 64)
        st.path_conds.append(z3.ULT(slot, bv64(19)))
        st.regs[0] = slot
    elif target == "mako_batcher_store_u8":
        p = st.regs[0] + st.regs[1]
        _check_region_contained(st, p, bv64(1), True, obs, f"rcl_s8_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"rcls8_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_read_cl(e: SymState, st: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem = _rem_bits(e.regs[1], st.regs[21], st.regs[23])
    return z3.And(
        *_frame_saved_eqs(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[24] == e.regs[5],
        st.regs[25] == e.regs[6],
        z3.ULE(st.regs[26], e.regs[5]),
        _bs_ok(e.regs[1], st.regs[21], st.regs[23]),
        z3.ULE(rem, rem0),
    )


def _post_bs_zero(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            r.regs[0] == bv64(0),
            _bs_ok(e.regs[1], r.regs[1], r.regs[3]),
            z3.ULE(rem1, rem0),
        ),
    )


register_spec(ProofSpec(
    name="mako_deflate_dyn_read_cl_lens",
    setup=_setup_read_cl,
    precond=_pre_read_cl,
    postcond=_post_bs_zero,
    call_handler=_read_cl_call_handler,
    loops=(LoopInvariant(
        label=".Ldcl_loop",
        invariant=_inv_read_cl,
        variant=lambda e, st: e.regs[5] - st.regs[26],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# ---------------------------------------------------------------------------
# 10. mako_deflate_dyn_rle_step
# ---------------------------------------------------------------------------
def _setup_rle_step(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("ws", st.regs[7], bv64(DYN_WS_SIZE), writable=True),
    ])


def _pre_rle_step(st: SymState) -> z3.BoolRef:
    i_v = st.regs[6] & bv64(0xFFFF)
    tot_v = z3.LShR(st.regs[6], bv64(16))
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[7], bv64(DYN_WS_SIZE)),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _bs_ok(st.regs[1], st.regs[2], st.regs[4]),
        z3.ULT(i_v, tot_v),
        z3.ULE(tot_v, bv64(316)),
    )


def _rle_step_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_load_u8":
        p = st.regs[0] + st.regs[1]
        _check_region_contained(st, p, bv64(1), False, obs, f"rle_l8_0x{st.pc:x}")
        clobber_caller_saved(st, f"rlel8_{st.steps}")
        b = z3.BitVec(f"rlel8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_br_read_bits":
        _br_read_contract(st, obs)
    elif target == "mako_huff_fill_u8":
        n = st.regs[1] + st.regs[2]
        _check_region_contained(st, st.regs[0], n, True, obs, f"rle_f_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"rlef_{st.steps}")
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_rle_step(e: SymState, r: SymState) -> z3.BoolRef:
    i_v = e.regs[6] & bv64(0xFFFF)
    tot_v = z3.LShR(e.regs[6], bv64(16))
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.UGT(r.regs[0], i_v),
            z3.ULE(r.regs[0], tot_v),
            _bs_ok(e.regs[1], r.regs[1], r.regs[3]),
            z3.ULE(rem1, rem0),
        ),
    )


register_spec(ProofSpec(
    name="mako_deflate_dyn_rle_step",
    setup=_setup_rle_step,
    precond=_pre_rle_step,
    postcond=_post_rle_step,
    call_handler=_rle_step_call_handler,
))


# ---------------------------------------------------------------------------
# 11. mako_deflate_dyn_read_lens
# ---------------------------------------------------------------------------
def _setup_read_lens(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("ws", st.regs[6], bv64(DYN_WS_SIZE), writable=True),
    ])


def _pre_read_lens(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[6], bv64(DYN_WS_SIZE)),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _bs_ok(st.regs[1], st.regs[2], st.regs[4]),
        z3.ULE(st.regs[5], bv64(316)),
    )


def _read_lens_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_huff_decode":
        _huff_dec_contract(st, obs)
    elif target == "mako_batcher_store_u8":
        p = st.regs[0] + st.regs[1]
        _check_region_contained(st, p, bv64(1), True, obs, f"rl_s8_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"rls8_{st.steps}")
    elif target == "mako_deflate_dyn_rle_step":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        i_tot, ws_p = st.regs[6], st.regs[7]
        i_v = i_tot & bv64(0xFFFF)
        tot_v = z3.LShR(i_tot, bv64(16))
        _check_region_contained(st, src_p, slen, False, obs, f"rl_rle_s_0x{st.pc:x}")
        _check_region_contained(st, ws_p, bv64(DYN_WS_SIZE), True, obs, f"rl_rle_w_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((
            f"rl_rle_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _bs_ok(slen, bpos, bnb), z3.ULT(i_v, tot_v), z3.ULE(tot_v, bv64(316))
            )),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"rlrle_{st.steps}")
        ok = z3.Bool(f"rlrle_ok_{st.steps}")
        ni = z3.BitVec(f"rlrle_i_{st.steps}", 64)
        p1 = z3.BitVec(f"rlrle_p_{st.steps}", 64)
        b1 = z3.BitVec(f"rlrle_b_{st.steps}", 64)
        n1 = z3.BitVec(f"rlrle_n_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.UGT(ni, i_v),
            z3.ULE(ni, tot_v),
            _bs_ok(slen, p1, n1),
            z3.ULE(_rem_bits(slen, p1, n1), rem0),
        ))
        st.regs[0] = z3.If(ok, ni, bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_read_lens(e: SymState, st: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem = _rem_bits(e.regs[1], st.regs[21], st.regs[23])
    return z3.And(
        *_frame_saved_eqs(e, st, 80, (19, 20, 21, 22, 23, 24, 25, 26)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[24] == e.regs[5],
        st.regs[25] == e.regs[6],
        z3.ULE(st.regs[26], e.regs[5]),
        _bs_ok(e.regs[1], st.regs[21], st.regs[23]),
        z3.ULE(rem, rem0),
    )


register_spec(ProofSpec(
    name="mako_deflate_dyn_read_lens",
    setup=_setup_read_lens,
    precond=_pre_read_lens,
    postcond=_post_bs_zero,
    call_handler=_read_lens_call_handler,
    loops=(LoopInvariant(
        label=".Ldrl_loop",
        invariant=_inv_read_lens,
        variant=lambda e, st: e.regs[5] - st.regs[26],
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    19, 20, 21, 22, 23, 24, 25, 26, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# ---------------------------------------------------------------------------
# 12. mako_deflate_dyn_build_ld
# ---------------------------------------------------------------------------
def _setup_build_ld(st: SymState) -> None:
    st.regions.append(MemRegion("ws", st.regs[0], bv64(DYN_WS_SIZE), writable=True))


def _pre_build_ld(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.UGE(st.regs[1], bv64(257)),
        z3.ULE(st.regs[1], bv64(286)),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(30)),
    )


def _build_ld_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_batcher_load_u8":
        p = st.regs[0] + st.regs[1]
        _check_region_contained(st, p, bv64(1), False, obs, f"bld_l8_0x{st.pc:x}")
        clobber_caller_saved(st, f"bldl8_{st.steps}")
        b = z3.BitVec(f"bldl8_{st.steps}", 64)
        st.path_conds.append(z3.ULT(b, bv64(256)))
        st.regs[0] = b
    elif target == "mako_huff_build":
        tlen = bv64(32) + (st.regs[1] << bv64(1))
        _check_region_contained(st, st.regs[0], st.regs[1], False, obs, f"bld_hb1_0x{st.pc:x}")
        _check_region_contained(st, st.regs[2], tlen, True, obs, f"bld_hb2_0x{st.pc:x}")
        _check_region_contained(st, st.regs[3], bv64(32), True, obs, f"bld_hb3_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((f"bld_hb_pre_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(st.regs[1], bv64(288)))))
        _havoc_heap_keep_frame(st, 48)
        clobber_caller_saved(st, f"bldhb_{st.steps}")
        rc = z3.BitVec(f"bldhb_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(-1)))
        st.regs[0] = rc
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_deflate_dyn_build_ld",
    setup=_setup_build_ld,
    precond=_pre_build_ld,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] < bv64(0)),
    call_handler=_build_ld_call_handler,
))


# ---------------------------------------------------------------------------
# 13. mako_deflate_dyn_read_trees
# ---------------------------------------------------------------------------
def _setup_read_trees(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("ws", st.regs[5], bv64(DYN_WS_SIZE), writable=True),
    ])


def _pre_read_trees(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[5], bv64(DYN_WS_SIZE)),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _bs_ok(st.regs[1], st.regs[2], st.regs[4]),
    )


def _read_trees_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_br_read_bits":
        _br_read_contract(st, obs)
    elif target == "mako_deflate_dyn_read_cl_lens":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        hclen, cl_p = st.regs[5], st.regs[6]
        _check_region_contained(st, src_p, slen, False, obs, f"rt_cl_s_0x{st.pc:x}")
        _check_region_contained(st, cl_p, bv64(32), True, obs, f"rt_cl_p_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((
            f"rt_cl_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _bs_ok(slen, bpos, bnb), z3.UGE(hclen, bv64(4)), z3.ULE(hclen, bv64(19))
            )),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"rtcl_{st.steps}")
        ok = z3.Bool(f"rtcl_ok_{st.steps}")
        p1 = z3.BitVec(f"rtcl_p_{st.steps}", 64)
        b1 = z3.BitVec(f"rtcl_b_{st.steps}", 64)
        n1 = z3.BitVec(f"rtcl_n_{st.steps}", 64)
        st.path_conds.append(z3.And(_bs_ok(slen, p1, n1), z3.ULE(_rem_bits(slen, p1, n1), rem0)))
        st.regs[0] = z3.If(ok, bv64(0), bv64(-3))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_huff_build":
        tlen = bv64(32) + (st.regs[1] << bv64(1))
        _check_region_contained(st, st.regs[0], st.regs[1], False, obs, f"rt_hb1_0x{st.pc:x}")
        _check_region_contained(st, st.regs[2], tlen, True, obs, f"rt_hb2_0x{st.pc:x}")
        _check_region_contained(st, st.regs[3], bv64(32), True, obs, f"rt_hb3_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"rthb_{st.steps}")
        rc = z3.BitVec(f"rthb_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(-1)))
        st.regs[0] = rc
    elif target == "mako_deflate_dyn_read_lens":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        tot, ws_p = st.regs[5], st.regs[6]
        _check_region_contained(st, src_p, slen, False, obs, f"rt_rl_s_0x{st.pc:x}")
        _check_region_contained(st, ws_p, bv64(DYN_WS_SIZE), True, obs, f"rt_rl_w_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((
            f"rt_rl_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(_bs_ok(slen, bpos, bnb), z3.ULE(tot, bv64(316)))),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"rtrl_{st.steps}")
        ok = z3.Bool(f"rtrl_ok_{st.steps}")
        p1 = z3.BitVec(f"rtrl_p_{st.steps}", 64)
        b1 = z3.BitVec(f"rtrl_b_{st.steps}", 64)
        n1 = z3.BitVec(f"rtrl_n_{st.steps}", 64)
        st.path_conds.append(z3.And(_bs_ok(slen, p1, n1), z3.ULE(_rem_bits(slen, p1, n1), rem0)))
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_deflate_dyn_build_ld":
        _check_region_contained(st, st.regs[0], bv64(DYN_WS_SIZE), True, obs, f"rt_bld_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((
            f"rt_bld_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[1], bv64(257)), z3.ULE(st.regs[1], bv64(286)),
                z3.UGE(st.regs[2], bv64(1)), z3.ULE(st.regs[2], bv64(30)),
            )),
        ))
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"rtbld_{st.steps}")
        ok = z3.Bool(f"rtbld_ok_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_deflate_dyn_read_trees",
    setup=_setup_read_trees,
    precond=_pre_read_trees,
    postcond=_post_bs_zero,
    call_handler=_read_trees_call_handler,
))


# ---------------------------------------------------------------------------
# 14. mako_deflate_decode_dyn_match
# ---------------------------------------------------------------------------
def _setup_dyn_match(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dist_tab", st.regs[6], bv64(96), writable=False),
    ])


def _pre_dyn_match(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _bs_ok(st.regs[1], st.regs[2], st.regs[4]),
        z3.UGE(st.regs[5], bv64(257)),
        z3.ULE(st.regs[5], bv64(285)),
    )


def _dyn_match_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_deflate_decode_len":
        sym = st.regs[0]
        in_r = z3.And(z3.UGE(sym, bv64(257)), z3.ULE(sym, bv64(285)))
        clobber_caller_saved(st, f"dl_{st.steps}")
        eb = z3.BitVec(f"dl_eb_{st.steps}", 64)
        base = z3.BitVec(f"dl_bs_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULE(eb, bv64(5)), z3.UGE(base, bv64(3)), z3.ULE(base, bv64(258))
        ))
        st.regs[0] = z3.If(in_r, (eb << bv64(16)) | base, bv64(-1))
    elif target == "mako_br_read_bits":
        _br_read_contract(st, obs)
    elif target == "mako_huff_decode":
        _huff_dec_contract(st, obs)
    elif target == "mako_deflate_decode_dist":
        dsym = st.regs[0]
        in_r = z3.ULT(dsym, bv64(30))
        clobber_caller_saved(st, f"dd_{st.steps}")
        eb = z3.BitVec(f"dd_eb_{st.steps}", 64)
        base = z3.BitVec(f"dd_bs_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULE(eb, bv64(13)), z3.UGE(base, bv64(1)), z3.ULE(base, bv64(24577))
        ))
        st.regs[0] = z3.If(in_r, (eb << bv64(16)) | base, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_dyn_match(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            _bs_ok(e.regs[1], r.regs[1], r.regs[3]),
            z3.ULE(rem1, rem0),
        ),
    )


register_spec(ProofSpec(
    name="mako_deflate_decode_dyn_match",
    setup=_setup_dyn_match,
    precond=_pre_dyn_match,
    postcond=_post_dyn_match,
    call_handler=_dyn_match_call_handler,
))


# ---------------------------------------------------------------------------
# 15. mako_deflate_dyn_decode_body
# ---------------------------------------------------------------------------
_BODY_DST = z3.BitVec("dyn_body_dst_ptr", 64)


def _setup_dyn_body(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("ws", st.regs[5], bv64(DYN_WS_SIZE), writable=False),
        MemRegion("dst", _BODY_DST, st.regs[7], writable=True),
    ])


def _pre_dyn_body(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], _BODY_DST, st.regs[7]),
        _disjoint(st.regs[5], bv64(DYN_WS_SIZE), _BODY_DST, st.regs[7]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _bs_ok(st.regs[1], st.regs[2], st.regs[4]),
        z3.ULE(st.regs[6], st.regs[7]),
        z3.ULE(st.regs[7], bv64(1 << 30)),
    )


def _dyn_body_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_channel_load_u64":
        p = st.regs[0] + st.regs[1]
        _check_region_contained(st, p, bv64(8), False, obs, f"db_l64_0x{st.pc:x}")
        clobber_caller_saved(st, f"dbl64_{st.steps}")
        st.regs[0] = _BODY_DST
    elif target == "mako_huff_decode":
        _huff_dec_contract(st, obs)
    elif target == "mako_batcher_store_u8":
        p = st.regs[0] + st.regs[1]
        _check_region_contained(st, p, bv64(1), True, obs, f"db_s8_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"dbs8_{st.steps}")
    elif target == "mako_deflate_decode_dyn_match":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        sym, dtab = st.regs[5], st.regs[6]
        _check_region_contained(st, src_p, slen, False, obs, f"db_dm_s_0x{st.pc:x}")
        _check_region_contained(st, dtab, bv64(96), False, obs, f"db_dm_t_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((
            f"db_dm_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _bs_ok(slen, bpos, bnb), z3.UGE(sym, bv64(257)), z3.ULE(sym, bv64(285))
            )),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        clobber_caller_saved(st, f"dbdm_{st.steps}")
        ok = z3.Bool(f"dbdm_ok_{st.steps}")
        pk = z3.BitVec(f"dbdm_pk_{st.steps}", 64)
        p1 = z3.BitVec(f"dbdm_p_{st.steps}", 64)
        b1 = z3.BitVec(f"dbdm_b_{st.steps}", 64)
        n1 = z3.BitVec(f"dbdm_n_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULT(pk, bv64(1 << 32)),
            _bs_ok(slen, p1, n1),
            z3.ULE(_rem_bits(slen, p1, n1), rem0),
        ))
        st.regs[0] = z3.If(ok, pk, bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_deflate_lz77_copy":
        dst_p, opos, dcap = st.regs[0], st.regs[1], st.regs[2]
        _check_region_contained(st, dst_p, dcap, True, obs, f"db_lz_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((f"db_lz_pre_0x{st.pc:x}", z3.Implies(pcond, z3.ULE(opos, dcap))))
        _havoc_heap_keep_frame(st, 96)
        clobber_caller_saved(st, f"dblz_{st.steps}")
        ok = z3.Bool(f"dblz_ok_{st.steps}")
        op1 = z3.BitVec(f"dblz_op_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(op1, opos), z3.ULE(op1, dcap)))
        st.regs[0] = z3.If(ok, op1, bv64(-1))
    else:
        raise AssertionError(f"unexpected call {target}")


def _inv_dyn_body(e: SymState, st: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem = _rem_bits(e.regs[1], st.regs[21], st.regs[23])
    return z3.And(
        *_frame_saved_eqs(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[24] == _BODY_DST,
        st.regs[26] == e.regs[7],
        st.regs[27] == e.regs[5],
        _bs_ok(e.regs[1], st.regs[21], st.regs[23]),
        z3.ULE(rem, rem0),
        z3.ULE(st.regs[25], e.regs[7]),
    )


def _post_dyn_block(e: SymState, r: SymState) -> z3.BoolRef:
    rem0 = _rem_bits(e.regs[1], e.regs[2], e.regs[4])
    rem1 = _rem_bits(e.regs[1], r.regs[1], r.regs[3])
    return z3.Or(
        r.regs[0] < bv64(0),
        z3.And(
            z3.ULE(r.regs[0], e.regs[7]),
            _bs_ok(e.regs[1], r.regs[1], r.regs[3]),
            z3.ULE(rem1, rem0),
        ),
    )


register_spec(ProofSpec(
    name="mako_deflate_dyn_decode_body",
    setup=_setup_dyn_body,
    precond=_pre_dyn_body,
    postcond=_post_dyn_block,
    call_handler=_dyn_body_call_handler,
    loops=(LoopInvariant(
        label=".Lddb_loop",
        invariant=_inv_dyn_body,
        variant=lambda e, st: _rem_bits(e.regs[1], st.regs[21], st.regs[23]),
        havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
))


# ---------------------------------------------------------------------------
# 16. mako_deflate_decode_dyn_block
# ---------------------------------------------------------------------------
def _setup_dyn_block(st: SymState) -> None:
    st.regions.extend([
        MemRegion("src", st.regs[0], st.regs[1], writable=False),
        MemRegion("dst", st.regs[5], st.regs[7], writable=True),
    ])


def _pre_dyn_block(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], st.regs[1], st.regs[5], st.regs[7]),
        z3.ULE(st.regs[1], bv64(1 << 30)),
        _bs_ok(st.regs[1], st.regs[2], st.regs[4]),
        z3.ULE(st.regs[6], st.regs[7]),
        z3.ULE(st.regs[7], bv64(1 << 30)),
    )


def _dyn_block_call_handler(
    st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_channel_store_u64":
        p = st.regs[0] + st.regs[1]
        _check_region_contained(st, p, bv64(8), True, obs, f"dyn_s64_0x{st.pc:x}")
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"dyns64_{st.steps}")
    elif target == "mako_deflate_dyn_read_trees":
        src_p, slen, bpos, bnb, ws_p = st.regs[0], st.regs[1], st.regs[2], st.regs[4], st.regs[5]
        _check_region_contained(st, src_p, slen, False, obs, f"dyn_rt_s_0x{st.pc:x}")
        _check_region_contained(st, ws_p, bv64(DYN_WS_SIZE), True, obs, f"dyn_rt_w_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((f"dyn_rt_pre_0x{st.pc:x}", z3.Implies(pcond, _bs_ok(slen, bpos, bnb))))
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"dynrt_{st.steps}")
        ok = z3.Bool(f"dynrt_ok_{st.steps}")
        p1 = z3.BitVec(f"dynrt_p_{st.steps}", 64)
        b1 = z3.BitVec(f"dynrt_b_{st.steps}", 64)
        n1 = z3.BitVec(f"dynrt_n_{st.steps}", 64)
        st.path_conds.append(z3.And(_bs_ok(slen, p1, n1), z3.ULE(_rem_bits(slen, p1, n1), rem0)))
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    elif target == "mako_deflate_dyn_decode_body":
        src_p, slen, bpos, bnb = st.regs[0], st.regs[1], st.regs[2], st.regs[4]
        ws_p, opos, dcap = st.regs[5], st.regs[6], st.regs[7]
        _check_region_contained(st, src_p, slen, False, obs, f"dyn_db_s_0x{st.pc:x}")
        _check_region_contained(st, ws_p, bv64(DYN_WS_SIZE), False, obs, f"dyn_db_w_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obs.append((
            f"dyn_db_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(_bs_ok(slen, bpos, bnb), z3.ULE(opos, dcap))),
        ))
        rem0 = _rem_bits(slen, bpos, bnb)
        _havoc_heap_keep_frame(st, 80)
        clobber_caller_saved(st, f"dyndb_{st.steps}")
        ok = z3.Bool(f"dyndb_ok_{st.steps}")
        op1 = z3.BitVec(f"dyndb_op_{st.steps}", 64)
        p1 = z3.BitVec(f"dyndb_p_{st.steps}", 64)
        b1 = z3.BitVec(f"dyndb_b_{st.steps}", 64)
        n1 = z3.BitVec(f"dyndb_n_{st.steps}", 64)
        st.path_conds.append(z3.And(
            z3.ULE(op1, dcap),
            _bs_ok(slen, p1, n1),
            z3.ULE(_rem_bits(slen, p1, n1), rem0),
        ))
        st.regs[0] = z3.If(ok, op1, bv64(-1))
        st.regs[1], st.regs[2], st.regs[3] = p1, b1, n1
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_deflate_decode_dyn_block",
    stack_limit=1536,
    setup=_setup_dyn_block,
    precond=_pre_dyn_block,
    postcond=_post_dyn_block,
    call_handler=_dyn_block_call_handler,
))
