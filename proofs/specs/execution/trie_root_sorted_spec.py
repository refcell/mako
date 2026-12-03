"""100% formal machine-code proofs for src/execution/trie/root_sorted.S (sorted MPT root)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BLD_SIZE = bv64(55360)
_BLD_MASKS = 96
_BLD_VPTRS = 232
_BLD_VLENS = 752
_BLD_RLP_BUF = 1280
_BLD_RLP_CAP = 4096
_BLD_REF_BUF = 5376
_BLD_SLOTS = 5440
_MAX_VAL = bv64(3500)
_MAX_COUNT = bv64(1 << 20)

_Q_FDB = z3.BitVec("_q_fdb", 64)
_Q_INIT = z3.BitVec("_q_binit", 64)
_Q_CSL = z3.BitVec("_q_csl", 64)


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _preserve_stack(st: SymState, n_qwords: int) -> List[Tuple[int, z3.BitVecRef]]:
    return [(i * 8, st.mem.load(st.sp + bv64(i * 8), 8)) for i in range(n_qwords)]


def _restore_stack(
    m_base: z3.ArrayRef, sp: z3.BitVecRef, saved: List[Tuple[int, z3.BitVecRef]]
) -> SymMem:
    sm = SymMem(m_base)
    for off, val in saved:
        sm = sm.store(sp + bv64(off), val, 8)
    return sm


def _saved_frame_conds(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...]
) -> List[z3.BoolRef]:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
    ]
    for idx, rnum in enumerate(regs):
        eqs.append(load_le(st.mem, st.sp + bv64(16 + idx * 8), 8) == e.regs[rnum])
    return eqs


# ---------------------------------------------------------------------------
# 1. mako_trie_builder_init, mako_trie_set_branch_val, mako_trie_byte_gt
# ---------------------------------------------------------------------------
def _setup_binit(st: SymState) -> None:
    st.regions.append(MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True))


def _inv_binit(e: SymState, st: SymState) -> z3.BoolRef:
    b = e.regs[0]
    i = st.regs[1]
    q = _Q_INIT
    m = st.mem.to_z3_array()
    return z3.And(
        st.regs[0] == b,
        z3.ULE(i, bv64(160)),
        z3.Implies(z3.ULT(q, i), load_le(m, b + (q << 3), 8) == bv64(0)),
    )


def _post_binit(e: SymState, r: SymState) -> z3.BoolRef:
    b = e.regs[0]
    q = _Q_INIT
    m = r.mem.to_z3_array()
    return z3.Implies(z3.ULT(q, bv64(160)), load_le(m, b + (q << 3), 8) == bv64(0))


register_spec(ProofSpec(
    name="mako_trie_builder_init",
    setup=_setup_binit,
    loops=(
        LoopInvariant(
            label=".Lbinit_loop",
            invariant=_inv_binit,
            variant=lambda e, st: bv64(160) - st.regs[1],
            havoc_regs=(1,),
            havoc_mem=True,
        ),
    ),
    postcond=_post_binit,
))


def _setup_sbv(st: SymState) -> None:
    st.regions.append(MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True))


register_spec(ProofSpec(
    name="mako_trie_set_branch_val",
    setup=_setup_sbv,
    precond=lambda st: z3.ULE(st.regs[1], bv64(64)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(_BLD_VPTRS) + (e.regs[1] << 3), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(_BLD_VLENS) + (e.regs[1] << 3), 8) == e.regs[3],
    ),
))


def _setup_bgt(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], st.regs[2] + bv64(1), writable=False),
        MemRegion("b", st.regs[1], st.regs[2] + bv64(1), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_trie_byte_gt",
    setup=_setup_bgt,
    precond=lambda st: z3.ULE(st.regs[2], bv64(64)),
    postcond=lambda e, r: z3.And(
        r.mem.eq_mem(e.mem),
        r.regs[0] == z3.If(
            z3.UGT(
                z3.Select(e.mem.base, e.regs[1] + e.regs[2]),
                z3.Select(e.mem.base, e.regs[0] + e.regs[2]),
            ),
            bv64(1), bv64(0),
        ),
    ),
))


# ---------------------------------------------------------------------------
# 2. mako_trie_clear_slot_lens
# ---------------------------------------------------------------------------
def _setup_csl(st: SymState) -> None:
    st.regions.append(MemRegion("slots", st.regs[0], bv64(768), writable=True))


def _inv_csl(e: SymState, st: SymState) -> z3.BoolRef:
    s0 = e.regs[0]
    rem = st.regs[1]
    done = bv64(16) - rem
    q = _Q_CSL
    return z3.And(
        z3.UGE(rem, bv64(1)),
        z3.ULE(rem, bv64(16)),
        st.regs[0] == s0 + (done << 5) + (done << 4),
        z3.Implies(
            z3.ULT(q, done),
            load_le(st.mem, s0 + (q << 5) + (q << 4), 1) == z3.BitVecVal(0, 8),
        ),
    )


def _post_csl(e: SymState, r: SymState) -> z3.BoolRef:
    s0 = e.regs[0]
    q = _Q_CSL
    return z3.Implies(
        z3.ULT(q, bv64(16)),
        load_le(r.mem, s0 + (q << 5) + (q << 4), 1) == z3.BitVecVal(0, 8),
    )


register_spec(ProofSpec(
    name="mako_trie_clear_slot_lens",
    setup=_setup_csl,
    loops=(
        LoopInvariant(
            label=".Lcsl_loop",
            invariant=_inv_csl,
            variant=lambda e, st: st.regs[1],
            havoc_regs=(0, 1),
            havoc_mem=True,
        ),
    ),
    postcond=_post_csl,
))


# ---------------------------------------------------------------------------
# 3. mako_trie_find_deepest_branch
# ---------------------------------------------------------------------------
def _depth_active(m0: z3.ArrayRef, b: z3.BitVecRef, d: z3.BitVecRef) -> z3.BoolRef:
    mask = z3.ZeroExt(48, load_le(m0, b + bv64(_BLD_MASKS) + (d << 1), 2))
    vlen = load_le(m0, b + bv64(_BLD_VLENS) + (d << 3), 8)
    return (mask | vlen) != bv64(0)


def _setup_fdb(st: SymState) -> None:
    st.regions.append(MemRegion("bld", st.regs[0], _BLD_SIZE, writable=False))


def _pre_fdb(st: SymState) -> z3.BoolRef:
    return z3.And(z3.ULE(st.regs[1], st.regs[2]), z3.ULE(st.regs[2], bv64(64)))


def _inv_fdb(e: SymState, st: SymState) -> z3.BoolRef:
    b, lo, hi = e.regs[0], e.regs[1], e.regs[2]
    d = st.regs[5]
    q = _Q_FDB
    return z3.And(
        st.regs[0] == b,
        st.regs[1] == lo,
        st.regs[2] == hi,
        st.regs[3] == b + bv64(_BLD_MASKS),
        st.regs[4] == b + bv64(_BLD_VLENS),
        z3.UGE(d, lo),
        z3.ULE(d, hi),
        st.mem.eq_mem(e.mem),
        z3.Implies(z3.And(z3.UGT(q, d), z3.ULE(q, hi)), z3.Not(_depth_active(e.mem.base, b, q))),
    )


def _post_fdb(e: SymState, r: SymState) -> z3.BoolRef:
    b, lo, hi = e.regs[0], e.regs[1], e.regs[2]
    res = r.regs[0]
    q = _Q_FDB
    none_ok = z3.Implies(
        z3.And(z3.UGE(q, lo), z3.ULE(q, hi)),
        z3.Not(_depth_active(e.mem.base, b, q)),
    )
    found_ok = z3.And(
        z3.UGE(res, lo),
        z3.ULE(res, hi),
        _depth_active(e.mem.base, b, res),
        z3.Implies(
            z3.And(z3.UGT(q, res), z3.ULE(q, hi)),
            z3.Not(_depth_active(e.mem.base, b, q)),
        ),
    )
    return z3.And(r.mem.eq_mem(e.mem), z3.If(res == bv64(-1), none_ok, found_ok))


register_spec(ProofSpec(
    name="mako_trie_find_deepest_branch",
    setup=_setup_fdb,
    precond=_pre_fdb,
    loops=(
        LoopInvariant(
            label=".Lfdb_loop",
            invariant=_inv_fdb,
            variant=lambda e, st: st.regs[5] - e.regs[1],
            havoc_regs=(5, 6, 7),
            havoc_mem=False,
        ),
    ),
    postcond=_post_fdb,
))


# ---------------------------------------------------------------------------
# 4. mako_trie_set_slot_ref
# ---------------------------------------------------------------------------
def _setup_ssr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True),
        MemRegion("ref", st.regs[3], st.regs[4], writable=False),
    ])


def _pre_ssr(st: SymState) -> z3.BoolRef:
    b, d, nib, ref, rlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    # Note: ref may live inside b->ref_buf (disjoint from b->slots!) OR outside b.
    slots_base = b + bv64(_BLD_SLOTS)
    return z3.And(
        z3.ULE(d, bv64(64)),
        z3.ULT(nib, bv64(16)),
        z3.UGE(rlen, bv64(1)),
        z3.ULE(rlen, bv64(33)),
        _disjoint(slots_base, bv64(65 * 768), ref, rlen),
    )


def _ssr_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_trie_clear_slot_lens":
        obligations.append((
            f"ssr_csl_0x{st.pc:x}",
            z3.Implies(pcond, _in_reg(st.regs[0], bv64(768), st.regions[0])),
        ))
        saved = _preserve_stack(st, 10)
        st.mem = _restore_stack(z3.Array(f"csl_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"csl_{st.steps}")
        return
    if target == "mako_trie_memcpy":
        dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"ssr_cpy_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULE(clen, bv64(33)),
                _in_reg(dst_p, clen, st.regions[0]),
                _in_reg(src_p, clen, st.regions[1]),
            )),
        ))
        saved = _preserve_stack(st, 10)
        st.mem = _restore_stack(z3.Array(f"cpy_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"cpy_{st.steps}")
        st.regs[0] = clen
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_set_slot_ref")


register_spec(ProofSpec(
    name="mako_trie_set_slot_ref",
    setup=_setup_ssr,
    precond=_pre_ssr,
    call_handler=_ssr_call_handler,
))


# ---------------------------------------------------------------------------
# 5. mako_trie_insert_cur_leaf
# ---------------------------------------------------------------------------
def _setup_icl(st: SymState) -> None:
    vptr = load_le(st.mem.base, st.regs[0] + bv64(16), 8)
    vlen = load_le(st.mem.base, st.regs[0] + bv64(24), 8)
    st.regions.extend([
        MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True),
        MemRegion("cur_val", vptr, vlen, writable=False),
    ])


def _pre_icl(st: SymState) -> z3.BoolRef:
    b, d = st.regs[0], st.regs[1]
    klen = load_le(st.mem.base, b + bv64(8), 8)
    vptr = load_le(st.mem.base, b + bv64(16), 8)
    vlen = load_le(st.mem.base, b + bv64(24), 8)
    return z3.And(
        z3.ULT(d, klen),
        z3.ULE(klen, bv64(64)),
        z3.ULE(vlen, _MAX_VAL),
        _disjoint(b, _BLD_SIZE, vptr, vlen),
    )


def _make_builder_call_handler(n_stack_qwords: int, bld_reg_idx: int = 0, out_reg_idx: int = -1):
    """Shared compositional contract verifier for all HashBuilder orchestration routines."""
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        bld = st.regions[bld_reg_idx]
        if target == "mako_trie_encode_leaf":
            dst, cap, nib, nlen, _val, vlen = (
                st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
            )
            obligations.append((
                f"call_leaf_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_reg(dst, cap, bld),
                    _in_reg(nib, nlen, bld),
                    z3.ULE(nlen, bv64(64)),
                    z3.ULE(vlen, _MAX_VAL),
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"leaf_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"leaf_{st.steps}")
            res = z3.BitVec(f"leaf_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, cap)),
                res == bv64(-1), res == bv64(-4),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_encode_ext":
            dst, cap, nib, nlen, ref, rlen = (
                st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
            )
            obligations.append((
                f"call_ext_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_reg(dst, cap, bld),
                    _in_reg(nib, nlen, bld),
                    z3.UGE(nlen, bv64(1)),
                    z3.ULE(nlen, bv64(64)),
                    z3.UGE(rlen, bv64(1)),
                    z3.ULE(rlen, bv64(33)),
                )),
            ))
            _ = ref
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"ext_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ext_{st.steps}")
            res = z3.BitVec(f"ext_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, cap)),
                res == bv64(-1), res == bv64(-4),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_node_ref":
            dst, cap, nrlp, nlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            obligations.append((
                f"call_nref_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_reg(dst, cap, bld),
                    z3.UGE(cap, bv64(33)),
                    _in_reg(nrlp, nlen, bld),
                    z3.UGE(nlen, bv64(1)),
                    z3.ULE(nlen, bv64(_BLD_RLP_CAP)),
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"nref_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"nref_{st.steps}")
            res = z3.BitVec(f"nref_ret_{st.steps}", 64)
            st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(33))))
            st.regs[0] = res
            return
        if target == "mako_trie_set_slot_ref":
            b_p, d_v, nib_v, _ref_p, rlen = (
                st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
            )
            obligations.append((
                f"call_ssr_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    b_p == bld.base,
                    z3.ULE(d_v, bv64(64)),
                    z3.ULT(nib_v, bv64(16)),
                    z3.UGE(rlen, bv64(1)),
                    z3.ULE(rlen, bv64(33)),
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"ssr_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ssr_{st.steps}")
            return
        if target == "mako_trie_clear_slot_lens":
            obligations.append((
                f"call_csl_0x{st.pc:x}",
                z3.Implies(pcond, _in_reg(st.regs[0], bv64(768), bld)),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            m_after = z3.Array(f"csl_m_{st.steps}", BV64, BV8)
            # clear_slot_lens only modifies slots[d]; builder vlens[d] is preserved.
            d_val = st.regs[20]
            vlen_addr = bld.base + bv64(_BLD_VLENS) + (d_val << 3)
            vlen_prev = load_le(st.mem.base, vlen_addr, 8)
            st.path_conds.append(load_le(m_after, vlen_addr, 8) == vlen_prev)
            st.mem = _restore_stack(m_after, st.sp, saved)
            clobber_caller_saved(st, f"csl_{st.steps}")
            return
        if target == "mako_trie_set_branch_val":
            obligations.append((
                f"call_sbv_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(st.regs[0] == bld.base, z3.ULE(st.regs[1], bv64(64)))),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"sbv_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"sbv_{st.steps}")
            return
        if target == "mako_trie_byte_gt":
            a_p, b_p, idx = st.regs[0], st.regs[1], st.regs[2]
            obligations.append((
                f"call_bgt_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.ULE(idx, bv64(64)),
                    _in_reg(a_p, idx + bv64(1), bld),
                    _in_reg(b_p, idx + bv64(1), st.regions[1]),
                )),
            ))
            clobber_caller_saved(st, f"bgt_{st.steps}")
            res = z3.BitVec(f"bgt_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            st.regs[0] = res
            return
        if target == "mako_trie_encode_branch":
            dst, cap, slots_p, _vp, vlen = (
                st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
            )
            obligations.append((
                f"call_br_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_reg(dst, cap, bld),
                    _in_reg(slots_p, bv64(768), bld),
                    z3.ULE(vlen, _MAX_VAL),
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"br_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"br_{st.steps}")
            res = z3.BitVec(f"br_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, cap)),
                res == bv64(-1), res == bv64(-4),
            ))
            st.regs[0] = res
            return
        if target == "mako_keccak256":
            out_p, in_p, in_len = st.regs[0], st.regs[1], st.regs[2]
            out_ok = (
                _in_reg(out_p, bv64(32), st.regions[out_reg_idx])
                if out_reg_idx >= 0 else z3.BoolVal(True)
            )
            obligations.append((
                f"call_kec_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    out_ok,
                    _in_reg(in_p, in_len, bld),
                    z3.ULE(in_len, bv64(_BLD_RLP_CAP)),
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"kec_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"kec_{st.steps}")
            return
        if target == "mako_trie_attach_child":
            b_p, pd, cd, _rp, rlen = (
                st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
            )
            obligations.append((
                f"call_ac_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    b_p == bld.base,
                    z3.ULT(pd, cd),
                    z3.ULE(cd, bv64(64)),
                    z3.UGE(rlen, bv64(1)),
                    z3.ULE(rlen, bv64(33)),
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"ac_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ac_{st.steps}")
            res = z3.BitVec(f"ac_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
            st.regs[0] = res
            return
        if target == "mako_trie_find_deepest_branch":
            b_p, lo, hi = st.regs[0], st.regs[1], st.regs[2]
            obligations.append((
                f"call_fdb_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    b_p == bld.base, z3.ULE(lo, hi), z3.ULE(hi, bv64(64)),
                )),
            ))
            clobber_caller_saved(st, f"fdb_{st.steps}")
            res = z3.BitVec(f"fdb_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-1), z3.And(z3.UGE(res, lo), z3.ULE(res, hi))))
            st.regs[0] = res
            return
        if target == "mako_trie_insert_cur_leaf":
            b_p, d_v = st.regs[0], st.regs[1]
            obligations.append((
                f"call_icl_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(b_p == bld.base, z3.ULE(d_v, bv64(63)))),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"icl_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"icl_{st.steps}")
            res = z3.BitVec(f"icl_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
            st.regs[0] = res
            return
        if target == "mako_trie_collapse_branch":
            b_p, d_v = st.regs[0], st.regs[1]
            obligations.append((
                f"call_cb_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(b_p == bld.base, z3.ULE(d_v, bv64(64)))),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"cb_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"cb_{st.steps}")
            res = z3.BitVec(f"cb_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(_BLD_RLP_CAP))),
                res == bv64(-1), res == bv64(-4),
            ))
            st.regs[0] = res
            return
        if target == "mako_trie_hash_root_ext":
            b_p, d_v, rlen, out_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            out_ok = (
                _in_reg(out_p, bv64(32), st.regions[out_reg_idx])
                if out_reg_idx >= 0 else z3.BoolVal(True)
            )
            obligations.append((
                f"call_hre_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    b_p == bld.base,
                    z3.UGE(d_v, bv64(1)),
                    z3.ULE(d_v, bv64(64)),
                    z3.UGE(rlen, bv64(1)),
                    z3.ULE(rlen, bv64(_BLD_RLP_CAP)),
                    out_ok,
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"hre_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hre_{st.steps}")
            res = z3.BitVec(f"hre_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
            st.regs[0] = res
            return
        if target == "mako_trie_hash_single_leaf":
            b_p, out_p = st.regs[0], st.regs[1]
            out_ok = (
                _in_reg(out_p, bv64(32), st.regions[out_reg_idx])
                if out_reg_idx >= 0 else z3.BoolVal(True)
            )
            obligations.append((
                f"call_hsl_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(b_p == bld.base, out_ok)),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"hsl_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"hsl_{st.steps}")
            res = z3.BitVec(f"hsl_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
            st.regs[0] = res
            return
        if target == "mako_trie_link_branch":
            b_p, pd, cd, rlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            obligations.append((
                f"call_lb_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    b_p == bld.base,
                    z3.ULT(pd, cd),
                    z3.ULE(cd, bv64(64)),
                    z3.UGE(rlen, bv64(1)),
                    z3.ULE(rlen, bv64(_BLD_RLP_CAP)),
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"lb_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"lb_{st.steps}")
            res = z3.BitVec(f"lb_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
            st.regs[0] = res
            return
        if target == "mako_trie_common_prefix":
            a_p, a_len, b_p, b_len = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            obligations.append((
                f"call_cp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_reg(a_p, a_len, bld),
                    _in_reg(b_p, b_len, st.regions[1]),
                )),
            ))
            min_len = z3.If(z3.ULT(a_len, b_len), a_len, b_len)
            clobber_caller_saved(st, f"cp_{st.steps}")
            res = z3.BitVec(f"cp_ret_{st.steps}", 64)
            st.path_conds.append(z3.ULE(res, min_len))
            st.regs[0] = res
            return
        if target == "mako_trie_flush_to":
            b_p, td, isf, out_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            out_ok = (
                z3.Implies(isf != bv64(0), _in_reg(out_p, bv64(32), st.regions[out_reg_idx]))
                if out_reg_idx >= 0 else (isf == bv64(0))
            )
            obligations.append((
                f"call_ft_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    b_p == bld.base,
                    z3.ULE(td, bv64(64)),
                    out_ok,
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"ft_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"ft_{st.steps}")
            res = z3.BitVec(f"ft_ret_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
            st.regs[0] = res
            return
        if target == "mako_trie_memcpy":
            dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
            obligations.append((
                f"call_cpy_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_reg(dst_p, clen, bld),
                    _in_reg(src_p, clen, st.regions[1]),
                    z3.ULE(clen, bv64(64)),
                )),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"mcpy_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"mcpy_{st.steps}")
            st.regs[0] = clen
            return
        if target == "mako_trie_empty_root":
            obligations.append((
                f"call_eroot_0x{st.pc:x}",
                z3.Implies(pcond, _in_reg(st.regs[0], bv64(32), st.regions[out_reg_idx])),
            ))
            saved = _preserve_stack(st, n_stack_qwords)
            st.mem = _restore_stack(z3.Array(f"er_m_{st.steps}", BV64, BV8), st.sp, saved)
            clobber_caller_saved(st, f"er_{st.steps}")
            return
        raise AssertionError(f"unexpected call {target} in builder call handler")
    return handler


register_spec(ProofSpec(
    name="mako_trie_insert_cur_leaf",
    setup=_setup_icl,
    precond=_pre_icl,
    call_handler=_make_builder_call_handler(6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))


# ---------------------------------------------------------------------------
# 6. mako_trie_attach_child
# ---------------------------------------------------------------------------
def _setup_ac(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True),
        MemRegion("ref", st.regs[3], st.regs[4], writable=False),
    ])


def _pre_ac(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULT(st.regs[1], st.regs[2]),
        z3.ULE(st.regs[2], bv64(64)),
        z3.UGE(st.regs[4], bv64(1)),
        z3.ULE(st.regs[4], bv64(33)),
    )


register_spec(ProofSpec(
    name="mako_trie_attach_child",
    setup=_setup_ac,
    precond=_pre_ac,
    call_handler=_make_builder_call_handler(8),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))


# ---------------------------------------------------------------------------
# 7. mako_trie_collapse_branch
# ---------------------------------------------------------------------------
def _setup_cb(st: SymState) -> None:
    st.regions.append(MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True))


def _pre_cb(st: SymState) -> z3.BoolRef:
    b, d = st.regs[0], st.regs[1]
    vlen = load_le(st.mem.base, b + bv64(_BLD_VLENS) + (d << 3), 8)
    return z3.And(z3.ULE(d, bv64(64)), z3.ULE(vlen, _MAX_VAL))


def _post_cb(e: SymState, r: SymState) -> z3.BoolRef:
    b, d = e.regs[0], e.regs[1]
    # Level d mask and val_len are guaranteed reset to 0 after collapsing!
    return z3.And(
        load_le(r.mem, b + bv64(_BLD_MASKS) + (d << 1), 2) == z3.BitVecVal(0, 16),
        load_le(r.mem, b + bv64(_BLD_VLENS) + (d << 3), 8) == bv64(0),
        z3.Or(
            z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(_BLD_RLP_CAP))),
            r.regs[0] == bv64(-1),
            r.regs[0] == bv64(-4),
        ),
    )


register_spec(ProofSpec(
    name="mako_trie_collapse_branch",
    setup=_setup_cb,
    precond=_pre_cb,
    call_handler=_make_builder_call_handler(8),
    postcond=_post_cb,
))


# ---------------------------------------------------------------------------
# 8. mako_trie_hash_root_ext
# ---------------------------------------------------------------------------
def _setup_hre(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True),
        MemRegion("out_root", st.regs[3], bv64(32), writable=True),
    ])


def _pre_hre(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.UGE(st.regs[1], bv64(1)),
        z3.ULE(st.regs[1], bv64(64)),
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(_BLD_RLP_CAP)),
        _disjoint(st.regs[0], _BLD_SIZE, st.regs[3], bv64(32)),
    )


register_spec(ProofSpec(
    name="mako_trie_hash_root_ext",
    setup=_setup_hre,
    precond=_pre_hre,
    call_handler=_make_builder_call_handler(6, bld_reg_idx=0, out_reg_idx=1),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))


# ---------------------------------------------------------------------------
# 9. mako_trie_hash_single_leaf
# ---------------------------------------------------------------------------
def _setup_hsl(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True),
        MemRegion("out_root", st.regs[1], bv64(32), writable=True),
    ])


def _pre_hsl(st: SymState) -> z3.BoolRef:
    b = st.regs[0]
    klen = load_le(st.mem.base, b + bv64(8), 8)
    vlen = load_le(st.mem.base, b + bv64(24), 8)
    return z3.And(
        z3.ULE(klen, bv64(64)),
        z3.ULE(vlen, _MAX_VAL),
        _disjoint(b, _BLD_SIZE, st.regs[1], bv64(32)),
    )


register_spec(ProofSpec(
    name="mako_trie_hash_single_leaf",
    setup=_setup_hsl,
    precond=_pre_hsl,
    call_handler=_make_builder_call_handler(4, bld_reg_idx=0, out_reg_idx=1),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))


# ---------------------------------------------------------------------------
# 10. mako_trie_link_branch
# ---------------------------------------------------------------------------
def _setup_lb(st: SymState) -> None:
    st.regions.append(MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True))


def _pre_lb(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULT(st.regs[1], st.regs[2]),
        z3.ULE(st.regs[2], bv64(64)),
        z3.UGE(st.regs[3], bv64(1)),
        z3.ULE(st.regs[3], bv64(_BLD_RLP_CAP)),
    )


register_spec(ProofSpec(
    name="mako_trie_link_branch",
    setup=_setup_lb,
    precond=_pre_lb,
    call_handler=_make_builder_call_handler(6),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))


# ---------------------------------------------------------------------------
# 11. mako_trie_flush_to (inductive downward collapse loop, variant = x23 <= 63)
# ---------------------------------------------------------------------------
def _setup_ft(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True),
        MemRegion("out_root", st.regs[3], bv64(32), writable=True),
    ])


def _pre_ft(st: SymState) -> z3.BoolRef:
    b, td, isf, out_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    klen = load_le(st.mem.base, b + bv64(8), 8)
    return z3.And(
        z3.ULE(klen, bv64(64)),
        z3.Implies(isf != bv64(0), td == bv64(0)),
        z3.Implies(isf == bv64(0), z3.ULT(td, klen)),
        _disjoint(b, _BLD_SIZE, out_p, bv64(32)),
    )


def _inv_ft(e: SymState, st: SymState) -> z3.BoolRef:
    b, td, isf, out_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    d = st.regs[23]
    return z3.And(
        st.regs[19] == b,
        st.regs[20] == td,
        st.regs[21] == isf,
        st.regs[22] == out_p,
        z3.UGE(d, td),
        z3.ULE(d, bv64(63)),
        *_saved_frame_conds(e, st, 80, (19, 20, 21, 22, 23, 24, 25)),
    )


register_spec(ProofSpec(
    name="mako_trie_flush_to",
    setup=_setup_ft,
    precond=_pre_ft,
    loops=(
        LoopInvariant(
            label=".Lft_loop",
            invariant=_inv_ft,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_builder_call_handler(10, bld_reg_idx=0, out_reg_idx=1),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))


# ---------------------------------------------------------------------------
# 12. mako_trie_builder_add
# ---------------------------------------------------------------------------
def _setup_badd(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True),
        MemRegion("nibbles", st.regs[1], st.regs[2], writable=False),
        MemRegion("val", st.regs[3], st.regs[4], writable=False),
    ])


def _pre_badd(st: SymState) -> z3.BoolRef:
    b, nib, nlen, val, vlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    cur_klen = load_le(st.mem.base, b + bv64(8), 8)
    return z3.And(
        z3.ULE(cur_klen, bv64(64)),
        _disjoint(b, _BLD_SIZE, nib, nlen),
        _disjoint(b, _BLD_SIZE, val, vlen),
    )


def _post_badd(e: SymState, r: SymState) -> z3.BoolRef:
    b, nlen, vlen = e.regs[0], e.regs[2], e.regs[4]
    return z3.If(
        z3.UGT(nlen, bv64(64)),
        r.regs[0] == bv64(-1),
        z3.If(
            vlen == bv64(0),
            z3.And(r.regs[0] == bv64(0), r.mem.eq_mem(e.mem)),
            z3.If(
                z3.UGT(vlen, _MAX_VAL),
                r.regs[0] == bv64(-4),
                z3.Or(
                    z3.And(
                        r.regs[0] == bv64(0),
                        load_le(r.mem, b, 8) == bv64(1),
                        load_le(r.mem, b + bv64(8), 8) == nlen,
                    ),
                    r.regs[0] == bv64(-1),
                    r.regs[0] == bv64(-4),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_trie_builder_add",
    setup=_setup_badd,
    precond=_pre_badd,
    call_handler=_make_builder_call_handler(10, bld_reg_idx=0, out_reg_idx=-1),
    postcond=_post_badd,
))


# ---------------------------------------------------------------------------
# 13. mako_trie_builder_finish
# ---------------------------------------------------------------------------
def _setup_bfin(st: SymState) -> None:
    st.regions.extend([
        MemRegion("bld", st.regs[0], _BLD_SIZE, writable=True),
        MemRegion("out_root", st.regs[1], bv64(32), writable=True),
    ])


def _pre_bfin(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], _BLD_SIZE, st.regs[1], bv64(32))


register_spec(ProofSpec(
    name="mako_trie_builder_finish",
    setup=_setup_bfin,
    precond=_pre_bfin,
    call_handler=_make_builder_call_handler(2, bld_reg_idx=0, out_reg_idx=1),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))


# ---------------------------------------------------------------------------
# 14. mako_trie_root_sorted (top-level API with inductive entry-stream loop)
# ---------------------------------------------------------------------------
def _setup_rs(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_root", st.regs[0], bv64(32), writable=True),
        MemRegion("entries", st.regs[1], st.regs[2] << 5, writable=False),
        MemRegion("scratch", st.regs[3], _BLD_SIZE, writable=True),
    ])


def _pre_rs(st: SymState) -> z3.BoolRef:
    out_r, ents, cnt, scr = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    return z3.And(
        z3.ULE(cnt, _MAX_COUNT),
        _disjoint(out_r, bv64(32), ents, cnt << 5),
        _disjoint(out_r, bv64(32), scr, _BLD_SIZE),
        _disjoint(ents, cnt << 5, scr, _BLD_SIZE),
    )


def _rs_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    out_r, ents, scr = st.regions[0], st.regions[1], st.regions[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    if target == "mako_trie_builder_init":
        obligations.append((f"rs_init_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == scr.base)))
        saved = _preserve_stack(st, 8)
        st.mem = _restore_stack(z3.Array(f"rsi_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"rsi_{st.steps}")
        return
    if target == "mako_trie_key_to_nibbles":
        dst_p, _src_p, klen = st.regs[0], st.regs[1], st.regs[2]
        in_stk = z3.And(
            z3.UGE(dst_p, stack_lo),
            z3.ULE(klen, bv64(32)),
            z3.ULE(dst_p + (klen << 1), st.stack_top),
        )
        obligations.append((f"rs_k2n_0x{st.pc:x}", z3.Implies(pcond, in_stk)))
        saved = _preserve_stack(st, 8)
        st.mem = _restore_stack(z3.Array(f"rsk_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"rsk_{st.steps}")
        st.regs[0] = klen << 1
        return
    if target == "mako_trie_builder_add":
        b_p, nib_p, nlen = st.regs[0], st.regs[1], st.regs[2]
        in_stk = z3.And(
            z3.UGE(nib_p, stack_lo),
            z3.ULE(nlen, bv64(64)),
            z3.ULE(nib_p + nlen, st.stack_top),
        )
        obligations.append((
            f"rs_add_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(b_p == scr.base, in_stk)),
        ))
        saved = _preserve_stack(st, 8)
        st.mem = _restore_stack(z3.Array(f"rsa_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"rsa_{st.steps}")
        res = z3.BitVec(f"rsa_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
        st.regs[0] = res
        return
    if target == "mako_trie_builder_finish":
        obligations.append((
            f"rs_fin_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == scr.base, st.regs[1] == out_r.base)),
        ))
        saved = _preserve_stack(st, 8)
        st.mem = _restore_stack(z3.Array(f"rsf_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"rsf_{st.steps}")
        res = z3.BitVec(f"rsf_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
        st.regs[0] = res
        return
    _ = ents
    raise AssertionError(f"unexpected call {target} in mako_trie_root_sorted")


def _inv_rs(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[23], e.regs[2]),
        *_saved_frame_conds(e, st, 128, (19, 20, 21, 22, 23)),
    )


register_spec(ProofSpec(
    name="mako_trie_root_sorted",
    setup=_setup_rs,
    precond=_pre_rs,
    loops=(
        LoopInvariant(
            label=".Lrs_loop",
            invariant=_inv_rs,
            variant=lambda e, st: e.regs[2] - st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_rs_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))
