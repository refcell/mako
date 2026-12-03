"""100% formal machine-code proofs for src/execution/trie/proof.S (MPT Merkle proofs)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_MPT_SIZE = bv64(5552)
_NODE_SIZE = 512
_MAX_NODES_CAP = bv64(65536)
_MAX_RLP = bv64(65536)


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


def _saved_frame(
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
# 1. mako_trie_eq32 & 2. mako_trie_read_be
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_trie_eq32",
    setup=lambda st: st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=False),
        MemRegion("b", st.regs[1], bv64(32), writable=False),
    ]),
    postcond=lambda e, r: z3.And(
        r.mem.eq_mem(e.mem),
        r.regs[0] == z3.If(
            load_u256_le(e.mem.base, e.regs[0]) == load_u256_le(e.mem.base, e.regs[1]),
            bv64(1), bv64(0),
        ),
    ),
))


def _be_val(m0: z3.ArrayRef, ptr: z3.BitVecRef, nbytes: z3.BitVecRef) -> z3.BitVecRef:
    res = bv64(0)
    for k in range(1, 9):
        acc = bv64(0)
        for j in range(k):
            acc = (acc << 8) | z3.ZeroExt(56, z3.Select(m0, ptr + bv64(j)))
        res = z3.If(nbytes == bv64(k), acc, res)
    return res


register_spec(ProofSpec(
    name="mako_trie_read_be",
    setup=lambda st: st.regions.append(MemRegion("p", st.regs[0], st.regs[1], writable=False)),
    precond=lambda st: z3.And(z3.UGE(st.regs[1], bv64(1)), z3.ULE(st.regs[1], bv64(8))),
    postcond=lambda e, r: z3.And(
        r.mem.eq_mem(e.mem),
        r.regs[0] == _be_val(e.mem.base, e.regs[0], e.regs[1]),
    ),
))


# ---------------------------------------------------------------------------
# 3. mako_trie_rlp_read_long & 4. mako_trie_rlp_read_item
# ---------------------------------------------------------------------------
def _setup_rlp_read(st: SymState) -> None:
    st.regions.extend([
        MemRegion("buf", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(32), writable=True),
    ])


def _rlp_long_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_read_be":
        raise AssertionError(f"unexpected call {target} in mako_trie_rlp_read_long")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    p_arg, nb = st.regs[0], st.regs[1]
    obligations.append((
        f"rl_be_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            z3.UGE(nb, bv64(1)), z3.ULE(nb, bv64(8)),
            _in_reg(p_arg, nb, st.regions[0]),
        )),
    ))
    val = _be_val(st.mem.base, p_arg, nb)
    clobber_caller_saved(st, f"rbe_{st.steps}")
    st.regs[0] = val


register_spec(ProofSpec(
    name="mako_trie_rlp_read_long",
    setup=_setup_rlp_read,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], _MAX_RLP),
        z3.UGE(st.regs[3], bv64(1)), z3.ULE(st.regs[3], bv64(8)),
        z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(1)),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(32)),
    ),
    call_handler=_rlp_long_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-5),
        r.regs[0] == bv64(-6),
        z3.And(z3.UGE(r.regs[0], bv64(58)), z3.ULE(r.regs[0], e.regs[1])),
    ),
))


def _rlp_item_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_rlp_read_long":
        raise AssertionError(f"unexpected call {target} in mako_trie_rlp_read_item")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    buf_p, blen, out_p, ll, isl = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    obligations.append((
        f"ri_long_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            buf_p == st.regions[0].base, blen == st.regions[0].length,
            out_p == st.regions[1].base,
            z3.UGE(ll, bv64(1)), z3.ULE(ll, bv64(8)),
            z3.Or(isl == bv64(0), isl == bv64(1)),
        )),
    ))
    saved = _preserve_stack(st, 2)
    st.mem = _restore_stack(z3.Array(f"ril_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"ril_{st.steps}")
    res = z3.BitVec(f"ril_r_{st.steps}", 64)
    st.path_conds.append(z3.Or(
        res == bv64(-5), res == bv64(-6),
        z3.And(z3.UGE(res, bv64(58)), z3.ULE(res, blen)),
    ))
    st.regs[0] = res


register_spec(ProofSpec(
    name="mako_trie_rlp_read_item",
    setup=_setup_rlp_read,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], _MAX_RLP),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(32)),
    ),
    call_handler=_rlp_item_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(-5),
        r.regs[0] == bv64(-6),
        z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], e.regs[1])),
    ),
))


# ---------------------------------------------------------------------------
# 5. mako_trie_rlp_decode_node_list
# ---------------------------------------------------------------------------
def _setup_rdl(st: SymState) -> None:
    st.regions.extend([
        MemRegion("rlp", st.regs[0], st.regs[1], writable=False),
        MemRegion("items", st.regs[2], bv64(17 * 32), writable=True),
    ])


def _rdl_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_rlp_read_item":
        raise AssertionError(f"unexpected call {target} in mako_trie_rlp_decode_node_list")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    buf_p, blen, out_p = st.regs[0], st.regs[1], st.regs[2]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    out_in_stk = z3.And(z3.UGE(out_p, stack_lo), z3.ULE(out_p + bv64(32), st.stack_top))
    obligations.append((
        f"rdl_ri_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            _in_reg(buf_p, blen, st.regions[0]),
            z3.Or(out_in_stk, _in_reg(out_p, bv64(32), st.regions[1])),
        )),
    ))
    saved = _preserve_stack(st, 8)
    m_after = z3.Array(f"rdl_m_{st.steps}", BV64, BV8)
    res = z3.BitVec(f"rdl_r_{st.steps}", 64)
    p_ptr = load_le(m_after, out_p, 8)
    p_len = load_le(m_after, out_p + bv64(8), 8)
    st.path_conds.append(z3.Or(
        res == bv64(-5),
        res == bv64(-6),
        z3.And(
            z3.UGE(res, bv64(1)),
            z3.ULE(res, blen),
            z3.ULE(p_len, res),
            z3.UGE(p_ptr, buf_p),
            z3.ULE(p_ptr - buf_p, res - p_len),
        ),
    ))
    st.mem = _restore_stack(m_after, st.sp, saved)
    clobber_caller_saved(st, f"rdl_{st.steps}")
    st.regs[0] = res


def _inv_rdl(e: SymState, st: SymState) -> z3.BoolRef:
    rlp_p, rlp_l, items_p = e.regs[0], e.regs[1], e.regs[2]
    return z3.And(
        st.regs[19] == rlp_l,
        st.regs[20] == items_p,
        z3.ULE(st.regs[23], bv64(17)),
        _in_reg(st.regs[21], st.regs[22], MemRegion("rlp", rlp_p, rlp_l, False)),
        *_saved_frame(e, st, 96, (19, 20, 21, 22, 23)),
    )


register_spec(ProofSpec(
    name="mako_trie_rlp_decode_node_list",
    setup=_setup_rdl,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], _MAX_RLP),
        _disjoint(st.regs[0], st.regs[1], st.regs[2], bv64(17 * 32)),
    ),
    loops=(
        LoopInvariant(
            label=".Lrdl_loop",
            invariant=_inv_rdl,
            variant=lambda e, st: st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_rdl_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(2), r.regs[0] == bv64(17), r.regs[0] == bv64(-1)),
))


# ---------------------------------------------------------------------------
# 6. mako_trie_proof_follow_ref
# ---------------------------------------------------------------------------
def _setup_pfr(st: SymState) -> None:
    p_ptr = load_le(st.mem.base, st.regs[0], 8)
    p_len = load_le(st.mem.base, st.regs[0] + bv64(8), 8)
    st.regions.extend([
        MemRegion("item", st.regs[0], bv64(32), writable=False),
        MemRegion("ctx", st.regs[1], bv64(96), writable=True),
        MemRegion("payload", p_ptr, p_len, writable=False),
    ])


def _pfr_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_memcpy":
        raise AssertionError(f"unexpected call {target} in mako_trie_proof_follow_ref")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"pfr_cpy_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            _in_reg(st.regs[0], bv64(32), st.regions[1]),
            _in_reg(st.regs[1], bv64(32), st.regions[2]),
            st.regs[2] == bv64(32),
        )),
    ))
    saved = _preserve_stack(st, 4)
    st.mem = _restore_stack(z3.Array(f"pfr_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"pfr_{st.steps}")
    st.regs[0] = bv64(32)


register_spec(ProofSpec(
    name="mako_trie_proof_follow_ref",
    setup=_setup_pfr,
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], bv64(32), st.regs[1], bv64(96)),
        _disjoint(
            st.regs[1], bv64(96),
            load_le(st.mem.base, st.regs[0], 8),
            load_le(st.mem.base, st.regs[0] + bv64(8), 8),
        ),
    ),
    call_handler=_pfr_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(2), r.regs[0] == bv64(3), r.regs[0] == bv64(-1),
    ),
))


# ---------------------------------------------------------------------------
# 7. mako_trie_proof_step_kv & 8. mako_trie_proof_step_branch
# ---------------------------------------------------------------------------
def _setup_step_kv(st: SymState) -> None:
    hp_p = load_le(st.mem.base, st.regs[0], 8)
    hp_l = load_le(st.mem.base, st.regs[0] + bv64(8), 8)
    nibs_p = load_le(st.mem.base, st.regs[1] + bv64(80), 8)
    nib_l = load_le(st.mem.base, st.regs[1] + bv64(88), 8)
    st.regions.extend([
        MemRegion("items", st.regs[0], bv64(64), writable=False),
        MemRegion("ctx", st.regs[1], bv64(96), writable=True),
        MemRegion("hp", hp_p, hp_l, writable=False),
        MemRegion("nibs", nibs_p, nib_l, writable=False),
    ])


def _pre_step_kv(st: SymState) -> z3.BoolRef:
    depth = load_le(st.mem.base, st.regs[1], 8)
    nib_l = load_le(st.mem.base, st.regs[1] + bv64(88), 8)
    return z3.And(
        z3.ULE(depth, nib_l),
        z3.ULE(nib_l, bv64(64)),
        _disjoint(st.regs[0], bv64(64), st.regs[1], bv64(96)),
    )


def _psk_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    if target == "mako_trie_hp_decode":
        dst_p, leaf_p, src_p, slen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((
            f"psk_hp_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.ULE(slen, bv64(33)),
                z3.UGE(dst_p, stack_lo), z3.ULE(dst_p + bv64(66), st.stack_top),
                z3.UGE(leaf_p, stack_lo), z3.ULE(leaf_p + bv64(1), st.stack_top),
                _in_reg(src_p, slen, st.regions[2]),
            )),
        ))
        saved = _preserve_stack(st, 8)
        m_after = z3.Array(f"pskhp_m_{st.steps}", BV64, BV8)
        # hp_decode only writes stack hp_nibs/is_leaf; ctx metadata is preserved.
        ctx_b = st.regions[1].base
        for off in (0, 80, 88):
            st.path_conds.append(
                load_le(m_after, ctx_b + bv64(off), 8) == load_le(st.mem.base, ctx_b + bv64(off), 8)
            )
        st.mem = _restore_stack(m_after, st.sp, saved)
        clobber_caller_saved(st, f"pskhp_{st.steps}")
        res = z3.BitVec(f"pskhp_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(-1), z3.ULE(res, bv64(65))))
        st.regs[0] = res
        return
    if target == "mako_trie_common_prefix":
        a_p, a_l, b_p, b_l = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((
            f"psk_cp_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(a_p, stack_lo), z3.ULE(a_l, bv64(64)), z3.ULE(a_p + a_l, st.stack_top),
                _in_reg(b_p, b_l, st.regions[3]),
            )),
        ))
        min_l = z3.If(z3.ULT(a_l, b_l), a_l, b_l)
        clobber_caller_saved(st, f"pskcp_{st.steps}")
        res = z3.BitVec(f"pskcp_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, min_l))
        st.regs[0] = res
        return
    if target == "mako_trie_proof_follow_ref":
        obligations.append((
            f"psk_fr_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], bv64(32), st.regions[0]),
                st.regs[1] == st.regions[1].base,
                st.regs[2] == bv64(0),
            )),
        ))
        saved = _preserve_stack(st, 8)
        st.mem = _restore_stack(z3.Array(f"pskfr_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"pskfr_{st.steps}")
        res = z3.BitVec(f"pskfr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(2), res == bv64(3), res == bv64(-1)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_proof_step_kv")


register_spec(ProofSpec(
    name="mako_trie_proof_step_kv",
    setup=_setup_step_kv,
    precond=_pre_step_kv,
    call_handler=_psk_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1),
        r.regs[0] == bv64(2), r.regs[0] == bv64(3), r.regs[0] == bv64(-1),
    ),
))


def _setup_step_br(st: SymState) -> None:
    nibs_p = load_le(st.mem.base, st.regs[1] + bv64(80), 8)
    nib_l = load_le(st.mem.base, st.regs[1] + bv64(88), 8)
    st.regions.extend([
        MemRegion("items", st.regs[0], bv64(17 * 32), writable=False),
        MemRegion("ctx", st.regs[1], bv64(96), writable=True),
        MemRegion("nibs", nibs_p, nib_l, writable=False),
    ])


def _psb_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_proof_follow_ref":
        raise AssertionError(f"unexpected call {target} in mako_trie_proof_step_branch")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"psb_fr_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            _in_reg(st.regs[0], bv64(32), st.regions[0]),
            st.regs[1] == st.regions[1].base,
            st.regs[2] == bv64(1),
        )),
    ))
    saved = _preserve_stack(st, 2)
    st.mem = _restore_stack(z3.Array(f"psbfr_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"psbfr_{st.steps}")
    res = z3.BitVec(f"psbfr_r_{st.steps}", 64)
    st.path_conds.append(z3.Or(res == bv64(0), res == bv64(2), res == bv64(3), res == bv64(-1)))
    st.regs[0] = res


register_spec(ProofSpec(
    name="mako_trie_proof_step_branch",
    setup=_setup_step_br,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[1], 8), load_le(st.mem.base, st.regs[1] + bv64(88), 8)),
        z3.ULE(load_le(st.mem.base, st.regs[1] + bv64(88), 8), bv64(64)),
        _disjoint(st.regs[0], bv64(17 * 32), st.regs[1], bv64(96)),
    ),
    call_handler=_psb_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(1),
        r.regs[0] == bv64(2), r.regs[0] == bv64(3), r.regs[0] == bv64(-1),
    ),
))


# ---------------------------------------------------------------------------
# 9. mako_trie_proof_fetch_hashed, 10. verify_proof_loop, 11. verify_proof
# ---------------------------------------------------------------------------
def _setup_pfh(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(96), writable=True),
        MemRegion("proof", st.regs[1], bv64(65 * 16), writable=False),
    ])


def _pfh_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    if target == "mako_keccak256":
        obligations.append((
            f"pfh_kec_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(32), st.stack_top),
            )),
        ))
        saved = _preserve_stack(st, 6)
        st.mem = _restore_stack(z3.Array(f"pfhk_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"pfhk_{st.steps}")
        return
    if target == "mako_trie_eq32":
        obligations.append((
            f"pfh_eq_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(32), st.stack_top),
                _in_reg(st.regs[1], bv64(32), st.regions[0]),
            )),
        ))
        clobber_caller_saved(st, f"pfhe_{st.steps}")
        res = z3.BitVec(f"pfhe_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_proof_fetch_hashed")


register_spec(ProofSpec(
    name="mako_trie_proof_fetch_hashed",
    setup=_setup_pfh,
    precond=lambda st: z3.And(
        z3.ULT(st.regs[2], bv64(65)),
        _disjoint(st.regs[0], bv64(96), st.regs[1], bv64(65 * 16)),
    ),
    call_handler=_pfh_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1)),
))


def _setup_vpl(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(96), writable=True),
        MemRegion("proof", st.regs[1], st.regs[2] << 4, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_trie_pctx_is_inline",
    setup=lambda st: st.regions.append(MemRegion("ctx", st.regs[0], bv64(96), writable=False)),
    postcond=lambda e, r: z3.And(
        r.mem.eq_mem(e.mem), r.regs[0] == load_le(e.mem.base, e.regs[0] + bv64(8), 8),
    ),
))

def _pdc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_rlp_decode_node_list":
        raise AssertionError(f"unexpected call {target} in mako_trie_proof_decode_ctx")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"pdc_rdl_0x{st.pc:x}", z3.Implies(pcond, st.regs[2] == st.regions[1].base)
    ))
    saved = _preserve_stack(st, 2)
    st.mem = _restore_stack(z3.Array(f"pdc_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"pdc_{st.steps}")
    res = z3.BitVec(f"pdc_r_{st.steps}", 64)
    st.path_conds.append(z3.Or(res == bv64(2), res == bv64(17), res == bv64(-1)))
    st.regs[0] = res

register_spec(ProofSpec(
    name="mako_trie_proof_decode_ctx",
    setup=lambda st: st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(96), writable=False),
        MemRegion("items", st.regs[1], bv64(17 * 32), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(96), st.regs[1], bv64(17 * 32)),
    call_handler=_pdc_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(2), r.regs[0] == bv64(17), r.regs[0] == bv64(-1)),
))

def _vpl_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    ctx_reg, proof_reg = st.regions[0], st.regions[1]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    saved = _preserve_stack(st, 8)
    if target == "mako_trie_pctx_is_inline":
        obligations.append((f"vpl_inl_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == ctx_reg.base)))
        clobber_caller_saved(st, f"vplinl_{st.steps}")
        return
    if target == "mako_trie_proof_fetch_hashed":
        obligations.append((
            f"vpl_fh_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == ctx_reg.base, st.regs[1] == proof_reg.base,
                z3.ULT(st.regs[2], bv64(65)),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"vplfh_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"vplfh_{st.steps}")
        res = z3.BitVec(f"vplfh_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1)))
        st.regs[0] = res
        return
    if target == "mako_trie_proof_decode_ctx":
        obligations.append((
            f"vpl_pdc_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == ctx_reg.base,
                z3.UGE(st.regs[1], stack_lo), z3.ULE(st.regs[1] + bv64(17 * 32), st.stack_top),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"vplrdl_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"vplrdl_{st.steps}")
        res = z3.BitVec(f"vplrdl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(2), res == bv64(17), res == bv64(-1)))
        st.regs[0] = res
        return
    if target in ("mako_trie_proof_step_kv", "mako_trie_proof_step_branch"):
        obligations.append((
            f"vpl_st_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), st.regs[1] == ctx_reg.base,
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"vplst_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"vplst_{st.steps}")
        res = z3.BitVec(f"vplst_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            res == bv64(0), res == bv64(1), res == bv64(2), res == bv64(3), res == bv64(-1),
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_verify_proof_loop")


def _inv_vpl(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[22], e.regs[2]),
        z3.ULE(st.regs[23], bv64(65)),
        *_saved_frame(e, st, 624, (19, 20, 21, 22, 23)),
    )


register_spec(ProofSpec(
    name="mako_trie_verify_proof_loop",
    stack_limit=768,
    setup=_setup_vpl,
    precond=lambda st: z3.And(
        z3.UGE(st.regs[2], bv64(1)), z3.ULE(st.regs[2], bv64(65)),
        _disjoint(st.regs[0], bv64(96), st.regs[1], st.regs[2] << 4),
    ),
    loops=(
        LoopInvariant(
            label=".Lvpl_loop",
            invariant=_inv_vpl,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_vpl_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(-1)),
))


def _setup_vp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("root", st.regs[0], bv64(32), writable=False),
        MemRegion("key", st.regs[1], st.regs[2], writable=False),
        MemRegion("proof", st.regs[3], st.regs[4] << 4, writable=False),
        MemRegion("out_val", st.regs[5], st.regs[6], writable=True),
    ])


def _vp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    saved = _preserve_stack(st, 8)
    if target == "mako_trie_empty_root":
        obligations.append((
            f"vp_er_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(32), st.stack_top),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"vper_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"vper_{st.steps}")
        return
    if target == "mako_trie_eq32":
        obligations.append((
            f"vp_eq_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[0].base,
                z3.UGE(st.regs[1], stack_lo), z3.ULE(st.regs[1] + bv64(32), st.stack_top),
            )),
        ))
        clobber_caller_saved(st, f"vpeq_{st.steps}")
        res = z3.BitVec(f"vpeq_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_trie_key_to_nibbles":
        obligations.append((
            f"vp_k2n_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[2], bv64(32)),
                z3.ULE(st.regs[0] + (st.regs[2] << 1), st.stack_top),
                _in_reg(st.regs[1], st.regs[2], st.regions[1]),
            )),
        ))
        klen = st.regs[2]
        st.mem = _restore_stack(z3.Array(f"vpk2n_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"vpk2n_{st.steps}")
        st.regs[0] = klen << 1
        return
    if target == "mako_trie_memcpy":
        dst_p, clen = st.regs[0], st.regs[2]
        in_stk = z3.And(z3.UGE(dst_p, stack_lo), z3.ULE(dst_p + clen, st.stack_top))
        obligations.append((
            f"vp_cpy_0x{st.pc:x}",
            z3.Implies(pcond, z3.Or(in_stk, _in_reg(dst_p, clen, st.regions[3]))),
        ))
        st.mem = _restore_stack(z3.Array(f"vpcpy_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"vpcpy_{st.steps}")
        st.regs[0] = clen
        return
    if target == "mako_trie_verify_proof_loop":
        obligations.append((
            f"vp_vpl_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(st.regs[0] + bv64(96), st.stack_top),
                st.regs[1] == st.regions[2].base,
                z3.UGE(st.regs[2], bv64(1)), z3.ULE(st.regs[2], bv64(65)),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"vpvpl_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"vpvpl_{st.steps}")
        res = z3.BitVec(f"vpvpl_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res == bv64(-1)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_verify_proof")


register_spec(ProofSpec(
    name="mako_trie_verify_proof",
    stack_limit=384,
    setup=_setup_vp,
    call_handler=_vp_call_handler,
))


# ---------------------------------------------------------------------------
# 12. mako_trie_proof_emit_node, 13. gen_proof_walk, 14. generate_proof
# ---------------------------------------------------------------------------
def _setup_pen(st: SymState) -> None:
    m = st.regs[0]
    nodes = load_le(st.mem.base, m, 8)
    max_n = load_le(st.mem.base, m + bv64(8), 8)
    st.regions.extend([
        MemRegion("mpt", m, _MPT_SIZE, writable=True),
        MemRegion("nodes", nodes, max_n << 9, writable=False),
        MemRegion("node", st.regs[1], bv64(_NODE_SIZE), writable=False),
        MemRegion("out_slice", st.regs[3], bv64(16), writable=True),
        MemRegion("arena", st.regs[4], st.regs[5], writable=True),
    ])


def _pen_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    saved = _preserve_stack(st, 8)
    if target == "mako_mpt_encode_node_rlp":
        obligations.append((
            f"pen_enr_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[0].base, st.regs[1] == st.regions[2].base,
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"penenr_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"penenr_{st.steps}")
        res = z3.BitVec(f"penenr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(4096))),
            res == bv64(-1), res == bv64(-4),
        ))
        st.regs[0] = res
        return
    if target == "mako_trie_memcpy":
        obligations.append((
            f"pen_cpy_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], st.regs[2], st.regions[4]),
                _in_reg(st.regs[1], st.regs[2], st.regions[0]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"pencpy_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"pencpy_{st.steps}")
        st.regs[0] = st.regs[2]
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_proof_emit_node")


register_spec(ProofSpec(
    name="mako_trie_proof_emit_node",
    setup=_setup_pen,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(8), 8), _MAX_NODES_CAP),
        _disjoint(st.regs[0], _MPT_SIZE, st.regs[4], st.regs[5]),
        _disjoint(st.regs[3], bv64(16), st.regs[4], st.regs[5]),
    ),
    call_handler=_pen_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], bv64(4096)), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4),
    ),
))


def _setup_gpw(st: SymState) -> None:
    m = st.regs[0]
    nodes = load_le(st.mem.base, m, 8)
    max_n = load_le(st.mem.base, m + bv64(8), 8)
    st.regions.extend([
        MemRegion("mpt", m, _MPT_SIZE, writable=True),
        MemRegion("nodes", nodes, max_n << 9, writable=False),
        MemRegion("nibs", st.regs[1], st.regs[2], writable=False),
        MemRegion("out_nodes", st.regs[3], st.regs[4] << 4, writable=True),
        MemRegion("arena", st.regs[5], st.regs[6], writable=True),
    ])


def _pnn_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_mpt_match_node_key":
        raise AssertionError(f"unexpected call {target} in mako_trie_proof_next_node")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    node_p, nib_p, rem_l = st.regs[0], st.regs[1], st.regs[2]
    obligations.append((
        f"pnn_mnk_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            node_p == st.regions[0].base, _in_reg(nib_p, rem_l, st.regions[1]),
        )),
    ))
    klen_b = z3.ZeroExt(56, load_le(st.mem.base, node_p + bv64(1), 1))
    clobber_caller_saved(st, f"pnnmnk_{st.steps}")
    res = z3.BitVec(f"pnnmnk_r_{st.steps}", 64)
    st.path_conds.append(z3.Or(
        res == bv64(0), z3.And(res == bv64(1), z3.ULE(klen_b, rem_l), z3.ULE(klen_b, bv64(64))),
    ))
    st.regs[0] = res

register_spec(ProofSpec(
    name="mako_trie_proof_next_node",
    setup=lambda st: st.regions.extend([
        MemRegion("node", st.regs[0], bv64(_NODE_SIZE), writable=False),
        MemRegion("nibs", st.regs[1], st.regs[2], writable=False),
        MemRegion("io_depth", st.regs[3], bv64(8), writable=True),
    ]),
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[3], 8), st.regs[2]),
        z3.ULE(st.regs[2], bv64(64)),
        _disjoint(st.regs[0], bv64(_NODE_SIZE), st.regs[3], bv64(8)),
        _disjoint(st.regs[1], st.regs[2], st.regs[3], bv64(8)),
    ),
    call_handler=_pnn_call_handler,
    postcond=lambda e, r: z3.ULE(load_le(r.mem, e.regs[3], 8), e.regs[2]),
))

def _gpw_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    saved = _preserve_stack(st, 18)
    if target == "mako_trie_proof_emit_node":
        obligations.append((
            f"gpw_emit_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[0].base,
                _in_reg(st.regs[1], bv64(_NODE_SIZE), st.regions[1]),
                _in_reg(st.regs[3], bv64(16), st.regions[3]),
                _in_reg(st.regs[4], st.regs[5], st.regions[4]),
            )),
        ))
        rem = st.regs[5]
        st.mem = _restore_stack(z3.Array(f"gpwem_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"gpwem_{st.steps}")
        res = z3.BitVec(f"gpwem_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.ULE(res, rem), res == bv64(-1), res == bv64(-4),
        ))
        st.regs[0] = res
        return
    if target == "mako_trie_proof_next_node":
        node_p, nib_p, nib_l, io_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((
            f"gpw_pnn_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(node_p, bv64(_NODE_SIZE), st.regions[1]),
                nib_p == st.regions[2].base, nib_l == st.regions[2].length,
                io_p == st.sp + bv64(88),
            )),
        ))
        new_d = z3.BitVec(f"gpwd_{st.steps}", 64)
        st.path_conds.append(z3.ULE(new_d, nib_l))
        sm = _restore_stack(z3.Array(f"gpwpnn_{st.steps}", BV64, BV8), st.sp, saved)
        st.mem = sm.store(io_p, new_d, 8)
        clobber_caller_saved(st, f"gpwpnn_{st.steps}")
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_gen_proof_walk")


def _inv_gpw(e: SymState, st: SymState) -> z3.BoolRef:
    m = e.regs[0]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    return z3.And(
        st.regs[19] == m,
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[22], e.regs[2]),
        z3.ULE(st.regs[23], e.regs[4]),
        z3.ULE(st.regs[24], e.regs[6]),
        z3.ULE(st.regs[26], bv64(65)),
        load_le(st.mem, st.sp + bv64(96), 8) == nodes,
        load_le(st.mem, st.sp + bv64(104), 8) == max_n,
        load_le(st.mem, st.sp + bv64(112), 8) == e.regs[3],
        load_le(st.mem, st.sp + bv64(120), 8) == e.regs[4],
        load_le(st.mem, st.sp + bv64(128), 8) == e.regs[5],
        load_le(st.mem, st.sp + bv64(136), 8) == e.regs[6],
        *_saved_frame(e, st, 144, (19, 20, 21, 22, 23, 24, 25, 26, 27)),
    )


register_spec(ProofSpec(
    name="mako_trie_gen_proof_walk",
    setup=_setup_gpw,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(8), 8), _MAX_NODES_CAP),
        z3.ULE(st.regs[2], bv64(64)),
        z3.ULE(st.regs[4], bv64(65)),
        z3.ULE(st.regs[6], bv64(1 << 20)),
    ),
    loops=(
        LoopInvariant(
            label=".Lgpw_loop",
            invariant=_inv_gpw,
            variant=lambda e, st: st.regs[26],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_gpw_call_handler,
))


def _gp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    stack_lo = st.stack_top - bv64(st.stack_limit)
    saved = _preserve_stack(st, 10)
    if target == "mako_mpt_root":
        obligations.append((
            f"gp_root_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[0].base,
                z3.UGE(st.regs[1], stack_lo), z3.ULE(st.regs[1] + bv64(32), st.stack_top),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"gprt_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"gprt_{st.steps}")
        res = z3.BitVec(f"gprt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
        st.regs[0] = res
        return
    if target == "mako_trie_key_to_nibbles":
        klen = st.regs[2]
        obligations.append((
            f"gp_k2n_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(st.regs[0], stack_lo), z3.ULE(klen, bv64(32)),
                z3.ULE(st.regs[0] + (klen << 1), st.stack_top),
                _in_reg(st.regs[1], klen, st.regions[2]),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"gpk2n_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"gpk2n_{st.steps}")
        st.regs[0] = klen << 1
        return
    if target == "mako_trie_gen_proof_walk":
        obligations.append((
            f"gp_gpw_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == st.regions[0].base,
                z3.UGE(st.regs[1], stack_lo), z3.ULE(st.regs[2], bv64(64)),
                z3.ULE(st.regs[1] + st.regs[2], st.stack_top),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"gpgpw_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"gpgpw_{st.steps}")
        res = z3.BitVec(f"gpgpw_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(65)), res == bv64(-1), res == bv64(-4)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_trie_generate_proof")


register_spec(ProofSpec(
    name="mako_trie_generate_proof",
    stack_limit=320,
    setup=_setup_gpw,
    precond=lambda st: z3.And(
        z3.ULE(load_le(st.mem.base, st.regs[0] + bv64(8), 8), _MAX_NODES_CAP),
        z3.ULE(st.regs[4], bv64(65)),
        z3.ULE(st.regs[6], bv64(1 << 20)),
    ),
    call_handler=_gp_call_handler,
))
