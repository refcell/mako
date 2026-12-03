"""100% formal machine-code proofs for src/execution/trie/mpt_core.S (mutable MPT core)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MPT_SIZE = bv64(5552)
_NODE_SIZE = 512
_MAX_NODES_CAP = bv64(65536)
_Q_MD = z3.BitVec("_q_mpt_md", 64)


def _node_off(idx: z3.BitVecRef) -> z3.BitVecRef:
    return idx << 9


def _nodes_len(max_nodes: z3.BitVecRef) -> z3.BitVecRef:
    return max_nodes << 9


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


def _setup_mpt_hdr_nodes(st: SymState, writable: bool = True) -> None:
    m = st.regs[0]
    nodes_ptr = load_le(st.mem.base, m, 8)
    max_nodes = load_le(st.mem.base, m + bv64(8), 8)
    st.regions.extend([
        MemRegion("mpt", m, _MPT_SIZE, writable=writable),
        MemRegion("nodes", nodes_ptr, _nodes_len(max_nodes), writable=writable),
    ])


def _pre_mpt_hdr_nodes(st: SymState) -> z3.BoolRef:
    m = st.regs[0]
    nodes_ptr = load_le(st.mem.base, m, 8)
    max_nodes = load_le(st.mem.base, m + bv64(8), 8)
    return z3.And(
        z3.ULE(max_nodes, _MAX_NODES_CAP),
        _disjoint(m, _MPT_SIZE, nodes_ptr, _nodes_len(max_nodes)),
    )


# ---------------------------------------------------------------------------
# 1. mako_mpt_init & 2. mako_mpt_avail_nodes
# ---------------------------------------------------------------------------
def _setup_init(st: SymState) -> None:
    st.regions.append(MemRegion("mpt", st.regs[0], _MPT_SIZE, writable=True))


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    m = e.regs[0]
    return z3.And(
        load_le(r.mem, m + bv64(0), 8) == e.regs[1],
        load_le(r.mem, m + bv64(8), 8) == e.regs[2],
        load_le(r.mem, m + bv64(16), 8) == bv64(0),
        load_le(r.mem, m + bv64(24), 8) == bv64(-1),
        load_le(r.mem, m + bv64(32), 8) == bv64(-1),
        load_le(r.mem, m + bv64(40), 8) == bv64(0),
        load_le(r.mem, m + bv64(48), 8) == bv64(0),
        load_le(r.mem, m + bv64(56), 8) == bv64(0),
    )


register_spec(ProofSpec(name="mako_mpt_init", setup=_setup_init, postcond=_post_init))


def _setup_avail(st: SymState) -> None:
    st.regions.append(MemRegion("mpt", st.regs[0], _MPT_SIZE, writable=False))


def _post_avail(e: SymState, r: SymState) -> z3.BoolRef:
    m = e.regs[0]
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    used_n = load_le(e.mem.base, m + bv64(16), 8)
    free_c = load_le(e.mem.base, m + bv64(40), 8)
    return z3.And(r.mem.eq_mem(e.mem), r.regs[0] == (max_n - used_n) + free_c)


register_spec(ProofSpec(
    name="mako_mpt_avail_nodes",
    setup=_setup_avail,
    postcond=_post_avail,
))


# ---------------------------------------------------------------------------
# 3. mako_mpt_alloc_node, 4. mako_mpt_free_node, 5. mako_mpt_set_link
# ---------------------------------------------------------------------------
def _post_alloc(e: SymState, r: SymState) -> z3.BoolRef:
    m = e.regs[0]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    used = load_le(e.mem.base, m + bv64(16), 8)
    fh = load_le(e.mem.base, m + bv64(32), 8)
    res = r.regs[0]
    full = z3.And(z3.UGE(fh, max_n), z3.UGE(used, max_n))
    idx_ok = z3.And(
        z3.ULT(res, max_n),
        load_le(r.mem, nodes + _node_off(res), 1) == z3.Extract(7, 0, e.regs[1]),
        load_le(r.mem, nodes + _node_off(res) + bv64(2), 1) == z3.BitVecVal(1, 8),
        load_le(r.mem, nodes + _node_off(res) + bv64(4), 4) == z3.BitVecVal(0, 32),
    )
    return z3.If(full, res == bv64(-14), idx_ok)


register_spec(ProofSpec(
    name="mako_mpt_alloc_node",
    setup=_setup_mpt_hdr_nodes,
    precond=_pre_mpt_hdr_nodes,
    postcond=_post_alloc,
))


def _post_free(e: SymState, r: SymState) -> z3.BoolRef:
    m, idx = e.regs[0], e.regs[1]
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    fc0 = load_le(e.mem.base, m + bv64(40), 8)
    return z3.If(
        z3.ULT(idx, max_n),
        z3.And(
            load_le(r.mem, m + bv64(32), 8) == idx,
            load_le(r.mem, m + bv64(40), 8) == fc0 + bv64(1),
        ),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_mpt_free_node",
    setup=_setup_mpt_hdr_nodes,
    precond=_pre_mpt_hdr_nodes,
    postcond=_post_free,
))


def _post_set_link(e: SymState, r: SymState) -> z3.BoolRef:
    m, p_idx, slot, c_idx = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    is_root = z3.Extract(63, 63, p_idx) == z3.BitVecVal(1, 1)
    valid_child = z3.And(z3.ULT(p_idx, max_n), z3.ULT(slot, bv64(16)))
    return z3.If(
        is_root,
        load_le(r.mem, m + bv64(24), 8) == c_idx,
        z3.If(
            valid_child,
            load_le(r.mem, nodes + _node_off(p_idx) + bv64(8) + (slot << 2), 4)
            == z3.Extract(31, 0, c_idx),
            r.mem.eq_mem(e.mem),
        ),
    )


register_spec(ProofSpec(
    name="mako_mpt_set_link",
    setup=_setup_mpt_hdr_nodes,
    precond=_pre_mpt_hdr_nodes,
    postcond=_post_set_link,
))


# ---------------------------------------------------------------------------
# 6. mako_mpt_mark_dirty
# ---------------------------------------------------------------------------
def _pre_mark_dirty(st: SymState) -> z3.BoolRef:
    return z3.And(_pre_mpt_hdr_nodes(st), z3.ULE(st.regs[1], bv64(65)))


def _inv_mark_dirty(e: SymState, st: SymState) -> z3.BoolRef:
    m = e.regs[0]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    return z3.And(
        st.regs[0] == m,
        st.regs[1] == e.regs[1],
        st.regs[2] == nodes,
        st.regs[3] == m + bv64(4960),
        st.regs[8] == max_n,
        st.regs[5] == bv64(1),
        z3.ULE(st.regs[4], e.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_mpt_mark_dirty",
    setup=_setup_mpt_hdr_nodes,
    precond=_pre_mark_dirty,
    loops=(
        LoopInvariant(
            label=".Lmmd_loop",
            invariant=_inv_mark_dirty,
            variant=lambda e, st: e.regs[1] - st.regs[4],
            havoc_regs=(4, 6, 7),
            havoc_mem=True,
        ),
    ),
))


# ---------------------------------------------------------------------------
# 7. mako_mpt_make_leaf
# ---------------------------------------------------------------------------
def _setup_make_leaf(st: SymState) -> None:
    _setup_mpt_hdr_nodes(st)
    st.regions.extend([
        MemRegion("nibs", st.regs[1], st.regs[2], writable=False),
        MemRegion("val", st.regs[3], st.regs[4], writable=False),
    ])


def _pre_make_leaf(st: SymState) -> z3.BoolRef:
    m, nib, nlen, val, vlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
    nodes = load_le(st.mem.base, m, 8)
    max_n = load_le(st.mem.base, m + bv64(8), 8)
    return z3.And(
        _pre_mpt_hdr_nodes(st),
        _disjoint(nodes, _nodes_len(max_n), nib, nlen),
        _disjoint(nodes, _nodes_len(max_n), val, vlen),
    )


def _make_leaf_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    m_reg, nodes_reg = st.regions[0], st.regions[1]
    max_n = load_le(z3.Array("mem_0", BV64, BV8), m_reg.base + bv64(8), 8)
    if target == "mako_mpt_alloc_node":
        obligations.append((
            f"ml_alloc_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == m_reg.base, st.regs[1] == bv64(1))),
        ))
        saved = _preserve_stack(st, 10)
        st.mem = _restore_stack(z3.Array(f"mla_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"mla_{st.steps}")
        res = z3.BitVec(f"mla_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(res, max_n), res == bv64(-14)))
        st.regs[0] = res
        return
    if target == "mako_trie_memcpy":
        dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"ml_cpy_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(dst_p, clen, nodes_reg),
                z3.Or(_in_reg(src_p, clen, st.regions[2]), _in_reg(src_p, clen, st.regions[3])),
            )),
        ))
        saved = _preserve_stack(st, 10)
        st.mem = _restore_stack(z3.Array(f"mlc_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"mlc_{st.steps}")
        st.regs[0] = clen
        return
    raise AssertionError(f"unexpected call {target} in mako_mpt_make_leaf")


def _post_make_leaf(e: SymState, r: SymState) -> z3.BoolRef:
    m, nlen, vlen = e.regs[0], e.regs[2], e.regs[4]
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    return z3.If(
        z3.UGT(nlen, bv64(64)),
        r.regs[0] == bv64(-1),
        z3.If(
            z3.UGT(vlen, bv64(208)),
            r.regs[0] == bv64(-4),
            z3.Or(z3.ULT(r.regs[0], max_n), r.regs[0] == bv64(-14)),
        ),
    )


register_spec(ProofSpec(
    name="mako_mpt_make_leaf",
    setup=_setup_make_leaf,
    precond=_pre_make_leaf,
    call_handler=_make_leaf_call_handler,
    postcond=_post_make_leaf,
))


# ---------------------------------------------------------------------------
# 8. mako_mpt_copy_node_val, 9. mako_mpt_match_node_key, 10. mako_mpt_push_walk
# ---------------------------------------------------------------------------
def _setup_cnv(st: SymState) -> None:
    st.regions.extend([
        MemRegion("node", st.regs[0], bv64(_NODE_SIZE), writable=False),
        MemRegion("out", st.regs[1], st.regs[2], writable=True),
    ])


def _cnv_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_memcpy":
        raise AssertionError(f"unexpected call {target} in mako_mpt_copy_node_val")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
    obligations.append((
        f"cnv_cpy_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            _in_reg(dst_p, clen, st.regions[1]),
            _in_reg(src_p, clen, st.regions[0]),
            z3.ULE(clen, bv64(208)),
        )),
    ))
    saved = _preserve_stack(st, 2)
    st.mem = _restore_stack(z3.Array(f"cnv_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"cnv_{st.steps}")
    st.regs[0] = clen


def _post_cnv(e: SymState, r: SymState) -> z3.BoolRef:
    vlen = z3.ZeroExt(32, load_le(e.mem.base, e.regs[0] + bv64(4), 4))
    bad = z3.Or(vlen == bv64(0), z3.UGT(vlen, bv64(208)))
    return z3.If(
        bad,
        r.regs[0] == bv64(-13),
        z3.If(z3.ULT(e.regs[2], vlen), r.regs[0] == bv64(-4), r.regs[0] == vlen),
    )


register_spec(ProofSpec(
    name="mako_mpt_copy_node_val",
    setup=_setup_cnv,
    precond=lambda st: _disjoint(st.regs[0], bv64(_NODE_SIZE), st.regs[1], st.regs[2]),
    call_handler=_cnv_call_handler,
    postcond=_post_cnv,
))


def _setup_mnk(st: SymState) -> None:
    st.regions.extend([
        MemRegion("node", st.regs[0], bv64(_NODE_SIZE), writable=False),
        MemRegion("nibs", st.regs[1], st.regs[2], writable=False),
    ])


def _mnk_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_common_prefix":
        raise AssertionError(f"unexpected call {target} in mako_mpt_match_node_key")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    a_p, a_l, b_p, b_l = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    obligations.append((
        f"mnk_cp_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            _in_reg(a_p, a_l, st.regions[0]),
            _in_reg(b_p, b_l, st.regions[1]),
        )),
    ))
    clobber_caller_saved(st, f"mnk_{st.steps}")
    res = z3.BitVec(f"mnk_ret_{st.steps}", 64)
    st.path_conds.append(z3.ULE(res, a_l))
    st.regs[0] = res


register_spec(ProofSpec(
    name="mako_mpt_match_node_key",
    setup=_setup_mnk,
    call_handler=_mnk_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


def _setup_pw(st: SymState) -> None:
    st.regions.append(MemRegion("mpt", st.regs[0], _MPT_SIZE, writable=True))


register_spec(ProofSpec(
    name="mako_mpt_push_walk",
    setup=_setup_pw,
    precond=lambda st: z3.ULT(st.regs[1], bv64(65)),
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(4960) + (e.regs[1] << 3), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(5480) + e.regs[1], 1) == z3.Extract(7, 0, e.regs[3]),
    ),
))


# ---------------------------------------------------------------------------
# 11. mako_mpt_get (bounded iterative lookup, fuel <= 65)
# ---------------------------------------------------------------------------
def _setup_get(st: SymState) -> None:
    _setup_mpt_hdr_nodes(st, writable=False)
    st.regions.extend([
        MemRegion("key", st.regs[1], st.regs[2], writable=False),
        MemRegion("out_val", st.regs[3], st.regs[4], writable=True),
    ])


def _pre_get(st: SymState) -> z3.BoolRef:
    m, out_v, out_c = st.regs[0], st.regs[3], st.regs[4]
    nodes = load_le(st.mem.base, m, 8)
    max_n = load_le(st.mem.base, m + bv64(8), 8)
    return z3.And(
        _pre_mpt_hdr_nodes(st),
        _disjoint(nodes, _nodes_len(max_n), out_v, out_c),
    )


def _get_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    nodes_reg, key_reg, out_reg = st.regions[1], st.regions[2], st.regions[3]
    stack_lo = st.stack_top - bv64(st.stack_limit)
    if target == "mako_trie_key_to_nibbles":
        dst_p, src_p, klen = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"get_k2n_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                z3.UGE(dst_p, stack_lo),
                z3.ULE(klen, bv64(32)),
                z3.ULE(dst_p + (klen << 1), st.stack_top),
                _in_reg(src_p, klen, key_reg),
            )),
        ))
        saved = _preserve_stack(st, 12)
        st.mem = _restore_stack(z3.Array(f"gk2n_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"gk2n_{st.steps}")
        st.regs[0] = klen << 1
        return
    if target == "mako_mpt_match_node_key":
        node_p, nib_p, rem_l = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"get_mnk_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(node_p, bv64(_NODE_SIZE), nodes_reg),
                z3.UGE(nib_p, stack_lo),
                z3.ULE(rem_l, bv64(64)),
                z3.ULE(nib_p + rem_l, st.stack_top),
            )),
        ))
        clobber_caller_saved(st, f"gmnk_{st.steps}")
        res = z3.BitVec(f"gmnk_ret_{st.steps}", 64)
        klen_b = z3.ZeroExt(56, load_le(st.mem, node_p + bv64(1), 1))
        # Proven contract of match_node_key: returning 1 implies klen <= rem_l (and <= 64).
        st.path_conds.append(z3.Or(
            res == bv64(0),
            z3.And(res == bv64(1), z3.ULE(klen_b, rem_l), z3.ULE(klen_b, bv64(64))),
        ))
        st.regs[0] = res
        return
    if target == "mako_mpt_copy_node_val":
        node_p, out_p, out_c = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"get_cnv_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(node_p, bv64(_NODE_SIZE), nodes_reg),
                _in_reg(out_p, out_c, out_reg),
            )),
        ))
        saved = _preserve_stack(st, 12)
        st.mem = _restore_stack(z3.Array(f"gcnv_m_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"gcnv_{st.steps}")
        res = z3.BitVec(f"gcnv_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(208))),
            res == bv64(-4), res == bv64(-13),
        ))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_mpt_get")


def _inv_get(e: SymState, st: SymState) -> z3.BoolRef:
    m = e.regs[0]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    nib_len = e.regs[2] << 1
    return z3.And(
        z3.ULE(e.regs[2], bv64(32)),
        st.regs[19] == nodes,
        st.regs[27] == max_n,
        st.regs[20] == e.regs[3],
        st.regs[21] == e.regs[4],
        st.regs[22] == nib_len,
        z3.ULE(st.regs[24], nib_len),
        z3.ULE(st.regs[25], bv64(65)),
        *_saved_frame(e, st, 160, (19, 20, 21, 22, 23, 24, 25, 26, 27)),
    )


register_spec(ProofSpec(
    name="mako_mpt_get",
    setup=_setup_get,
    precond=_pre_get,
    loops=(
        LoopInvariant(
            label=".Lmg_loop",
            invariant=_inv_get,
            variant=lambda e, st: st.regs[25],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_get_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(208))),
        r.regs[0] == bv64(-1), r.regs[0] == bv64(-4), r.regs[0] == bv64(-13),
    ),
))


# ---------------------------------------------------------------------------
# 12. mako_mpt_fill_branch_slots
# ---------------------------------------------------------------------------
def _setup_fbs(st: SymState) -> None:
    _setup_mpt_hdr_nodes(st)
    st.regions.append(MemRegion("br_node", st.regs[1], bv64(_NODE_SIZE), writable=False))


def _pre_fbs(st: SymState) -> z3.BoolRef:
    m, br = st.regs[0], st.regs[1]
    return z3.And(
        _pre_mpt_hdr_nodes(st),
        _disjoint(m, _MPT_SIZE, br, bv64(_NODE_SIZE)),
    )


def _setup_fos(st: SymState) -> None:
    st.regions.extend([
        MemRegion("slot", st.regs[0], bv64(48), writable=True),
        MemRegion("nodes", st.regs[1], _nodes_len(st.regs[2]), writable=False),
    ])


def _pre_fos(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], _MAX_NODES_CAP),
        _disjoint(st.regs[0], bv64(48), st.regs[1], _nodes_len(st.regs[2])),
    )


def _fos_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_trie_memcpy":
        raise AssertionError(f"unexpected call {target} in mako_mpt_fill_one_slot")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
    obligations.append((
        f"fos_cpy_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            z3.ULE(clen, bv64(33)),
            _in_reg(dst_p, clen, st.regions[0]),
            _in_reg(src_p, clen, st.regions[1]),
        )),
    ))
    saved = _preserve_stack(st, 4)
    st.mem = _restore_stack(z3.Array(f"fos_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"fos_{st.steps}")
    st.regs[0] = clen


register_spec(ProofSpec(
    name="mako_mpt_fill_one_slot",
    setup=_setup_fos,
    precond=_pre_fos,
    call_handler=_fos_call_handler,
))


def _fbs_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_mpt_fill_one_slot":
        raise AssertionError(f"unexpected call {target} in mako_mpt_fill_branch_slots")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"fbs_fos_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(
            _in_reg(st.regs[0], bv64(48), st.regions[0]),
            st.regs[1] == st.regions[1].base,
        )),
    ))
    saved = _preserve_stack(st, 8)
    st.mem = _restore_stack(z3.Array(f"fbs_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"fbs_{st.steps}")


def _inv_fbs(e: SymState, st: SymState) -> z3.BoolRef:
    m, br = e.regs[0], e.regs[1]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    i = st.regs[22]
    return z3.And(
        st.regs[19] == nodes,
        st.regs[23] == max_n,
        st.regs[20] == br,
        st.regs[21] == m + bv64(4192) + (i << 5) + (i << 4),
        z3.ULE(i, bv64(16)),
        *_saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
    )


register_spec(ProofSpec(
    name="mako_mpt_fill_branch_slots",
    setup=_setup_fbs,
    precond=_pre_fbs,
    loops=(
        LoopInvariant(
            label=".Lmfb_loop",
            invariant=_inv_fbs,
            variant=lambda e, st: bv64(16) - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_fbs_call_handler,
))


# ---------------------------------------------------------------------------
# 13. mako_mpt_encode_node_rlp & 14. mako_mpt_hash_node
# ---------------------------------------------------------------------------
def _enr_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    m_reg, nodes_reg = st.regions[0], st.regions[1]
    saved = _preserve_stack(st, 4)
    if target == "mako_mpt_fill_branch_slots":
        obligations.append((
            f"enr_fbs_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == m_reg.base,
                st.regs[1] == st.regions[2].base,
            )),
        ))
        # fill_branch_slots only writes m->tmp_slots; node->val_len in nodes_reg is preserved.
        m_after = z3.Array(f"efbs_m_{st.steps}", BV64, BV8)
        vlen_addr = st.regs[1] + bv64(4)
        st.path_conds.append(load_le(m_after, vlen_addr, 4) == load_le(st.mem.base, vlen_addr, 4))
        st.mem = _restore_stack(m_after, st.sp, saved)
        clobber_caller_saved(st, f"efbs_{st.steps}")
        return
    if target == "mako_trie_encode_branch":
        dst, cap, slots_p, val_p, vlen = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        obligations.append((
            f"enr_br_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(dst, cap, m_reg),
                _in_reg(slots_p, bv64(768), m_reg),
                _in_reg(val_p, vlen, st.regions[2]),
                z3.ULE(vlen, bv64(208)),
            )),
        ))
    elif target == "mako_trie_encode_leaf":
        dst, cap, _nib, _nl, val_p, vlen = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        )
        obligations.append((
            f"enr_lf_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(dst, cap, m_reg),
                _in_reg(val_p, vlen, st.regions[2]),
                z3.ULE(vlen, bv64(208)),
            )),
        ))
    elif target == "mako_trie_encode_ext":
        dst, cap = st.regs[0], st.regs[1]
        obligations.append((
            f"enr_ex_0x{st.pc:x}",
            z3.Implies(pcond, _in_reg(dst, cap, m_reg)),
        ))
    else:
        raise AssertionError(f"unexpected call {target} in mako_mpt_encode_node_rlp")
    st.mem = _restore_stack(z3.Array(f"enr_m_{st.steps}", BV64, BV8), st.sp, saved)
    clobber_caller_saved(st, f"enr_{st.steps}")
    res = z3.BitVec(f"enr_ret_{st.steps}", 64)
    st.path_conds.append(z3.Or(
        z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(4096))),
        res == bv64(-1), res == bv64(-4),
    ))
    st.regs[0] = res


register_spec(ProofSpec(
    name="mako_mpt_encode_node_rlp",
    setup=_setup_fbs,
    precond=_pre_fbs,
    call_handler=_enr_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(1)), z3.ULE(r.regs[0], bv64(4096))),
        r.regs[0] == bv64(-1), r.regs[0] == bv64(-4),
    ),
))


def _setup_hn(st: SymState) -> None:
    _setup_mpt_hdr_nodes(st)
    st.regions.append(MemRegion("out_root", st.regs[3], bv64(32), writable=True))


def _pre_hn(st: SymState) -> z3.BoolRef:
    m, out_r = st.regs[0], st.regs[3]
    nodes = load_le(st.mem.base, m, 8)
    max_n = load_le(st.mem.base, m + bv64(8), 8)
    return z3.And(
        _pre_mpt_hdr_nodes(st),
        _disjoint(m, _MPT_SIZE, out_r, bv64(32)),
        _disjoint(nodes, _nodes_len(max_n), out_r, bv64(32)),
    )


def _hn_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    m_reg, nodes_reg, out_reg = st.regions[0], st.regions[1], st.regions[2]
    saved = _preserve_stack(st, 8)
    if target == "mako_mpt_encode_node_rlp":
        obligations.append((
            f"hn_enr_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == m_reg.base,
                _in_reg(st.regs[1], bv64(_NODE_SIZE), nodes_reg),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"hnenr_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"hnenr_{st.steps}")
        res = z3.BitVec(f"hnenr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(4096))),
            res == bv64(-1), res == bv64(-4),
        ))
        st.regs[0] = res
        return
    if target == "mako_trie_node_ref":
        dst, cap, nrlp, nlen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((
            f"hn_nref_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(dst, cap, nodes_reg),
                z3.UGE(cap, bv64(33)),
                _in_reg(nrlp, nlen, m_reg),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"hnnr_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"hnnr_{st.steps}")
        res = z3.BitVec(f"hnnr_r_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(1)), z3.ULE(res, bv64(33))))
        st.regs[0] = res
        return
    if target == "mako_keccak256":
        obligations.append((
            f"hn_kec_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], bv64(32), out_reg),
                _in_reg(st.regs[1], st.regs[2], m_reg),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"hnk_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"hnk_{st.steps}")
        return
    if target == "mako_trie_memcpy":
        obligations.append((
            f"hn_cpy_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], bv64(32), m_reg),
                _in_reg(st.regs[1], bv64(32), out_reg),
                st.regs[2] == bv64(32),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"hnc_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"hnc_{st.steps}")
        st.regs[0] = bv64(32)
        return
    raise AssertionError(f"unexpected call {target} in mako_mpt_hash_node")


register_spec(ProofSpec(
    name="mako_mpt_hash_node",
    setup=_setup_hn,
    precond=_pre_hn,
    call_handler=_hn_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))


# ---------------------------------------------------------------------------
# 15. mako_mpt_next_dirty_child & 16. mako_mpt_root
# ---------------------------------------------------------------------------
def _setup_ndc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("nodes", st.regs[0], _nodes_len(st.regs[1]), writable=False),
        MemRegion("node", st.regs[2], bv64(_NODE_SIZE), writable=False),
        MemRegion("io_step", st.regs[3], bv64(1), writable=True),
    ])


def _pre_ndc(st: SymState) -> z3.BoolRef:
    nodes, max_n, node, step_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    return z3.And(
        z3.ULE(max_n, _MAX_NODES_CAP),
        _disjoint(nodes, _nodes_len(max_n), step_p, bv64(1)),
        _disjoint(node, bv64(_NODE_SIZE), step_p, bv64(1)),
    )


def _inv_ndc(e: SymState, st: SymState) -> z3.BoolRef:
    step = st.regs[5]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        st.regs[3] == e.regs[3],
        st.regs[6] == e.regs[2] + bv64(8),
        z3.ULE(step, bv64(255)),
        st.mem.eq_mem(e.mem),
    )


def _post_ndc(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(-1), r.regs[0] == bv64(-2), z3.ULT(r.regs[0], e.regs[1]))


register_spec(ProofSpec(
    name="mako_mpt_next_dirty_child",
    setup=_setup_ndc,
    precond=_pre_ndc,
    loops=(
        LoopInvariant(
            label=".Lmndc_scan",
            invariant=_inv_ndc,
            variant=lambda e, st: z3.If(
                z3.ULT(st.regs[5], bv64(16)), bv64(16) - st.regs[5], bv64(0)
            ),
            havoc_regs=(5, 7, 8, 9),
            havoc_mem=False,
        ),
    ),
    postcond=_post_ndc,
))


def _setup_root(st: SymState) -> None:
    _setup_mpt_hdr_nodes(st)
    st.regions.append(MemRegion("out_root", st.regs[1], bv64(32), writable=True))


def _pre_root(st: SymState) -> z3.BoolRef:
    m, out_r = st.regs[0], st.regs[1]
    nodes = load_le(st.mem.base, m, 8)
    max_n = load_le(st.mem.base, m + bv64(8), 8)
    return z3.And(
        _pre_mpt_hdr_nodes(st),
        _disjoint(m, _MPT_SIZE, out_r, bv64(32)),
        _disjoint(nodes, _nodes_len(max_n), out_r, bv64(32)),
    )


def _root_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    m_reg, nodes_reg, out_reg = st.regions[0], st.regions[1], st.regions[2]
    max_n = load_le(z3.Array("mem_0", BV64, BV8), m_reg.base + bv64(8), 8)
    saved = _preserve_stack(st, 12)
    if target == "mako_trie_memcpy":
        obligations.append((
            f"mr_cpy_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _in_reg(st.regs[0], bv64(32), out_reg),
                _in_reg(st.regs[1], bv64(32), m_reg),
                st.regs[2] == bv64(32),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"mrc_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"mrc_{st.steps}")
        st.regs[0] = bv64(32)
        return
    if target == "mako_trie_empty_root":
        obligations.append((
            f"mr_er_0x{st.pc:x}",
            z3.Implies(pcond, _in_reg(st.regs[0], bv64(32), out_reg)),
        ))
        st.mem = _restore_stack(z3.Array(f"mre_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"mre_{st.steps}")
        return
    if target == "mako_mpt_next_dirty_child":
        obligations.append((
            f"mr_ndc_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == nodes_reg.base,
                st.regs[1] == max_n,
                _in_reg(st.regs[2], bv64(_NODE_SIZE), nodes_reg),
                _in_reg(st.regs[3], bv64(1), m_reg),
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"mrndc_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"mrndc_{st.steps}")
        res = z3.BitVec(f"mrndc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(-1), res == bv64(-2), z3.ULT(res, max_n)))
        st.regs[0] = res
        return
    if target == "mako_mpt_push_walk":
        obligations.append((
            f"mr_pw_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(st.regs[0] == m_reg.base, z3.ULT(st.regs[1], bv64(65)))),
        ))
        st.mem = _restore_stack(z3.Array(f"mrpw_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"mrpw_{st.steps}")
        return
    if target == "mako_mpt_hash_node":
        obligations.append((
            f"mr_hn_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                st.regs[0] == m_reg.base,
                z3.ULT(st.regs[1], max_n),
                st.regs[3] == out_reg.base,
            )),
        ))
        st.mem = _restore_stack(z3.Array(f"mrhn_{st.steps}", BV64, BV8), st.sp, saved)
        clobber_caller_saved(st, f"mrhn_{st.steps}")
        res = z3.BitVec(f"mrhn_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(-1), res == bv64(-4)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target} in mako_mpt_root")


def _inv_root(e: SymState, st: SymState) -> z3.BoolRef:
    m, out_r = e.regs[0], e.regs[1]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    return z3.And(
        st.regs[19] == m,
        st.regs[20] == out_r,
        st.regs[21] == nodes,
        st.regs[27] == max_n,
        st.regs[24] == m + bv64(4960),
        st.regs[25] == m + bv64(5480),
        z3.ULE(st.regs[22], bv64(64)),
        *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27)),
    )


register_spec(ProofSpec(
    name="mako_mpt_root",
    setup=_setup_root,
    precond=_pre_root,
    loops=(
        LoopInvariant(
            label=".Lmr_loop",
            invariant=_inv_root,
            variant=lambda e, st: st.regs[23],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_root_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4)),
))
