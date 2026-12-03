"""100% formal machine-code proofs for src/execution/trie/mpt_mut.S (MPT insert/delete)."""

from typing import List, Tuple
import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_MPT_SIZE = bv64(5552)
_NODE_SIZE = 512
_MAX_NODES_CAP = bv64(65536)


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


def _setup_mpt(st: SymState) -> None:
    m = st.regs[0]
    nodes = load_le(st.mem.base, m, 8)
    max_n = load_le(st.mem.base, m + bv64(8), 8)
    st.regions.extend([
        MemRegion("mpt", m, _MPT_SIZE, writable=True),
        MemRegion("nodes", nodes, _nodes_len(max_n), writable=True),
    ])


def _pre_mpt(st: SymState) -> z3.BoolRef:
    m = st.regs[0]
    nodes = load_le(st.mem.base, m, 8)
    max_n = load_le(st.mem.base, m + bv64(8), 8)
    return z3.And(
        z3.ULE(max_n, _MAX_NODES_CAP),
        _disjoint(m, _MPT_SIZE, nodes, _nodes_len(max_n)),
    )


def _in_any_readable(
    st: SymState, addr: z3.BitVecRef, length: z3.BitVecRef
) -> z3.BoolRef:
    stack_lo = st.stack_top - bv64(st.stack_limit)
    in_stk = z3.And(
        z3.UGE(addr, stack_lo),
        z3.ULE(length, bv64(st.stack_limit)),
        z3.ULE(addr - stack_lo, bv64(st.stack_limit) - length),
    )
    opts = [in_stk] + [_in_reg(addr, length, r) for r in st.regions]
    return z3.Or(*opts)


def _in_any_writable(
    st: SymState, addr: z3.BitVecRef, length: z3.BitVecRef
) -> z3.BoolRef:
    stack_lo = st.stack_top - bv64(st.stack_limit)
    in_stk = z3.And(
        z3.UGE(addr, stack_lo),
        z3.ULE(length, bv64(st.stack_limit)),
        z3.ULE(addr - stack_lo, bv64(st.stack_limit) - length),
    )
    opts = [in_stk] + [_in_reg(addr, length, r) for r in st.regions if r.writable]
    return z3.Or(*opts)


def _make_mut_call_handler(n_qwords: int):
    """Unified compositional verifier for all mutable MPT helper and orchestration calls."""
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        m_reg = st.regions[0]
        nodes_reg = st.regions[1] if len(st.regions) > 1 else m_reg
        m0 = z3.Array("mem_0", BV64, BV8)
        max_n = load_le(m0, m_reg.base + bv64(8), 8)
        saved = _preserve_stack(st, n_qwords) if n_qwords > 0 else []

        def _finish_mem(tag: str) -> None:
            m_after = z3.Array(f"{tag}_m_{st.steps}", BV64, BV8)
            st.mem = _restore_stack(m_after, st.sp, saved)

        if target == "mako_trie_memcpy":
            dst_p, src_p, clen = st.regs[0], st.regs[1], st.regs[2]
            obligations.append((
                f"mut_cpy_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.ULE(clen, bv64(208)),
                    _in_any_writable(st, dst_p, clen),
                    _in_any_readable(st, src_p, clen),
                )),
            ))
            if n_qwords > 0:
                _finish_mem("mcpy")
            clobber_caller_saved(st, f"mcpy_{st.steps}")
            st.regs[0] = clen
            return
        if target == "mako_trie_common_prefix":
            a_p, a_l, b_p, b_l = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            obligations.append((
                f"mut_cp_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_any_readable(st, a_p, a_l),
                    _in_any_readable(st, b_p, b_l),
                )),
            ))
            min_l = z3.If(z3.ULT(a_l, b_l), a_l, b_l)
            clobber_caller_saved(st, f"mcp_{st.steps}")
            res = z3.BitVec(f"mcp_r_{st.steps}", 64)
            st.path_conds.append(z3.ULE(res, min_l))
            st.regs[0] = res
            return
        if target == "mako_trie_key_to_nibbles":
            dst_p, src_p, klen = st.regs[0], st.regs[1], st.regs[2]
            obligations.append((
                f"mut_k2n_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    z3.ULE(klen, bv64(32)),
                    _in_any_writable(st, dst_p, klen << 1),
                    _in_any_readable(st, src_p, klen),
                )),
            ))
            _finish_mem("mk2n")
            clobber_caller_saved(st, f"mk2n_{st.steps}")
            st.regs[0] = klen << 1
            return
        if target == "mako_mpt_avail_nodes":
            obligations.append((f"mut_av_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == m_reg.base)))
            clobber_caller_saved(st, f"mav_{st.steps}")
            return
        if target == "mako_mpt_read_node_meta":
            idx_arg = st.regs[1]
            obligations.append((
                f"mut_rnm_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == m_reg.base)
            ))
            clobber_caller_saved(st, f"mrnm_{st.steps}")
            res = z3.BitVec(f"mrnm_r_{st.steps}", 64)
            st.path_conds.append(z3.If(
                z3.ULT(idx_arg, max_n), z3.ULE(res, bv64(0xFFFF)), res == bv64(-1),
            ))
            st.regs[0] = res
            return
        if target == "mako_mpt_alloc_node":
            obligations.append((
                f"mut_alloc_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(st.regs[0] == m_reg.base, z3.ULE(st.regs[1], bv64(3)))),
            ))
            _finish_mem("malloc")
            clobber_caller_saved(st, f"malloc_{st.steps}")
            res = z3.BitVec(f"malloc_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(z3.ULT(res, max_n), res == bv64(-14)))
            st.regs[0] = res
            return
        if target in ("mako_mpt_free_node", "mako_mpt_inc_count"):
            obligations.append((
                f"mut_free_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == m_reg.base)
            ))
            _finish_mem("mfree")
            clobber_caller_saved(st, f"mfree_{st.steps}")
            return
        if target == "mako_mpt_set_link":
            obligations.append((
                f"mut_sl_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(st.regs[0] == m_reg.base, z3.ULT(st.regs[2], bv64(16)))),
            ))
            _finish_mem("msl")
            clobber_caller_saved(st, f"msl_{st.steps}")
            return
        if target == "mako_mpt_mark_dirty":
            obligations.append((
                f"mut_md_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(st.regs[0] == m_reg.base, z3.ULE(st.regs[1], bv64(65)))),
            ))
            _finish_mem("mmd")
            clobber_caller_saved(st, f"mmd_{st.steps}")
            return
        if target == "mako_mpt_push_walk":
            obligations.append((
                f"mut_pw_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(st.regs[0] == m_reg.base, z3.ULT(st.regs[1], bv64(65)))),
            ))
            _finish_mem("mpw")
            clobber_caller_saved(st, f"mpw_{st.steps}")
            return
        if target == "mako_mpt_walk_step":
            obligations.append((
                f"mut_ws_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == m_reg.base,
                    z3.ULT(st.regs[1], bv64(65)),
                    z3.ULT(st.regs[2], max_n),
                    z3.ULT(st.regs[3], bv64(16)),
                )),
            ))
            _finish_mem("mws")
            clobber_caller_saved(st, f"mws_{st.steps}")
            return
        if target == "mako_mpt_match_node_key":
            node_p, nib_p, rem_l = st.regs[0], st.regs[1], st.regs[2]
            obligations.append((
                f"mut_mnk_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    _in_reg(node_p, bv64(_NODE_SIZE), nodes_reg),
                    _in_any_readable(st, nib_p, rem_l),
                )),
            ))
            klen_b = z3.ZeroExt(56, load_le(st.mem, node_p + bv64(1), 1))
            clobber_caller_saved(st, f"mmnk_{st.steps}")
            res = z3.BitVec(f"mmnk_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0),
                z3.And(res == bv64(1), z3.ULE(klen_b, rem_l), z3.ULE(klen_b, bv64(64))),
            ))
            st.regs[0] = res
            return
        if target in ("mako_mpt_shift_key", "mako_mpt_prepend_key"):
            if target == "mako_mpt_shift_key":
                obligations.append((
                    f"mut_sk_0x{st.pc:x}",
                    z3.Implies(pcond, z3.And(
                        _in_any_writable(st, st.regs[0], bv64(64)),
                        z3.ULE(st.regs[2], st.regs[1]),
                        z3.ULE(st.regs[1], bv64(64)),
                    )),
                ))
            else:
                obligations.append((
                    f"mut_pk_0x{st.pc:x}",
                    z3.Implies(pcond, z3.And(
                        _in_any_writable(st, st.regs[0], bv64(64)),
                        _in_any_readable(st, st.regs[1], st.regs[2]),
                        _in_any_readable(st, st.regs[3], st.regs[4]),
                        z3.ULE(st.regs[2] + st.regs[4], bv64(64)),
                    )),
                ))
            _finish_mem("mkey")
            clobber_caller_saved(st, f"mkey_{st.steps}")
            return
        if target in ("mako_mpt_make_leaf", "mako_mpt_insert_leaf_new"):
            obligations.append((
                f"mut_leaf_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == m_reg.base,
                    z3.ULE(st.regs[2], bv64(64)),
                    z3.ULE(st.regs[4], bv64(208)),
                    _in_any_readable(st, st.regs[1], st.regs[2]),
                    _in_any_readable(st, st.regs[3], st.regs[4]),
                )),
            ))
            _finish_mem("mleaf")
            clobber_caller_saved(st, f"mleaf_{st.steps}")
            res = z3.BitVec(f"mleaf_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.ULT(res, max_n), res == bv64(-1), res == bv64(-4), res == bv64(-14),
            ))
            st.regs[0] = res
            return
        if target == "mako_mpt_wrap_ext":
            obligations.append((
                f"mut_wext_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == m_reg.base,
                    z3.ULE(st.regs[2], bv64(64)),
                    _in_any_readable(st, st.regs[1], st.regs[2]),
                )),
            ))
            _finish_mem("mwext")
            clobber_caller_saved(st, f"mwext_{st.steps}")
            res = z3.BitVec(f"mwext_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(z3.ULT(res, max_n), res == bv64(-14)))
            st.regs[0] = res
            return
        if target == "mako_mpt_branch_put":
            obligations.append((
                f"mut_bput_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == m_reg.base,
                    z3.ULT(st.regs[1], max_n),
                    z3.ULE(st.regs[3], bv64(64)),
                    z3.ULE(st.regs[5], bv64(208)),
                )),
            ))
            _finish_mem("mbput")
            clobber_caller_saved(st, f"mbput_{st.steps}")
            res = z3.BitVec(f"mbput_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), res == bv64(-1), res == bv64(-4), res == bv64(-14),
            ))
            st.regs[0] = res
            return
        if target == "mako_mpt_move_leaf_to_branch":
            obligations.append((
                f"mut_mlb_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == m_reg.base,
                    z3.ULT(st.regs[1], max_n),
                    z3.ULT(st.regs[2], max_n),
                    z3.ULE(st.regs[3], bv64(64)),
                )),
            ))
            _finish_mem("mmlb")
            clobber_caller_saved(st, f"mmlb_{st.steps}")
            return
        if target == "mako_mpt_branch_set_val":
            obligations.append((
                f"mut_bsv_0x{st.pc:x}",
                z3.Implies(pcond, z3.And(
                    st.regs[0] == m_reg.base,
                    z3.ULT(st.regs[1], max_n),
                    z3.ULE(st.regs[3], bv64(208)),
                    z3.ULE(st.regs[4], bv64(65)),
                )),
            ))
            _finish_mem("mbsv")
            clobber_caller_saved(st, f"mbsv_{st.steps}")
            st.regs[0] = bv64(0)
            return
        if target in ("mako_mpt_split_leaf", "mako_mpt_split_ext"):
            obligations.append((
                f"mut_spl_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == m_reg.base)
            ))
            _finish_mem("mspl")
            clobber_caller_saved(st, f"mspl_{st.steps}")
            res = z3.BitVec(f"mspl_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                z3.ULT(res, max_n), res == bv64(-1), res == bv64(-4), res == bv64(-14),
            ))
            st.regs[0] = res
            return
        if target in ("mako_mpt_try_ext_insert", "mako_mpt_insert_nonbranch"):
            cur_arg, rlen_arg = st.regs[1], st.regs[3]
            obligations.append((
                f"mut_ins_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == m_reg.base)
            ))
            _finish_mem("mins")
            m_after = st.mem.base
            clobber_caller_saved(st, f"mins_{st.steps}")
            res = z3.BitVec(f"mins_r_{st.steps}", 64)
            can_descend = z3.And(
                z3.ULT(cur_arg, max_n),
                z3.ULE(
                    z3.ZeroExt(56, load_le(
                        m_after,
                        nodes_reg.base + (cur_arg << 9) + bv64(1), 1,
                    )),
                    rlen_arg,
                ),
            )
            st.path_conds.append(z3.Or(
                z3.ULT(res, max_n),
                z3.And(res == bv64(-99), can_descend),
                res == bv64(-1), res == bv64(-4), res == bv64(-14),
            ))
            st.regs[0] = res
            return
        if target in (
            "mako_mpt_finish_insert",
            "mako_mpt_insert_nibs",
            "mako_mpt_delete",
            "mako_mpt_delete_nibs",
        ):
            obligations.append((
                f"mut_top_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == m_reg.base)
            ))
            if n_qwords > 0:
                _finish_mem("mtop")
            clobber_caller_saved(st, f"mtop_{st.steps}")
            res = z3.BitVec(f"mtop_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(
                res == bv64(0), res == bv64(-1), res == bv64(-4), res == bv64(-14),
            ))
            st.regs[0] = res
            return
        if target in (
            "mako_mpt_collapse_branch_node",
            "mako_mpt_collapse_ext_node",
            "mako_mpt_merge_sole_child",
        ):
            obligations.append((
                f"mut_col_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == m_reg.base)
            ))
            if n_qwords > 0:
                _finish_mem("mcol")
            clobber_caller_saved(st, f"mcol_{st.steps}")
            res = z3.BitVec(f"mcol_r_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(-1), z3.ULT(res, max_n)))
            st.regs[0] = res
            return
        if target in ("mako_mpt_delete_unwind", "mako_mpt_delete_commit"):
            obligations.append((
                f"mut_du_0x{st.pc:x}", z3.Implies(pcond, st.regs[0] == m_reg.base)
            ))
            _finish_mem("mdu")
            clobber_caller_saved(st, f"mdu_{st.steps}")
            return
        raise AssertionError(f"unexpected call {target} in mpt_mut_spec")
    return handler


# ---------------------------------------------------------------------------
# 1 & 2. mako_mpt_shift_key & mako_mpt_prepend_key
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_mpt_shift_key",
    setup=lambda st: st.regions.append(MemRegion("key", st.regs[0], bv64(64), writable=True)),
    precond=lambda st: z3.And(z3.ULE(st.regs[2], st.regs[1]), z3.ULE(st.regs[1], bv64(64))),
    call_handler=_make_mut_call_handler(4),
))

register_spec(ProofSpec(
    name="mako_mpt_prepend_key",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("pfx", st.regs[1], st.regs[2], writable=False),
        MemRegion("sfx", st.regs[3], st.regs[4], writable=False),
    ]),
    precond=lambda st: z3.And(
        z3.ULE(st.regs[2], bv64(64)),
        z3.ULE(st.regs[4], bv64(64)),
        z3.ULE(st.regs[2] + st.regs[4], bv64(64)),
    ),
    call_handler=_make_mut_call_handler(6),
))


# ---------------------------------------------------------------------------
# 3..13. Node split, branch-put, ext-wrap, and insert helpers
# ---------------------------------------------------------------------------
def _setup_bput(st: SymState) -> None:
    _setup_mpt(st)
    st.regions.extend([
        MemRegion("rem", st.regs[2], st.regs[3], writable=False),
        MemRegion("val", st.regs[4], st.regs[5], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_mpt_branch_put",
    setup=_setup_bput,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULE(st.regs[3], bv64(64)),
        z3.ULE(st.regs[5], bv64(208)),
    ),
    call_handler=_make_mut_call_handler(6),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-4), r.regs[0] == bv64(-14),
    ),
))


def _setup_wext(st: SymState) -> None:
    _setup_mpt(st)
    st.regions.append(MemRegion("pfx", st.regs[1], st.regs[2], writable=False))


register_spec(ProofSpec(
    name="mako_mpt_wrap_ext",
    setup=_setup_wext,
    precond=lambda st: z3.And(_pre_mpt(st), z3.ULE(st.regs[2], bv64(64))),
    call_handler=_make_mut_call_handler(8),
))


register_spec(ProofSpec(
    name="mako_mpt_inc_count",
    setup=lambda st: st.regions.append(MemRegion("mpt", st.regs[0], _MPT_SIZE, writable=True)),
    postcond=lambda e, r: (
        load_le(r.mem, e.regs[0] + bv64(48), 8)
        == load_le(e.mem.base, e.regs[0] + bv64(48), 8) + bv64(1)
    ),
))

register_spec(ProofSpec(
    name="mako_mpt_move_leaf_to_branch",
    setup=_setup_mpt,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULT(st.regs[2], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULE(
            st.regs[3],
            z3.ZeroExt(56, load_le(
                st.mem.base,
                load_le(st.mem.base, st.regs[0], 8)
                + (st.regs[2] << 9) + bv64(1),
                1,
            )),
        ),
        z3.ULE(
            z3.ZeroExt(56, load_le(
                st.mem.base,
                load_le(st.mem.base, st.regs[0], 8)
                + (st.regs[2] << 9) + bv64(1),
                1,
            )),
            bv64(64),
        ),
    ),
    call_handler=_make_mut_call_handler(10),
))


register_spec(ProofSpec(
    name="mako_mpt_split_leaf",
    setup=_setup_bput,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULE(
            z3.ZeroExt(56, load_le(
                st.mem.base,
                load_le(st.mem.base, st.regs[0], 8)
                + (st.regs[1] << 9) + bv64(1),
                1,
            )),
            bv64(64),
        ),
        z3.ULE(st.regs[3], bv64(64)),
        z3.ULE(st.regs[5], bv64(208)),
    ),
    call_handler=_make_mut_call_handler(12),
))


def _setup_sext(st: SymState) -> None:
    _setup_mpt(st)
    st.regions.extend([
        MemRegion("rem", st.regs[3], st.regs[4], writable=False),
        MemRegion("val", st.regs[5], st.regs[6], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_mpt_split_ext",
    setup=_setup_sext,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULT(
            st.regs[2],
            z3.ZeroExt(56, load_le(
                st.mem.base,
                load_le(st.mem.base, st.regs[0], 8)
                + (st.regs[1] << 9) + bv64(1),
                1,
            )),
        ),
        z3.ULE(st.regs[2], st.regs[4]),
        z3.ULE(st.regs[4], bv64(64)),
        z3.ULE(st.regs[6], bv64(208)),
    ),
    call_handler=_make_mut_call_handler(14),
))


def _setup_bsv(st: SymState) -> None:
    _setup_mpt(st)
    st.regions.append(MemRegion("val", st.regs[2], st.regs[3], writable=False))


register_spec(ProofSpec(
    name="mako_mpt_branch_set_val",
    setup=_setup_bsv,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULE(st.regs[3], bv64(208)),
        z3.ULE(st.regs[4], bv64(65)),
    ),
    call_handler=_make_mut_call_handler(4),
))


def _setup_iln(st: SymState) -> None:
    _setup_mpt(st)
    st.regions.extend([
        MemRegion("rem", st.regs[1], st.regs[2], writable=False),
        MemRegion("val", st.regs[3], st.regs[4], writable=False),
    ])


register_spec(ProofSpec(
    name="mako_mpt_insert_leaf_new",
    setup=_setup_iln,
    precond=lambda st: z3.And(
        _pre_mpt(st), z3.ULE(st.regs[2], bv64(64)), z3.ULE(st.regs[4], bv64(208)),
    ),
    call_handler=_make_mut_call_handler(4),
))


register_spec(ProofSpec(
    name="mako_mpt_finish_insert",
    setup=_setup_mpt,
    precond=lambda st: z3.And(
        _pre_mpt(st), z3.ULT(st.regs[3], bv64(16)), z3.ULE(st.regs[4], bv64(65)),
    ),
    call_handler=_make_mut_call_handler(4),
))


def _ext_klen(e: SymState) -> z3.BitVecRef:
    nodes = load_le(e.mem.base, e.regs[0], 8)
    off = (e.regs[1] << 9) + bv64(1)
    return z3.ZeroExt(56, load_le(e.mem.base, nodes + off, 1))


register_spec(ProofSpec(
    name="mako_mpt_try_ext_insert",
    setup=_setup_bput,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULE(_ext_klen(st), bv64(64)),
        z3.ULE(st.regs[3], bv64(64)),
        z3.ULE(st.regs[5], bv64(208)),
    ),
    call_handler=_make_mut_call_handler(10),
    postcond=lambda e, r: z3.Implies(r.regs[0] == bv64(-99), z3.ULE(_ext_klen(e), e.regs[3])),
))


register_spec(ProofSpec(
    name="mako_mpt_walk_step",
    setup=_setup_mpt,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.ULT(st.regs[1], bv64(65)),
        z3.ULT(st.regs[2], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULT(st.regs[3], bv64(16)),
    ),
))


register_spec(ProofSpec(
    name="mako_mpt_insert_nonbranch",
    setup=_setup_bput,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.Or(
            z3.Extract(63, 63, st.regs[1]) == z3.BitVecVal(1, 1),
            z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        ),
        z3.ULE(st.regs[3], bv64(64)),
        z3.ULE(st.regs[5], bv64(208)),
    ),
    call_handler=_make_mut_call_handler(2),
    postcond=lambda e, r: z3.Implies(
        r.regs[0] == bv64(-99),
        z3.ULT(e.regs[1], load_le(e.mem.base, e.regs[0] + bv64(8), 8)),
    ),
))


# ---------------------------------------------------------------------------
# 14 & 15. mako_mpt_insert_nibs & mako_mpt_insert
# ---------------------------------------------------------------------------
register_spec(ProofSpec(
    name="mako_mpt_read_node_meta",
    setup=_setup_mpt,
    precond=_pre_mpt,
    postcond=lambda e, r: z3.And(
        r.mem.eq_mem(e.mem),
        z3.If(
            z3.ULT(e.regs[1], load_le(e.mem.base, e.regs[0] + bv64(8), 8)),
            z3.ULE(r.regs[0], bv64(0xFFFF)),
            r.regs[0] == bv64(-1),
        ),
    ),
))

def _inv_inibs(e: SymState, st: SymState) -> z3.BoolRef:
    m = e.regs[0]
    return z3.And(
        st.regs[19] == m,
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        st.regs[23] == e.regs[4],
        z3.ULE(st.regs[24], e.regs[2]),
        z3.ULE(st.regs[25], bv64(65)),
        z3.ULT(st.regs[28], bv64(16)),
        *_saved_frame(e, st, 112, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
    )


register_spec(ProofSpec(
    name="mako_mpt_insert_nibs",
    setup=_setup_iln,
    precond=lambda st: z3.And(
        _pre_mpt(st), z3.ULE(st.regs[2], bv64(64)), z3.ULE(st.regs[4], bv64(208)),
    ),
    loops=(
        LoopInvariant(
            label=".Lmin_loop",
            invariant=_inv_inibs,
            variant=lambda e, st: bv64(65) - st.regs[25],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_mut_call_handler(14),
))


register_spec(ProofSpec(
    name="mako_mpt_insert",
    setup=_setup_iln,
    precond=_pre_mpt,
    call_handler=_make_mut_call_handler(6),
))


# ---------------------------------------------------------------------------
# 16..21. Collapse & delete routines
# ---------------------------------------------------------------------------
def _inv_cbn(e: SymState, st: SymState) -> z3.BoolRef:
    m, br_idx = e.regs[0], e.regs[1]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    br_ptr = nodes + (br_idx << 9)
    return z3.And(
        z3.ULT(br_idx, max_n),
        st.regs[0] == m,
        st.regs[1] == br_idx,
        st.regs[9] == nodes,
        st.regs[13] == max_n,
        st.regs[10] == br_ptr,
        st.regs[11] == br_ptr + bv64(8),
        z3.ULE(st.regs[2], bv64(16)),
        st.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_mpt_collapse_branch_node",
    setup=_setup_mpt,
    precond=_pre_mpt,
    loops=(
        LoopInvariant(
            label=".Lmcb_cnt",
            invariant=_inv_cbn,
            variant=lambda e, st: bv64(16) - st.regs[2],
            havoc_regs=(2, 3, 4, 5, 6),
            havoc_mem=False,
        ),
    ),
    call_handler=_make_mut_call_handler(2),
))

register_spec(ProofSpec(
    name="mako_mpt_merge_sole_child",
    setup=_setup_mpt,
    precond=_pre_mpt,
    call_handler=_make_mut_call_handler(6),
))


register_spec(ProofSpec(
    name="mako_mpt_collapse_ext_node",
    setup=_setup_mpt,
    precond=_pre_mpt,
    call_handler=_make_mut_call_handler(8),
))


def _inv_du(e: SymState, st: SymState) -> z3.BoolRef:
    m = e.regs[0]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    return z3.And(
        st.regs[19] == m,
        st.regs[23] == nodes,
        st.regs[24] == max_n,
        z3.ULE(st.regs[20], bv64(65)),
        *_saved_frame(e, st, 64, (19, 20, 21, 22, 23, 24)),
    )


register_spec(ProofSpec(
    name="mako_mpt_delete_unwind",
    setup=_setup_mpt,
    precond=lambda st: z3.And(_pre_mpt(st), z3.ULE(st.regs[1], bv64(65))),
    loops=(
        LoopInvariant(
            label=".Lmdu_loop",
            invariant=_inv_du,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_mut_call_handler(8),
))


def _setup_dnibs(st: SymState) -> None:
    _setup_mpt(st)
    st.regions.append(MemRegion("nibs", st.regs[1], st.regs[2], writable=False))


def _inv_dnibs(e: SymState, st: SymState) -> z3.BoolRef:
    m = e.regs[0]
    nodes = load_le(e.mem.base, m, 8)
    max_n = load_le(e.mem.base, m + bv64(8), 8)
    return z3.And(
        st.regs[19] == m,
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[27] == nodes,
        st.regs[28] == max_n,
        z3.ULE(st.regs[22], e.regs[2]),
        z3.ULE(st.regs[23], bv64(65)),
        z3.ULE(st.regs[24], bv64(65)),
        st.regs[23] + st.regs[24] == bv64(65),
        *_saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
    )


register_spec(ProofSpec(
    name="mako_mpt_delete_nibs",
    setup=_setup_dnibs,
    precond=lambda st: z3.And(_pre_mpt(st), z3.ULE(st.regs[2], bv64(64))),
    loops=(
        LoopInvariant(
            label=".Lmdn_walk",
            invariant=_inv_dnibs,
            variant=lambda e, st: st.regs[24],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    call_handler=_make_mut_call_handler(12),
    postcond=lambda e, r: r.regs[0] == bv64(0),
))


register_spec(ProofSpec(
    name="mako_mpt_delete_commit",
    setup=_setup_mpt,
    precond=lambda st: z3.And(
        _pre_mpt(st),
        z3.ULT(st.regs[1], load_le(st.mem.base, st.regs[0] + bv64(8), 8)),
        z3.ULE(st.regs[3], bv64(65)),
    ),
    call_handler=_make_mut_call_handler(4),
))


register_spec(ProofSpec(
    name="mako_mpt_delete",
    setup=_setup_dnibs,
    precond=_pre_mpt,
    call_handler=_make_mut_call_handler(4),
))
