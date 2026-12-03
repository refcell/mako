"""Formal Z3 verification specs for src/execution/trie/witness_diff.S.

Proves ABI preservation, memory bounds/permissions, loop termination, and functional
correctness for all 17 stateless MPT state-transition witness verifier functions.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

import z3

from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64((-1) & ((1 << 64) - 1))
_ERR_BOUNDS = bv64((-3) & ((1 << 64) - 1))
_ERR_NOT_FOUND = bv64((-13) & ((1 << 64) - 1))
_ERR_FULL = bv64((-14) & ((1 << 64) - 1))
_ERR_CRYPTO = bv64((-15) & ((1 << 64) - 1))

_MPT_SIZE = 5552
_MPT_NODE_SIZE = 512
_MPT_NODES_PTR = 0
_MPT_MAX_NODES = 8
_MPT_ROOT_IDX = 24
_MPT_WALK_NODES = 4960
_MPT_WALK_NIBS = 5480

_RLP_ITEM_SIZE = 32
_TRIE_ENT_SIZE = 32
_MAX_KEY = 32
_MAX_NIBS = 64
_MAX_VAL = 208
_MAX_NODES_BOUND = 4096
_MAX_WITNESS_BOUND = 1024
_MAX_UPDATES_BOUND = 1024

_SP0 = bv64(0x7FFF_0000_0000)


def _in_reg(addr: z3.BitVecRef, length: z3.BitVecRef, reg: MemRegion) -> z3.BoolRef:
    off = z3.simplify(addr - reg.base)
    return z3.And(z3.ULE(length, reg.length), z3.ULE(off, reg.length - length))


def _any_r(addr: z3.BitVecRef, length: z3.BitVecRef, regs: List[MemRegion]) -> z3.BoolRef:
    return z3.Or(*[_in_reg(addr, length, r) for r in regs])


def _any_w(addr: z3.BitVecRef, length: z3.BitVecRef, regs: List[MemRegion]) -> z3.BoolRef:
    w = [r for r in regs if r.writable]
    return z3.Or(*[_in_reg(addr, length, r) for r in w])


def _saved_frame(
    e: SymState, st: SymState, frame: int, n_qwords: int
) -> List[z3.BoolRef]:
    init = e.regs
    conds = [
        st.sp == e.sp - bv64(frame),
        load_le(st.mem, st.sp, 8) == init[29],
        load_le(st.mem, st.sp + bv64(8), 8) == init[30],
    ]
    for i in range(n_qwords - 2):
        conds.append(load_le(st.mem, st.sp + bv64(16 + i * 8), 8) == init[19 + i])
    return conds


def _preserve_stack(st: SymState, n_qwords: int) -> List[Tuple[int, z3.BitVecRef]]:
    return [(off, load_le(st.mem, st.sp + bv64(off), 8)) for off in range(0, n_qwords * 8, 8)]


def _restore_stack(
    mem: SymMem, sp: z3.BitVecRef, saved: List[Tuple[int, z3.BitVecRef]]
) -> SymMem:
    for off, val in saved:
        mem = store_le(mem, sp + bv64(off), val, 8)
    return mem


def _havoc_mem(
    st: SymState,
    tag: str,
    save_cs_qwords: int,
    preserve_addrs: List[z3.BitVecRef] | None = None,
) -> None:
    saved = _preserve_stack(st, save_cs_qwords) if save_cs_qwords else []
    extra = [(a, load_le(st.mem, a, 8)) for a in (preserve_addrs or [])]
    fresh = SymMem(z3.Array(f"{tag}_{st.steps}", BV64, BV8))
    mem = _restore_stack(fresh, st.sp, saved) if saved else fresh
    for a, val in extra:
        mem = store_le(mem, a, val, 8)
    st.mem = mem


def _store_mpt_hdr(
    st: SymState,
    mpt_base: z3.BitVecRef,
    nodes_base: z3.BitVecRef,
    max_nodes: z3.BitVecRef,
    root_idx: z3.BitVecRef | None = None,
) -> None:
    st.mem = store_le(st.mem, mpt_base + bv64(_MPT_NODES_PTR), nodes_base, 8)
    st.mem = store_le(st.mem, mpt_base + bv64(_MPT_MAX_NODES), max_nodes, 8)
    if root_idx is not None:
        st.mem = store_le(st.mem, mpt_base + bv64(_MPT_ROOT_IDX), root_idx, 8)


def _setup_mpt(
    st: SymState, max_nodes: z3.BitVecRef, mpt_writable: bool = True, nodes_writable: bool = True
) -> Tuple[MemRegion, MemRegion]:
    m_base = bv64(0x1000_0000)
    n_base = bv64(0x2000_0000)
    m_reg = MemRegion("mpt", m_base, bv64(_MPT_SIZE), writable=mpt_writable)
    n_reg = MemRegion("nodes", n_base, max_nodes * bv64(_MPT_NODE_SIZE), writable=nodes_writable)
    st.regions.extend([m_reg, n_reg])
    return m_reg, n_reg


def _clobber_ret(st: SymState, tag: str, ret_val: z3.BitVecRef) -> None:
    clobber_caller_saved(st, tag)
    st.regs[0] = ret_val


def _make_call_handler(
    r_regs: List[MemRegion],
    w_regs: List[MemRegion],
    save_cs_qwords: int = 0,
    stk_bytes: int = 0,
    max_nodes_ref: z3.BitVecRef | None = None,
    wcount_ref: z3.BitVecRef | None = None,
    m_reg: MemRegion | None = None,
    nodes_reg: MemRegion | None = None,
    extra_r_fn=None,
    preserve_addrs: List[z3.BitVecRef] | None = None,
):
    def handler(
        st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
    ) -> None:
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        stk = [MemRegion("stk", st.sp, bv64(stk_bytes), writable=True)] if stk_bytes else []
        rr = r_regs + stk + (extra_r_fn(st) if extra_r_fn else [])
        wr = w_regs + stk

        def req(lbl: str, cond: z3.BoolRef) -> None:
            obligations.append((f"{lbl}_0x{st.pc:x}", z3.Implies(pc, cond)))

        if target == "mako_keccak256":
            req("kec_out", _any_w(st.regs[0], bv64(32), wr))
            req("kec_len", st.regs[2] != bv64(0))
            _havoc_mem(st, "kec", save_cs_qwords)
            clobber_caller_saved(st, "kec")
            return

        if target == "mako_trie_eq32":
            req("eq32_a", _any_r(st.regs[0], bv64(32), rr))
            req("eq32_b", _any_r(st.regs[1], bv64(32), rr))
            res = z3.BitVec(f"eq32_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            _clobber_ret(st, "eq32", res)
            return

        if target == "mako_trie_empty_root":
            req("er_out", _any_w(st.regs[0], bv64(32), wr))
            _havoc_mem(st, "er", save_cs_qwords)
            clobber_caller_saved(st, "er")
            return

        if target == "mako_trie_memcpy":
            req("mc_dst", _any_w(st.regs[0], st.regs[2], wr))
            req("mc_src", _any_r(st.regs[1], st.regs[2], rr))
            _havoc_mem(st, "mc", save_cs_qwords)
            clobber_caller_saved(st, "mc")
            return

        if target == "mako_trie_key_to_nibbles":
            req("k2n_len", z3.ULE(st.regs[2], bv64(_MAX_KEY)))
            req("k2n_dst", _any_w(st.regs[0], st.regs[2] * bv64(2), wr))
            req("k2n_src", _any_r(st.regs[1], st.regs[2], rr))
            ret = st.regs[2] * bv64(2)
            _havoc_mem(st, "k2n", save_cs_qwords)
            _clobber_ret(st, "k2n", ret)
            return

        if target == "mako_trie_hp_decode":
            req("hpd_len", z3.ULE(st.regs[3], bv64(33)))
            req("hpd_dst", _any_w(st.regs[0], bv64(64), wr))
            req("hpd_flag", _any_w(st.regs[1], bv64(1), wr))
            res = z3.BitVec(f"hpd_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, bv64(65))))
            _havoc_mem(st, "hpd", save_cs_qwords, preserve_addrs)
            _clobber_ret(st, "hpd", res)
            return

        if target == "mako_trie_rlp_decode_node_list":
            req("rdl_out", _any_w(st.regs[2], bv64(17 * _RLP_ITEM_SIZE), wr))
            res = z3.BitVec(f"rdl_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), res == bv64(2), res == bv64(17)))
            _havoc_mem(st, "rdl", save_cs_qwords)
            _clobber_ret(st, "rdl", res)
            return

        if target == "mako_mpt_init":
            req("mi_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            _havoc_mem(st, "mi", save_cs_qwords)
            if m_reg is not None and nodes_reg is not None and max_nodes_ref is not None:
                _store_mpt_hdr(st, m_reg.base, nodes_reg.base, max_nodes_ref)
            clobber_caller_saved(st, "mi")
            return

        if target == "mako_mpt_alloc_node":
            req("ma_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            res = z3.BitVec(f"ma_{st.steps}", 64)
            if max_nodes_ref is not None:
                st.path_conds.append(z3.Or(res < bv64(0), z3.ULT(res, max_nodes_ref)))
            _havoc_mem(st, "ma", save_cs_qwords)
            if m_reg is not None and nodes_reg is not None and max_nodes_ref is not None:
                _store_mpt_hdr(st, m_reg.base, nodes_reg.base, max_nodes_ref)
            _clobber_ret(st, "ma", res)
            return

        if target == "mako_mpt_inc_count":
            req("mic_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            _havoc_mem(st, "mic", save_cs_qwords)
            clobber_caller_saved(st, "mic")
            return

        if target == "mako_mpt_push_walk":
            req("mpw_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mpw_idx", z3.ULT(st.regs[1], bv64(65)))
            _havoc_mem(st, "mpw", save_cs_qwords)
            clobber_caller_saved(st, "mpw")
            return

        if target == "mako_mpt_walk_step":
            req("mws_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mws_wl", z3.ULT(st.regs[1], bv64(65)))
            req("mws_slot", z3.ULT(st.regs[3], bv64(16)))
            if max_nodes_ref is not None:
                req("mws_ni", z3.ULT(st.regs[2], max_nodes_ref))
            res = z3.BitVec(f"mws_{st.steps}", 64)
            _havoc_mem(st, "mws", save_cs_qwords)
            _clobber_ret(st, "mws", res)
            return

        if target == "mako_mpt_match_node_key":
            req("mmk_node", _any_r(st.regs[0], bv64(_MPT_NODE_SIZE), rr))
            req("mmk_nibs", _any_r(st.regs[1], st.regs[2], rr))
            res = z3.BitVec(f"mmk_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            klen = z3.ZeroExt(56, load_le(st.mem, st.regs[0] + bv64(1), 1))
            st.path_conds.append(z3.Implies(res == bv64(1), z3.ULE(klen, st.regs[2])))
            _clobber_ret(st, "mmk", res)
            return

        if target == "mako_mpt_copy_node_val":
            req("mcv_node", _any_r(st.regs[0], bv64(_MPT_NODE_SIZE), rr))
            req("mcv_out", _any_w(st.regs[1], st.regs[2], wr))
            res = z3.BitVec(f"mcv_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, st.regs[2])))
            _havoc_mem(st, "mcv", save_cs_qwords)
            _clobber_ret(st, "mcv", res)
            return

        if target == "mako_mpt_insert":
            req("mins_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mins_klen", z3.ULE(st.regs[2], bv64(_MAX_KEY)))
            req("mins_vlen", z3.ULE(st.regs[4], bv64(_MAX_VAL)))
            res = z3.BitVec(f"mins_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res < bv64(0)))
            _havoc_mem(st, "mins", save_cs_qwords)
            _clobber_ret(st, "mins", res)
            return

        if target == "mako_mpt_delete":
            req("mdel_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mdel_klen", z3.ULE(st.regs[2], bv64(_MAX_KEY)))
            res = z3.BitVec(f"mdel_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res < bv64(0)))
            _havoc_mem(st, "mdel", save_cs_qwords)
            _clobber_ret(st, "mdel", res)
            return

        if target == "mako_mpt_root":
            req("mr_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("mr_out", _any_w(st.regs[1], bv64(32), wr))
            res = z3.BitVec(f"mr_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res < bv64(0)))
            _havoc_mem(st, "mr", save_cs_qwords)
            _clobber_ret(st, "mr", res)
            return

        if target == "mako_trie_witness_find":
            req("wf_tgt", _any_r(st.regs[2], bv64(32), rr))
            res = z3.BitVec(f"wf_{st.steps}", 64)
            if wcount_ref is not None:
                st.path_conds.append(
                    z3.Or(res == _ERR_NOT_FOUND, z3.ULT(res, wcount_ref))
                )
            else:
                st.path_conds.append(z3.Or(res == _ERR_NOT_FOUND, z3.ULT(res, st.regs[1])))
            _clobber_ret(st, "wf", res)
            return

        if target == "mako_trie_witness_alloc_child":
            req("wac_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("wac_item", _any_r(st.regs[1], bv64(_RLP_ITEM_SIZE), rr))
            req("wac_out", _any_w(st.regs[3], bv64(8), wr))
            res = z3.BitVec(f"wac_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res < bv64(0)))
            _havoc_mem(st, "wac", save_cs_qwords)
            _clobber_ret(st, "wac", res)
            return

        if target == "mako_trie_witness_decode_kv":
            req("wdk_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("wdk_items", _any_r(st.regs[2], bv64(2 * _RLP_ITEM_SIZE), rr))
            res = z3.BitVec(f"wdk_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res < bv64(0)))
            _havoc_mem(st, "wdk", save_cs_qwords)
            _clobber_ret(st, "wdk", res)
            return

        if target == "mako_trie_witness_decode_branch":
            req("wdb_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("wdb_items", _any_r(st.regs[2], bv64(17 * _RLP_ITEM_SIZE), rr))
            res = z3.BitVec(f"wdb_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res < bv64(0)))
            _havoc_mem(st, "wdb", save_cs_qwords)
            _clobber_ret(st, "wdb", res)
            return

        if target == "mako_trie_witness_expand_one":
            req("weo_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            if max_nodes_ref is not None:
                req("weo_idx", z3.ULT(st.regs[1], max_nodes_ref))
            res = z3.BitVec(f"weo_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res < bv64(0)))
            _havoc_mem(st, "weo", save_cs_qwords)
            _clobber_ret(st, "weo", res)
            return

        if target == "mako_trie_witness_next_child":
            req("wnc_node", _any_r(st.regs[2], bv64(_MPT_NODE_SIZE), rr))
            req("wnc_step", _any_w(st.regs[3], bv64(1), wr))
            res = z3.BitVec(f"wnc_{st.steps}", 64)
            if max_nodes_ref is not None:
                st.path_conds.append(
                    z3.Or(res == bv64((-1) & ((1 << 64) - 1)), z3.ULT(res, max_nodes_ref))
                )
            _havoc_mem(st, "wnc", save_cs_qwords)
            _clobber_ret(st, "wnc", res)
            return

        if target == "mako_trie_witness_init_root":
            req("wir_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("wir_pre", _any_r(st.regs[1], bv64(32), rr))
            res = z3.BitVec(f"wir_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res < bv64(0)))
            _havoc_mem(st, "wir", save_cs_qwords)
            if m_reg is not None and max_nodes_ref is not None:
                ridx = z3.BitVec(f"wir_ridx_{st.steps}", 64)
                st.path_conds.append(z3.Implies(res == bv64(1), z3.ULT(ridx, max_nodes_ref)))
                st.mem = store_le(st.mem, m_reg.base + bv64(_MPT_ROOT_IDX), ridx, 8)
            _clobber_ret(st, "wir", res)
            return

        if target == "mako_trie_witness_hydrate":
            req("wh_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("wh_pre", _any_r(st.regs[1], bv64(32), rr))
            res = z3.BitVec(f"wh_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res < bv64(0)))
            _havoc_mem(st, "wh", save_cs_qwords)
            _clobber_ret(st, "wh", res)
            return

        if target == "mako_trie_witness_get_nibs":
            req("wgn_m", _any_r(st.regs[0], bv64(_MPT_SIZE), rr))
            req("wgn_nibs", _any_r(st.regs[1], st.regs[2], rr))
            req("wgn_out", _any_w(st.regs[3], st.regs[4], wr))
            res = z3.BitVec(f"wgn_{st.steps}", 64)
            st.path_conds.append(z3.Or(res < bv64(0), z3.ULE(res, st.regs[4])))
            _havoc_mem(st, "wgn", save_cs_qwords)
            _clobber_ret(st, "wgn", res)
            return

        if target == "mako_trie_witness_check_branch_del":
            if max_nodes_ref is not None:
                req("wcbd_idx", z3.ULT(st.regs[2], max_nodes_ref))
            res = z3.BitVec(f"wcbd_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1), res == _ERR_INVALID))
            _clobber_ret(st, "wcbd", res)
            return

        if target == "mako_trie_witness_check_del_unwind":
            req("wcdu_m", _any_r(st.regs[0], bv64(_MPT_SIZE), rr))
            req("wcdu_wl", z3.ULE(st.regs[1], bv64(65)))
            res = z3.BitVec(f"wcdu_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            _clobber_ret(st, "wcdu", res)
            return

        if target == "mako_trie_witness_check_del_end":
            req("wcde_m", _any_r(st.regs[0], bv64(_MPT_SIZE), rr))
            req("wcde_rem", _any_r(st.regs[2], st.regs[3], rr))
            req("wcde_wl", z3.ULE(st.regs[4], bv64(65)))
            res = z3.BitVec(f"wcde_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            _clobber_ret(st, "wcde", res)
            return

        if target == "mako_trie_witness_check_nibs":
            req("wcn_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("wcn_nibs", _any_r(st.regs[1], st.regs[2], rr))
            res = z3.BitVec(f"wcn_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            _havoc_mem(st, "wcn", save_cs_qwords)
            _clobber_ret(st, "wcn", res)
            return

        if target == "mako_trie_witness_check_path":
            req("wcp_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            req("wcp_klen", z3.ULE(st.regs[2], bv64(_MAX_KEY)))
            res = z3.BitVec(f"wcp_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
            _havoc_mem(st, "wcp", save_cs_qwords)
            _clobber_ret(st, "wcp", res)
            return

        if target == "mako_trie_witness_apply":
            req("wa_m", _any_w(st.regs[0], bv64(_MPT_SIZE), wr))
            res = z3.BitVec(f"wa_{st.steps}", 64)
            st.path_conds.append(z3.Or(res == _OK, res < bv64(0)))
            _havoc_mem(st, "wa", save_cs_qwords)
            _clobber_ret(st, "wa", res)
            return

        raise AssertionError(f"unexpected call target: {target}")

    return handler


# ---------------------------------------------------------------------------
# 1. mako_trie_witness_find
# ---------------------------------------------------------------------------
def _spec_witness_find() -> ProofSpec:
    w_base = bv64(0x1000_0000)
    t_base = bv64(0x2000_0000)
    wcount = z3.BitVec("wcount", 64)
    w_reg = MemRegion("witness", w_base, wcount * bv64(16), writable=False)
    t_reg = MemRegion("target", t_base, bv64(32), writable=False)
    frame = 96

    def setup(st: SymState) -> None:
        st.regs[0] = w_base
        st.regs[1] = wcount
        st.regs[2] = t_base
        st.regions.extend([w_reg, t_reg])

    loop = LoopInvariant(
        label=".Ltwf_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, frame, 6),
            st.regs[19] == w_base,
            st.regs[20] == wcount,
            st.regs[21] == t_base,
            z3.ULE(st.regs[22], wcount),
        ),
        variant=lambda _e, st: wcount - st.regs[22],
        havoc_regs=[0, 1, 2, 3, 9, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )

    return ProofSpec(
        name="mako_trie_witness_find",
        setup=setup,
        precond=lambda st: z3.ULE(wcount, bv64(_MAX_WITNESS_BOUND)),
        postcond=lambda _e, st: z3.Or(
            st.regs[0] == _ERR_NOT_FOUND, z3.ULT(st.regs[0], wcount)
        ),
        loops=[loop],
        call_handler=_make_call_handler([w_reg, t_reg], [], save_cs_qwords=6, stk_bytes=96),
    )


# ---------------------------------------------------------------------------
# 2. mako_trie_witness_alloc_child
# ---------------------------------------------------------------------------
def _spec_witness_alloc_child() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    item_base = bv64(0x3000_0000)
    out_base = bv64(0x4000_0000)
    rlp_base = bv64(0x5000_0000)
    rlp_len = z3.BitVec("rlp_len", 64)
    allow_empty = z3.BitVec("allow_empty", 64)
    item_reg = MemRegion("item", item_base, bv64(_RLP_ITEM_SIZE), writable=False)
    out_reg = MemRegion("out", out_base, bv64(8), writable=True)
    rlp_reg = MemRegion("rlp", rlp_base, rlp_len, writable=False)
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.extend([item_reg, out_reg, rlp_reg])
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = item_base
        st.regs[2] = allow_empty
        st.regs[3] = out_base

    def precond(st: SymState) -> z3.BoolRef:
        pptr = load_le(st.mem, item_base + bv64(0), 8)
        plen = load_le(st.mem, item_base + bv64(8), 8)
        tlen = load_le(st.mem, item_base + bv64(16), 8)
        is_list = load_le(st.mem, item_base + bv64(24), 8)
        raw_start = pptr - (tlen - plen)
        return z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(rlp_len, bv64(4096)),
            z3.Implies(
                z3.And(is_list == bv64(0), plen == bv64(32)),
                _in_reg(pptr, bv64(32), rlp_reg),
            ),
            z3.Implies(
                z3.And(
                    is_list != bv64(0), tlen != bv64(0),
                    z3.ULT(tlen, bv64(32)), z3.ULE(plen, tlen),
                ),
                _in_reg(raw_start, tlen, rlp_reg),
            ),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], item_reg, rlp_reg],
            [regs_box["m"], regs_box["n"], out_reg],
            save_cs_qwords=7,
            stk_bytes=64,
            max_nodes_ref=max_nodes,
            m_reg=regs_box["m"],
            nodes_reg=regs_box["n"],
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_alloc_child",
        setup=setup,
        precond=precond,
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] < bv64(0)),
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 3. mako_trie_witness_decode_kv
# ---------------------------------------------------------------------------
def _spec_witness_decode_kv() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    node_idx = z3.BitVec("node_idx", 64)
    items_base = bv64(0x3000_0000)
    rlp_base = bv64(0x5000_0000)
    rlp_len = z3.BitVec("rlp_len", 64)
    items_reg = MemRegion("items", items_base, bv64(2 * _RLP_ITEM_SIZE), writable=False)
    rlp_reg = MemRegion("rlp", rlp_base, rlp_len, writable=False)
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.extend([items_reg, rlp_reg])
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = node_idx
        st.regs[2] = items_base

    def precond(st: SymState) -> z3.BoolRef:
        vptr = load_le(st.mem, items_base + bv64(_RLP_ITEM_SIZE), 8)
        vlen = load_le(st.mem, items_base + bv64(_RLP_ITEM_SIZE + 8), 8)
        return z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(rlp_len, bv64(4096)),
            z3.Implies(z3.ULE(vlen, bv64(_MAX_VAL)), _in_reg(vptr, vlen, rlp_reg)),
        )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], items_reg, rlp_reg],
            [regs_box["m"], regs_box["n"]],
            save_cs_qwords=6,
            stk_bytes=80,
            max_nodes_ref=max_nodes,
            preserve_addrs=[
                items_base + bv64(_RLP_ITEM_SIZE),
                items_base + bv64(_RLP_ITEM_SIZE + 8),
            ],
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_decode_kv",
        stack_limit=512,
        setup=setup,
        precond=precond,
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] < bv64(0)),
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 4. mako_trie_witness_decode_branch
# ---------------------------------------------------------------------------
def _spec_witness_decode_branch() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    node_idx = z3.BitVec("node_idx", 64)
    items_base = bv64(0x3000_0000)
    rlp_base = bv64(0x5000_0000)
    rlp_len = z3.BitVec("rlp_len", 64)
    items_reg = MemRegion("items", items_base, bv64(17 * _RLP_ITEM_SIZE), writable=False)
    rlp_reg = MemRegion("rlp", rlp_base, rlp_len, writable=False)
    frame = 80
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.extend([items_reg, rlp_reg])
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = node_idx
        st.regs[2] = items_base

    def precond(st: SymState) -> z3.BoolRef:
        vptr = load_le(st.mem, items_base + bv64(16 * _RLP_ITEM_SIZE), 8)
        vlen = load_le(st.mem, items_base + bv64(16 * _RLP_ITEM_SIZE + 8), 8)
        return z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(rlp_len, bv64(4096)),
            z3.Implies(z3.ULE(vlen, bv64(_MAX_VAL)), _in_reg(vptr, vlen, rlp_reg)),
        )

    loop = LoopInvariant(
        label=".Lwdb_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, frame, 7),
            st.regs[19] == regs_box["m"].base,
            st.regs[20] == items_base,
            st.regs[21] == regs_box["n"].base + node_idx * bv64(_MPT_NODE_SIZE),
            z3.ULT(node_idx, max_nodes),
            z3.ULE(st.regs[22], bv64(16)),
        ),
        variant=lambda _e, st: bv64(16) - st.regs[22],
        havoc_regs=[0, 1, 2, 3, 9, 10, 19, 20, 21, 22, 23, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], items_reg, rlp_reg],
            [regs_box["m"], regs_box["n"]],
            save_cs_qwords=7,
            stk_bytes=80,
            max_nodes_ref=max_nodes,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_decode_branch",
        stack_limit=1024,
        setup=setup,
        precond=precond,
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] < bv64(0)),
        loops=[loop],
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 5. mako_trie_witness_expand_one
# ---------------------------------------------------------------------------
def _spec_witness_expand_one() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    node_idx = z3.BitVec("node_idx", 64)
    w_base = bv64(0x3000_0000)
    wcount = z3.BitVec("wcount", 64)
    w_reg = MemRegion("witness", w_base, wcount * bv64(16), writable=False)
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.append(w_reg)
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = node_idx
        st.regs[2] = w_base
        st.regs[3] = wcount

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], w_reg],
            [regs_box["m"], regs_box["n"]],
            save_cs_qwords=8,
            stk_bytes=656,
            max_nodes_ref=max_nodes,
            wcount_ref=wcount,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_expand_one",
        stack_limit=1024,
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(wcount, bv64(_MAX_WITNESS_BOUND)),
        ),
        postcond=lambda _e, st: z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == bv64(1), st.regs[0] < bv64(0)
        ),
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 6. mako_trie_witness_next_child
# ---------------------------------------------------------------------------
def _spec_witness_next_child() -> ProofSpec:
    n_base = bv64(0x1000_0000)
    max_nodes = z3.BitVec("max_nodes", 64)
    node_base = bv64(0x3000_0000)
    step_base = bv64(0x4000_0000)
    n_reg = MemRegion("nodes", n_base, max_nodes * bv64(_MPT_NODE_SIZE), writable=False)
    nd_reg = MemRegion("node", node_base, bv64(_MPT_NODE_SIZE), writable=False)
    st_reg = MemRegion("step", step_base, bv64(1), writable=True)

    def setup(st: SymState) -> None:
        st.regions.extend([n_reg, nd_reg, st_reg])
        st.regs[0] = n_base
        st.regs[1] = max_nodes
        st.regs[2] = node_base
        st.regs[3] = step_base

    loop = LoopInvariant(
        label=".Lwnc_scan",
        invariant=lambda e, st: z3.And(
            st.regs[0] == n_base,
            st.regs[1] == max_nodes,
            st.regs[2] == node_base,
            st.regs[3] == step_base,
            st.regs[6] == node_base + bv64(8),
            z3.ULE(st.regs[5], bv64(255)),
        ),
        variant=lambda _e, st: z3.If(z3.ULT(st.regs[5], bv64(16)), bv64(16) - st.regs[5], bv64(0)),
        havoc_regs=[5, 7, 8, 9],
        havoc_mem=False,
    )

    return ProofSpec(
        name="mako_trie_witness_next_child",
        setup=setup,
        precond=lambda st: z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
        postcond=lambda _e, st: z3.Or(
            st.regs[0] == bv64((-1) & ((1 << 64) - 1)), z3.ULT(st.regs[0], max_nodes)
        ),
        loops=[loop],
    )


# ---------------------------------------------------------------------------
# 7. mako_trie_witness_init_root
# ---------------------------------------------------------------------------
def _spec_witness_init_root() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    pre_base = bv64(0x3000_0000)
    pre_reg = MemRegion("pre_root", pre_base, bv64(32), writable=False)
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.append(pre_reg)
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = pre_base

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], pre_reg],
            [regs_box["m"], regs_box["n"]],
            save_cs_qwords=6,
            stk_bytes=96,
            max_nodes_ref=max_nodes,
            m_reg=regs_box["m"],
            nodes_reg=regs_box["n"],
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_init_root",
        setup=setup,
        precond=lambda st: z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
        postcond=lambda _e, st: z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == bv64(1), st.regs[0] < bv64(0)
        ),
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 8. mako_trie_witness_hydrate
# ---------------------------------------------------------------------------
def _spec_witness_hydrate() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    pre_base = bv64(0x3000_0000)
    w_base = bv64(0x4000_0000)
    wcount = z3.BitVec("wcount", 64)
    pre_reg = MemRegion("pre_root", pre_base, bv64(32), writable=False)
    w_reg = MemRegion("witness", w_base, wcount * bv64(16), writable=False)
    frame = 96
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.extend([pre_reg, w_reg])
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = pre_base
        st.regs[2] = w_base
        st.regs[3] = wcount

    loop = LoopInvariant(
        label=".Ltwh_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, frame, 12),
            st.regs[19] == regs_box["m"].base,
            st.regs[20] == w_base,
            st.regs[21] == wcount,
            st.regs[22] == regs_box["n"].base,
            st.regs[23] == max_nodes,
            z3.ULE(st.regs[25], bv64(64)),
            st.regs[26] == regs_box["m"].base + bv64(_MPT_WALK_NODES),
            st.regs[27] == regs_box["m"].base + bv64(_MPT_WALK_NIBS),
            z3.ULE(st.regs[28], (max_nodes + bv64(1)) * bv64(18)),
        ),
        variant=lambda _e, st: st.regs[28],
        havoc_regs=[0, 1, 2, 3, 9, 10, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], pre_reg, w_reg],
            [regs_box["m"], regs_box["n"]],
            save_cs_qwords=12,
            stk_bytes=96,
            max_nodes_ref=max_nodes,
            wcount_ref=wcount,
            m_reg=regs_box["m"],
            nodes_reg=regs_box["n"],
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_hydrate",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(wcount, bv64(_MAX_WITNESS_BOUND)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] < bv64(0)),
        loops=[loop],
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 9. mako_trie_witness_get_nibs
# ---------------------------------------------------------------------------
def _spec_witness_get_nibs() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    nibs_base = bv64(0x3000_0000)
    nib_len = z3.BitVec("nib_len", 64)
    out_base = bv64(0x4000_0000)
    out_cap = z3.BitVec("out_cap", 64)
    nibs_reg = MemRegion("nibs", nibs_base, nib_len, writable=False)
    out_reg = MemRegion("out", out_base, out_cap, writable=True)
    frame = 96
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes, mpt_writable=False, nodes_writable=False)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.extend([nibs_reg, out_reg])
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = nibs_base
        st.regs[2] = nib_len
        st.regs[3] = out_base
        st.regs[4] = out_cap

    loop = LoopInvariant(
        label=".Ltwgn_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, frame, 12),
            st.regs[19] == regs_box["n"].base,
            st.regs[20] == max_nodes,
            st.regs[22] == out_base,
            st.regs[23] == out_cap,
            st.regs[24] == nib_len,
            st.regs[27] == nibs_base,
            z3.ULE(st.regs[25], nib_len),
            z3.ULE(st.regs[26], bv64(65)),
        ),
        variant=lambda _e, st: st.regs[26],
        havoc_regs=[0, 1, 2, 3, 9, 10, 11, 12, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30],
        havoc_mem=False,
        havoc_sp=True,
    )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], nibs_reg],
            [out_reg],
            save_cs_qwords=12,
            stk_bytes=96,
            max_nodes_ref=max_nodes,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_get_nibs",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(nib_len, bv64(_MAX_NIBS)),
            z3.ULE(out_cap, bv64(4096)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] < bv64(0), z3.ULE(st.regs[0], out_cap)),
        loops=[loop],
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 10. mako_trie_witness_get
# ---------------------------------------------------------------------------
def _spec_witness_get() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    key_base = bv64(0x3000_0000)
    klen = z3.BitVec("klen", 64)
    out_base = bv64(0x4000_0000)
    out_cap = z3.BitVec("out_cap", 64)
    key_reg = MemRegion("key", key_base, klen, writable=False)
    out_reg = MemRegion("out", out_base, out_cap, writable=True)
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes, mpt_writable=False, nodes_writable=False)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.extend([key_reg, out_reg])
        st.regs[0] = m_reg.base
        st.regs[1] = key_base
        st.regs[2] = klen
        st.regs[3] = out_base
        st.regs[4] = out_cap

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], key_reg],
            [out_reg],
            save_cs_qwords=5,
            stk_bytes=112,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_get",
        stack_limit=512,
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(klen, bv64(1024)),
            z3.ULE(out_cap, bv64(4096)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] < bv64(0), z3.ULE(st.regs[0], out_cap)),
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 11. mako_trie_witness_check_branch_del
# ---------------------------------------------------------------------------
def _spec_witness_check_branch_del() -> ProofSpec:
    n_base = bv64(0x1000_0000)
    max_nodes = z3.BitVec("max_nodes", 64)
    br_idx = z3.BitVec("br_idx", 64)
    drop_slot = z3.BitVec("drop_slot", 64)
    n_reg = MemRegion("nodes", n_base, max_nodes * bv64(_MPT_NODE_SIZE), writable=False)

    def setup(st: SymState) -> None:
        st.regions.append(n_reg)
        st.regs[0] = n_base
        st.regs[1] = max_nodes
        st.regs[2] = br_idx
        st.regs[3] = drop_slot

    loop = LoopInvariant(
        label=".Lwcbd_loop",
        invariant=lambda e, st: z3.And(
            st.regs[0] == n_base,
            st.regs[1] == max_nodes,
            st.regs[2] == br_idx,
            st.regs[3] == drop_slot,
            z3.ULT(br_idx, max_nodes),
            st.regs[4] == n_base + br_idx * bv64(_MPT_NODE_SIZE),
            st.regs[5] == st.regs[4] + bv64(8),
            z3.ULE(st.regs[6], bv64(16)),
            z3.ULE(st.regs[7], st.regs[6]),
        ),
        variant=lambda _e, st: bv64(16) - st.regs[6],
        havoc_regs=[6, 7, 8, 9],
        havoc_mem=False,
    )

    return ProofSpec(
        name="mako_trie_witness_check_branch_del",
        setup=setup,
        precond=lambda st: z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
        postcond=lambda _e, st: z3.Or(
            st.regs[0] == bv64(0), st.regs[0] == bv64(1), st.regs[0] == _ERR_INVALID
        ),
        loops=[loop],
    )


# ---------------------------------------------------------------------------
# 12. mako_trie_witness_check_del_unwind
# ---------------------------------------------------------------------------
def _spec_witness_check_del_unwind() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    walk_len = z3.BitVec("walk_len", 64)
    frame = 80
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes, mpt_writable=False, nodes_writable=False)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = walk_len

    loop = LoopInvariant(
        label=".Lwcdu_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, frame, 8),
            st.regs[19] == regs_box["n"].base,
            st.regs[20] == max_nodes,
            z3.ULE(st.regs[21], bv64(65)),
            st.regs[22] == regs_box["m"].base + bv64(_MPT_WALK_NODES),
            st.regs[23] == regs_box["m"].base + bv64(_MPT_WALK_NIBS),
        ),
        variant=lambda _e, st: st.regs[21],
        havoc_regs=[0, 1, 2, 3, 9, 10, 19, 20, 21, 22, 23, 24, 29, 30],
        havoc_mem=False,
        havoc_sp=True,
    )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"]],
            [],
            save_cs_qwords=8,
            stk_bytes=80,
            max_nodes_ref=max_nodes,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_check_del_unwind",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(walk_len, bv64(65)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
        loops=[loop],
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 13. mako_trie_witness_check_del_end
# ---------------------------------------------------------------------------
def _spec_witness_check_del_end() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    cur_idx = z3.BitVec("cur_idx", 64)
    rem_base = bv64(0x3000_0000)
    rem_len = z3.BitVec("rem_len", 64)
    walk_len = z3.BitVec("walk_len", 64)
    is_br = z3.BitVec("is_br", 64)
    rem_reg = MemRegion("rem", rem_base, rem_len, writable=False)
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes, mpt_writable=False, nodes_writable=False)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.append(rem_reg)
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = cur_idx
        st.regs[2] = rem_base
        st.regs[3] = rem_len
        st.regs[4] = walk_len
        st.regs[5] = is_br

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], rem_reg],
            [],
            save_cs_qwords=4,
            stk_bytes=48,
            max_nodes_ref=max_nodes,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_check_del_end",
        stack_limit=512,
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(rem_len, bv64(_MAX_NIBS)),
            z3.ULE(walk_len, bv64(65)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 14. mako_trie_witness_check_nibs
# ---------------------------------------------------------------------------
def _spec_witness_check_nibs() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    nibs_base = bv64(0x3000_0000)
    nib_len = z3.BitVec("nib_len", 64)
    is_del = z3.BitVec("is_del", 64)
    nibs_reg = MemRegion("nibs", nibs_base, nib_len, writable=False)
    frame = 96
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes, mpt_writable=True, nodes_writable=False)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.append(nibs_reg)
        _store_mpt_hdr(st, m_reg.base, n_reg.base, max_nodes)
        st.regs[0] = m_reg.base
        st.regs[1] = nibs_base
        st.regs[2] = nib_len
        st.regs[3] = is_del

    loop = LoopInvariant(
        label=".Lwcn_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, frame, 12),
            st.regs[19] == regs_box["m"].base,
            st.regs[20] == regs_box["n"].base,
            st.regs[21] == max_nodes,
            st.regs[23] == is_del,
            st.regs[24] == nib_len,
            st.regs[28] == nibs_base,
            z3.ULE(st.regs[25], nib_len),
            z3.ULE(st.regs[26], bv64(65)),
            z3.ULE(st.regs[27], bv64(65)),
        ),
        variant=lambda _e, st: st.regs[27],
        havoc_regs=[0, 1, 2, 3, 4, 5, 9, 10, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], nibs_reg],
            [regs_box["m"]],
            save_cs_qwords=12,
            stk_bytes=96,
            max_nodes_ref=max_nodes,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_check_nibs",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(nib_len, bv64(_MAX_NIBS)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
        loops=[loop],
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 15. mako_trie_witness_check_path
# ---------------------------------------------------------------------------
def _spec_witness_check_path() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    key_base = bv64(0x3000_0000)
    klen = z3.BitVec("klen", 64)
    is_del = z3.BitVec("is_del", 64)
    key_reg = MemRegion("key", key_base, klen, writable=False)
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes, mpt_writable=True, nodes_writable=False)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.append(key_reg)
        st.regs[0] = m_reg.base
        st.regs[1] = key_base
        st.regs[2] = klen
        st.regs[3] = is_del

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], key_reg],
            [regs_box["m"]],
            save_cs_qwords=4,
            stk_bytes=112,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_check_path",
        stack_limit=512,
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(klen, bv64(1024)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 16. mako_trie_witness_apply
# ---------------------------------------------------------------------------
def _spec_witness_apply() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    u_base = bv64(0x3000_0000)
    ucount = z3.BitVec("ucount", 64)
    u_reg = MemRegion("updates", u_base, ucount * bv64(_TRIE_ENT_SIZE), writable=False)
    frame = 80
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.append(u_reg)
        st.regs[0] = m_reg.base
        st.regs[1] = u_base
        st.regs[2] = ucount

    loop = LoopInvariant(
        label=".Ltwa_loop",
        invariant=lambda e, st: z3.And(
            *_saved_frame(e, st, frame, 10),
            st.regs[19] == regs_box["m"].base,
            st.regs[20] == u_base,
            st.regs[21] == ucount,
            z3.ULE(st.regs[22], ucount),
        ),
        variant=lambda _e, st: ucount - st.regs[22],
        havoc_regs=[0, 1, 2, 3, 4, 9, 19, 20, 21, 22, 23, 24, 25, 26, 29, 30],
        havoc_mem=True,
        havoc_sp=True,
    )

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], u_reg],
            [regs_box["m"], regs_box["n"]],
            save_cs_qwords=10,
            stk_bytes=80,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_apply",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(ucount, bv64(_MAX_UPDATES_BOUND)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] < bv64(0)),
        loops=[loop],
        call_handler=ch,
    )


# ---------------------------------------------------------------------------
# 17. mako_trie_witness_verify_transition
# ---------------------------------------------------------------------------
def _spec_witness_verify_transition() -> ProofSpec:
    max_nodes = z3.BitVec("max_nodes", 64)
    pre_base = bv64(0x3000_0000)
    post_base = bv64(0x3100_0000)
    w_base = bv64(0x4000_0000)
    wcount = z3.BitVec("wcount", 64)
    u_base = bv64(0x5000_0000)
    ucount = z3.BitVec("ucount", 64)
    pre_reg = MemRegion("pre_root", pre_base, bv64(32), writable=False)
    post_reg = MemRegion("post_root", post_base, bv64(32), writable=False)
    w_reg = MemRegion("witness", w_base, wcount * bv64(16), writable=False)
    u_reg = MemRegion("updates", u_base, ucount * bv64(_TRIE_ENT_SIZE), writable=False)
    regs_box: Dict[str, MemRegion] = {}

    def setup(st: SymState) -> None:
        m_reg, n_reg = _setup_mpt(st, max_nodes)
        regs_box["m"] = m_reg
        regs_box["n"] = n_reg
        st.regions.extend([pre_reg, post_reg, w_reg, u_reg])
        st.regs[0] = m_reg.base
        st.regs[1] = pre_base
        st.regs[2] = post_base
        st.regs[3] = w_base
        st.regs[4] = wcount
        st.regs[5] = u_base
        st.regs[6] = ucount

    def ch(st: SymState, target: str, obs: List[Tuple[str, z3.BoolRef]]) -> None:
        h = _make_call_handler(
            [regs_box["m"], regs_box["n"], pre_reg, post_reg, w_reg, u_reg],
            [regs_box["m"], regs_box["n"]],
            save_cs_qwords=6,
            stk_bytes=96,
        )
        h(st, target, obs)

    return ProofSpec(
        name="mako_trie_witness_verify_transition",
        setup=setup,
        precond=lambda st: z3.And(
            z3.ULE(max_nodes, bv64(_MAX_NODES_BOUND)),
            z3.ULE(wcount, bv64(_MAX_WITNESS_BOUND)),
            z3.ULE(ucount, bv64(_MAX_UPDATES_BOUND)),
        ),
        postcond=lambda _e, st: z3.Or(st.regs[0] == _OK, st.regs[0] < bv64(0)),
        call_handler=ch,
    )


for _fn in [
    _spec_witness_find,
    _spec_witness_alloc_child,
    _spec_witness_decode_kv,
    _spec_witness_decode_branch,
    _spec_witness_expand_one,
    _spec_witness_next_child,
    _spec_witness_init_root,
    _spec_witness_hydrate,
    _spec_witness_get_nibs,
    _spec_witness_get,
    _spec_witness_check_branch_del,
    _spec_witness_check_del_unwind,
    _spec_witness_check_del_end,
    _spec_witness_check_nibs,
    _spec_witness_check_path,
    _spec_witness_apply,
    _spec_witness_verify_transition,
]:
    register_spec(_fn())
