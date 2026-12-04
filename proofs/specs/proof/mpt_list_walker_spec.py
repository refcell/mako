"""100% formal machine-code proofs for src/proof/mpt/list_walker.S."""

from __future__ import annotations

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

MAKO_OK = 0
MAKO_ERR_INVALID = -1 & ((1 << 64) - 1)
MAKO_ERR_BOUNDS = -4 & ((1 << 64) - 1)
MAKO_ERR_RLP_SYNTAX = -5 & ((1 << 64) - 1)
MAKO_ERR_NOT_FOUND = -13 & ((1 << 64) - 1)
MAKO_ERR_CRYPTO = -15 & ((1 << 64) - 1)

MPT_EMPTY_STRING_CODE = 0x80
MPT_LIST_MAX_ITEMS = 256
MPT_LIST_MAX_DEPTH = 32
MPT_MAX_NIBBLES = 64

MPT_NODE_LEAF = 1
MPT_NODE_EXT = 2
MPT_NODE_BRANCH = 3
MPT_REF_INLINE = 2

OUT_BASE = 0x1000_0000
BUF_BASE = 0x2000_0000
IDX_BASE = 0x3000_0000
NIB_BASE = 0x4000_0000
ITEMS_BASE = 0x5000_0000
NODE_BASE = 0x6000_0000
WS_BASE = 0x7000_0000
STORE_BASE = 0x8000_0000
ROOT_BASE = 0x9000_0000


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


# 1. mako_mpt_rlp_index_encode
def _setup_rie(st: SymState) -> None:
    st.regs[1] = bv64(OUT_BASE)
    st.regions.append(MemRegion("out9", bv64(OUT_BASE), bv64(9), True))


def _post_rie(e: SymState, st: SymState) -> z3.BoolRef:
    idx = e.regs[0]
    b0 = load_le(st.mem, bv64(OUT_BASE), 1)
    b1 = load_le(st.mem, bv64(OUT_BASE + 1), 1)
    is_zero = idx == bv64(0)
    is_short = z3.And(idx != bv64(0), z3.ULE(idx, bv64(0x7F)))
    return z3.If(
        is_zero,
        z3.And(st.regs[0] == bv64(1), b0 == z3.BitVecVal(0x80, 8)),
        z3.If(
            is_short,
            z3.And(st.regs[0] == bv64(1), b0 == z3.Extract(7, 0, idx)),
            z3.And(
                z3.UGE(st.regs[0], bv64(2)),
                z3.ULE(st.regs[0], bv64(9)),
                z3.ZeroExt(56, b0) == bv64(0x7F) + st.regs[0],
                b1 != z3.BitVecVal(0, 8),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_mpt_rlp_index_encode",
    setup=_setup_rie,
    postcond=_post_rie,
))


# 2. mako_mpt_rlp_index_decode
def _setup_rid(st: SymState) -> None:
    st.regs[0] = bv64(BUF_BASE)
    st.regs[2] = bv64(IDX_BASE)
    st.regions.append(MemRegion("buf", bv64(BUF_BASE), bv64(16), False))
    st.regions.append(MemRegion("out_idx", bv64(IDX_BASE), bv64(8), True))


def _rid_ok_long(e: SymState) -> z3.BoolRef:
    ln = e.regs[1]
    b0 = z3.ZeroExt(56, load_le(e.mem, bv64(BUF_BASE), 1))
    b1 = z3.ZeroExt(56, load_le(e.mem, bv64(BUF_BASE + 1), 1))
    n = b0 - bv64(0x80)
    return z3.And(
        z3.UGT(b0, bv64(0x80)),
        z3.ULE(b0, bv64(0x88)),
        ln == n + bv64(1),
        b1 != bv64(0),
        z3.Implies(n == bv64(1), z3.UGE(b1, bv64(0x80))),
    )


def _post_rid(e: SymState, st: SymState) -> z3.BoolRef:
    ln = e.regs[1]
    b0 = z3.ZeroExt(56, load_le(e.mem, bv64(BUF_BASE), 1))
    ok_zero = z3.And(ln == bv64(1), b0 == bv64(0x80))
    ok_short = z3.And(ln == bv64(1), b0 != bv64(0), z3.ULT(b0, bv64(0x80)))
    ok_any = z3.Or(ok_zero, ok_short, _rid_ok_long(e))
    out_v = load_le(st.mem, bv64(IDX_BASE), 8)
    return z3.If(
        ok_any,
        z3.And(
            st.regs[0] == bv64(MAKO_OK),
            z3.Implies(ok_zero, out_v == bv64(0)),
            z3.Implies(ok_short, out_v == b0),
        ),
        st.regs[0] == bv64(MAKO_ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_mpt_rlp_index_decode",
    setup=_setup_rid,
    precond=lambda e: z3.ULE(e.regs[1], bv64(16)),
    loops=(
        LoopInvariant(
            label=".Lrid_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == bv64(BUF_BASE),
                st.regs[2] == bv64(IDX_BASE),
                _rid_ok_long(e),
                z3.UGE(st.regs[4], bv64(1)),
                z3.ULE(st.regs[4], bv64(8)),
                z3.ULE(st.regs[8], st.regs[4]),
            ),
            variant=lambda e, st: st.regs[4] - st.regs[8],
            havoc_regs=(7, 8, 9, 10),
        ),
    ),
    postcond=_post_rid,
))


# 3. mako_mpt_unpack_key_var
def _setup_ukv(st: SymState) -> None:
    st.regs[0] = bv64(BUF_BASE)
    st.regs[2] = bv64(NIB_BASE)
    st.regions.append(MemRegion("key", bv64(BUF_BASE), bv64(32), False))
    st.regions.append(MemRegion("nibs", bv64(NIB_BASE), bv64(64), True))


register_spec(ProofSpec(
    name="mako_mpt_unpack_key_var",
    setup=_setup_ukv,
    loops=(
        LoopInvariant(
            label=".Lukv_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == bv64(BUF_BASE),
                st.regs[1] == e.regs[1],
                st.regs[2] == bv64(NIB_BASE),
                z3.ULE(st.regs[1], bv64(32)),
                z3.ULE(st.regs[3], st.regs[1]),
            ),
            variant=lambda e, st: st.regs[1] - st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, st: z3.If(
        z3.UGT(e.regs[1], bv64(32)),
        st.regs[0] == bv64(MAKO_ERR_BOUNDS),
        st.regs[0] == (e.regs[1] << 1),
    ),
))


# 4. mako_mpt_list_reorder_zero
def _setup_lrz(st: SymState) -> None:
    st.regs[0] = bv64(ITEMS_BASE)
    st.regions.append(MemRegion("items", bv64(ITEMS_BASE), bv64(MPT_LIST_MAX_ITEMS * 32), True))


register_spec(ProofSpec(
    name="mako_mpt_list_reorder_zero",
    setup=_setup_lrz,
    loops=(
        LoopInvariant(
            label=".Llrz_shift",
            invariant=lambda e, st: z3.And(
                st.regs[0] == bv64(ITEMS_BASE),
                st.regs[1] == e.regs[1],
                z3.UGT(st.regs[1], bv64(1)),
                z3.ULE(st.regs[1], bv64(MPT_LIST_MAX_ITEMS)),
                z3.ULE(st.regs[8], bv64(127)),
                z3.ULT(st.regs[8], st.regs[1]),
            ),
            variant=lambda e, st: st.regs[8],
            havoc_regs=(8, 9, 10, 11, 12, 13, 14, 15),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, st: z3.If(
        z3.UGT(e.regs[1], bv64(MPT_LIST_MAX_ITEMS)),
        st.regs[0] == bv64(MAKO_ERR_BOUNDS),
        st.regs[0] == bv64(MAKO_OK),
    ),
))


# Shared symbolic call handler for list_step_var / list_iter_var / list_get / collect_range.
def _lw_call(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_mpt_step_child":
        check_mem_access(st, st.regs[2], 80, True, obligations, "step_child_ws")
        clobber_caller_saved(st, f"sc_{len(obligations)}")
        ret = z3.BitVec(f"sc_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(1),
            ret == bv64(2),
            ret == bv64(MAKO_ERR_NOT_FOUND),
            ret == bv64(MAKO_ERR_RLP_SYNTAX),
        ))
        st.regs[0] = ret
        return
    if target == "mako_mpt_rlp_item":
        check_mem_access(st, st.regs[2], 8, True, obligations, "rlp_islist")
        check_mem_access(st, st.regs[3], 8, True, obligations, "rlp_hdr")
        check_mem_access(st, st.regs[4], 8, True, obligations, "rlp_pay")
        is_l = z3.BitVec(f"rlp_il_{len(obligations)}", 64)
        hdr = z3.BitVec(f"rlp_h_{len(obligations)}", 64)
        pay = z3.BitVec(f"rlp_p_{len(obligations)}", 64)
        st.mem = store_le(st.mem, st.regs[2], is_l, 8)
        st.mem = store_le(st.mem, st.regs[3], hdr, 8)
        st.mem = store_le(st.mem, st.regs[4], pay, 8)
        clobber_caller_saved(st, f"rlp_{len(obligations)}")
        ret = z3.BitVec(f"rlp_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(MAKO_ERR_RLP_SYNTAX)))
        st.regs[0] = ret
        return
    if target == "mako_mpt_nibble_match":
        clobber_caller_saved(st, f"nm_{len(obligations)}")
        st.regs[0] = z3.BitVec(f"nm_ret_{len(obligations)}", 64)
        return
    if target == "mako_mpt_is_empty_root":
        check_mem_access(st, st.regs[0], 32, False, obligations, "empty_root")
        clobber_caller_saved(st, f"er_{len(obligations)}")
        ret = z3.BitVec(f"er_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_preimage_key_encode":
        check_mem_access(st, st.regs[0], 32, True, obligations, "pke_out")
        check_mem_access(st, st.regs[1], 32, False, obligations, "pke_in")
        clobber_caller_saved(st, f"pke_{len(obligations)}")
        return
    if target == "mako_mpt_store_get":
        check_mem_access(st, st.regs[0], 48, False, obligations, "sg_store")
        check_mem_access(st, st.regs[1], 32, False, obligations, "sg_key")
        check_mem_access(st, st.regs[2], 8, True, obligations, "sg_ptr")
        check_mem_access(st, st.regs[3], 8, True, obligations, "sg_len")
        clobber_caller_saved(st, f"sg_{len(obligations)}")
        ret = z3.BitVec(f"sg_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(MAKO_ERR_NOT_FOUND)))
        st.regs[0] = ret
        return
    if target.startswith("__indirect_") or target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, "hash_out")
        clobber_caller_saved(st, f"hash_{len(obligations)}")
        return
    if target == "mako_preimage_key_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, "keq_a")
        check_mem_access(st, st.regs[1], 32, False, obligations, "keq_b")
        clobber_caller_saved(st, f"keq_{len(obligations)}")
        ret = z3.BitVec(f"keq_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(1)))
        st.regs[0] = ret
        return
    if target == "mako_mpt_decode_node":
        check_mem_access(st, st.regs[2], 368, True, obligations, "dec_node")
        clobber_caller_saved(st, f"dn_{len(obligations)}")
        ret = z3.BitVec(f"dn_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(ret == bv64(0), ret == bv64(MAKO_ERR_RLP_SYNTAX)))
        st.regs[0] = ret
        return
    if target == "mako_mpt_list_step_var":
        check_mem_access(st, st.regs[0], 368, False, obligations, "lsv_node")
        check_mem_access(st, st.regs[1], 64, False, obligations, "lsv_path")
        check_mem_access(st, st.regs[3], 80, True, obligations, "lsv_ws")
        clobber_caller_saved(st, f"lsv_{len(obligations)}")
        ret = z3.BitVec(f"lsv_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(0),
            ret == bv64(1),
            ret == bv64(2),
            ret == bv64(MAKO_ERR_NOT_FOUND),
            ret == bv64(MAKO_ERR_RLP_SYNTAX),
        ))
        st.regs[0] = ret
        return
    if target == "mako_mpt_list_step_brval":
        check_mem_access(st, st.regs[0], 368, False, obligations, "lsb_node")
        check_mem_access(st, st.regs[1], 80, True, obligations, "lsb_ws")
        clobber_caller_saved(st, f"lsb_{len(obligations)}")
        ret = z3.BitVec(f"lsb_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(0),
            ret == bv64(MAKO_ERR_NOT_FOUND),
            ret == bv64(MAKO_ERR_RLP_SYNTAX),
        ))
        st.regs[0] = ret
        return
    if target == "mako_mpt_rlp_index_encode":
        check_mem_access(st, st.regs[1], 9, True, obligations, "rie_out")
        clobber_caller_saved(st, f"rie_{len(obligations)}")
        ret = z3.BitVec(f"rie_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.And(z3.UGE(ret, bv64(1)), z3.ULE(ret, bv64(9))))
        st.regs[0] = ret
        return
    if target == "mako_mpt_unpack_key_var":
        check_mem_access(st, st.regs[0], 9, False, obligations, "ukv_in")
        check_mem_access(st, st.regs[2], 64, True, obligations, "ukv_out")
        clobber_caller_saved(st, f"ukv_{len(obligations)}")
        ret = z3.BitVec(f"ukv_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.And(z3.UGE(ret, bv64(2)), z3.ULE(ret, bv64(18))))
        st.regs[0] = ret
        return
    if target == "mako_mpt_list_iter_var":
        check_mem_access(st, st.regs[0], 80, True, obligations, "liv_ws")
        check_mem_access(st, st.regs[1], 64, False, obligations, "liv_path")
        check_mem_access(st, st.regs[3], 48, False, obligations, "liv_store")
        check_mem_access(st, st.regs[5], 368, True, obligations, "liv_node")
        clobber_caller_saved(st, f"liv_{len(obligations)}")
        ret = z3.BitVec(f"liv_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(0),
            ret == bv64(1),
            ret == bv64(2),
            ret == bv64(MAKO_ERR_NOT_FOUND),
            ret == bv64(MAKO_ERR_RLP_SYNTAX),
            ret == bv64(MAKO_ERR_CRYPTO),
        ))
        st.regs[0] = ret
        return
    if target == "mako_mpt_list_get":
        check_mem_access(st, st.regs[0], 32, False, obligations, "lg_root")
        check_mem_access(st, st.regs[2], 48, False, obligations, "lg_store")
        check_mem_access(st, st.regs[4], 8, True, obligations, "lg_optr")
        check_mem_access(st, st.regs[5], 8, True, obligations, "lg_olen")
        clobber_caller_saved(st, f"lg_{len(obligations)}")
        ret = z3.BitVec(f"lg_ret_{len(obligations)}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(0),
            ret == bv64(MAKO_ERR_NOT_FOUND),
            ret == bv64(MAKO_ERR_BOUNDS),
            ret == bv64(MAKO_ERR_CRYPTO),
            ret == bv64(MAKO_ERR_RLP_SYNTAX),
        ))
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call {target}")


# 4b. mako_mpt_list_step_brval
def _setup_lsb(st: SymState) -> None:
    st.regs[0] = bv64(NODE_BASE)
    st.regs[1] = bv64(WS_BASE)
    st.regions.append(MemRegion("node", bv64(NODE_BASE), bv64(368), False))
    st.regions.append(MemRegion("ws", bv64(WS_BASE), bv64(80), True))


register_spec(ProofSpec(
    name="mako_mpt_list_step_brval",
    setup=_setup_lsb,
    call_handler=_lw_call,
    postcond=lambda e, st: z3.Or(
        st.regs[0] == bv64(MAKO_OK),
        st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        st.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
    ),
))


# 5. mako_mpt_list_step_var
def _setup_lsv(st: SymState) -> None:
    st.regs[0] = bv64(NODE_BASE)
    st.regs[1] = bv64(NIB_BASE)
    st.regs[3] = bv64(WS_BASE)
    st.regions.append(MemRegion("node", bv64(NODE_BASE), bv64(368), False))
    st.regions.append(MemRegion("path", bv64(NIB_BASE), bv64(64), False))
    st.regions.append(MemRegion("ws", bv64(WS_BASE), bv64(80), True))


register_spec(ProofSpec(
    name="mako_mpt_list_step_var",
    setup=_setup_lsv,
    call_handler=_lw_call,
    postcond=lambda e, st: z3.Or(
        st.regs[0] == bv64(0),
        st.regs[0] == bv64(1),
        st.regs[0] == bv64(2),
        st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        st.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
    ),
))


# 6. mako_mpt_list_iter_var
def _setup_liv(st: SymState) -> None:
    st.regs[0] = bv64(WS_BASE)
    st.regs[1] = bv64(NIB_BASE)
    st.regs[3] = bv64(STORE_BASE)
    st.regs[5] = bv64(NODE_BASE)
    st.regions.append(MemRegion("ws", bv64(WS_BASE), bv64(80), True))
    st.regions.append(MemRegion("path", bv64(NIB_BASE), bv64(64), False))
    st.regions.append(MemRegion("store", bv64(STORE_BASE), bv64(48), False))
    st.regions.append(MemRegion("node", bv64(NODE_BASE), bv64(368), True))


register_spec(ProofSpec(
    name="mako_mpt_list_iter_var",
    setup=_setup_liv,
    call_handler=_lw_call,
    postcond=lambda e, st: z3.Or(
        st.regs[0] == bv64(0),
        st.regs[0] == bv64(1),
        st.regs[0] == bv64(2),
        st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        st.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
        st.regs[0] == bv64(MAKO_ERR_CRYPTO),
    ),
))


# 7. mako_mpt_list_get
def _setup_lg(st: SymState) -> None:
    st.regs[0] = bv64(ROOT_BASE)
    st.regs[2] = bv64(STORE_BASE)
    st.regs[4] = bv64(OUT_BASE)
    st.regs[5] = bv64(IDX_BASE)
    st.regions.append(MemRegion("root", bv64(ROOT_BASE), bv64(32), False))
    st.regions.append(MemRegion("store", bv64(STORE_BASE), bv64(48), False))
    st.regions.append(MemRegion("out_ptr", bv64(OUT_BASE), bv64(8), True))
    st.regions.append(MemRegion("out_len", bv64(IDX_BASE), bv64(8), True))


register_spec(ProofSpec(
    name="mako_mpt_list_get",
    setup=_setup_lg,
    call_handler=_lw_call,
    stack_limit=1024,
    loops=(
        LoopInvariant(
            label=".Lmlg_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 592, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == bv64(STORE_BASE),
                st.regs[20] == e.regs[3],
                st.regs[21] == bv64(OUT_BASE),
                st.regs[22] == bv64(IDX_BASE),
                z3.ULE(st.regs[23], bv64(MPT_LIST_MAX_DEPTH)),
                z3.ULE(st.regs[24], bv64(18)),
            ),
            variant=lambda e, st: st.regs[23],
            havoc_regs=tuple(range(19)) + (23, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.Or(
        st.regs[0] == bv64(MAKO_OK),
        st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        st.regs[0] == bv64(MAKO_ERR_BOUNDS),
        st.regs[0] == bv64(MAKO_ERR_CRYPTO),
        st.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
    ),
))


# 8. mako_mpt_list_collect_range
def _setup_lcr(st: SymState) -> None:
    st.regs[0] = bv64(ROOT_BASE)
    st.regs[2] = bv64(STORE_BASE)
    st.regs[4] = bv64(ITEMS_BASE)
    st.regions.append(MemRegion("root", bv64(ROOT_BASE), bv64(32), False))
    st.regions.append(MemRegion("store", bv64(STORE_BASE), bv64(48), False))
    st.regions.append(MemRegion("items", bv64(ITEMS_BASE), bv64(MPT_LIST_MAX_ITEMS * 32), True))


register_spec(ProofSpec(
    name="mako_mpt_list_collect_range",
    setup=_setup_lcr,
    call_handler=_lw_call,
    loops=(
        LoopInvariant(
            label=".Llcr_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 96, (19, 20, 21, 22, 23, 24)),
                st.regs[19] == bv64(ROOT_BASE),
                st.regs[20] == e.regs[1],
                st.regs[21] == bv64(STORE_BASE),
                st.regs[22] == e.regs[3],
                st.regs[23] == bv64(ITEMS_BASE),
                z3.ULE(st.regs[20], bv64(MPT_LIST_MAX_ITEMS)),
                z3.ULE(st.regs[24], st.regs[20]),
            ),
            variant=lambda e, st: st.regs[20] - st.regs[24],
            havoc_regs=tuple(range(19)) + (24, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, st: z3.If(
        z3.UGT(e.regs[1], bv64(MPT_LIST_MAX_ITEMS)),
        st.regs[0] == bv64(MAKO_ERR_BOUNDS),
        z3.Or(
            st.regs[0] == bv64(MAKO_OK),
            st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
            st.regs[0] == bv64(MAKO_ERR_BOUNDS),
            st.regs[0] == bv64(MAKO_ERR_CRYPTO),
            st.regs[0] == bv64(MAKO_ERR_RLP_SYNTAX),
        ),
    ),
))
