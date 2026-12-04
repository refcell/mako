"""Formal machine-code Z3 specs for src/proof/host/prover_service.S (12 functions).

Verifies session ID derivation, pagination validation, bounded table search,
slot initialization, idempotent prove_block_range / collision detection,
get_proof, cancel, delete, paginated list_proofs, and TEE signer revocation purge.
"""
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
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

_A_BASE = bv64(0x4000_0000)
_B_BASE = bv64(0x4010_0000)
_C_BASE = bv64(0x4020_0000)
_D_BASE = bv64(0x4030_0000)

_MAKO_OK = bv64(0)
_ERR_INVALID = bv64((1 << 64) - 1)
_ERR_BOUNDS = bv64((1 << 64) - 4)
_ERR_NOT_FOUND = bv64((1 << 64) - 13)
_ERR_FULL = bv64((1 << 64) - 14)

_MAX_SLOTS = 64
_MAX_LIMIT = 1000
_DEF_LIMIT = 50
_MAX_NS = 64
_OUT_ID_COLLISION = 6


# 1. mako_psrv_derive_session_id(out32, ns, ns_len, subtype_id, root32) -> i64
def _setup_dsi(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regs[4] = _C_BASE
    st.regions.append(MemRegion("out32", _A_BASE, bv64(32), True))
    st.regions.append(MemRegion("ns", _B_BASE, bv64(128), False))
    st.regions.append(MemRegion("root32", _C_BASE, bv64(32), False))


def _ch_dsi(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_bytes_copy":
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"dsi_cp_0x{st.pc:x}",
            z3.Implies(pc, z3.ULE(st.regs[2], bv64(_MAX_NS))),
        ))
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"dsi_kout_0x{st.pc:x}")
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"dsi_klen_0x{st.pc:x}",
            z3.Implies(
                pc,
                z3.And(z3.UGE(st.regs[2], bv64(43)), z3.ULE(st.regs[2], bv64(106))),
            ),
        ))
        clobber_caller_saved(st, f"k_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _post_dsi(e: SymState, st: SymState) -> z3.BoolRef:
    ok = z3.And(e.regs[2] != bv64(0), z3.ULE(e.regs[2], bv64(_MAX_NS)))
    return z3.If(ok, st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_INVALID)


register_spec(ProofSpec(
    name="mako_psrv_derive_session_id",
    setup=_setup_dsi,
    call_handler=_ch_dsi,
    postcond=_post_dsi,
))


# 2. mako_psrv_parse_page(limit, offset, out_limit, out_offset) -> i64
def _setup_page(st: SymState) -> None:
    st.regs[2] = _A_BASE
    st.regs[3] = _B_BASE
    st.regions.append(MemRegion("ol", _A_BASE, bv64(8), True))
    st.regions.append(MemRegion("oo", _B_BASE, bv64(8), True))


def _post_page(e: SymState, st: SymState) -> z3.BoolRef:
    lim, off = e.regs[0], e.regs[1]
    ok = z3.And(
        z3.ULE(lim, bv64(_MAX_LIMIT)),
        z3.Extract(63, 63, off) == z3.BitVecVal(0, 1),
    )
    exp_lim = z3.If(lim == bv64(0), bv64(_DEF_LIMIT), lim)
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == _MAKO_OK,
            load_le(st.mem, _A_BASE, 8) == exp_lim,
            load_le(st.mem, _B_BASE, 8) == off,
        ),
        st.regs[0] == _ERR_INVALID,
    )


register_spec(ProofSpec(
    name="mako_psrv_parse_page",
    setup=_setup_page,
    postcond=_post_page,
))


# 3. mako_psrv_find_session(table, cap, sid32) -> i64
def _setup_find_ses(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("tbl", _A_BASE, bv64(_MAX_SLOTS * 128), False))
    st.regions.append(MemRegion("sid", _B_BASE, bv64(32), False))


def _post_find_ses(e: SymState, st: SymState) -> z3.BoolRef:
    cap, ret = e.regs[1], st.regs[0]
    return z3.If(
        z3.UGT(cap, bv64(_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.Or(ret == _ERR_NOT_FOUND, z3.ULT(ret, cap)),
    )


register_spec(ProofSpec(
    name="mako_psrv_find_session",
    setup=_setup_find_ses,
    loops=(
        LoopInvariant(
            label=".Lfs_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[1] == e.regs[1],
                z3.ULE(e.regs[1], bv64(_MAX_SLOTS)),
                z3.ULE(st.regs[3], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[3],
            havoc_regs=(3, 8, 9, 10, 11, 12, 13),
        ),
    ),
    postcond=_post_find_ses,
))


# 4. mako_psrv_find_free(table, cap) -> i64
def _setup_find_free(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("tbl", _A_BASE, bv64(_MAX_SLOTS * 128), False))


def _post_find_free(e: SymState, st: SymState) -> z3.BoolRef:
    cap, ret = e.regs[1], st.regs[0]
    return z3.If(
        z3.UGT(cap, bv64(_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.Or(ret == _ERR_FULL, z3.ULT(ret, cap)),
    )


register_spec(ProofSpec(
    name="mako_psrv_find_free",
    setup=_setup_find_free,
    loops=(
        LoopInvariant(
            label=".Lff_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[1] == e.regs[1],
                z3.ULE(e.regs[1], bv64(_MAX_SLOTS)),
                z3.ULE(st.regs[2], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3, 4, 5),
        ),
    ),
    postcond=_post_find_free,
))


# 5. mako_psrv_check_collision(slot, start_blk, num_blks, proof_type) -> u64
def _setup_coll(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regions.append(MemRegion("slot", _A_BASE, bv64(128), False))


def _post_coll(e: SymState, st: SymState) -> z3.BoolRef:
    sb = load_le(e.mem, _A_BASE + bv64(32), 8)
    nb = load_le(e.mem, _A_BASE + bv64(40), 8)
    pt = load_le(e.mem, _A_BASE + bv64(48), 8)
    same = z3.And(sb == e.regs[1], nb == e.regs[2], pt == e.regs[3])
    return st.regs[0] == z3.If(same, bv64(0), bv64(1))


register_spec(ProofSpec(
    name="mako_psrv_check_collision",
    setup=_setup_coll,
    postcond=_post_coll,
))


# 6. mako_psrv_init_slot(slot, sid32, start_blk, num_blks, proof_type, max_retries)
def _setup_init_slot(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[1] = _B_BASE
    st.regions.append(MemRegion("slot", _A_BASE, bv64(128), True))
    st.regions.append(MemRegion("sid", _B_BASE, bv64(32), False))


def _post_init_slot(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(st.mem, _A_BASE + bv64(0), 8) == load_le(e.mem, _B_BASE + bv64(0), 8),
        load_le(st.mem, _A_BASE + bv64(32), 8) == e.regs[2],
        load_le(st.mem, _A_BASE + bv64(40), 8) == e.regs[3],
        load_le(st.mem, _A_BASE + bv64(48), 8) == e.regs[4],
        load_le(st.mem, _A_BASE + bv64(56), 8) == bv64(1),
        load_le(st.mem, _A_BASE + bv64(64), 8) == bv64(0),
        load_le(st.mem, _A_BASE + bv64(72), 8) == e.regs[5],
    )


register_spec(ProofSpec(
    name="mako_psrv_init_slot",
    setup=_setup_init_slot,
    postcond=_post_init_slot,
))


# 7. mako_psrv_prove_block_range(...) -> i64
def _setup_pbr(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("tbl", _A_BASE, bv64(_MAX_SLOTS * 128), True))
    st.regions.append(MemRegion("sid", _B_BASE, bv64(32), False))


def _ch_pbr(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_psrv_find_session":
        cap = st.regs[1]
        rc = z3.BitVec(f"fs_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _ERR_NOT_FOUND, z3.ULT(rc, cap)))
        clobber_caller_saved(st, f"fs_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_psrv_find_free":
        cap = st.regs[1]
        rc = z3.BitVec(f"ff_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _ERR_FULL, z3.ULT(rc, cap)))
        clobber_caller_saved(st, f"ff_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_psrv_check_collision":
        check_mem_access(st, st.regs[0], 128, False, obligations, f"coll_0x{st.pc:x}")
        rc = z3.BitVec(f"coll_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        clobber_caller_saved(st, f"coll_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_psrv_init_slot":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"islot_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"isid_0x{st.pc:x}")
        clobber_caller_saved(st, f"is_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _post_pbr(e: SymState, st: SymState) -> z3.BoolRef:
    cap, num_blks, ret = e.regs[1], e.regs[4], st.regs[0]
    return z3.If(
        z3.UGT(cap, bv64(_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.If(
            num_blks == bv64(0),
            ret == _ERR_INVALID,
            z3.Or(ret == _ERR_FULL, z3.ULE(ret, bv64(_OUT_ID_COLLISION))),
        ),
    )


register_spec(ProofSpec(
    name="mako_psrv_prove_block_range",
    setup=_setup_pbr,
    call_handler=_ch_pbr,
    postcond=_post_pbr,
))


# 8. mako_psrv_get_proof(table, cap, sid32, out_slot) -> i64
def _setup_get_proof(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[3] = _C_BASE
    st.regions.append(MemRegion("tbl", _A_BASE, bv64(_MAX_SLOTS * 128), False))
    st.regions.append(MemRegion("sid", _B_BASE, bv64(32), False))
    st.regions.append(MemRegion("out", _C_BASE, bv64(128), True))


def _ch_get_proof(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_psrv_find_session":
        cap = st.regs[1]
        rc = z3.BitVec(f"fs_rc_{st.steps}", 64)
        st.path_conds.append(
            z3.If(
                z3.UGT(cap, bv64(_MAX_SLOTS)),
                rc == _ERR_BOUNDS,
                z3.Or(rc == _ERR_NOT_FOUND, z3.ULT(rc, cap)),
            )
        )
        clobber_caller_saved(st, f"fs_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"gp_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"gp_src_0x{st.pc:x}")
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"gp_len_0x{st.pc:x}", z3.Implies(pc, st.regs[2] == bv64(128))))
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _post_get_proof(e: SymState, st: SymState) -> z3.BoolRef:
    ret = st.regs[0]
    return z3.If(
        z3.UGT(e.regs[1], bv64(_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.Or(ret == _MAKO_OK, ret == _ERR_NOT_FOUND),
    )


register_spec(ProofSpec(
    name="mako_psrv_get_proof",
    setup=_setup_get_proof,
    call_handler=_ch_get_proof,
    postcond=_post_get_proof,
))


# 9 & 10. mako_psrv_cancel / mako_psrv_delete
def _setup_cancel_del(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regions.append(MemRegion("tbl", _A_BASE, bv64(_MAX_SLOTS * 128), True))
    st.regions.append(MemRegion("sid", _B_BASE, bv64(32), False))


def _ch_find_only(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_psrv_find_session":
        cap = st.regs[1]
        rc = z3.BitVec(f"fs_rc_{st.steps}", 64)
        st.path_conds.append(
            z3.If(
                z3.UGT(cap, bv64(_MAX_SLOTS)),
                rc == _ERR_BOUNDS,
                z3.Or(rc == _ERR_NOT_FOUND, z3.ULT(rc, cap)),
            )
        )
        _ = obligations
        clobber_caller_saved(st, f"fs_{st.steps}")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected target {target}")


def _post_cancel(e: SymState, st: SymState) -> z3.BoolRef:
    ret = st.regs[0]
    return z3.If(
        z3.UGT(e.regs[1], bv64(_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.Or(ret == _MAKO_OK, ret == _ERR_NOT_FOUND, ret == _ERR_INVALID),
    )


def _post_delete(e: SymState, st: SymState) -> z3.BoolRef:
    ret = st.regs[0]
    return z3.If(
        z3.UGT(e.regs[1], bv64(_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.Or(ret == _MAKO_OK, ret == _ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_psrv_cancel",
    setup=_setup_cancel_del,
    call_handler=_ch_find_only,
    postcond=_post_cancel,
))

register_spec(ProofSpec(
    name="mako_psrv_delete",
    setup=_setup_cancel_del,
    call_handler=_ch_find_only,
    postcond=_post_delete,
))


# 11. mako_psrv_list_proofs(table, cap, mask, limit, offset, out_idx, out_cnt, out_tot) -> i64
def _setup_list(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[5] = _B_BASE
    st.regs[6] = _C_BASE
    st.regs[7] = _D_BASE
    st.regions.append(MemRegion("tbl", _A_BASE, bv64(_MAX_SLOTS * 128), False))
    st.regions.append(MemRegion("idx", _B_BASE, bv64(_MAX_SLOTS * 8), True))
    st.regions.append(MemRegion("cnt", _C_BASE, bv64(8), True))
    st.regions.append(MemRegion("tot", _D_BASE, bv64(8), True))


def _ch_list(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_psrv_parse_page":
        lim, off, ol, oo = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, ol, 8, True, obligations, f"lp_ol_0x{st.pc:x}")
        check_mem_access(st, oo, 8, True, obligations, f"lp_oo_0x{st.pc:x}")
        ok = z3.And(
            z3.ULE(lim, bv64(_MAX_LIMIT)),
            z3.Extract(63, 63, off) == z3.BitVecVal(0, 1),
        )
        exp_lim = z3.If(lim == bv64(0), bv64(_DEF_LIMIT), lim)
        rc = z3.If(ok, _MAKO_OK, _ERR_INVALID)
        st.mem = store_le(st.mem, ol, exp_lim, 8)
        st.mem = store_le(st.mem, oo, off, 8)
        clobber_caller_saved(st, f"pp_{st.steps}")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected target {target}")


def _inv_list(e: SymState, st: SymState) -> z3.BoolRef:
    sp0 = e.sp - bv64(96)
    return z3.And(
        st.sp == sp0,
        st.regs[19] == _A_BASE,
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == _B_BASE,
        st.regs[23] == _C_BASE,
        st.regs[24] == _D_BASE,
        z3.ULE(e.regs[1], bv64(_MAX_SLOTS)),
        z3.ULE(e.regs[3], bv64(_MAX_LIMIT)),
        z3.Extract(63, 63, e.regs[4]) == z3.BitVecVal(0, 1),
        z3.ULE(st.regs[8], e.regs[1]),
        z3.ULE(st.regs[9], st.regs[8]),
        z3.ULE(st.regs[10], st.regs[9]),
        z3.ULE(st.regs[10], st.regs[25]),
        load_le(st.mem, sp0 + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp0 + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp0 + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp0 + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp0 + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp0 + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp0 + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp0 + bv64(56), 8) == e.regs[24],
        load_le(st.mem, sp0 + bv64(64), 8) == e.regs[25],
        load_le(st.mem, sp0 + bv64(72), 8) == e.regs[26],
    )


def _post_list(e: SymState, st: SymState) -> z3.BoolRef:
    cap, lim, off, ret = e.regs[1], e.regs[3], e.regs[4], st.regs[0]
    page_ok = z3.And(
        z3.ULE(lim, bv64(_MAX_LIMIT)),
        z3.Extract(63, 63, off) == z3.BitVecVal(0, 1),
    )
    cnt = load_le(st.mem, _C_BASE, 8)
    tot = load_le(st.mem, _D_BASE, 8)
    return z3.If(
        z3.UGT(cap, bv64(_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.If(
            z3.Not(page_ok),
            ret == _ERR_INVALID,
            z3.And(ret == _MAKO_OK, z3.ULE(cnt, tot), z3.ULE(tot, cap)),
        ),
    )


register_spec(ProofSpec(
    name="mako_psrv_list_proofs",
    setup=_setup_list,
    call_handler=_ch_list,
    loops=(
        LoopInvariant(
            label=".Llp_loop",
            invariant=_inv_list,
            variant=lambda e, st: e.regs[1] - st.regs[8],
            havoc_regs=(8, 9, 10, 11, 12, 13, 14),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=_post_list,
))


# 12. mako_psrv_delete_by_tee_signer(table, cap, signer20, out_deleted) -> i64
def _setup_del_signer(st: SymState) -> None:
    st.regs[0] = _A_BASE
    st.regs[2] = _B_BASE
    st.regs[3] = _C_BASE
    st.regions.append(MemRegion("tbl", _A_BASE, bv64(_MAX_SLOTS * 128), True))
    st.regions.append(MemRegion("sig", _B_BASE, bv64(20), False))
    st.regions.append(MemRegion("odel", _C_BASE, bv64(8), True))


def _sig_nonzero(e: SymState) -> z3.BoolRef:
    s0 = load_le(e.mem, _B_BASE + bv64(0), 8)
    s1 = load_le(e.mem, _B_BASE + bv64(8), 8)
    s2 = z3.ZeroExt(32, load_le(e.mem, _B_BASE + bv64(16), 4))
    return (s0 | s1 | s2) != bv64(0)


def _post_del_signer(e: SymState, st: SymState) -> z3.BoolRef:
    cap, ret = e.regs[1], st.regs[0]
    ndel = load_le(st.mem, _C_BASE, 8)
    return z3.If(
        z3.UGT(cap, bv64(_MAX_SLOTS)),
        ret == _ERR_BOUNDS,
        z3.If(
            z3.Not(_sig_nonzero(e)),
            ret == _ERR_INVALID,
            z3.And(ret == _MAKO_OK, z3.ULE(ndel, cap)),
        ),
    )


register_spec(ProofSpec(
    name="mako_psrv_delete_by_tee_signer",
    setup=_setup_del_signer,
    loops=(
        LoopInvariant(
            label=".Ldts_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _A_BASE,
                st.regs[1] == e.regs[1],
                st.regs[3] == _C_BASE,
                z3.ULE(e.regs[1], bv64(_MAX_SLOTS)),
                _sig_nonzero(e),
                z3.ULE(st.regs[8], e.regs[1]),
                z3.ULE(st.regs[9], st.regs[8]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[8],
            havoc_regs=(8, 9, 10, 11, 12, 13, 14, 15, 16),
            havoc_mem=True,
        ),
    ),
    postcond=_post_del_signer,
))
