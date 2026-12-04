"""Formal machine-code Z3 specs for src/proof/host/rpc_cache.S (11 functions).

Verifies bounded metered LRU RPC cache initialization, lookup, LRU victim
selection, insert/evict, suffix reorg invalidation, parent-hash reorg check,
and optimism_outputAtBlock / optimism_syncStatus JSON-RPC 2.0 codecs.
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

_C_BASE = bv64(0x4000_0000)
_E_BASE = bv64(0x4010_0000)
_O_BASE = bv64(0x4020_0000)
_K_BASE = bv64(0x4030_0000)

_MAKO_OK = bv64(0)
_ERR_INVALID = bv64((1 << 64) - 1)
_ERR_BOUNDS = bv64((1 << 64) - 4)
_ERR_NOT_FOUND = bv64((1 << 64) - 13)

_MAX_CAP = 64


# 1. mako_rcache_init(c, entries, cap) -> i64
def _setup_init(st: SymState) -> None:
    st.regs[0] = _C_BASE
    st.regs[1] = _E_BASE
    st.regions.append(MemRegion("c", _C_BASE, bv64(64), True))
    st.regions.append(MemRegion("ent", _E_BASE, bv64(_MAX_CAP * 128), True))


def _post_init(e: SymState, st: SymState) -> z3.BoolRef:
    cap = e.regs[2]
    ok = z3.And(cap != bv64(0), z3.ULE(cap, bv64(_MAX_CAP)))
    return z3.If(ok, st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_BOUNDS)


register_spec(ProofSpec(
    name="mako_rcache_init",
    setup=_setup_init,
    loops=(
        LoopInvariant(
            label=".Lrci_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _C_BASE,
                st.regs[1] == _E_BASE,
                st.regs[2] == e.regs[2],
                e.regs[2] != bv64(0),
                z3.ULE(e.regs[2], bv64(_MAX_CAP)),
                z3.ULE(st.regs[3], e.regs[2]),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
            havoc_mem=True,
        ),
    ),
    postcond=_post_init,
))


# 2. mako_rcache_find_slot(entries, cap, block_num) -> i64
def _setup_find(st: SymState) -> None:
    st.regs[0] = _E_BASE
    st.regions.append(MemRegion("ent", _E_BASE, bv64(_MAX_CAP * 128), False))


def _post_find(e: SymState, st: SymState) -> z3.BoolRef:
    cap, ret = e.regs[1], st.regs[0]
    return z3.If(
        z3.UGT(cap, bv64(_MAX_CAP)),
        ret == _ERR_BOUNDS,
        z3.Or(ret == _ERR_NOT_FOUND, z3.ULT(ret, cap)),
    )


register_spec(ProofSpec(
    name="mako_rcache_find_slot",
    setup=_setup_find,
    loops=(
        LoopInvariant(
            label=".Lrcf_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _E_BASE,
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(e.regs[1], bv64(_MAX_CAP)),
                z3.ULE(st.regs[3], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7),
        ),
    ),
    postcond=_post_find,
))


# 3. mako_rcache_pick_victim(entries, cap) -> i64
def _post_victim(e: SymState, st: SymState) -> z3.BoolRef:
    cap, ret = e.regs[1], st.regs[0]
    ok = z3.And(cap != bv64(0), z3.ULE(cap, bv64(_MAX_CAP)))
    return z3.If(ok, z3.ULT(ret, cap), ret == _ERR_BOUNDS)


register_spec(ProofSpec(
    name="mako_rcache_pick_victim",
    setup=_setup_find,
    loops=(
        LoopInvariant(
            label=".Lrcv_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _E_BASE,
                st.regs[1] == e.regs[1],
                e.regs[1] != bv64(0),
                z3.ULE(e.regs[1], bv64(_MAX_CAP)),
                z3.ULE(st.regs[5], e.regs[1]),
                z3.ULT(st.regs[2], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[5],
            havoc_regs=(2, 4, 5, 6, 7, 8, 9),
        ),
    ),
    postcond=_post_victim,
))


# 4. mako_rcache_get(c, block_num, out) -> i64
def _setup_cache_op(st: SymState) -> None:
    st.regs[0] = _C_BASE
    st.regs[2] = _O_BASE
    st.regions.append(MemRegion("c", _C_BASE, bv64(64), True))
    st.regions.append(MemRegion("ent", _E_BASE, bv64(_MAX_CAP * 128), True))
    st.regions.append(MemRegion("out", _O_BASE, bv64(128), True))
    st.path_conds.append(load_le(st.mem, _C_BASE + bv64(0), 8) == _E_BASE)


def _ch_get(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rcache_find_slot":
        cap = st.regs[1]
        rc = z3.BitVec(f"fs_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _ERR_NOT_FOUND, z3.ULT(rc, cap)))
        clobber_caller_saved(st, f"fs_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"g_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"g_src_0x{st.pc:x}")
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"g_len_0x{st.pc:x}", z3.Implies(pc, st.regs[2] == bv64(128))))
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _post_get(e: SymState, st: SymState) -> z3.BoolRef:
    cap = load_le(e.mem, _C_BASE + bv64(8), 8)
    ret = st.regs[0]
    return z3.If(
        z3.UGT(cap, bv64(_MAX_CAP)),
        ret == _ERR_BOUNDS,
        z3.Or(ret == _MAKO_OK, ret == _ERR_NOT_FOUND),
    )


register_spec(ProofSpec(
    name="mako_rcache_get",
    setup=_setup_cache_op,
    call_handler=_ch_get,
    postcond=_post_get,
))


# 5. mako_rcache_put(c, entry) -> i64
def _setup_put(st: SymState) -> None:
    st.regs[0] = _C_BASE
    st.regs[1] = _O_BASE
    st.regions.append(MemRegion("c", _C_BASE, bv64(64), True))
    st.regions.append(MemRegion("ent", _E_BASE, bv64(_MAX_CAP * 128), True))
    st.regions.append(MemRegion("entry", _O_BASE, bv64(128), False))
    st.path_conds.append(load_le(st.mem, _C_BASE + bv64(0), 8) == _E_BASE)


def _ch_put(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rcache_find_slot":
        cap = st.regs[1]
        rc = z3.BitVec(f"fs_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _ERR_NOT_FOUND, z3.ULT(rc, cap)))
        clobber_caller_saved(st, f"fs_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_rcache_pick_victim":
        cap = st.regs[1]
        rc = z3.BitVec(f"pv_rc_{st.steps}", 64)
        st.path_conds.append(z3.ULT(rc, cap))
        clobber_caller_saved(st, f"pv_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_bytes_copy":
        check_mem_access(st, st.regs[0], 128, True, obligations, f"p_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"p_src_0x{st.pc:x}")
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"p_len_0x{st.pc:x}", z3.Implies(pc, st.regs[2] == bv64(128))))
        clobber_caller_saved(st, f"cp_{st.steps}")
        return
    raise AssertionError(f"unexpected target {target}")


def _post_put(e: SymState, st: SymState) -> z3.BoolRef:
    cap = load_le(e.mem, _C_BASE + bv64(8), 8)
    ok = z3.And(cap != bv64(0), z3.ULE(cap, bv64(_MAX_CAP)))
    return z3.If(ok, st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_BOUNDS)


register_spec(ProofSpec(
    name="mako_rcache_put",
    setup=_setup_put,
    call_handler=_ch_put,
    postcond=_post_put,
))


# 6. mako_rcache_invalidate_from(c, min_block, out_purged) -> i64
def _setup_inv(st: SymState) -> None:
    st.regs[0] = _C_BASE
    st.regs[2] = _O_BASE
    st.regions.append(MemRegion("c", _C_BASE, bv64(64), True))
    st.regions.append(MemRegion("ent", _E_BASE, bv64(_MAX_CAP * 128), True))
    st.regions.append(MemRegion("op", _O_BASE, bv64(8), True))
    st.path_conds.append(load_le(st.mem, _C_BASE + bv64(0), 8) == _E_BASE)


def _post_inv(e: SymState, st: SymState) -> z3.BoolRef:
    cap = load_le(e.mem, _C_BASE + bv64(8), 8)
    purged = load_le(st.mem, _O_BASE, 8)
    return z3.If(
        z3.UGT(cap, bv64(_MAX_CAP)),
        st.regs[0] == _ERR_BOUNDS,
        z3.And(st.regs[0] == _MAKO_OK, z3.ULE(purged, cap)),
    )


register_spec(ProofSpec(
    name="mako_rcache_invalidate_from",
    setup=_setup_inv,
    loops=(
        LoopInvariant(
            label=".Lrcinv_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == _C_BASE,
                st.regs[1] == e.regs[1],
                st.regs[2] == _O_BASE,
                st.regs[3] == _E_BASE,
                st.regs[4] == load_le(e.mem, _C_BASE + bv64(8), 8),
                z3.ULE(st.regs[4], bv64(_MAX_CAP)),
                z3.ULE(st.regs[7], st.regs[4]),
                z3.ULE(st.regs[8], st.regs[7]),
            ),
            variant=lambda e, st: st.regs[4] - st.regs[7],
            havoc_regs=(5, 7, 8, 9, 10, 11, 12),
            havoc_mem=True,
        ),
    ),
    postcond=_post_inv,
))


# 7. mako_rcache_check_reorg_and_put(c, blk, out_reorged) -> i64
def _setup_reorg_put(st: SymState) -> None:
    st.regs[0] = _C_BASE
    st.regs[1] = _O_BASE
    st.regs[2] = _K_BASE
    st.regions.append(MemRegion("c", _C_BASE, bv64(64), True))
    st.regions.append(MemRegion("ent", _E_BASE, bv64(_MAX_CAP * 128), True))
    st.regions.append(MemRegion("blk", _O_BASE, bv64(128), False))
    st.regions.append(MemRegion("ore", _K_BASE, bv64(8), True))
    st.path_conds.append(load_le(st.mem, _C_BASE + bv64(0), 8) == _E_BASE)


def _ch_reorg_put(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rcache_find_slot":
        cap = st.regs[1]
        rc = z3.BitVec(f"fs_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _ERR_NOT_FOUND, z3.ULT(rc, cap)))
        clobber_caller_saved(st, f"fs_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_bytes_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"eq0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"eq1_0x{st.pc:x}")
        rc = z3.BitVec(f"eq_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1)))
        clobber_caller_saved(st, f"eq_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_rcache_invalidate_from":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"inv_0x{st.pc:x}")
        clobber_caller_saved(st, f"inv_{st.steps}")
        st.regs[0] = _MAKO_OK
        return
    if target == "mako_rcache_put":
        check_mem_access(st, st.regs[0], 64, True, obligations, f"pc_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"pb_0x{st.pc:x}")
        clobber_caller_saved(st, f"put_{st.steps}")
        st.regs[0] = _MAKO_OK
        return
    raise AssertionError(f"unexpected target {target}")


def _post_reorg_put(e: SymState, st: SymState) -> z3.BoolRef:
    cap = load_le(e.mem, _C_BASE + bv64(8), 8)
    ok = z3.And(cap != bv64(0), z3.ULE(cap, bv64(_MAX_CAP)))
    reorged = load_le(st.mem, _K_BASE, 8)
    return z3.If(
        ok,
        z3.And(
            st.regs[0] == _MAKO_OK,
            z3.Or(reorged == bv64(0), reorged == bv64(1)),
        ),
        st.regs[0] == _ERR_BOUNDS,
    )


register_spec(ProofSpec(
    name="mako_rcache_check_reorg_and_put",
    setup=_setup_reorg_put,
    call_handler=_ch_reorg_put,
    postcond=_post_reorg_put,
))


# 8 & 9. JSON-RPC request builders
def _setup_req_oab(st: SymState) -> None:
    st.regs[2] = _C_BASE
    st.regs[4] = _O_BASE
    st.regions.append(MemRegion("out", _C_BASE, bv64(256), True))
    st.regions.append(MemRegion("olen", _O_BASE, bv64(8), True))


def _setup_req_ss(st: SymState) -> None:
    st.regs[1] = _C_BASE
    st.regs[3] = _O_BASE
    st.regions.append(MemRegion("out", _C_BASE, bv64(256), True))
    st.regions.append(MemRegion("olen", _O_BASE, bv64(8), True))


def _ch_json_req(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_json_w_init":
        w, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, w, 24, True, obligations, f"jwi_0x{st.pc:x}")
        st.mem = store_le(st.mem, w + bv64(0), buf, 8)
        st.mem = store_le(st.mem, w + bv64(8), cap, 8)
        st.mem = store_le(st.mem, w + bv64(16), bv64(0), 8)
        clobber_caller_saved(st, f"jwi_{st.steps}")
        return
    if target in ("mako_proof_rpc_w_hdr", "mako_json_w_hex_u64", "mako_json_w_raw"):
        w = st.regs[0]
        check_mem_access(st, w, 24, True, obligations, f"jw_0x{st.pc:x}")
        rc = z3.BitVec(f"jw_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _MAKO_OK, rc == _ERR_BOUNDS))
        clobber_caller_saved(st, f"jw_{st.steps}")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected target {target}")


def _post_req(e: SymState, st: SymState) -> z3.BoolRef:
    _ = e
    return z3.Or(st.regs[0] == _MAKO_OK, st.regs[0] == _ERR_BOUNDS)


register_spec(ProofSpec(
    name="mako_rcache_req_output_at_block",
    setup=_setup_req_oab,
    call_handler=_ch_json_req,
    postcond=_post_req,
))

register_spec(ProofSpec(
    name="mako_rcache_req_sync_status",
    setup=_setup_req_ss,
    call_handler=_ch_json_req,
    postcond=_post_req,
))


# 10. mako_rcache_parse_hex32_field(json, json_len, key, key_len, out32) -> i64
def _setup_ph32(st: SymState) -> None:
    st.regs[0] = _C_BASE
    st.regs[2] = _K_BASE
    st.regs[4] = _O_BASE
    st.regions.append(MemRegion("json", _C_BASE, bv64(4096), False))
    st.regions.append(MemRegion("key", _K_BASE, bv64(64), False))
    st.regions.append(MemRegion("out32", _O_BASE, bv64(32), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))


def _ch_ph32(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_json_obj_get":
        poff, plen = st.regs[5], st.regs[6]
        check_mem_access(st, poff, 8, True, obligations, f"jog_o_0x{st.pc:x}")
        check_mem_access(st, plen, 8, True, obligations, f"jog_l_0x{st.pc:x}")
        rc = z3.BitVec(f"jog_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _MAKO_OK, rc == _ERR_NOT_FOUND, rc == _ERR_INVALID))
        st.mem = store_le(st.mem, poff, bv64(0), 8)
        st.mem = store_le(st.mem, plen, bv64(68), 8)
        clobber_caller_saved(st, f"jog_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_proof_rpc_decode_quoted_hex":
        outp, cap, pdlen = st.regs[2], st.regs[3], st.regs[4]
        check_mem_access(st, outp, 32, True, obligations, f"dqh_o_0x{st.pc:x}")
        check_mem_access(st, pdlen, 8, True, obligations, f"dqh_l_0x{st.pc:x}")
        pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((f"dqh_cap_0x{st.pc:x}", z3.Implies(pc, cap == bv64(32))))
        rc = z3.BitVec(f"dqh_rc_{st.steps}", 64)
        dlen = z3.BitVec(f"dqh_dl_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _MAKO_OK, rc == _ERR_INVALID, rc == _ERR_BOUNDS))
        st.mem = store_le(st.mem, pdlen, dlen, 8)
        clobber_caller_saved(st, f"dqh_{st.steps}")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected target {target}")


def _post_ph32(e: SymState, st: SymState) -> z3.BoolRef:
    _ = e
    ret = st.regs[0]
    return z3.Or(
        ret == _MAKO_OK,
        ret == _ERR_NOT_FOUND,
        ret == _ERR_INVALID,
        ret == _ERR_BOUNDS,
    )


register_spec(ProofSpec(
    name="mako_rcache_parse_hex32_field",
    setup=_setup_ph32,
    call_handler=_ch_ph32,
    postcond=_post_ph32,
))


# 11. mako_rcache_parse_u64_field(json, json_len, key, key_len, out_val) -> i64
def _setup_pu64(st: SymState) -> None:
    st.regs[0] = _C_BASE
    st.regs[2] = _K_BASE
    st.regs[4] = _O_BASE
    st.regions.append(MemRegion("json", _C_BASE, bv64(4096), False))
    st.regions.append(MemRegion("key", _K_BASE, bv64(64), False))
    st.regions.append(MemRegion("oval", _O_BASE, bv64(8), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))


def _ch_pu64(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_json_obj_get":
        poff, plen = st.regs[5], st.regs[6]
        check_mem_access(st, poff, 8, True, obligations, f"jog_o_0x{st.pc:x}")
        check_mem_access(st, plen, 8, True, obligations, f"jog_l_0x{st.pc:x}")
        rc = z3.BitVec(f"jog_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _MAKO_OK, rc == _ERR_NOT_FOUND, rc == _ERR_INVALID))
        st.mem = store_le(st.mem, poff, bv64(0), 8)
        st.mem = store_le(st.mem, plen, bv64(16), 8)
        clobber_caller_saved(st, f"jog_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_dec_to_u64":
        pval = st.regs[2]
        check_mem_access(st, pval, 8, True, obligations, f"d64_0x{st.pc:x}")
        rc = z3.BitVec(f"d64_rc_{st.steps}", 64)
        val = z3.BitVec(f"d64_v_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _MAKO_OK, rc == _ERR_INVALID))
        st.mem = store_le(st.mem, pval, val, 8)
        clobber_caller_saved(st, f"d64_{st.steps}")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected target {target}")


def _post_pu64(e: SymState, st: SymState) -> z3.BoolRef:
    _ = e
    ret = st.regs[0]
    return z3.Or(ret == _MAKO_OK, ret == _ERR_NOT_FOUND, ret == _ERR_INVALID)


register_spec(ProofSpec(
    name="mako_rcache_parse_u64_field",
    setup=_setup_pu64,
    call_handler=_ch_pu64,
    postcond=_post_pu64,
))


# 12. mako_rcache_parse_output_at_block(json, json_len, out) -> i64
def _setup_poab(st: SymState) -> None:
    st.regs[0] = _C_BASE
    st.regs[2] = _O_BASE
    st.regions.append(MemRegion("json", _C_BASE, bv64(4096), False))
    st.regions.append(MemRegion("out", _O_BASE, bv64(128), True))
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))


def _ch_poab(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_json_obj_get":
        poff, plen = st.regs[5], st.regs[6]
        check_mem_access(st, poff, 8, True, obligations, f"jog_o_0x{st.pc:x}")
        check_mem_access(st, plen, 8, True, obligations, f"jog_l_0x{st.pc:x}")
        rc = z3.BitVec(f"jog_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _MAKO_OK, rc == _ERR_NOT_FOUND, rc == _ERR_INVALID))
        st.mem = store_le(st.mem, poff, bv64(0), 8)
        st.mem = store_le(st.mem, plen, bv64(128), 8)
        clobber_caller_saved(st, f"jog_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_rcache_parse_hex32_field":
        check_mem_access(st, st.regs[4], 32, True, obligations, f"ph32_o_0x{st.pc:x}")
        rc = z3.BitVec(f"ph32_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _MAKO_OK, rc == _ERR_INVALID, rc == _ERR_NOT_FOUND))
        clobber_caller_saved(st, f"ph32_{st.steps}")
        st.regs[0] = rc
        return
    if target == "mako_rcache_parse_u64_field":
        check_mem_access(st, st.regs[4], 8, True, obligations, f"pu64_o_0x{st.pc:x}")
        rc = z3.BitVec(f"pu64_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == _MAKO_OK, rc == _ERR_INVALID, rc == _ERR_NOT_FOUND))
        clobber_caller_saved(st, f"pu64_{st.steps}")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected target {target}")


def _post_poab(e: SymState, st: SymState) -> z3.BoolRef:
    _ = e
    ret = st.regs[0]
    return z3.If(
        ret == _MAKO_OK,
        load_le(st.mem, _O_BASE + bv64(8), 8) == bv64(1),
        z3.Or(ret == _ERR_NOT_FOUND, ret == _ERR_INVALID),
    )


register_spec(ProofSpec(
    name="mako_rcache_parse_output_at_block",
    setup=_setup_poab,
    call_handler=_ch_poab,
    postcond=_post_poab,
))
