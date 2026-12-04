"""Formal Z3 machine-code proofs for src/consensus/engine/in_memory.S (31 functions):
deterministic InMemoryEngine EL backend, EngineQuery (L2BlockInfo, SystemConfig,
OutputRootV0, SyncStatus, atomic EngineSyncStateUpdate), and ForkchoiceState
reconciliation (checkpoint recovery, pruned-body binary search, unsafe/safe walks).
"""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


# Constants mirroring src/consensus/consensus.inc & include/mako/errno.inc.
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_NOT_FOUND = -13

MAKO_ENG_STATUS_VALID = 0
MAKO_ENG_STATUS_INVALID = 1
MAKO_ENG_STATUS_SYNCING = 2

MAKO_IMEL_CAP = 64
MAKO_IMEL_BUILD_CAP = 8
IMBLK_SIZE = 384
IMBLK_SYSCFG = 128
IMBLK_STATE_ROOT = 288
IMBLK_WITHDRAWALS_ROOT = 320
IMBLK_FLAGS = 352

IMEL_CFG = 0
IMEL_COUNT = 8
IMEL_NEXT_SLOT = 16
IMEL_HEAD_IDX = 24
IMEL_SAFE_IDX = 32
IMEL_FIN_IDX = 40
IMEL_NEXT_PID = 48
IMEL_SYNCING = 56
IMEL_EL_SYNC_DONE = 64
IMEL_FCU_CNT = 72
IMEL_NEWP_CNT = 80
IMEL_GETP_CNT = 88
IMEL_BUILD_CNT = 96
IMEL_PEND_PIDS = 112
IMEL_PEND_BLKS = 176
IMEL_BLOCKS = 3248
IMEL_SIZE = 27824

L2BINFO_HASH = 0
L2BINFO_PARENT_HASH = 32
L2BINFO_NUMBER = 64
L2BINFO_TIMESTAMP = 72
L2BINFO_L1_HASH = 80
L2BINFO_L1_NUMBER = 112
L2BINFO_SIZE = 128

BINFO_SIZE = 80
SYSCFG_SIZE = 160
RCFG_SIZE = 320
FCU_SIZE = 96
ENG_SIZE = 576
ENG_UNSAFE_HEAD = 0
ENG_LOCAL_SAFE_HEAD = 128
ENG_SAFE_HEAD = 256
ENG_FINALIZED_HEAD = 384
ENG_EL_SYNC_DONE = 528
ENG_NEED_RESET = 536
ETQ_SIZE = 2720
SYNC_SIZE = 896
L1C_SIZE = 3600

MAKO_BLK_TAG_NUMBER = 0
MAKO_BLK_TAG_LATEST = 1
MAKO_BLK_TAG_SAFE = 2
MAKO_BLK_TAG_FINALIZED = 3
MAKO_BLK_TAG_GENESIS = 4

ENGQ_OUTPUT_ROOT = 128
ENGQ_STATE_ROOT = 160
ENGQ_STORAGE_ROOT = 192
ENGQ_TASK_QLEN = 224
ENGQ_EL_SYNC_DONE = 232
ENGQ_SIZE = 240

MAKO_FCR_ERR_CP_MISMATCH = -20
MAKO_FCR_ERR_NO_UNPRUNED = -21
MAKO_FCR_ERR_MISMATCH_FIN = -22
MAKO_FCR_ERR_TOO_DEEP = -23
MAKO_FCR_ERR_FIN_NONCANON = -24

FCR_SIZE = 272
L2FC_UNSAFE = 0
L2FC_SAFE = 128
L2FC_FINALIZED = 256
L2FC_UNSAFE_WALKED = 384
L2FC_SAFE_WALKED = 392
L2FC_USED_SAFE_CP = 400
L2FC_USED_FIN_CP = 408
L2FC_SIZE = 416

_BV_OK = bv64(MAKO_OK)
_BV_INV = bv64(MAKO_ERR_INVALID)
_BV_NF = bv64(MAKO_ERR_NOT_FOUND)
_BV_VALID = bv64(MAKO_ENG_STATUS_VALID)
_BV_INVALID = bv64(MAKO_ENG_STATUS_INVALID)
_BV_SYNCING = bv64(MAKO_ENG_STATUS_SYNCING)


def _pin_stack(st: SymState) -> None:
    """Keep symbolic stack disjoint from concrete 0x10000000..0x70000000 regions."""
    st.path_conds.append(z3.UGE(st.stack_top - bv64(st.stack_limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _saved_frame_inv(entry: SymState, st: SymState, frame: int, regs: list[int]) -> z3.BoolRef:
    """Assert stack pointer and saved callee-saved frame slots match prologue."""
    conds: list[z3.BoolRef] = [
        st.sp == entry.sp - bv64(frame),
        load_le(st.mem, st.sp, 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
    ]
    off = 16
    for r in regs:
        conds.append(load_le(st.mem, st.sp + bv64(off), 8) == entry.regs[r])
        off += 8
    return z3.And(*conds)


def _guard(st: SymState, cond: z3.BoolRef) -> z3.BoolRef:
    return z3.Implies(z3.And(*st.path_conds), cond) if st.path_conds else cond


def _chk_fixed(st: SymState, addr: z3.BitVecRef, nbytes: int, write: bool,
               obs: list[tuple[str, z3.BoolRef]], tag: str) -> None:
    check_mem_access(st, addr, nbytes, write, obs, tag)


def _common_call_handler(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> bool:
    """Shared sound modular summaries for intra-module and cross-module helpers."""
    k = st.pc
    if target == "mako_imel_slot_ptr":
        el, idx = st.regs[0], st.regs[1]
        obs.append(("slot_ptr_idx", _guard(st, z3.ULT(idx, bv64(MAKO_IMEL_CAP)))))
        res = el + bv64(IMEL_BLOCKS) + (idx << 8) + (idx << 7)
        clobber_caller_saved(st, f"sp_{k}")
        st.regs[0] = res
        return True
    if target == "mako_imel_pend_ptr":
        el, idx = st.regs[0], st.regs[1]
        obs.append(("pend_ptr_idx", _guard(st, z3.ULT(idx, bv64(MAKO_IMEL_BUILD_CAP)))))
        res = el + bv64(IMEL_PEND_BLKS) + (idx << 8) + (idx << 7)
        clobber_caller_saved(st, f"pp_{k}")
        st.regs[0] = res
        return True
    if target == "mako_imel_hash_is_zero":
        _chk_fixed(st, st.regs[0], 32, False, obs, "hzero_rd")
        b = z3.BitVec(f"hz_{k}", 1)
        clobber_caller_saved(st, f"hz_{k}")
        st.regs[0] = z3.ZeroExt(63, b)
        return True
    if target == "mako_hash32_eq":
        _chk_fixed(st, st.regs[0], 32, False, obs, "heq_a")
        _chk_fixed(st, st.regs[1], 32, False, obs, "heq_b")
        b = z3.BitVec(f"heq_{k}", 1)
        clobber_caller_saved(st, f"heq_{k}")
        st.regs[0] = z3.ZeroExt(63, b)
        return True
    if target == "mako_fcr_binfo_eq":
        _chk_fixed(st, st.regs[0], BINFO_SIZE, False, obs, "bieq_a")
        _chk_fixed(st, st.regs[1], BINFO_SIZE, False, obs, "bieq_b")
        b = z3.BitVec(f"bieq_{k}", 1)
        clobber_caller_saved(st, f"bieq_{k}")
        st.regs[0] = z3.ZeroExt(63, b)
        return True
    if target == "mako_zero_qwords":
        dst, cnt = st.regs[0], st.regs[1]
        if z3.is_bv_value(cnt):
            _chk_fixed(st, dst, cnt.as_long() * 8, True, obs, "zqw_wr")
        clobber_caller_saved(st, f"zqw_{k}")
        st.regs[0] = _BV_OK
        return True
    if target == "mako_copy_qwords":
        dst, src, cnt = st.regs[0], st.regs[1], st.regs[2]
        if z3.is_bv_value(cnt):
            nb = cnt.as_long() * 8
            _chk_fixed(st, dst, nb, True, obs, "cqw_dst")
            _chk_fixed(st, src, nb, False, obs, "cqw_src")
        clobber_caller_saved(st, f"cqw_{k}")
        st.regs[0] = _BV_OK
        return True
    if target == "mako_l2binfo_copy128":
        _chk_fixed(st, st.regs[0], L2BINFO_SIZE, True, obs, "cp128_dst")
        _chk_fixed(st, st.regs[1], L2BINFO_SIZE, False, obs, "cp128_src")
        clobber_caller_saved(st, f"cp128_{k}")
        st.regs[0] = _BV_OK
        return True
    if target == "mako_engq_maybe_copy128":
        en = st.regs[2]
        st.path_conds.append(en != bv64(0))
        _chk_fixed(st, st.regs[0], L2BINFO_SIZE, True, obs, "mcp128_dst")
        _chk_fixed(st, st.regs[1], L2BINFO_SIZE, False, obs, "mcp128_src")
        st.path_conds.pop()
        clobber_caller_saved(st, f"mcp128_{k}")
        st.regs[0] = _BV_OK
        return True
    if target == "mako_engq_eff_num":
        eng, off, bit, opt = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        st.path_conds.append(bit == bv64(0))
        _chk_fixed(st, eng + off, L2BINFO_SIZE, False, obs, f"en_eng_{k}")
        st.path_conds.pop()
        st.path_conds.extend([bit != bv64(0), opt != bv64(0)])
        _chk_fixed(st, opt, L2BINFO_SIZE, False, obs, f"en_opt_{k}")
        st.path_conds.pop()
        st.path_conds.pop()
        cur_n = load_le(st.mem, eng + off + bv64(L2BINFO_NUMBER), 8)
        opt_n = load_le(st.mem, opt + bv64(L2BINFO_NUMBER), 8)
        err = z3.If(z3.And(bit != bv64(0), opt == bv64(0)), _BV_INV, _BV_OK)
        num = z3.If(bit != bv64(0), z3.If(opt == bv64(0), bv64(0), opt_n), cur_n)
        clobber_caller_saved(st, f"en_{k}")
        st.regs[0] = err
        st.regs[1] = num
        return True
    if target == "mako_l2binfo_from_genesis":
        _chk_fixed(st, st.regs[0], L2BINFO_SIZE, True, obs, "l2gen_dst")
        _chk_fixed(st, st.regs[1], RCFG_SIZE, False, obs, "l2gen_cfg")
        clobber_caller_saved(st, f"l2gen_{k}")
        st.regs[0] = _BV_OK
        return True
    if target in ("mako_imel_find_by_hash", "mako_imel_find_by_num",
                  "mako_imel_resolve_head_hash", "mako_imel_resolve_tag"):
        _chk_fixed(st, st.regs[0], IMEL_SIZE, False, obs, f"{target}_el")
        if target in ("mako_imel_find_by_hash", "mako_imel_resolve_head_hash"):
            _chk_fixed(st, st.regs[1], 32, False, obs, f"{target}_h")
        hit = z3.BitVec(f"{target}_hit_{k}", 1)
        idx = z3.BitVec(f"{target}_idx_{k}", 6)
        clobber_caller_saved(st, f"{target}_{k}")
        st.regs[0] = z3.If(hit == 1, z3.ZeroExt(58, idx), _BV_NF)
        return True
    if target in ("mako_imel_clear_canon", "mako_imel_reorg_canonical",
                  "mako_imel_stage_build"):
        _chk_fixed(st, st.regs[0], IMEL_SIZE, True, obs, f"{target}_el")
        if target == "mako_imel_stage_build":
            _chk_fixed(st, st.regs[1], IMBLK_SIZE, False, obs, "sb_blk")
            _chk_fixed(st, st.regs[2], 8, True, obs, "sb_pid")
        clobber_caller_saved(st, f"{target}_{k}")
        st.regs[0] = _BV_OK
        return True
    if target == "mako_rollup_fork_active":
        _chk_fixed(st, st.regs[0], RCFG_SIZE, False, obs, "fork_cfg")
        b = z3.BitVec(f"fork_{k}", 1)
        clobber_caller_saved(st, f"fork_{k}")
        st.regs[0] = z3.ZeroExt(63, b)
        return True
    if target == "mako_output_root_v0":
        _chk_fixed(st, st.regs[0], 32, True, obs, "oroot_out")
        _chk_fixed(st, st.regs[1], 32, False, obs, "oroot_sr")
        _chk_fixed(st, st.regs[2], 32, False, obs, "oroot_wr")
        _chk_fixed(st, st.regs[3], 32, False, obs, "oroot_bh")
        clobber_caller_saved(st, f"oroot_{k}")
        st.regs[0] = _BV_OK
        return True
    if target == "mako_sync_status_from_engine":
        _chk_fixed(st, st.regs[0], SYNC_SIZE, True, obs, "ss_out")
        _chk_fixed(st, st.regs[1], ENG_SIZE, False, obs, "ss_eng")
        _chk_fixed(st, st.regs[2], BINFO_SIZE, False, obs, "ss_cur")
        _chk_fixed(st, st.regs[3], BINFO_SIZE, False, obs, "ss_head")
        _chk_fixed(st, st.regs[4], BINFO_SIZE, False, obs, "ss_safe")
        _chk_fixed(st, st.regs[5], BINFO_SIZE, False, obs, "ss_fin")
        clobber_caller_saved(st, f"ss_{k}")
        st.regs[0] = _BV_OK
        return True
    if target == "mako_engq_l2_block_info":
        _chk_fixed(st, st.regs[0], IMEL_SIZE, False, obs, "eql2_el")
        _chk_fixed(st, st.regs[3], L2BINFO_SIZE, True, obs, "eql2_out")
        ok = z3.BitVec(f"eql2_ok_{k}", 1)
        clobber_caller_saved(st, f"eql2_{k}")
        st.regs[0] = z3.If(ok == 1, _BV_OK, _BV_NF)
        return True
    if target == "mako_fcr_hydrate_or_cp":
        _chk_fixed(st, st.regs[0], IMEL_SIZE, False, obs, "hyd_el")
        _chk_fixed(st, st.regs[4], L2BINFO_SIZE, True, obs, "hyd_out")
        _chk_fixed(st, st.regs[5], 8, True, obs, "hyd_used")
        c = z3.BitVec(f"hyd_c_{k}", 2)
        clobber_caller_saved(st, f"hyd_{k}")
        st.regs[0] = z3.If(c == 0, _BV_OK, z3.If(c == 1, _BV_NF, bv64(MAKO_FCR_ERR_CP_MISMATCH)))
        return True
    if target == "mako_fcr_find_earliest_unpruned":
        _chk_fixed(st, st.regs[0], IMEL_SIZE, False, obs, "feu_el")
        _chk_fixed(st, st.regs[2], L2BINFO_SIZE, True, obs, "feu_out")
        c = z3.BitVec(f"feu_c_{k}", 2)
        clobber_caller_saved(st, f"feu_{k}")
        st.regs[0] = z3.If(c == 0, _BV_OK, z3.If(c == 1, _BV_NF, bv64(MAKO_FCR_ERR_NO_UNPRUNED)))
        return True
    if target == "mako_fcr_sat_5x":
        w = st.regs[0]
        w_ext = z3.ZeroExt(4, w)
        prod = w_ext * z3.BitVecVal(5, 68)
        sat = z3.If(z3.UGT(prod, z3.BitVecVal(0xFFFFFFFFFFFFFFFF, 68)),
                    bv64(0xFFFFFFFFFFFFFFFF), z3.Extract(63, 0, prod))
        clobber_caller_saved(st, f"sat5_{k}")
        st.regs[0] = sat
        return True
    if target == "mako_l1cache_get_by_num":
        _chk_fixed(st, st.regs[0], L1C_SIZE, True, obs, "l1g_c")
        _chk_fixed(st, st.regs[2], BINFO_SIZE, True, obs, "l1g_out")
        ok = z3.BitVec(f"l1g_ok_{k}", 1)
        clobber_caller_saved(st, f"l1g_{k}")
        st.regs[0] = z3.If(ok == 1, _BV_OK, _BV_NF)
        return True
    if target == "mako_fcr_safe_stop_pred":
        _chk_fixed(st, st.regs[0], L2BINFO_SIZE, False, obs, "ssp_cur")
        _chk_fixed(st, st.regs[2], L2FC_SIZE, False, obs, "ssp_fc")
        _chk_fixed(st, st.regs[3], RCFG_SIZE, False, obs, "ssp_cfg")
        b = z3.BitVec(f"ssp_{k}", 1)
        clobber_caller_saved(st, f"ssp_{k}")
        st.regs[0] = z3.ZeroExt(63, b)
        return True
    if target in ("mako_fcr_load_current", "mako_fcr_walk_unsafe", "mako_fcr_walk_safe"):
        _chk_fixed(st, st.regs[0], IMEL_SIZE, False, obs, f"{target}_el")
        c = z3.BitVec(f"{target}_rc_{k}", 2)
        clobber_caller_saved(st, f"{target}_{k}")
        st.regs[0] = z3.If(c == 0, _BV_OK, z3.If(c == 1, _BV_NF, bv64(MAKO_FCR_ERR_TOO_DEEP)))
        return True
    return False


# ---------------------------------------------------------------------------
# 1-3. Pure leaf helpers
# ---------------------------------------------------------------------------

register_spec(ProofSpec(
    name="mako_imel_slot_ptr",
    postcond=lambda e, s: s.regs[0] == e.regs[0] + bv64(IMEL_BLOCKS) + e.regs[1] * bv64(IMBLK_SIZE),
))

register_spec(ProofSpec(
    name="mako_imel_pend_ptr",
    postcond=lambda e, s: (
        s.regs[0] == e.regs[0] + bv64(IMEL_PEND_BLKS) + e.regs[1] * bv64(IMBLK_SIZE)
    ),
))


def _setup_hzero(st: SymState) -> None:
    st.regs[0] = bv64(0x10000000)
    st.regions.append(MemRegion("h", bv64(0x10000000), bv64(32), writable=False))


def _post_hzero(e: SymState, s: SymState) -> z3.BoolRef:
    all_zero = z3.And(*[load_le(e.mem, bv64(0x10000000 + i * 8), 8) == 0 for i in range(4)])
    return s.regs[0] == z3.If(all_zero, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_imel_hash_is_zero",
    setup=_setup_hzero,
    postcond=_post_hzero,
))


# ---------------------------------------------------------------------------
# 4. mako_imel_init
# ---------------------------------------------------------------------------

def _setup_init(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[2] = bv64(0x30000000)
    st.regs[3] = bv64(0x40000000)
    st.regs[4] = bv64(0x50000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=True),
        MemRegion("cfg", bv64(0x20000000), bv64(RCFG_SIZE), writable=False),
        MemRegion("sc", bv64(0x30000000), bv64(SYSCFG_SIZE), writable=False),
        MemRegion("sr", bv64(0x40000000), bv64(32), writable=False),
        MemRegion("wr", bv64(0x50000000), bv64(32), writable=False),
    ])


def _post_init(_e: SymState, s: SymState) -> z3.BoolRef:
    el = bv64(0x10000000)
    return z3.And(
        s.regs[0] == _BV_OK,
        load_le(s.mem, el + bv64(IMEL_CFG), 8) == bv64(0x20000000),
        load_le(s.mem, el + bv64(IMEL_COUNT), 8) == bv64(1),
        load_le(s.mem, el + bv64(IMEL_NEXT_SLOT), 8) == bv64(1),
        load_le(s.mem, el + bv64(IMEL_HEAD_IDX), 8) == bv64(0),
        load_le(s.mem, el + bv64(IMEL_SAFE_IDX), 8) == bv64(0),
        load_le(s.mem, el + bv64(IMEL_FIN_IDX), 8) == bv64(0),
        load_le(s.mem, el + bv64(IMEL_NEXT_PID), 8) == bv64(1),
        load_le(s.mem, el + bv64(IMEL_SYNCING), 8) == bv64(0),
        load_le(s.mem, el + bv64(IMEL_EL_SYNC_DONE), 8) == bv64(1),
        load_le(s.mem, el + bv64(IMEL_BLOCKS + IMBLK_FLAGS), 8) == bv64(13),
    )


register_spec(ProofSpec(
    name="mako_imel_init",
    setup=_setup_init,
    call_handler=_common_call_handler,
    postcond=_post_init,
))


# ---------------------------------------------------------------------------
# 5-6. mako_imel_find_by_hash & mako_imel_find_by_num
# ---------------------------------------------------------------------------

def _setup_fbh(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
        MemRegion("h", bv64(0x20000000), bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_imel_find_by_hash",
    setup=_setup_fbh,
    call_handler=_common_call_handler,
    loops=[LoopInvariant(
        label=".Lifh_loop",
        invariant=lambda e, s: z3.And(
            _saved_frame_inv(e, s, 48, [19, 20, 21, 22]),
            s.regs[19] == bv64(0x10000000),
            s.regs[20] == bv64(0x20000000),
            z3.ULE(s.regs[21], bv64(MAKO_IMEL_CAP)),
            z3.ULE(s.regs[22], s.regs[21]),
        ),
        variant=lambda _e, s: s.regs[21] - s.regs[22],
        havoc_regs=list(range(19)) + [22],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, s: z3.Or(z3.ULT(s.regs[0], bv64(MAKO_IMEL_CAP)), s.regs[0] == _BV_NF),
))


def _setup_fbn(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regions.append(MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_imel_find_by_num",
    setup=_setup_fbn,
    call_handler=_common_call_handler,
    loops=[LoopInvariant(
        label=".Lifn_loop",
        invariant=lambda e, s: z3.And(
            _saved_frame_inv(e, s, 64, [19, 20, 21, 22, 23]),
            s.regs[19] == bv64(0x10000000),
            z3.ULE(s.regs[22], bv64(MAKO_IMEL_CAP)),
            z3.ULE(s.regs[23], s.regs[22]),
        ),
        variant=lambda _e, s: s.regs[22] - s.regs[23],
        havoc_regs=list(range(19)) + [23],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, s: z3.Or(z3.ULT(s.regs[0], bv64(MAKO_IMEL_CAP)), s.regs[0] == _BV_NF),
))


# ---------------------------------------------------------------------------
# 7-10. mark_pruned, set_syncing, stage_build, new_payload
# ---------------------------------------------------------------------------

def _setup_el_rw(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regions.append(MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_imel_mark_pruned",
    setup=_setup_el_rw,
    call_handler=_common_call_handler,
    postcond=lambda _e, s: z3.Or(s.regs[0] == _BV_OK, s.regs[0] == _BV_NF),
))


def _post_set_syncing(e: SymState, s: SymState) -> z3.BoolRef:
    el = bv64(0x10000000)
    is_sync = e.regs[1] != 0
    return z3.And(
        s.regs[0] == _BV_OK,
        load_le(s.mem, el + bv64(IMEL_SYNCING), 8) == z3.If(is_sync, bv64(1), bv64(0)),
        load_le(s.mem, el + bv64(IMEL_EL_SYNC_DONE), 8) == z3.If(is_sync, bv64(0), bv64(1)),
    )


register_spec(ProofSpec(
    name="mako_imel_set_syncing",
    setup=_setup_el_rw,
    postcond=_post_set_syncing,
))


def _setup_stage_build(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[2] = bv64(0x30000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=True),
        MemRegion("blk", bv64(0x20000000), bv64(IMBLK_SIZE), writable=False),
        MemRegion("pid", bv64(0x30000000), bv64(8), writable=True),
    ])


def _post_stage_build(e: SymState, s: SymState) -> z3.BoolRef:
    el = bv64(0x10000000)
    old_pid = load_le(e.mem, el + bv64(IMEL_NEXT_PID), 8)
    used_pid = z3.If(old_pid == 0, bv64(1), old_pid)
    return z3.And(
        s.regs[0] == _BV_OK,
        load_le(s.mem, bv64(0x30000000), 8) == used_pid,
        load_le(s.mem, el + bv64(IMEL_NEXT_PID), 8) == used_pid + bv64(1),
        load_le(s.mem, el + bv64(IMEL_BUILD_CNT), 8)
        == load_le(e.mem, el + bv64(IMEL_BUILD_CNT), 8) + bv64(1),
    )


register_spec(ProofSpec(
    name="mako_imel_stage_build",
    setup=_setup_stage_build,
    call_handler=_common_call_handler,
    postcond=_post_stage_build,
))


def _setup_new_payload(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=True),
        MemRegion("blk", bv64(0x20000000), bv64(IMBLK_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_imel_new_payload",
    setup=_setup_new_payload,
    call_handler=_common_call_handler,
    postcond=lambda e, s: z3.And(
        z3.Or(s.regs[0] == _BV_VALID, s.regs[0] == _BV_SYNCING, s.regs[0] == _BV_INVALID),
        z3.Implies(
            load_le(e.mem, bv64(0x10000000 + IMEL_SYNCING), 8) != 0,
            s.regs[0] == _BV_SYNCING,
        ),
    ),
))


# ---------------------------------------------------------------------------
# 11-17. clear_canon, reorg_canonical, resolve_head_hash, fcu, get_payload, tags
# ---------------------------------------------------------------------------

register_spec(ProofSpec(
    name="mako_imel_clear_canon",
    setup=_setup_el_rw,
    call_handler=_common_call_handler,
    loops=[LoopInvariant(
        label=".Licc_loop",
        invariant=lambda e, s: z3.And(
            _saved_frame_inv(e, s, 48, [19, 20, 21]),
            s.regs[19] == bv64(0x10000000),
            z3.ULE(s.regs[20], bv64(MAKO_IMEL_CAP)),
            z3.ULE(s.regs[21], s.regs[20]),
        ),
        variant=lambda _e, s: s.regs[20] - s.regs[21],
        havoc_regs=list(range(19)) + [21],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, s: s.regs[0] == _BV_OK,
))

register_spec(ProofSpec(
    name="mako_imel_reorg_canonical",
    setup=_setup_el_rw,
    call_handler=_common_call_handler,
    loops=[LoopInvariant(
        label=".Lirc_loop",
        invariant=lambda e, s: z3.And(
            _saved_frame_inv(e, s, 48, [19, 20, 21]),
            s.regs[19] == bv64(0x10000000),
            z3.ULE(s.regs[21], bv64(MAKO_IMEL_CAP)),
            z3.ULT(e.regs[1], bv64(MAKO_IMEL_CAP)),
        ),
        variant=lambda _e, s: bv64(MAKO_IMEL_CAP) - s.regs[21],
        havoc_regs=list(range(19)) + [20, 21],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, s: s.regs[0] == z3.If(
        z3.ULT(e.regs[1], bv64(MAKO_IMEL_CAP)), _BV_OK, _BV_INV
    ),
))


register_spec(ProofSpec(
    name="mako_imel_resolve_head_hash",
    setup=_setup_fbh,
    call_handler=_common_call_handler,
    postcond=lambda _e, s: z3.Or(z3.ULT(s.regs[0], bv64(MAKO_IMEL_CAP)), s.regs[0] == _BV_NF),
))


def _setup_fcu(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    use_b = z3.BitVec("fcu_use_b", 1)
    st.regs[2] = z3.If(use_b == 1, bv64(0x30000000), bv64(0))
    st.regs[3] = z3.If(use_b == 1, bv64(0x40000000), bv64(0))
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=True),
        MemRegion("fcu", bv64(0x20000000), bv64(FCU_SIZE), writable=False),
        MemRegion("blk", bv64(0x30000000), bv64(IMBLK_SIZE), writable=False),
        MemRegion("pid", bv64(0x40000000), bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_imel_fcu",
    setup=_setup_fcu,
    call_handler=_common_call_handler,
    postcond=lambda e, s: z3.And(
        z3.Or(s.regs[0] == _BV_VALID, s.regs[0] == _BV_SYNCING, s.regs[0] == _BV_INVALID),
        z3.Implies(
            load_le(e.mem, bv64(0x10000000 + IMEL_SYNCING), 8) != 0,
            s.regs[0] == _BV_SYNCING,
        ),
    ),
))


def _setup_get_payload(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[2] = bv64(0x20000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=True),
        MemRegion("out", bv64(0x20000000), bv64(IMBLK_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_imel_get_payload",
    setup=_setup_get_payload,
    call_handler=_common_call_handler,
    loops=[LoopInvariant(
        label=".Ligp_loop",
        invariant=lambda e, s: z3.And(
            _saved_frame_inv(e, s, 48, [19, 20, 21, 22]),
            s.regs[19] == bv64(0x10000000),
            s.regs[20] == e.regs[1],
            s.regs[20] != bv64(0),
            s.regs[21] == bv64(0x20000000),
            z3.ULE(s.regs[22], bv64(MAKO_IMEL_BUILD_CAP)),
        ),
        variant=lambda _e, s: bv64(MAKO_IMEL_BUILD_CAP) - s.regs[22],
        havoc_regs=list(range(19)) + [22],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda e, s: z3.And(
        z3.Or(s.regs[0] == _BV_OK, s.regs[0] == _BV_NF),
        z3.Implies(e.regs[1] == 0, s.regs[0] == _BV_NF),
    ),
))

register_spec(ProofSpec(
    name="mako_imel_resolve_tag",
    setup=_setup_fbn,
    call_handler=_common_call_handler,
    postcond=lambda e, s: z3.And(
        z3.Or(z3.ULT(s.regs[0], bv64(MAKO_IMEL_CAP)), s.regs[0] == _BV_NF),
        z3.Implies(z3.UGT(e.regs[1], bv64(MAKO_BLK_TAG_GENESIS)), s.regs[0] == _BV_NF),
    ),
))


def _setup_tag_out(out_sz: int):
    def _setup(st: SymState) -> None:
        _pin_stack(st)
        st.regs[0] = bv64(0x10000000)
        st.regs[3] = bv64(0x20000000)
        st.regions.extend([
            MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
            MemRegion("out", bv64(0x20000000), bv64(out_sz), writable=True),
        ])
    return _setup


for _fn, _sz in [
    ("mako_imel_get_block_by_tag", IMBLK_SIZE),
    ("mako_engq_l2_block_info", L2BINFO_SIZE),
    ("mako_engq_system_config", SYSCFG_SIZE),
]:
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_tag_out(_sz),
        call_handler=_common_call_handler,
        postcond=lambda _e, s: z3.Or(s.regs[0] == _BV_OK, s.regs[0] == _BV_NF),
    ))


# ---------------------------------------------------------------------------
# 20-22. output_at_block, sync_status, apply_sync_update
# ---------------------------------------------------------------------------

def _setup_output_at_block(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    fb_ok = z3.BitVec("oq_fb_ok", 1)
    etq_ok = z3.BitVec("oq_etq_ok", 1)
    st.regs[4] = z3.If(fb_ok == 1, bv64(0x30000000), bv64(0))
    st.regs[5] = z3.If(etq_ok == 1, bv64(0x40000000), bv64(0))
    st.regs[6] = bv64(0x50000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
        MemRegion("cfg", bv64(0x20000000), bv64(RCFG_SIZE), writable=False),
        MemRegion("fb", bv64(0x30000000), bv64(32), writable=False),
        MemRegion("etq", bv64(0x40000000), bv64(ETQ_SIZE), writable=False),
        MemRegion("out", bv64(0x50000000), bv64(ENGQ_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_engq_output_at_block",
    setup=_setup_output_at_block,
    call_handler=_common_call_handler,
    postcond=lambda _e, s: z3.Or(s.regs[0] == _BV_OK, s.regs[0] == _BV_NF, s.regs[0] == _BV_INV),
))


def _setup_sync_status(st: SymState) -> None:
    _pin_stack(st)
    for r, base, sz, wr in [
        (0, 0x10000000, ENG_SIZE, False),
        (1, 0x20000000, BINFO_SIZE, False),
        (2, 0x30000000, BINFO_SIZE, False),
        (3, 0x40000000, BINFO_SIZE, False),
        (4, 0x50000000, BINFO_SIZE, False),
        (5, 0x60000000, SYNC_SIZE, True),
    ]:
        st.regs[r] = bv64(base)
        st.regions.append(MemRegion(f"ss_{r}", bv64(base), bv64(sz), writable=wr))


register_spec(ProofSpec(
    name="mako_engq_sync_status",
    setup=_setup_sync_status,
    call_handler=_common_call_handler,
    postcond=lambda _e, s: s.regs[0] == _BV_OK,
))


def _setup_maybe_copy128(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    has_src = z3.BitVec("mc128_has", 1)
    st.regs[1] = z3.If(has_src == 1, bv64(0x20000000), bv64(0))
    st.path_conds.append(z3.Implies(st.regs[2] != bv64(0), has_src == 1))
    st.regions.extend([
        MemRegion("dst", bv64(0x10000000), bv64(L2BINFO_SIZE), writable=True),
        MemRegion("src", bv64(0x20000000), bv64(L2BINFO_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_engq_maybe_copy128",
    setup=_setup_maybe_copy128,
    call_handler=_common_call_handler,
    postcond=lambda _e, s: s.regs[0] == _BV_OK,
))


def _setup_eff_num(st: SymState) -> None:
    st.regs[0] = bv64(0x10000000)
    idx = z3.BitVec("een_idx", 2)
    st.regs[1] = z3.ZeroExt(62, idx) * bv64(L2BINFO_SIZE)
    has_opt = z3.BitVec("een_has", 1)
    st.regs[3] = z3.If(has_opt == 1, bv64(0x20000000), bv64(0))
    st.regions.extend([
        MemRegion("eng", bv64(0x10000000), bv64(ENG_SIZE), writable=False),
        MemRegion("opt", bv64(0x20000000), bv64(L2BINFO_SIZE), writable=False),
    ])


def _post_eff_num(e: SymState, s: SymState) -> z3.BoolRef:
    bit, opt = e.regs[2], e.regs[3]
    cur_n = load_le(e.mem, bv64(0x10000000) + e.regs[1] + bv64(L2BINFO_NUMBER), 8)
    opt_n = load_le(e.mem, bv64(0x20000000 + L2BINFO_NUMBER), 8)
    bad = z3.And(bit != 0, opt == 0)
    return z3.And(
        s.regs[0] == z3.If(bad, _BV_INV, _BV_OK),
        s.regs[1] == z3.If(bad, bv64(0), z3.If(bit != 0, opt_n, cur_n)),
    )


register_spec(ProofSpec(
    name="mako_engq_eff_num",
    setup=_setup_eff_num,
    postcond=_post_eff_num,
))


def _setup_apply_sync(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regions.append(MemRegion("eng", bv64(0x10000000), bv64(ENG_SIZE), writable=True))
    for i, base in enumerate([0x20000000, 0x30000000, 0x40000000, 0x50000000]):
        b = z3.BitVec(f"asu_p_{i}", 1)
        st.regs[2 + i] = z3.If(b == 1, bv64(base), bv64(0))
        st.regions.append(MemRegion(f"b_{i}", bv64(base), bv64(L2BINFO_SIZE), writable=False))


def _post_apply_sync(e: SymState, s: SymState) -> z3.BoolRef:
    eng = bv64(0x10000000)
    mask = e.regs[1]
    u_ok = z3.Or((mask & bv64(1)) == 0, e.regs[2] != 0)
    ls_ok = z3.Or((mask & bv64(2)) == 0, e.regs[3] != 0)
    s_ok = z3.Or((mask & bv64(4)) == 0, e.regs[4] != 0)
    f_ok = z3.Or((mask & bv64(8)) == 0, e.regs[5] != 0)
    u_n = z3.If((mask & bv64(1)) != 0,
                load_le(e.mem, bv64(0x20000000 + L2BINFO_NUMBER), 8),
                load_le(e.mem, eng + bv64(ENG_UNSAFE_HEAD + L2BINFO_NUMBER), 8))
    ls_n = z3.If((mask & bv64(2)) != 0,
                 load_le(e.mem, bv64(0x30000000 + L2BINFO_NUMBER), 8),
                 load_le(e.mem, eng + bv64(ENG_LOCAL_SAFE_HEAD + L2BINFO_NUMBER), 8))
    s_n = z3.If((mask & bv64(4)) != 0,
                load_le(e.mem, bv64(0x40000000 + L2BINFO_NUMBER), 8),
                load_le(e.mem, eng + bv64(ENG_SAFE_HEAD + L2BINFO_NUMBER), 8))
    f_n = z3.If((mask & bv64(8)) != 0,
                load_le(e.mem, bv64(0x50000000 + L2BINFO_NUMBER), 8),
                load_le(e.mem, eng + bv64(ENG_FINALIZED_HEAD + L2BINFO_NUMBER), 8))
    valid = z3.And(
        (mask & bv64(~15 & 0xFFFFFFFFFFFFFFFF)) == 0,
        u_ok, ls_ok, s_ok, f_ok,
        z3.ULE(f_n, s_n), z3.ULE(s_n, ls_n), z3.ULE(ls_n, u_n),
    )
    return s.regs[0] == z3.If(valid, _BV_OK, _BV_INV)


register_spec(ProofSpec(
    name="mako_engq_apply_sync_update",
    setup=_setup_apply_sync,
    call_handler=_common_call_handler,
    postcond=_post_apply_sync,
))


# ---------------------------------------------------------------------------
# 23-31. ForkchoiceState reconciliation & find_starting_forkchoice
# ---------------------------------------------------------------------------

def _setup_binfo_eq(st: SymState) -> None:
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regions.extend([
        MemRegion("a", bv64(0x10000000), bv64(BINFO_SIZE), writable=False),
        MemRegion("b", bv64(0x20000000), bv64(BINFO_SIZE), writable=False),
    ])


def _post_binfo_eq(e: SymState, s: SymState) -> z3.BoolRef:
    eq = z3.And(*[
        load_le(e.mem, bv64(0x10000000 + i * 8), 8) == load_le(e.mem, bv64(0x20000000 + i * 8), 8)
        for i in range(10)
    ])
    return s.regs[0] == z3.If(eq, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_fcr_binfo_eq",
    setup=_setup_binfo_eq,
    postcond=_post_binfo_eq,
))


def _setup_hydrate_or_cp(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    has_cp = z3.BitVec("hoc_has_cp", 1)
    st.regs[2] = z3.If(has_cp == 1, bv64(0x20000000), bv64(0))
    st.regs[4] = bv64(0x30000000)
    st.regs[5] = bv64(0x40000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
        MemRegion("cp", bv64(0x20000000), bv64(FCR_SIZE), writable=False),
        MemRegion("out", bv64(0x30000000), bv64(L2BINFO_SIZE), writable=True),
        MemRegion("used", bv64(0x40000000), bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fcr_hydrate_or_cp",
    setup=_setup_hydrate_or_cp,
    call_handler=_common_call_handler,
    postcond=lambda e, s: z3.And(
        z3.Or(s.regs[0] == _BV_OK, s.regs[0] == _BV_NF,
              s.regs[0] == bv64(MAKO_FCR_ERR_CP_MISMATCH)),
        z3.Implies(z3.UGE(e.regs[1], bv64(MAKO_IMEL_CAP)), s.regs[0] == _BV_NF),
    ),
))


def _setup_earliest_unpruned(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[2] = bv64(0x20000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
        MemRegion("out", bv64(0x20000000), bv64(L2BINFO_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fcr_find_earliest_unpruned",
    setup=_setup_earliest_unpruned,
    call_handler=_common_call_handler,
    loops=[LoopInvariant(
        label=".Lfeu_loop",
        invariant=lambda e, s: z3.And(
            _saved_frame_inv(e, s, 80, [19, 20, 21, 22, 23, 24, 25]),
            s.regs[19] == bv64(0x10000000),
            s.regs[21] == bv64(0x20000000),
            z3.ULE(s.regs[20], s.regs[22]),
            z3.ULT(s.regs[24], bv64(MAKO_IMEL_CAP)),
        ),
        variant=lambda _e, s: s.regs[22] - s.regs[20],
        havoc_regs=list(range(19)) + [20, 22, 23, 24, 25],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, s: z3.Or(
        s.regs[0] == _BV_OK, s.regs[0] == _BV_NF, s.regs[0] == bv64(MAKO_FCR_ERR_NO_UNPRUNED)
    ),
))


def _setup_load_current(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    has_cp = z3.BitVec("lc_has_cp", 1)
    st.regs[2] = z3.If(has_cp == 1, bv64(0x30000000), bv64(0))
    st.regs[3] = bv64(0x40000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
        MemRegion("cfg", bv64(0x20000000), bv64(RCFG_SIZE), writable=False),
        MemRegion("cp", bv64(0x30000000), bv64(FCR_SIZE), writable=False),
        MemRegion("out", bv64(0x40000000), bv64(L2FC_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fcr_load_current",
    setup=_setup_load_current,
    call_handler=_common_call_handler,
    postcond=lambda _e, s: z3.Or(
        s.regs[0] == _BV_OK, s.regs[0] == _BV_NF,
        s.regs[0] == bv64(MAKO_FCR_ERR_CP_MISMATCH),
        s.regs[0] == bv64(MAKO_FCR_ERR_NO_UNPRUNED),
    ),
))


def _post_sat_5x(e: SymState, s: SymState) -> z3.BoolRef:
    w_ext = z3.ZeroExt(4, e.regs[0])
    prod = w_ext * z3.BitVecVal(5, 68)
    expected = z3.If(
        z3.UGT(prod, z3.BitVecVal(0xFFFFFFFFFFFFFFFF, 68)),
        bv64(0xFFFFFFFFFFFFFFFF),
        z3.Extract(63, 0, prod),
    )
    return s.regs[0] == expected


register_spec(ProofSpec(
    name="mako_fcr_sat_5x",
    postcond=_post_sat_5x,
))


def _setup_walk_unsafe(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[3] = bv64(0x30000000)
    st.regs[4] = bv64(0x40000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
        MemRegion("l1c", bv64(0x20000000), bv64(L1C_SIZE), writable=True),
        MemRegion("cfg", bv64(0x30000000), bv64(RCFG_SIZE), writable=False),
        MemRegion("fc", bv64(0x40000000), bv64(L2FC_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fcr_walk_unsafe",
    setup=_setup_walk_unsafe,
    call_handler=_common_call_handler,
    loops=[LoopInvariant(
        label=".Lfwu_loop",
        invariant=lambda e, s: z3.And(
            _saved_frame_inv(e, s, 160, [19, 20, 21, 22, 23, 24, 25, 26]),
            s.regs[19] == bv64(0x10000000),
            s.regs[20] == bv64(0x20000000),
            s.regs[22] == bv64(0x40000000),
            z3.ULE(s.regs[25], bv64(MAKO_IMEL_CAP)),
        ),
        variant=lambda _e, s: bv64(MAKO_IMEL_CAP) - s.regs[25],
        havoc_regs=list(range(19)) + [25, 26],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, s: z3.Or(
        s.regs[0] == _BV_OK, s.regs[0] == _BV_NF,
        s.regs[0] == bv64(MAKO_FCR_ERR_MISMATCH_FIN),
        s.regs[0] == bv64(MAKO_FCR_ERR_TOO_DEEP),
        s.regs[0] == bv64(MAKO_FCR_ERR_FIN_NONCANON),
    ),
))


def _setup_safe_stop_pred(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[2] = bv64(0x20000000)
    st.regs[3] = bv64(0x30000000)
    st.regions.extend([
        MemRegion("cur", bv64(0x10000000), bv64(L2BINFO_SIZE), writable=False),
        MemRegion("fc", bv64(0x20000000), bv64(L2FC_SIZE), writable=False),
        MemRegion("cfg", bv64(0x30000000), bv64(RCFG_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_fcr_safe_stop_pred",
    setup=_setup_safe_stop_pred,
    call_handler=_common_call_handler,
    postcond=lambda e, s: z3.And(
        z3.Or(s.regs[0] == bv64(0), s.regs[0] == bv64(1)),
        z3.Implies(
            z3.ULT(load_le(e.mem, bv64(0x10000000 + L2BINFO_L1_NUMBER), 8), e.regs[1]),
            s.regs[0] == bv64(1),
        ),
    ),
))


def _setup_walk_safe(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[2] = bv64(0x30000000)
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
        MemRegion("cfg", bv64(0x20000000), bv64(RCFG_SIZE), writable=False),
        MemRegion("fc", bv64(0x30000000), bv64(L2FC_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fcr_walk_safe",
    setup=_setup_walk_safe,
    call_handler=_common_call_handler,
    loops=[LoopInvariant(
        label=".Lfws_loop",
        invariant=lambda e, s: z3.And(
            _saved_frame_inv(e, s, 192, [19, 20, 21, 22, 23, 24]),
            s.regs[19] == bv64(0x10000000),
            s.regs[20] == bv64(0x20000000),
            s.regs[21] == bv64(0x30000000),
            z3.ULE(s.regs[23], bv64(MAKO_IMEL_CAP)),
        ),
        variant=lambda _e, s: bv64(MAKO_IMEL_CAP) - s.regs[23],
        havoc_regs=list(range(19)) + [23],
        havoc_mem=True,
        havoc_sp=True,
    )],
    postcond=lambda _e, s: z3.Or(s.regs[0] == _BV_OK, s.regs[0] == _BV_NF),
))


def _setup_find_starting_fc(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(0x10000000)
    st.regs[1] = bv64(0x20000000)
    st.regs[3] = bv64(0x30000000)
    has_cp = z3.BitVec("fsfc_has_cp", 1)
    has_eng = z3.BitVec("fsfc_has_eng", 1)
    st.regs[4] = z3.If(has_cp == 1, bv64(0x40000000), bv64(0))
    st.regs[5] = bv64(0x50000000)
    st.regs[6] = z3.If(has_eng == 1, bv64(0x60000000), bv64(0))
    st.regions.extend([
        MemRegion("el", bv64(0x10000000), bv64(IMEL_SIZE), writable=False),
        MemRegion("l1c", bv64(0x20000000), bv64(L1C_SIZE), writable=True),
        MemRegion("cfg", bv64(0x30000000), bv64(RCFG_SIZE), writable=False),
        MemRegion("cp", bv64(0x40000000), bv64(FCR_SIZE), writable=False),
        MemRegion("out", bv64(0x50000000), bv64(L2FC_SIZE), writable=True),
        MemRegion("eng", bv64(0x60000000), bv64(ENG_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_fcr_find_starting_fc",
    setup=_setup_find_starting_fc,
    call_handler=_common_call_handler,
    postcond=lambda e, s: z3.And(
        z3.Or(s.regs[0] == _BV_OK, s.regs[0] == _BV_NF,
              s.regs[0] == bv64(MAKO_FCR_ERR_TOO_DEEP)),
        z3.Implies(
            z3.And(s.regs[0] == _BV_OK, e.regs[6] != 0),
            z3.And(
                load_le(s.mem, bv64(0x60000000 + ENG_EL_SYNC_DONE), 8) == bv64(1),
                load_le(s.mem, bv64(0x60000000 + ENG_NEED_RESET), 8) == bv64(0),
            ),
        ),
    ),
))
