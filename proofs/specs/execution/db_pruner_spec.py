"""Formal verification specs for MakoHistoryPruner (src/execution/db/pruner.S).

Machine-checked Z3 proofs over assembled AArch64 machine words for all 26 functions:
  - mako_db_pruner_cfg_default, mako_db_pruner_cfg_validate,
  - mako_db_pruner_stats_reset, mako_db_pruner_stats_merge,
  - mako_db_pruner_init, mako_db_pruner_set_floor_pin, mako_db_pruner_clear_floor_pin,
  - mako_db_pruner_set_paused, mako_db_pruner_set_config, mako_db_pruner_now_ns,
  - mako_db_pruner_effective_window, mako_db_pruner_target_earliest,
  - mako_db_pruner_batch_end, mako_db_pruner_plan, mako_db_pruner_should_run,
  - mako_db_pruner_prune_hist_step, mako_db_pruner_prune_trie_step,
  - mako_db_pruner_prune_batch, mako_db_pruner_check_compaction,
  - mako_db_pruner_record_run, mako_db_pruner_exec_batches,
  - mako_db_pruner_apply_compaction_flag, mako_db_pruner_run,
  - mako_db_pruner_tick, mako_db_pruner_verify_window_safety, mako_db_pruner_backlog.
"""
from __future__ import annotations

import z3
from aarch64_sem import BV8, BV64, MemRegion, SymMem, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

# Error codes (include/mako/errno.inc)
_MAKO_OK = 0
_MAKO_ERR_INVALID = (1 << 64) - 1
_MAKO_ERR_IO = (1 << 64) - 12

# MakoProofHistory / MakoTrieHistory shared header layout (64 bytes)
_H_ENTRIES = 0
_H_CAP = 8
_H_LEN = 16
_H_EARLIEST = 24
_H_LATEST = 32
_H_HAS_WIN = 40
_H_PRUNED = 48
_H_SIZE = 64

# MakoPruneConfig layout (64 bytes)
_PRUNE_DEFAULT_BATCH = 2000
_PRUNE_CFG_F_FLOOR_PIN = 1
_PRUNE_CFG_F_STRICT_SYNC = 2
_PRUNE_CFG_F_VALID_MASK = 3

_CFG_RETENTION = 0
_CFG_BATCH_SIZE = 8
_CFG_MIN_BLOCKS = 16
_CFG_MAX_PER_RUN = 24
_CFG_MIN_TIME_NS = 32
_CFG_COMPACT_THR = 40
_CFG_FLOOR_PIN = 48
_CFG_FLAGS = 56
_CFG_SIZE = 64

# MakoPruneRunStats layout (96 bytes)
_OUT_F_RAN = 1
_OUT_F_CAPPED = 2
_OUT_F_COMPACT_DUE = 4
_OUT_F_PIN_CLAMPED = 8
_OUT_F_SKIPPED = 16

_ST_START_BLK = 0
_ST_END_BLK = 8
_ST_TARGET_BLK = 16
_ST_BLOCKS_PRUNED = 24
_ST_BATCHES = 32
_ST_HIST_PRUNED = 40
_ST_TRIE_PRUNED = 48
_ST_TOTAL_ENTRIES = 56
_ST_DURATION_NS = 64
_ST_DEAD_WAL = 72
_ST_FLAGS = 80
_ST_REMAINING = 88
_ST_SIZE = 96

# MakoPruneWindow layout (32 bytes)
_WIN_F_HIST = 1
_WIN_F_TRIE = 2
_WIN_F_MISMATCH = 4

_WIN_EARLIEST = 0
_WIN_LATEST = 8
_WIN_HAS = 16
_WIN_FLAGS = 24
_WIN_SIZE = 32

# MakoPrunePlan layout (48 bytes)
_PLAN_F_NEEDED = 1
_PLAN_START = 0
_PLAN_RUN_END = 8
_PLAN_FULL_TARGET = 16
_PLAN_LATEST = 24
_PLAN_REMAINING = 32
_PLAN_FLAGS = 40
_PLAN_SIZE = 48

# MakoHistoryPruner layout (192 bytes)
_P_HIST = 0
_P_TRIE_HIST = 8
_P_KV = 16
_P_IO = 24
_P_CFG = 32
_P_HAS_RUN = 96
_P_LAST_HEAD = 104
_P_LAST_NS = 112
_P_WATERMARK = 120
_P_TOTAL_RUNS = 128
_P_TOTAL_BATCHES = 136
_P_TOTAL_BLOCKS = 144
_P_TOTAL_HIST = 152
_P_TOTAL_TRIE = 160
_P_TOTAL_SKIPS = 168
_P_PAUSED = 176
_P_RESERVED = 184
_P_SIZE = 192

_U64_MAX = (1 << 64) - 1
_P_BASE = 0x100000
_CFG_BASE = 0x110000
_ST_BASE = 0x120000
_ST2_BASE = 0x130000
_WIN_BASE = 0x140000
_PLAN_BASE = 0x150000
_HIST_BASE = 0x160000
_TRIE_BASE = 0x170000
_KV_BASE = 0x180000
_IO_BASE = 0x190000
_OUT_U64_BASE = 0x1A0000


def _sat_add(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), bv64(_U64_MAX), s)


def _sat_sub(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.UGE(a, b), a - b, bv64(0))


def _umin(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULE(a, b), a, b)


def _umax(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.UGE(a, b), a, b)


def _havoc_preserve_stack(st: SymState, tag: str, frame_bytes: int) -> None:
    """Havoc heap memory while preserving the caller's saved stack frame."""
    saved = [(st.sp + bv64(off), load_le(st.mem, st.sp + bv64(off), 8))
             for off in range(0, frame_bytes, 8)]
    st.mem = SymMem(z3.Array(f"mem_{tag}_{st.pc:x}_{st.steps}", BV64, BV8))
    for addr, val in saved:
        st.mem = store_le(st.mem, addr, val, 8)


def _havoc_preserve_region(st: SymState, tag: str, base: int, size: int, frame_bytes: int) -> None:
    """Havoc memory while preserving stack frame and one caller-owned struct."""
    fresh = z3.Array(f"mem_{tag}_{st.pc:x}", BV64, BV8)
    old = st.mem
    new_arr = fresh
    for off in range(0, frame_bytes, 8):
        addr = st.sp + bv64(off)
        new_arr = store_le(new_arr, addr, load_le(old, addr, 8), 8)
    for off in range(0, size, 8):
        addr = bv64(base + off)
        new_arr = store_le(new_arr, addr, load_le(old, addr, 8), 8)
    st.mem = SymMem(new_arr)


# =============================================================================
# 1. mako_db_pruner_cfg_default
# =============================================================================
def _setup_cfg_default(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_CFG_SIZE), writable=True))


def _pre_cfg_default(st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_CFG_BASE))


def _post_cfg_default(entry: SymState, st: SymState) -> z3.BoolRef:
    cfg = entry.regs[0]
    ret_blks = entry.regs[1]
    is_null = cfg == bv64(0)
    ok_mem = z3.And(
        load_le(st.mem, cfg + bv64(_CFG_RETENTION), 8) == ret_blks,
        load_le(st.mem, cfg + bv64(_CFG_BATCH_SIZE), 8) == bv64(_PRUNE_DEFAULT_BATCH),
        load_le(st.mem, cfg + bv64(_CFG_MIN_BLOCKS), 8) == bv64(0),
        load_le(st.mem, cfg + bv64(_CFG_MAX_PER_RUN), 8) == bv64(0),
        load_le(st.mem, cfg + bv64(_CFG_MIN_TIME_NS), 8) == bv64(0),
        load_le(st.mem, cfg + bv64(_CFG_COMPACT_THR), 8) == bv64(0),
        load_le(st.mem, cfg + bv64(_CFG_FLOOR_PIN), 8) == bv64(0),
        load_le(st.mem, cfg + bv64(_CFG_FLAGS), 8) == bv64(0),
    )
    return z3.If(is_null, st.regs[0] == bv64(_MAKO_ERR_INVALID),
                 z3.And(st.regs[0] == bv64(_MAKO_OK), ok_mem))


register_spec(ProofSpec(
    name="mako_db_pruner_cfg_default",
    setup=_setup_cfg_default,
    precond=_pre_cfg_default,
    postcond=_post_cfg_default,
))


# =============================================================================
# 2. mako_db_pruner_cfg_validate
# =============================================================================
def _setup_cfg_validate(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_CFG_SIZE), writable=False))


def _pre_cfg_validate(st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_CFG_BASE))


def _post_cfg_validate(entry: SymState, st: SymState) -> z3.BoolRef:
    cfg = entry.regs[0]
    bs = load_le(entry.mem, bv64(_CFG_BASE + _CFG_BATCH_SIZE), 8)
    fl = load_le(entry.mem, bv64(_CFG_BASE + _CFG_FLAGS), 8)
    valid = z3.And(
        cfg != bv64(0),
        bs != bv64(0),
        (fl & ~bv64(_PRUNE_CFG_F_VALID_MASK)) == bv64(0),
    )
    return st.regs[0] == z3.If(valid, bv64(_MAKO_OK), bv64(_MAKO_ERR_INVALID))


register_spec(ProofSpec(
    name="mako_db_pruner_cfg_validate",
    setup=_setup_cfg_validate,
    precond=_pre_cfg_validate,
    postcond=_post_cfg_validate,
))


# =============================================================================
# 3. mako_db_pruner_stats_reset
# =============================================================================
def _setup_stats_reset(st: SymState) -> None:
    st.regions.append(MemRegion("stats", bv64(_ST_BASE), bv64(_ST_SIZE), writable=True))


def _pre_stats_reset(st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_ST_BASE))


def _post_stats_reset(entry: SymState, st: SymState) -> z3.BoolRef:
    p = entry.regs[0]
    zeroed = z3.And(*[load_le(st.mem, p + bv64(off), 8) == bv64(0)
                      for off in range(0, _ST_SIZE, 8)])
    return z3.If(p == bv64(0), st.regs[0] == bv64(_MAKO_ERR_INVALID),
                 z3.And(st.regs[0] == bv64(_MAKO_OK), zeroed))


register_spec(ProofSpec(
    name="mako_db_pruner_stats_reset",
    setup=_setup_stats_reset,
    precond=_pre_stats_reset,
    postcond=_post_stats_reset,
))


# =============================================================================
# 4. mako_db_pruner_stats_merge
# =============================================================================
def _setup_stats_merge(st: SymState) -> None:
    st.regions.append(MemRegion("dst", bv64(_ST_BASE), bv64(_ST_SIZE), writable=True))
    st.regions.append(MemRegion("batch", bv64(_ST2_BASE), bv64(_ST_SIZE), writable=False))


def _pre_stats_merge(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_ST_BASE)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_ST2_BASE)),
    )


def _post_stats_merge(entry: SymState, st: SymState) -> z3.BoolRef:
    dst, b = entry.regs[0], entry.regs[1]
    bad = z3.Or(dst == bv64(0), b == bv64(0))
    em, sm = entry.mem, st.mem
    d_fl = load_le(em, bv64(_ST_BASE + _ST_FLAGS), 8)
    b_fl = load_le(em, bv64(_ST2_BASE + _ST_FLAGS), 8)
    d_ran = (d_fl & bv64(_OUT_F_RAN)) != bv64(0)
    b_ran = (b_fl & bv64(_OUT_F_RAN)) != bv64(0)
    d_s = load_le(em, bv64(_ST_BASE + _ST_START_BLK), 8)
    d_e = load_le(em, bv64(_ST_BASE + _ST_END_BLK), 8)
    b_s = load_le(em, bv64(_ST2_BASE + _ST_START_BLK), 8)
    b_e = load_le(em, bv64(_ST2_BASE + _ST_END_BLK), 8)
    exp_s = z3.If(b_ran, z3.If(d_ran, _umin(d_s, b_s), b_s), d_s)
    exp_e = z3.If(b_ran, z3.If(d_ran, _umax(d_e, b_e), b_e), d_e)
    d_tgt = load_le(em, bv64(_ST_BASE + _ST_TARGET_BLK), 8)
    b_tgt = load_le(em, bv64(_ST2_BASE + _ST_TARGET_BLK), 8)
    exp_ok = z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(sm, bv64(_ST_BASE + _ST_START_BLK), 8) == exp_s,
        load_le(sm, bv64(_ST_BASE + _ST_END_BLK), 8) == exp_e,
        load_le(sm, bv64(_ST_BASE + _ST_TARGET_BLK), 8) == _umax(d_tgt, b_tgt),
        load_le(sm, bv64(_ST_BASE + _ST_BLOCKS_PRUNED), 8)
        == _sat_add(load_le(em, bv64(_ST_BASE + _ST_BLOCKS_PRUNED), 8),
                    load_le(em, bv64(_ST2_BASE + _ST_BLOCKS_PRUNED), 8)),
        load_le(sm, bv64(_ST_BASE + _ST_BATCHES), 8)
        == _sat_add(load_le(em, bv64(_ST_BASE + _ST_BATCHES), 8),
                    load_le(em, bv64(_ST2_BASE + _ST_BATCHES), 8)),
        load_le(sm, bv64(_ST_BASE + _ST_HIST_PRUNED), 8)
        == _sat_add(load_le(em, bv64(_ST_BASE + _ST_HIST_PRUNED), 8),
                    load_le(em, bv64(_ST2_BASE + _ST_HIST_PRUNED), 8)),
        load_le(sm, bv64(_ST_BASE + _ST_TRIE_PRUNED), 8)
        == _sat_add(load_le(em, bv64(_ST_BASE + _ST_TRIE_PRUNED), 8),
                    load_le(em, bv64(_ST2_BASE + _ST_TRIE_PRUNED), 8)),
        load_le(sm, bv64(_ST_BASE + _ST_TOTAL_ENTRIES), 8)
        == _sat_add(load_le(em, bv64(_ST_BASE + _ST_TOTAL_ENTRIES), 8),
                    load_le(em, bv64(_ST2_BASE + _ST_TOTAL_ENTRIES), 8)),
        load_le(sm, bv64(_ST_BASE + _ST_DURATION_NS), 8)
        == _sat_add(load_le(em, bv64(_ST_BASE + _ST_DURATION_NS), 8),
                    load_le(em, bv64(_ST2_BASE + _ST_DURATION_NS), 8)),
        load_le(sm, bv64(_ST_BASE + _ST_DEAD_WAL), 8)
        == load_le(em, bv64(_ST2_BASE + _ST_DEAD_WAL), 8),
        load_le(sm, bv64(_ST_BASE + _ST_FLAGS), 8) == (d_fl | b_fl),
        load_le(sm, bv64(_ST_BASE + _ST_REMAINING), 8)
        == load_le(em, bv64(_ST2_BASE + _ST_REMAINING), 8),
    )
    return z3.If(bad, st.regs[0] == bv64(_MAKO_ERR_INVALID), exp_ok)


register_spec(ProofSpec(
    name="mako_db_pruner_stats_merge",
    setup=_setup_stats_merge,
    precond=_pre_stats_merge,
    postcond=_post_stats_merge,
))


# =============================================================================
# 5. mako_db_pruner_init
# =============================================================================
def _setup_init(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", bv64(_CFG_BASE), bv64(_CFG_SIZE), writable=False))


def _pre_init(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[5] == bv64(0), st.regs[5] == bv64(_CFG_BASE)),
    )


def _call_init(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_cfg_validate":
        obs.append(("cfg_validate_arg",
                    z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_CFG_BASE))))
        rc = z3.BitVec(f"cfg_val_rc_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        clobber_caller_saved(st, "cfg_val")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_init(entry: SymState, st: SymState) -> z3.BoolRef:
    p, h, th, kv, io, cfg = (entry.regs[i] for i in range(6))
    arg_bad = z3.Or(
        p == bv64(0),
        cfg == bv64(0),
        z3.And(h == bv64(0), th == bv64(0)),
        z3.And(kv != bv64(0), h == bv64(0)),
    )
    sm, em = st.mem, entry.mem
    ok_state = z3.And(
        load_le(sm, bv64(_P_BASE + _P_HIST), 8) == h,
        load_le(sm, bv64(_P_BASE + _P_TRIE_HIST), 8) == th,
        load_le(sm, bv64(_P_BASE + _P_KV), 8) == kv,
        load_le(sm, bv64(_P_BASE + _P_IO), 8) == io,
        *[load_le(sm, bv64(_P_BASE + _P_CFG + off), 8)
          == load_le(em, bv64(_CFG_BASE + off), 8)
          for off in range(0, _CFG_SIZE, 8)],
        *[load_le(sm, bv64(_P_BASE + off), 8) == bv64(0)
          for off in range(_P_HAS_RUN, _P_SIZE, 8)],
    )
    return z3.If(
        arg_bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(
            st.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.And(st.regs[0] == bv64(_MAKO_OK), ok_state),
        ),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_init",
    setup=_setup_init,
    precond=_pre_init,
    postcond=_post_init,
    call_handler=_call_init,
))


# =============================================================================
# 6. mako_db_pruner_set_floor_pin
# =============================================================================
def _setup_p_rw(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=True))


def _pre_p_nullable(st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE))


def _post_set_pin(entry: SymState, st: SymState) -> z3.BoolRef:
    p, pin = entry.regs[0], entry.regs[1]
    old_fl = load_le(entry.mem, bv64(_P_BASE + _P_CFG + _CFG_FLAGS), 8)
    ok = z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(st.mem, bv64(_P_BASE + _P_CFG + _CFG_FLOOR_PIN), 8) == pin,
        load_le(st.mem, bv64(_P_BASE + _P_CFG + _CFG_FLAGS), 8)
        == (old_fl | bv64(_PRUNE_CFG_F_FLOOR_PIN)),
    )
    return z3.If(p == bv64(0), st.regs[0] == bv64(_MAKO_ERR_INVALID), ok)


register_spec(ProofSpec(
    name="mako_db_pruner_set_floor_pin",
    setup=_setup_p_rw,
    precond=_pre_p_nullable,
    postcond=_post_set_pin,
))


# =============================================================================
# 7. mako_db_pruner_clear_floor_pin
# =============================================================================
def _post_clear_pin(entry: SymState, st: SymState) -> z3.BoolRef:
    p = entry.regs[0]
    old_fl = load_le(entry.mem, bv64(_P_BASE + _P_CFG + _CFG_FLAGS), 8)
    ok = z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(st.mem, bv64(_P_BASE + _P_CFG + _CFG_FLOOR_PIN), 8) == bv64(0),
        load_le(st.mem, bv64(_P_BASE + _P_CFG + _CFG_FLAGS), 8)
        == (old_fl & ~bv64(_PRUNE_CFG_F_FLOOR_PIN)),
    )
    return z3.If(p == bv64(0), st.regs[0] == bv64(_MAKO_ERR_INVALID), ok)


register_spec(ProofSpec(
    name="mako_db_pruner_clear_floor_pin",
    setup=_setup_p_rw,
    precond=_pre_p_nullable,
    postcond=_post_clear_pin,
))


# =============================================================================
# 8. mako_db_pruner_set_paused
# =============================================================================
def _post_set_paused(entry: SymState, st: SymState) -> z3.BoolRef:
    p, v = entry.regs[0], entry.regs[1]
    exp = z3.If(v != bv64(0), bv64(1), bv64(0))
    ok = z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(st.mem, bv64(_P_BASE + _P_PAUSED), 8) == exp,
    )
    return z3.If(p == bv64(0), st.regs[0] == bv64(_MAKO_ERR_INVALID), ok)


register_spec(ProofSpec(
    name="mako_db_pruner_set_paused",
    setup=_setup_p_rw,
    precond=_pre_p_nullable,
    postcond=_post_set_paused,
))


# =============================================================================
# 9. mako_db_pruner_set_config
# =============================================================================
def _pre_set_config(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_CFG_BASE)),
    )


def _post_set_config(entry: SymState, st: SymState) -> z3.BoolRef:
    p, cfg = entry.regs[0], entry.regs[1]
    bad = z3.Or(p == bv64(0), cfg == bv64(0))
    sm, em = st.mem, entry.mem
    copied = z3.And(
        *[load_le(sm, bv64(_P_BASE + _P_CFG + off), 8)
          == load_le(em, bv64(_CFG_BASE + off), 8)
          for off in range(0, _CFG_SIZE, 8)],
        load_le(sm, bv64(_P_BASE + _P_WATERMARK), 8)
        == load_le(em, bv64(_P_BASE + _P_WATERMARK), 8),
    )
    return z3.If(
        bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(
            st.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.And(st.regs[0] == bv64(_MAKO_OK), copied),
        ),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_set_config",
    setup=_setup_init,
    precond=_pre_set_config,
    postcond=_post_set_config,
    call_handler=_call_init,
))


# =============================================================================
# 10. mako_db_pruner_now_ns
# =============================================================================
def _setup_now_ns(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("io", bv64(_IO_BASE), bv64(64), writable=False))


def _pre_now_ns(st: SymState) -> z3.BoolRef:
    io = load_le(st.mem, bv64(_P_BASE + _P_IO), 8)
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(io == bv64(0), io == bv64(_IO_BASE)),
    )


def _call_now_ns(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_io_clock_ns":
        obs.append(("clock_io_arg",
                    z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_IO_BASE))))
        t = z3.BitVec(f"clk_ns_{st.pc:x}", 64)
        clobber_caller_saved(st, "clk_ns")
        st.regs[0] = t
        return
    raise AssertionError(f"unexpected call {target}")


def _post_now_ns(entry: SymState, st: SymState) -> z3.BoolRef:
    p = entry.regs[0]
    io = load_le(entry.mem, bv64(_P_BASE + _P_IO), 8)
    return z3.Implies(z3.Or(p == bv64(0), io == bv64(0)), st.regs[0] == bv64(0))


register_spec(ProofSpec(
    name="mako_db_pruner_now_ns",
    setup=_setup_now_ns,
    precond=_pre_now_ns,
    postcond=_post_now_ns,
    call_handler=_call_now_ns,
))


# =============================================================================
# 11. mako_db_pruner_effective_window
# =============================================================================
def _setup_eff_win(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("win", bv64(_WIN_BASE), bv64(_WIN_SIZE), writable=True))
    st.regions.append(MemRegion("hist", bv64(_HIST_BASE), bv64(_H_SIZE), writable=False))
    st.regions.append(MemRegion("trie", bv64(_TRIE_BASE), bv64(_H_SIZE), writable=False))


def _pre_eff_win(st: SymState) -> z3.BoolRef:
    em = st.mem
    h = load_le(em, bv64(_P_BASE + _P_HIST), 8)
    th = load_le(em, bv64(_P_BASE + _P_TRIE_HIST), 8)
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_WIN_BASE)),
        z3.Or(h == bv64(0), h == bv64(_HIST_BASE)),
        z3.Or(th == bv64(0), th == bv64(_TRIE_BASE)),
    )


def _post_eff_win(entry: SymState, st: SymState) -> z3.BoolRef:
    p, out = entry.regs[0], entry.regs[1]
    em, sm = entry.mem, st.mem
    h = load_le(em, bv64(_P_BASE + _P_HIST), 8)
    th = load_le(em, bv64(_P_BASE + _P_TRIE_HIST), 8)
    cfl = load_le(em, bv64(_P_BASE + _P_CFG + _CFG_FLAGS), 8)
    strict = (cfl & bv64(_PRUNE_CFG_F_STRICT_SYNC)) != bv64(0)

    h_has = z3.And(h != bv64(0), load_le(em, bv64(_HIST_BASE + _H_HAS_WIN), 8) != bv64(0))
    h_earl = load_le(em, bv64(_HIST_BASE + _H_EARLIEST), 8)
    h_lat = load_le(em, bv64(_HIST_BASE + _H_LATEST), 8)
    t_has = z3.And(th != bv64(0), load_le(em, bv64(_TRIE_BASE + _H_HAS_WIN), 8) != bv64(0))
    t_earl = load_le(em, bv64(_TRIE_BASE + _H_EARLIEST), 8)
    t_lat = load_le(em, bv64(_TRIE_BASE + _H_LATEST), 8)

    joint_e = _umin(h_earl, t_earl)
    joint_l = _umin(h_lat, t_lat)

    invalid = z3.Or(
        p == bv64(0),
        out == bv64(0),
        z3.And(h == bv64(0), th == bv64(0)),
        z3.And(h_has, z3.UGT(h_earl, h_lat)),
        z3.And(t_has, z3.UGT(t_earl, t_lat)),
        z3.And(h_has, t_has, z3.UGT(joint_e, joint_l)),
        z3.And(h_has, t_has, strict, h_lat != t_lat),
        z3.And(h_has, z3.Not(t_has), th != bv64(0), strict),
        z3.And(z3.Not(h_has), t_has, h != bv64(0), strict),
    )

    out_e = load_le(sm, bv64(_WIN_BASE + _WIN_EARLIEST), 8)
    out_l = load_le(sm, bv64(_WIN_BASE + _WIN_LATEST), 8)
    out_h = load_le(sm, bv64(_WIN_BASE + _WIN_HAS), 8)
    out_f = load_le(sm, bv64(_WIN_BASE + _WIN_FLAGS), 8)

    both_fl = bv64(_WIN_F_HIST | _WIN_F_TRIE) | z3.If(
        z3.Or(h_earl != t_earl, h_lat != t_lat), bv64(_WIN_F_MISMATCH), bv64(0))
    exp_e = z3.If(z3.And(h_has, t_has), joint_e,
                  z3.If(h_has, h_earl, z3.If(t_has, t_earl, bv64(0))))
    exp_l = z3.If(z3.And(h_has, t_has), joint_l,
                  z3.If(h_has, h_lat, z3.If(t_has, t_lat, bv64(0))))
    exp_h = z3.If(z3.Or(h_has, t_has), bv64(1), bv64(0))
    exp_f = z3.If(z3.And(h_has, t_has), both_fl,
                  z3.If(h_has, bv64(_WIN_F_HIST),
                        z3.If(t_has, bv64(_WIN_F_TRIE), bv64(0))))

    ok = z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        out_e == exp_e,
        out_l == exp_l,
        out_h == exp_h,
        out_f == exp_f,
        z3.Implies(out_h != bv64(0), z3.ULE(out_e, out_l)),
    )
    return z3.If(invalid, st.regs[0] == bv64(_MAKO_ERR_INVALID), ok)


register_spec(ProofSpec(
    name="mako_db_pruner_effective_window",
    setup=_setup_eff_win,
    precond=_pre_eff_win,
    postcond=_post_eff_win,
))


# =============================================================================
# 12. mako_db_pruner_target_earliest
# =============================================================================
register_spec(ProofSpec(
    name="mako_db_pruner_target_earliest",
    postcond=lambda e, s: z3.And(
        s.regs[0] == _sat_sub(e.regs[0], e.regs[1]),
        z3.ULE(s.regs[0], e.regs[0]),
    ),
))


# =============================================================================
# 13. mako_db_pruner_batch_end
# =============================================================================
def _post_batch_end(e: SymState, s: SymState) -> z3.BoolRef:
    cur, tgt, bs = e.regs[0], e.regs[1], e.regs[2]
    exp = _umin(_sat_add(cur, bs), tgt)
    return z3.And(
        s.regs[0] == exp,
        z3.Implies(
            z3.And(z3.ULT(cur, tgt), z3.UGT(bs, bv64(0))),
            z3.And(z3.UGT(s.regs[0], cur), z3.ULE(s.regs[0], tgt)),
        ),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_batch_end",
    postcond=_post_batch_end,
))


# =============================================================================
# 14. mako_db_pruner_plan
# =============================================================================
def _setup_plan(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("plan", bv64(_PLAN_BASE), bv64(_PLAN_SIZE), writable=True))


def _pre_plan(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_PLAN_BASE)),
    )


def _call_plan(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_effective_window":
        obs.append(("ew_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        win_ptr = st.regs[1]
        rc = z3.BitVec(f"ew_rc_{st.pc:x}", 64)
        earl = z3.BitVec(f"ew_earl_{st.pc:x}", 64)
        lat = z3.BitVec(f"ew_lat_{st.pc:x}", 64)
        has_w = z3.BitVec(f"ew_has_{st.pc:x}", 64)
        wfl = z3.BitVec(f"ew_fl_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        st.path_conds.append(z3.Or(has_w == bv64(0), has_w == bv64(1)))
        st.path_conds.append(z3.Implies(has_w == bv64(1), z3.ULE(earl, lat)))
        arr = st.mem
        arr = store_le(arr, win_ptr + bv64(_WIN_EARLIEST), earl, 8)
        arr = store_le(arr, win_ptr + bv64(_WIN_LATEST), lat, 8)
        arr = store_le(arr, win_ptr + bv64(_WIN_HAS), has_w, 8)
        arr = store_le(arr, win_ptr + bv64(_WIN_FLAGS), wfl, 8)
        st.mem = arr
        clobber_caller_saved(st, "ew")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_target_earliest":
        res = _sat_sub(st.regs[0], st.regs[1])
        clobber_caller_saved(st, "tgt")
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call {target}")


def _post_plan(entry: SymState, st: SymState) -> z3.BoolRef:
    p, plan = entry.regs[0], entry.regs[1]
    bad = z3.Or(p == bv64(0), plan == bv64(0))
    em, sm = entry.mem, st.mem
    max_pr = load_le(em, bv64(_P_BASE + _P_CFG + _CFG_MAX_PER_RUN), 8)
    pin = load_le(em, bv64(_P_BASE + _P_CFG + _CFG_FLOOR_PIN), 8)
    cfl = load_le(em, bv64(_P_BASE + _P_CFG + _CFG_FLAGS), 8)
    has_pin = (cfl & bv64(_PRUNE_CFG_F_FLOOR_PIN)) != bv64(0)

    ps = load_le(sm, bv64(_PLAN_BASE + _PLAN_START), 8)
    pe = load_le(sm, bv64(_PLAN_BASE + _PLAN_RUN_END), 8)
    pf = load_le(sm, bv64(_PLAN_BASE + _PLAN_FULL_TARGET), 8)
    pl = load_le(sm, bv64(_PLAN_BASE + _PLAN_LATEST), 8)
    pr = load_le(sm, bv64(_PLAN_BASE + _PLAN_REMAINING), 8)
    pfl = load_le(sm, bv64(_PLAN_BASE + _PLAN_FLAGS), 8)
    needed = (pfl & bv64(_PLAN_F_NEEDED)) != bv64(0)
    capped = (pfl & bv64(_OUT_F_CAPPED)) != bv64(0)

    ok_inv = z3.And(
        z3.ULE(ps, pe),
        z3.ULE(pe, pl),
        z3.ULE(pf, pl),
        z3.Implies(needed, z3.And(
            z3.ULT(ps, pe),
            z3.ULE(pe, pf),
            pr == (pf - pe),
            capped == z3.UGT(pr, bv64(0)),
            z3.Implies(has_pin, z3.ULE(pe, pin)),
            z3.Implies(max_pr != bv64(0), z3.ULE(pe - ps, max_pr)),
        )),
        z3.Implies(z3.Not(needed), z3.And(ps == pe, pr == bv64(0))),
    )
    return z3.If(
        bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(
            st.regs[0] == bv64(_MAKO_ERR_INVALID),
            z3.And(st.regs[0] == bv64(_MAKO_OK), ok_inv),
        ),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_plan",
    setup=_setup_plan,
    precond=_pre_plan,
    postcond=_post_plan,
    call_handler=_call_plan,
))


# =============================================================================
# 15. mako_db_pruner_should_run
# =============================================================================
def _setup_should_run(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))


def _call_should_run(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_plan":
        obs.append(("plan_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        plan_ptr = st.regs[1]
        rc = z3.BitVec(f"pl_rc_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        arr = st.mem
        for off, nm in ((_PLAN_START, "s"), (_PLAN_RUN_END, "e"),
                        (_PLAN_FULL_TARGET, "f"), (_PLAN_LATEST, "l"),
                        (_PLAN_REMAINING, "r"), (_PLAN_FLAGS, "fl")):
            arr = store_le(arr, plan_ptr + bv64(off),
                           z3.BitVec(f"pl_{nm}_{st.pc:x}", 64), 8)
        st.mem = arr
        clobber_caller_saved(st, "plan")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_should_run(entry: SymState, st: SymState) -> z3.BoolRef:
    p = entry.regs[0]
    paused = load_le(entry.mem, bv64(_P_BASE + _P_PAUSED), 8) != bv64(0)
    return z3.If(
        p == bv64(0),
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(
            paused,
            st.regs[0] == bv64(0),
            z3.Or(
                st.regs[0] == bv64(0),
                st.regs[0] == bv64(1),
                st.regs[0] == bv64(_MAKO_ERR_INVALID),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_should_run",
    setup=_setup_should_run,
    precond=_pre_p_nullable,
    postcond=_post_should_run,
    call_handler=_call_should_run,
))


# =============================================================================
# 16. mako_db_pruner_prune_hist_step
# =============================================================================
def _setup_hist_step(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("hist", bv64(_HIST_BASE), bv64(_H_SIZE), writable=True))
    st.regions.append(MemRegion("kv", bv64(_KV_BASE), bv64(64), writable=True))


def _pre_hist_step(st: SymState) -> z3.BoolRef:
    em = st.mem
    h = load_le(em, bv64(_P_BASE + _P_HIST), 8)
    kv = load_le(em, bv64(_P_BASE + _P_KV), 8)
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(h == bv64(0), h == bv64(_HIST_BASE)),
        z3.Or(kv == bv64(0), kv == bv64(_KV_BASE)),
    )


def _call_hist_step(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_hist_persist_prune_before":
        obs.append(("pp_kv", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_KV_BASE))))
        obs.append(("pp_h", z3.Implies(z3.And(*st.path_conds), st.regs[1] == bv64(_HIST_BASE))))
        rc = z3.BitVec(f"pp_rc_{st.pc:x}", 64)
        _havoc_preserve_stack(st, "pp", 16)
        clobber_caller_saved(st, "pp")
        st.regs[0] = rc
        return
    if target == "mako_hist_prune_before":
        obs.append(("hp_h", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_HIST_BASE))))
        rc = z3.BitVec(f"hp_rc_{st.pc:x}", 64)
        _havoc_preserve_stack(st, "hp", 16)
        clobber_caller_saved(st, "hp")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_hist_step(entry: SymState, st: SymState) -> z3.BoolRef:
    p, bend = entry.regs[0], entry.regs[1]
    em = entry.mem
    h = load_le(em, bv64(_P_BASE + _P_HIST), 8)
    has_w = load_le(em, bv64(_HIST_BASE + _H_HAS_WIN), 8)
    earl = load_le(em, bv64(_HIST_BASE + _H_EARLIEST), 8)
    noop = z3.Or(h == bv64(0), has_w == bv64(0), z3.ULE(bend, earl))
    return z3.If(
        p == bv64(0),
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Implies(noop, st.regs[0] == bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_prune_hist_step",
    setup=_setup_hist_step,
    precond=_pre_hist_step,
    postcond=_post_hist_step,
    call_handler=_call_hist_step,
))


# =============================================================================
# 17. mako_db_pruner_prune_trie_step
# =============================================================================
def _setup_trie_step(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("trie", bv64(_TRIE_BASE), bv64(_H_SIZE), writable=True))


def _pre_trie_step(st: SymState) -> z3.BoolRef:
    th = load_le(st.mem, bv64(_P_BASE + _P_TRIE_HIST), 8)
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(th == bv64(0), th == bv64(_TRIE_BASE)),
    )


def _call_trie_step(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_trie_hist_prune_before":
        obs.append(("tp_th", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_TRIE_BASE))))
        rc = z3.BitVec(f"tp_rc_{st.pc:x}", 64)
        _havoc_preserve_stack(st, "tp", 16)
        clobber_caller_saved(st, "tp")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_trie_step(entry: SymState, st: SymState) -> z3.BoolRef:
    p, bend = entry.regs[0], entry.regs[1]
    em = entry.mem
    th = load_le(em, bv64(_P_BASE + _P_TRIE_HIST), 8)
    has_w = load_le(em, bv64(_TRIE_BASE + _H_HAS_WIN), 8)
    earl = load_le(em, bv64(_TRIE_BASE + _H_EARLIEST), 8)
    noop = z3.Or(th == bv64(0), has_w == bv64(0), z3.ULE(bend, earl))
    return z3.If(
        p == bv64(0),
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Implies(noop, st.regs[0] == bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_prune_trie_step",
    setup=_setup_trie_step,
    precond=_pre_trie_step,
    postcond=_post_trie_step,
    call_handler=_call_trie_step,
))


# =============================================================================
# 18. mako_db_pruner_prune_batch
# =============================================================================
def _setup_prune_batch(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=True))
    st.regions.append(MemRegion("out", bv64(_ST_BASE), bv64(_ST_SIZE), writable=True))


def _pre_prune_batch(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[3] == bv64(0), st.regs[3] == bv64(_ST_BASE)),
    )


def _call_prune_batch(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_effective_window":
        obs.append(("pb_ew_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        win_ptr = st.regs[1]
        rc = z3.BitVec(f"pb_ew_rc_{st.pc:x}", 64)
        earl = z3.BitVec(f"pb_earl_{st.pc:x}", 64)
        lat = z3.BitVec(f"pb_lat_{st.pc:x}", 64)
        has_w = z3.BitVec(f"pb_has_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        st.path_conds.append(z3.Or(has_w == bv64(0), has_w == bv64(1)))
        arr = st.mem
        arr = store_le(arr, win_ptr + bv64(_WIN_EARLIEST), earl, 8)
        arr = store_le(arr, win_ptr + bv64(_WIN_LATEST), lat, 8)
        arr = store_le(arr, win_ptr + bv64(_WIN_HAS), has_w, 8)
        st.mem = arr
        clobber_caller_saved(st, "pb_ew")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_now_ns":
        obs.append(("pb_now_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        t = z3.BitVec(f"pb_t_{st.pc:x}", 64)
        clobber_caller_saved(st, "pb_now")
        st.regs[0] = t
        return
    if target in ("mako_db_pruner_prune_hist_step", "mako_db_pruner_prune_trie_step"):
        obs.append((f"pb_{target}_p",
                    z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        rc = z3.BitVec(f"pb_{target}_rc_{st.pc:x}", 64)
        _havoc_preserve_stack(st, target, 112)
        clobber_caller_saved(st, target)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_prune_batch(entry: SymState, st: SymState) -> z3.BoolRef:
    p, sb, eb, out = entry.regs[0], entry.regs[1], entry.regs[2], entry.regs[3]
    em, sm = entry.mem, st.mem
    pin = load_le(em, bv64(_P_BASE + _P_CFG + _CFG_FLOOR_PIN), 8)
    cfl = load_le(em, bv64(_P_BASE + _P_CFG + _CFG_FLAGS), 8)
    pin_fail = z3.And((cfl & bv64(_PRUNE_CFG_F_FLOOR_PIN)) != bv64(0), z3.UGT(eb, pin))
    fast_bad = z3.Or(p == bv64(0), out == bv64(0), z3.ULE(eb, sb), pin_fail)
    ok_fields = z3.And(
        load_le(sm, bv64(_ST_BASE + _ST_START_BLK), 8) == sb,
        load_le(sm, bv64(_ST_BASE + _ST_END_BLK), 8) == eb,
        load_le(sm, bv64(_ST_BASE + _ST_TARGET_BLK), 8) == eb,
        load_le(sm, bv64(_ST_BASE + _ST_BLOCKS_PRUNED), 8) == (eb - sb),
        load_le(sm, bv64(_ST_BASE + _ST_BATCHES), 8) == bv64(1),
        load_le(sm, bv64(_ST_BASE + _ST_FLAGS), 8) == bv64(_OUT_F_RAN),
        load_le(sm, bv64(_ST_BASE + _ST_REMAINING), 8) == bv64(0),
        z3.UGE(load_le(sm, bv64(_P_BASE + _P_WATERMARK), 8), eb),
    )
    return z3.If(
        fast_bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.If(st.regs[0] == bv64(_MAKO_OK), ok_fields, st.regs[0] < bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_prune_batch",
    setup=_setup_prune_batch,
    precond=_pre_prune_batch,
    postcond=_post_prune_batch,
    call_handler=_call_prune_batch,
))


# =============================================================================
# 19. mako_db_pruner_check_compaction
# =============================================================================
def _setup_check_compact(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("kv", bv64(_KV_BASE), bv64(64), writable=False))
    st.regions.append(MemRegion("dead_out", bv64(_OUT_U64_BASE), bv64(8), writable=True))


def _pre_check_compact(st: SymState) -> z3.BoolRef:
    kv = load_le(st.mem, bv64(_P_BASE + _P_KV), 8)
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_OUT_U64_BASE)),
        z3.Or(kv == bv64(0), kv == bv64(_KV_BASE)),
    )


def _call_check_compact(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_kv_dead_bytes":
        obs.append(("dead_kv", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_KV_BASE))))
        d = z3.BitVec(f"dead_bytes_{st.pc:x}", 64)
        clobber_caller_saved(st, "dead")
        st.regs[0] = d
        return
    raise AssertionError(f"unexpected call {target}")


def _post_check_compact(entry: SymState, st: SymState) -> z3.BoolRef:
    p, out = entry.regs[0], entry.regs[1]
    kv = load_le(entry.mem, bv64(_P_BASE + _P_KV), 8)
    thr = load_le(entry.mem, bv64(_P_BASE + _P_CFG + _CFG_COMPACT_THR), 8)
    dead_written = load_le(st.mem, bv64(_OUT_U64_BASE), 8)
    no_kv = z3.And(
        st.regs[0] == bv64(0),
        z3.Implies(out != bv64(0), dead_written == bv64(0)),
    )
    has_kv = z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
        z3.Implies(thr == bv64(0), st.regs[0] == bv64(0)),
        z3.Implies(
            z3.And(out != bv64(0), thr != bv64(0)),
            st.regs[0] == z3.If(z3.UGE(dead_written, thr), bv64(1), bv64(0)),
        ),
    )
    return z3.If(p == bv64(0), st.regs[0] == bv64(_MAKO_ERR_INVALID),
                 z3.If(kv == bv64(0), no_kv, has_kv))


register_spec(ProofSpec(
    name="mako_db_pruner_check_compaction",
    setup=_setup_check_compact,
    precond=_pre_check_compact,
    postcond=_post_check_compact,
    call_handler=_call_check_compact,
))


# =============================================================================
# 20. mako_db_pruner_record_run
# =============================================================================
def _setup_record_run(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=True))
    st.regions.append(MemRegion("stats", bv64(_ST_BASE), bv64(_ST_SIZE), writable=False))


def _pre_record_run(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_ST_BASE)),
    )


def _post_record_run(entry: SymState, st: SymState) -> z3.BoolRef:
    p, sptr, lat, now = entry.regs[0], entry.regs[1], entry.regs[2], entry.regs[3]
    bad = z3.Or(p == bv64(0), sptr == bv64(0))
    em, sm = entry.mem, st.mem
    ok = z3.And(
        st.regs[0] == bv64(_MAKO_OK),
        load_le(sm, bv64(_P_BASE + _P_HAS_RUN), 8) == bv64(1),
        load_le(sm, bv64(_P_BASE + _P_LAST_HEAD), 8) == lat,
        load_le(sm, bv64(_P_BASE + _P_LAST_NS), 8) == now,
        load_le(sm, bv64(_P_BASE + _P_WATERMARK), 8)
        == _umax(load_le(em, bv64(_P_BASE + _P_WATERMARK), 8),
                 load_le(em, bv64(_ST_BASE + _ST_END_BLK), 8)),
        load_le(sm, bv64(_P_BASE + _P_TOTAL_RUNS), 8)
        == _sat_add(load_le(em, bv64(_P_BASE + _P_TOTAL_RUNS), 8), bv64(1)),
        load_le(sm, bv64(_P_BASE + _P_TOTAL_BATCHES), 8)
        == _sat_add(load_le(em, bv64(_P_BASE + _P_TOTAL_BATCHES), 8),
                    load_le(em, bv64(_ST_BASE + _ST_BATCHES), 8)),
        load_le(sm, bv64(_P_BASE + _P_TOTAL_BLOCKS), 8)
        == _sat_add(load_le(em, bv64(_P_BASE + _P_TOTAL_BLOCKS), 8),
                    load_le(em, bv64(_ST_BASE + _ST_BLOCKS_PRUNED), 8)),
        load_le(sm, bv64(_P_BASE + _P_TOTAL_HIST), 8)
        == _sat_add(load_le(em, bv64(_P_BASE + _P_TOTAL_HIST), 8),
                    load_le(em, bv64(_ST_BASE + _ST_HIST_PRUNED), 8)),
        load_le(sm, bv64(_P_BASE + _P_TOTAL_TRIE), 8)
        == _sat_add(load_le(em, bv64(_P_BASE + _P_TOTAL_TRIE), 8),
                    load_le(em, bv64(_ST_BASE + _ST_TRIE_PRUNED), 8)),
    )
    return z3.If(bad, st.regs[0] == bv64(_MAKO_ERR_INVALID), ok)


register_spec(ProofSpec(
    name="mako_db_pruner_record_run",
    setup=_setup_record_run,
    precond=_pre_record_run,
    postcond=_post_record_run,
))


# =============================================================================
# 21. mako_db_pruner_exec_batches
# =============================================================================
def _setup_exec_batches(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=True))
    st.regions.append(MemRegion("out", bv64(_ST_BASE), bv64(_ST_SIZE), writable=True))


def _pre_exec_batches(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(_ST_BASE)),
    )


def _call_exec_batches(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_batch_end":
        cur, tgt, bs = st.regs[0], st.regs[1], st.regs[2]
        res = _umin(_sat_add(cur, bs), tgt)
        clobber_caller_saved(st, "be")
        st.regs[0] = res
        return
    if target == "mako_db_pruner_prune_batch":
        obs.append(("eb_pb_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        obs.append(("eb_pb_span",
                    z3.Implies(z3.And(*st.path_conds), z3.ULT(st.regs[1], st.regs[2]))))
        rc = z3.BitVec(f"eb_pb_rc_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc < bv64(0)))
        _havoc_preserve_stack(st, "eb_pb", 64)
        clobber_caller_saved(st, "eb_pb")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_stats_merge":
        obs.append(("eb_sm_dst", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_ST_BASE))))
        rc = z3.BitVec(f"eb_sm_rc_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        _havoc_preserve_stack(st, "eb_sm", 64)
        clobber_caller_saved(st, "eb_sm")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _inv_exec_batches(entry: SymState, st: SymState) -> z3.BoolRef:
    sp0 = entry.sp
    return z3.And(
        st.sp == sp0 - bv64(160),
        st.regs[29] == st.sp,
        st.regs[19] == bv64(_P_BASE),
        st.regs[21] == entry.regs[2],
        st.regs[22] == entry.regs[3],
        st.regs[23] == bv64(_ST_BASE),
        z3.UGT(st.regs[22], bv64(0)),
        z3.ULE(st.regs[20], st.regs[21]),
        entry.regs[0] == bv64(_P_BASE),
        entry.regs[4] == bv64(_ST_BASE),
        entry.regs[3] != bv64(0),
        z3.ULE(entry.regs[1], entry.regs[2]),
        load_le(st.mem, st.sp + bv64(0), 8) == entry.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == entry.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == entry.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == entry.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == entry.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == entry.regs[23],
        load_le(st.mem, st.sp + bv64(56), 8) == entry.regs[24],
    )


def _var_exec_batches(entry: SymState, st: SymState) -> z3.BitVecRef:
    _ = entry
    return st.regs[21] - st.regs[20]


def _post_exec_batches(entry: SymState, st: SymState) -> z3.BoolRef:
    p, cur, end, bs, out = (entry.regs[i] for i in range(5))
    bad = z3.Or(p == bv64(0), bs == bv64(0), out == bv64(0), z3.UGT(cur, end))
    return z3.If(
        bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(st.regs[0] == bv64(_MAKO_OK), st.regs[0] < bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_exec_batches",
    setup=_setup_exec_batches,
    precond=_pre_exec_batches,
    postcond=_post_exec_batches,
    call_handler=_call_exec_batches,
    loops=[LoopInvariant(
            label=".Lpeb_loop",
            invariant=_inv_exec_batches,
            variant=_var_exec_batches,
            havoc_regs=(19, 20, 21, 22, 23, 24, 29),
            havoc_sp=True,
            havoc_mem=True,
        )],))


# =============================================================================
# 22. mako_db_pruner_apply_compaction_flag
# =============================================================================
def _setup_apply_compact(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("out", bv64(_ST_BASE), bv64(_ST_SIZE), writable=True))


def _pre_p_st_nullable(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_ST_BASE)),
    )


def _call_apply_compact(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_check_compaction":
        obs.append(("ac_cc_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        dptr = st.regs[1]
        rc = z3.BitVec(f"ac_rc_{st.pc:x}", 64)
        dead = z3.BitVec(f"ac_dead_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_MAKO_ERR_INVALID)))
        st.mem = store_le(st.mem, dptr, dead, 8)
        clobber_caller_saved(st, "ac_cc")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_apply_compact(entry: SymState, st: SymState) -> z3.BoolRef:
    p, out = entry.regs[0], entry.regs[1]
    bad = z3.Or(p == bv64(0), out == bv64(0))
    return z3.If(
        bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(st.regs[0] == bv64(_MAKO_OK), st.regs[0] == bv64(_MAKO_ERR_INVALID)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_apply_compaction_flag",
    setup=_setup_apply_compact,
    precond=_pre_p_st_nullable,
    postcond=_post_apply_compact,
    call_handler=_call_apply_compact,
))


# =============================================================================
# 23. mako_db_pruner_run
# =============================================================================
def _call_run(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_stats_reset":
        obs.append(("run_rst_out",
                    z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_ST_BASE))))
        rc = z3.BitVec(f"run_rst_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        _havoc_preserve_stack(st, "run_rst", 96)
        clobber_caller_saved(st, "run_rst")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_plan":
        obs.append(("run_pl_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        plan_ptr = st.regs[1]
        rc = z3.BitVec(f"run_pl_rc_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        ps = z3.BitVec(f"run_ps_{st.pc:x}", 64)
        pe = z3.BitVec(f"run_pe_{st.pc:x}", 64)
        pf = z3.BitVec(f"run_pf_{st.pc:x}", 64)
        pl = z3.BitVec(f"run_pl_{st.pc:x}", 64)
        pr = z3.BitVec(f"run_pr_{st.pc:x}", 64)
        pfl = z3.BitVec(f"run_pfl_{st.pc:x}", 64)
        st.path_conds.append(z3.ULE(ps, pe))
        arr = st.mem
        arr = store_le(arr, plan_ptr + bv64(_PLAN_START), ps, 8)
        arr = store_le(arr, plan_ptr + bv64(_PLAN_RUN_END), pe, 8)
        arr = store_le(arr, plan_ptr + bv64(_PLAN_FULL_TARGET), pf, 8)
        arr = store_le(arr, plan_ptr + bv64(_PLAN_LATEST), pl, 8)
        arr = store_le(arr, plan_ptr + bv64(_PLAN_REMAINING), pr, 8)
        arr = store_le(arr, plan_ptr + bv64(_PLAN_FLAGS), pfl, 8)
        st.mem = arr
        clobber_caller_saved(st, "run_pl")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_exec_batches":
        obs.append(("run_eb_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        obs.append(("run_eb_bs", z3.Implies(z3.And(*st.path_conds), st.regs[3] != bv64(0))))
        obs.append(("run_eb_out", z3.Implies(z3.And(*st.path_conds), st.regs[4] == bv64(_ST_BASE))))
        rc = z3.BitVec(f"run_eb_rc_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc < bv64(0)))
        _havoc_preserve_stack(st, "run_eb", 96)
        clobber_caller_saved(st, "run_eb")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_apply_compaction_flag":
        obs.append(("run_ac_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        obs.append(("run_ac_out", z3.Implies(z3.And(*st.path_conds), st.regs[1] == bv64(_ST_BASE))))
        rc = z3.BitVec(f"run_ac_rc_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        _havoc_preserve_stack(st, "run_ac", 96)
        clobber_caller_saved(st, "run_ac")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_now_ns":
        obs.append(("run_now_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        t = z3.BitVec(f"run_now_{st.pc:x}", 64)
        clobber_caller_saved(st, "run_now")
        st.regs[0] = t
        return
    if target == "mako_db_pruner_record_run":
        obs.append(("run_rr_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        obs.append(("run_rr_out", z3.Implies(z3.And(*st.path_conds), st.regs[1] == bv64(_ST_BASE))))
        rc = z3.BitVec(f"run_rr_rc_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        _havoc_preserve_stack(st, "run_rr", 96)
        clobber_caller_saved(st, "run_rr")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_run(entry: SymState, st: SymState) -> z3.BoolRef:
    p, out = entry.regs[0], entry.regs[1]
    bs = load_le(entry.mem, bv64(_P_BASE + _P_CFG + _CFG_BATCH_SIZE), 8)
    bad = z3.Or(p == bv64(0), out == bv64(0), bs == bv64(0))
    return z3.If(
        bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(st.regs[0] == bv64(_MAKO_OK), st.regs[0] < bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_run",
    setup=_setup_prune_batch,
    precond=_pre_p_st_nullable,
    postcond=_post_run,
    call_handler=_call_run,
))


# =============================================================================
# 24. mako_db_pruner_tick
# =============================================================================
def _call_tick(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_now_ns":
        obs.append(("tk_now_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        t = z3.BitVec(f"tk_now_{st.pc:x}", 64)
        clobber_caller_saved(st, "tk_now")
        st.regs[0] = t
        return
    if target == "mako_db_pruner_should_run":
        obs.append(("tk_sr_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        rc = z3.BitVec(f"tk_sr_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_MAKO_ERR_INVALID)))
        clobber_caller_saved(st, "tk_sr")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_run":
        obs.append(("tk_run_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        obs.append(("tk_run_out", z3.Implies(z3.And(*st.path_conds), st.regs[1] == bv64(_ST_BASE))))
        rc = z3.BitVec(f"tk_run_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc < bv64(0)))
        _havoc_preserve_stack(st, "tk_run", 32)
        clobber_caller_saved(st, "tk_run")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_stats_reset":
        obs.append(("tk_rst_out", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_ST_BASE))))
        rc = z3.BitVec(f"tk_rst_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        _havoc_preserve_stack(st, "tk_rst", 32)
        clobber_caller_saved(st, "tk_rst")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_tick(entry: SymState, st: SymState) -> z3.BoolRef:
    p, out = entry.regs[0], entry.regs[1]
    bad = z3.Or(p == bv64(0), out == bv64(0))
    return z3.If(
        bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(st.regs[0] == bv64(_MAKO_OK), st.regs[0] < bv64(0)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_tick",
    setup=_setup_prune_batch,
    precond=_pre_p_st_nullable,
    postcond=_post_tick,
    call_handler=_call_tick,
))


# =============================================================================
# 25. mako_db_pruner_verify_window_safety
# =============================================================================
def _setup_verify_safety(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("hist", bv64(_HIST_BASE), bv64(_H_SIZE), writable=False))
    st.regions.append(MemRegion("trie", bv64(_TRIE_BASE), bv64(_H_SIZE), writable=False))


def _pre_verify_safety(st: SymState) -> z3.BoolRef:
    em = st.mem
    h = load_le(em, bv64(_P_BASE + _P_HIST), 8)
    th = load_le(em, bv64(_P_BASE + _P_TRIE_HIST), 8)
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(h == bv64(0), h == bv64(_HIST_BASE)),
        z3.Or(th == bv64(0), th == bv64(_TRIE_BASE)),
    )


def _call_verify_safety(st: SymState, target: str, obs: list[tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_db_pruner_cfg_validate":
        obs.append(("vs_cv_arg",
                    z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE + _P_CFG))))
        rc = z3.BitVec(f"vs_cv_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        clobber_caller_saved(st, "vs_cv")
        st.regs[0] = rc
        return
    if target == "mako_db_pruner_effective_window":
        obs.append(("vs_ew_p", z3.Implies(z3.And(*st.path_conds), st.regs[0] == bv64(_P_BASE))))
        wptr = st.regs[1]
        rc = z3.BitVec(f"vs_ew_rc_{st.pc:x}", 64)
        has_w = z3.BitVec(f"vs_ew_has_{st.pc:x}", 64)
        lat = z3.BitVec(f"vs_ew_lat_{st.pc:x}", 64)
        st.path_conds.append(z3.Or(rc == bv64(_MAKO_OK), rc == bv64(_MAKO_ERR_INVALID)))
        arr = st.mem
        arr = store_le(arr, wptr + bv64(_WIN_HAS), has_w, 8)
        arr = store_le(arr, wptr + bv64(_WIN_LATEST), lat, 8)
        st.mem = arr
        clobber_caller_saved(st, "vs_ew")
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


def _post_verify_safety(entry: SymState, st: SymState) -> z3.BoolRef:
    p = entry.regs[0]
    em = entry.mem
    h = load_le(em, bv64(_P_BASE + _P_HIST), 8)
    th = load_le(em, bv64(_P_BASE + _P_TRIE_HIST), 8)
    h_ovf = z3.And(
        h != bv64(0),
        z3.UGT(load_le(em, bv64(_HIST_BASE + _H_LEN), 8),
               load_le(em, bv64(_HIST_BASE + _H_CAP), 8)),
    )
    t_ovf = z3.And(
        th != bv64(0),
        z3.UGT(load_le(em, bv64(_TRIE_BASE + _H_LEN), 8),
               load_le(em, bv64(_TRIE_BASE + _H_CAP), 8)),
    )
    return z3.If(
        z3.Or(p == bv64(0), h_ovf, t_ovf),
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(st.regs[0] == bv64(_MAKO_OK), st.regs[0] == bv64(_MAKO_ERR_INVALID)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_verify_window_safety",
    setup=_setup_verify_safety,
    precond=_pre_verify_safety,
    postcond=_post_verify_safety,
    call_handler=_call_verify_safety,
))


# =============================================================================
# 26. mako_db_pruner_backlog
# =============================================================================
def _setup_backlog(st: SymState) -> None:
    st.regions.append(MemRegion("pruner", bv64(_P_BASE), bv64(_P_SIZE), writable=False))
    st.regions.append(MemRegion("backlog_out", bv64(_OUT_U64_BASE), bv64(8), writable=True))


def _pre_backlog(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(_P_BASE)),
        z3.Or(st.regs[1] == bv64(0), st.regs[1] == bv64(_OUT_U64_BASE)),
    )


def _post_backlog(entry: SymState, st: SymState) -> z3.BoolRef:
    p, out = entry.regs[0], entry.regs[1]
    bad = z3.Or(p == bv64(0), out == bv64(0))
    return z3.If(
        bad,
        st.regs[0] == bv64(_MAKO_ERR_INVALID),
        z3.Or(st.regs[0] == bv64(_MAKO_OK), st.regs[0] == bv64(_MAKO_ERR_INVALID)),
    )


register_spec(ProofSpec(
    name="mako_db_pruner_backlog",
    setup=_setup_backlog,
    precond=_pre_backlog,
    postcond=_post_backlog,
    call_handler=_call_should_run,
))
