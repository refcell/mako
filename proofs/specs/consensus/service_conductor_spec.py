"""Formal verification specs for src/consensus/service/conductor.S (21 functions).

Verifies:
- Sequencer Conductor HA leadership, monotonic Raft term fencing, lease timeout & degradation,
  leader override, active pause/resume, unsafe commit gating, and OpRpcExtCtx mirror sync.
- Recovery-mode setter and PoolActivation predicate (recovery, sequencer drift, hardfork blocks).
- PayloadSealer state machine (Sealed -> Committed -> Gossiped -> Idle; Private -> Idle; retries)
  and pending_stop drain coordination.
- Conductor-gated ConsensusNode step (ACT_RESET priority + sealer abort, lease gate, recovery).
- Multi-node MakoSimWorld consensus DST wire codec, broadcast, term-fenced apply, net drain,
  head monotonicity invariant, and 3-node convergence checker.
"""
from __future__ import annotations

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1

COND_ENABLED = 0
COND_ACTIVE = 8
COND_IS_LEADER = 16
COND_LEADER_OVERRIDDEN = 24
COND_BINARY_COMMIT = 32
COND_TERM = 40
COND_LAST_HEARTBEAT_NS = 48
COND_LEASE_TIMEOUT_NS = 56
COND_COMMITS_OK = 64
COND_COMMITS_ERR = 72
COND_FAILOVERS = 80
COND_RECOVERY_BLOCKS = 88
COND_DRIFT_EMPTY_BLOCKS = 96
COND_UPGRADE_EMPTY_BLOCKS = 104
COND_SEAL_STATE = 112
COND_SEAL_PRIVATE = 120
COND_SEAL_BLK_NUM = 128
COND_SEAL_BLK_HASH = 136
COND_SEAL_RETRIES = 168
COND_PENDING_STOP = 176
COND_LAST_ERR = 184
COND_SIZE = 192

MAKO_COND_ROLE_FOLLOWER = 0
MAKO_COND_ROLE_LEADER = 1
MAKO_COND_ROLE_DEGRADED = 2

MAKO_COND_OK = 0
MAKO_COND_ERR_NOT_LEADER = 1
MAKO_COND_ERR_INACTIVE = 2

MAKO_SEAL_IDLE = 0
MAKO_SEAL_SEALED = 1
MAKO_SEAL_COMMITTED = 2
MAKO_SEAL_GOSSIPED = 3
MAKO_SEAL_PRIVATE = 4

MAKO_SEAL_OUT_IDLE = 0
MAKO_SEAL_OUT_PENDING = 1
MAKO_SEAL_OUT_INSERTED = 2
MAKO_SEAL_OUT_RETRY = 3

OPRPC_EXT_COND_EN = 32
OPRPC_EXT_LEADER_OVRD = 40
OPRPC_EXT_SIZE = 64

SEQ_NEXT_NO_TX_POOL = 240
SEQ_CUR_L1 = 40
SEQ_RECOVERY_MODE = 208
SEQ_SIZE = 256
BINFO_TIMESTAMP = 72

MAKO_FORK_GRANITE = 6
MAKO_FORK_HOLOCENE = 7

CNODE_CFG = 0
CNODE_IO = 8
CNODE_MODE = 16
CNODE_ENG = 784
CNODE_SEQ = 1360
CNODE_SEEN = 3168
CNODE_SIZE = 38576

MAKO_NODE_MODE_SEQUENCER = 1
MAKO_CNODE_ACT_NONE = 0
MAKO_CNODE_ACT_RESET = 1
MAKO_CNODE_ACT_SEQ_BUILD = 2

ENG_UNSAFE_HEAD = 0
ENG_LOCAL_SAFE_HEAD = 128
ENG_SAFE_HEAD = 256
ENG_FINALIZED_HEAD = 384
ENG_NEED_RESET = 536

L2BINFO_HASH = 0
L2BINFO_PARENT_HASH = 32
L2BINFO_NUMBER = 64
L2BINFO_TIMESTAMP = 72
L2BINFO_L1_HASH = 80
L2BINFO_L1_NUMBER = 112
L2BINFO_SIZE = 128

MAKO_CDST_KIND_UNSAFE_BLK = 1
MAKO_CDST_KIND_L1_SAFE = 2
MAKO_CDST_MAX_DRAIN = 64
MAKO_CDST_SIM_MAX_NODES = 8

CDST_PKT_KIND = 0
CDST_PKT_TERM = 8
CDST_PKT_BLK_NUM = 16
CDST_PKT_TIMESTAMP = 24
CDST_PKT_L1_NUM = 32
CDST_PKT_BLK_HASH = 40
CDST_PKT_PARENT_LO = 72
CDST_PKT_L1_HASH_LO = 80
CDST_PKT_SIZE = 88

SIMW_SIZE = 160

PTR_A = 0x10000000
PTR_B = 0x20000000
PTR_C = 0x30000000

ObligList = List[Tuple[str, z3.BoolRef]]


def _pin_stack(st: SymState) -> None:
    st.path_conds.append(z3.UGE(st.stack_top - bv64(st.stack_limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _assert(st: SymState, obligations: ObligList, tag: str, cond: z3.BoolRef) -> None:
    pc = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"{tag}_0x{st.pc:x}", z3.Implies(pc, cond)))


def _norm_bool(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(x != bv64(0), bv64(1), bv64(0))


def _saved_frame_inv(entry: SymState, st: SymState, frame_sz: int, regs: tuple[int, ...]):
    conds = [st.sp == entry.sp - bv64(frame_sz)]
    conds.append(load_le(st.mem, st.sp, 8) == entry.regs[29])
    conds.append(load_le(st.mem, st.sp + bv64(8), 8) == entry.regs[30])
    for idx, r in enumerate(regs):
        conds.append(load_le(st.mem, st.sp + bv64(16 + 8 * idx), 8) == entry.regs[r])
    return conds


# ---------------------------------------------------------------------------
# 1. mako_cond_init (unrolls 12 zeroing iterations -> full 192B exact postcond)
# ---------------------------------------------------------------------------
def _setup_cond_init(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regions = [MemRegion("cond", bv64(PTR_A), bv64(COND_SIZE), writable=True)]


def _post_cond_init(entry: SymState, st: SymState) -> z3.BoolRef:
    norm = _norm_bool(entry.regs[1])
    checks = [
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, bv64(PTR_A + COND_ENABLED), 8) == norm,
        load_le(st.mem, bv64(PTR_A + COND_ACTIVE), 8) == norm,
        load_le(st.mem, bv64(PTR_A + COND_LEASE_TIMEOUT_NS), 8) == entry.regs[2],
    ]
    for off in range(0, COND_SIZE, 8):
        if off not in (COND_ENABLED, COND_ACTIVE, COND_LEASE_TIMEOUT_NS):
            checks.append(load_le(st.mem, bv64(PTR_A + off), 8) == bv64(0))
    return z3.And(*checks)


register_spec(ProofSpec(
    name="mako_cond_init",
    max_steps=256,
    setup=_setup_cond_init,
    postcond=_post_cond_init,
))


# ---------------------------------------------------------------------------
# 2. mako_cond_set_leader
# ---------------------------------------------------------------------------
def _setup_cond_rw(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regions = [MemRegion("cond", bv64(PTR_A), bv64(COND_SIZE), writable=True)]


def _post_cond_set_leader(entry: SymState, st: SymState) -> z3.BoolRef:
    old_term = load_le(entry.mem, bv64(PTR_A + COND_TERM), 8)
    old_ldr = load_le(entry.mem, bv64(PTR_A + COND_IS_LEADER), 8)
    old_fo = load_le(entry.mem, bv64(PTR_A + COND_FAILOVERS), 8)
    new_ldr = _norm_bool(entry.regs[1])
    new_term = entry.regs[2]
    now_ns = entry.regs[3]
    stale = z3.ULT(new_term, old_term)
    changed = z3.Or(new_term != old_term, new_ldr != old_ldr)
    exp_fo = old_fo + z3.If(changed, bv64(1), bv64(0))
    return z3.And(
        z3.Implies(stale, z3.And(
            st.regs[0] == bv64(MAKO_ERR_INVALID),
            load_le(st.mem, bv64(PTR_A + COND_TERM), 8) == old_term,
            load_le(st.mem, bv64(PTR_A + COND_IS_LEADER), 8) == old_ldr,
            load_le(st.mem, bv64(PTR_A + COND_FAILOVERS), 8) == old_fo,
        )),
        z3.Implies(z3.Not(stale), z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, bv64(PTR_A + COND_IS_LEADER), 8) == new_ldr,
            load_le(st.mem, bv64(PTR_A + COND_TERM), 8) == new_term,
            load_le(st.mem, bv64(PTR_A + COND_LAST_HEARTBEAT_NS), 8) == now_ns,
            load_le(st.mem, bv64(PTR_A + COND_FAILOVERS), 8) == exp_fo,
            load_le(st.mem, bv64(PTR_A + COND_LAST_ERR), 8) == bv64(0),
        )),
    )


register_spec(ProofSpec(
    name="mako_cond_set_leader",
    setup=_setup_cond_rw,
    postcond=_post_cond_set_leader,
))


# ---------------------------------------------------------------------------
# 3. mako_cond_can_sequence
# ---------------------------------------------------------------------------
def _setup_cond_ro(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regions = [MemRegion("cond", bv64(PTR_A), bv64(COND_SIZE), writable=False)]


def _lease_valid(mem, now_ns: z3.BitVecRef) -> z3.BoolRef:
    last_hb = load_le(mem, bv64(PTR_A + COND_LAST_HEARTBEAT_NS), 8)
    timeout = load_le(mem, bv64(PTR_A + COND_LEASE_TIMEOUT_NS), 8)
    return z3.Or(
        timeout == bv64(0),
        z3.And(z3.UGE(now_ns, last_hb), z3.ULE(now_ns - last_hb, timeout)),
    )


def _post_cond_can_sequence(entry: SymState, st: SymState) -> z3.BoolRef:
    en = load_le(entry.mem, bv64(PTR_A + COND_ENABLED), 8)
    act = load_le(entry.mem, bv64(PTR_A + COND_ACTIVE), 8)
    ldr = load_le(entry.mem, bv64(PTR_A + COND_IS_LEADER), 8)
    ovrd = load_le(entry.mem, bv64(PTR_A + COND_LEADER_OVERRIDDEN), 8)
    can = z3.Or(
        en == bv64(0),
        ovrd != bv64(0),
        z3.And(act != bv64(0), ldr != bv64(0), _lease_valid(entry.mem, entry.regs[1])),
    )
    return st.regs[0] == z3.If(can, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_cond_can_sequence",
    setup=_setup_cond_ro,
    postcond=_post_cond_can_sequence,
))


# ---------------------------------------------------------------------------
# 4. mako_cond_check_lease
# ---------------------------------------------------------------------------
def _post_cond_check_lease(entry: SymState, st: SymState) -> z3.BoolRef:
    en = load_le(entry.mem, bv64(PTR_A + COND_ENABLED), 8)
    act = load_le(entry.mem, bv64(PTR_A + COND_ACTIVE), 8)
    ldr = load_le(entry.mem, bv64(PTR_A + COND_IS_LEADER), 8)
    ovrd = load_le(entry.mem, bv64(PTR_A + COND_LEADER_OVERRIDDEN), 8)
    old_fo = load_le(entry.mem, bv64(PTR_A + COND_FAILOVERS), 8)
    lv = _lease_valid(entry.mem, entry.regs[1])
    is_leader_case = z3.Or(
        en == bv64(0), ovrd != bv64(0), z3.And(act != bv64(0), ldr != bv64(0), lv)
    )
    is_follower_case = z3.And(
        en != bv64(0), ovrd == bv64(0), z3.Or(act == bv64(0), ldr == bv64(0))
    )
    is_degraded_case = z3.And(
        en != bv64(0), ovrd == bv64(0), act != bv64(0), ldr != bv64(0), z3.Not(lv)
    )
    return z3.And(
        z3.Implies(is_leader_case, st.regs[0] == bv64(MAKO_COND_ROLE_LEADER)),
        z3.Implies(is_follower_case, st.regs[0] == bv64(MAKO_COND_ROLE_FOLLOWER)),
        z3.Implies(is_degraded_case, z3.And(
            st.regs[0] == bv64(MAKO_COND_ROLE_DEGRADED),
            load_le(st.mem, bv64(PTR_A + COND_IS_LEADER), 8) == bv64(0),
            load_le(st.mem, bv64(PTR_A + COND_FAILOVERS), 8) == old_fo + bv64(1),
            load_le(st.mem, bv64(PTR_A + COND_LAST_ERR), 8) == bv64(MAKO_COND_ERR_NOT_LEADER),
        )),
    )


register_spec(ProofSpec(
    name="mako_cond_check_lease",
    setup=_setup_cond_rw,
    postcond=_post_cond_check_lease,
))


# ---------------------------------------------------------------------------
# 5. mako_cond_override_leader
# ---------------------------------------------------------------------------
def _post_cond_override_leader(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, bv64(PTR_A + COND_LEADER_OVERRIDDEN), 8) == _norm_bool(entry.regs[1]),
        load_le(st.mem, bv64(PTR_A + COND_LAST_ERR), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_cond_override_leader",
    setup=_setup_cond_rw,
    postcond=_post_cond_override_leader,
))


# ---------------------------------------------------------------------------
# 6. mako_cond_set_active
# ---------------------------------------------------------------------------
def _post_cond_set_active(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, bv64(PTR_A + COND_ACTIVE), 8) == _norm_bool(entry.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_cond_set_active",
    setup=_setup_cond_rw,
    postcond=_post_cond_set_active,
))


# ---------------------------------------------------------------------------
# 7. mako_cond_commit_unsafe
# ---------------------------------------------------------------------------
_CCU_LEASE_ROLE = z3.BitVec("ccu_lease_role", 64)


def _setup_commit_unsafe(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regs[3] = bv64(PTR_B)
    st.regions = [
        MemRegion("cond", bv64(PTR_A), bv64(COND_SIZE), writable=True),
        MemRegion("hash", bv64(PTR_B), bv64(32), writable=False),
    ]


def _call_commit_unsafe(st: SymState, target: str, obligations: ObligList) -> None:
    assert target == "mako_cond_check_lease", f"unexpected call {target}"
    _assert(st, obligations, "ccu_c", st.regs[0] == bv64(PTR_A))
    clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
    st.regs[0] = _CCU_LEASE_ROLE


def _post_commit_unsafe(entry: SymState, st: SymState) -> z3.BoolRef:
    en = load_le(entry.mem, bv64(PTR_A + COND_ENABLED), 8)
    act = load_le(entry.mem, bv64(PTR_A + COND_ACTIVE), 8)
    ovrd = load_le(entry.mem, bv64(PTR_A + COND_LEADER_OVERRIDDEN), 8)
    old_ok = load_le(entry.mem, bv64(PTR_A + COND_COMMITS_OK), 8)
    old_err = load_le(entry.mem, bv64(PTR_A + COND_COMMITS_ERR), 8)
    accepted = z3.Or(
        en == bv64(0),
        ovrd != bv64(0),
        z3.And(act != bv64(0), _CCU_LEASE_ROLE == bv64(MAKO_COND_ROLE_LEADER)),
    )
    inactive = z3.And(en != bv64(0), ovrd == bv64(0), act == bv64(0))
    not_ldr = z3.And(
        en != bv64(0), ovrd == bv64(0), act != bv64(0),
        _CCU_LEASE_ROLE != bv64(MAKO_COND_ROLE_LEADER),
    )
    hash_eq = z3.And(*[
        load_le(st.mem, bv64(PTR_A + COND_SEAL_BLK_HASH + 8 * i), 8)
        == load_le(entry.mem, bv64(PTR_B + 8 * i), 8)
        for i in range(4)
    ])
    return z3.And(
        z3.Implies(accepted, z3.And(
            st.regs[0] == bv64(MAKO_COND_OK),
            load_le(st.mem, bv64(PTR_A + COND_COMMITS_OK), 8) == old_ok + bv64(1),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_BLK_NUM), 8) == entry.regs[2],
            hash_eq,
            load_le(st.mem, bv64(PTR_A + COND_LAST_ERR), 8) == bv64(0),
        )),
        z3.Implies(inactive, z3.And(
            st.regs[0] == bv64(MAKO_COND_ERR_INACTIVE),
            load_le(st.mem, bv64(PTR_A + COND_COMMITS_ERR), 8) == old_err + bv64(1),
            load_le(st.mem, bv64(PTR_A + COND_LAST_ERR), 8) == bv64(MAKO_COND_ERR_INACTIVE),
        )),
        z3.Implies(not_ldr, z3.And(
            st.regs[0] == bv64(MAKO_COND_ERR_NOT_LEADER),
            load_le(st.mem, bv64(PTR_A + COND_COMMITS_ERR), 8) == old_err + bv64(1),
            load_le(st.mem, bv64(PTR_A + COND_LAST_ERR), 8) == bv64(MAKO_COND_ERR_NOT_LEADER),
        )),
    )


register_spec(ProofSpec(
    name="mako_cond_commit_unsafe",
    setup=_setup_commit_unsafe,
    postcond=_post_commit_unsafe,
    call_handler=_call_commit_unsafe,
))


# ---------------------------------------------------------------------------
# 8. mako_cond_sync_rpc_ext
# ---------------------------------------------------------------------------
def _setup_sync_rpc_ext(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regs[1] = bv64(PTR_B)
    st.regions = [
        MemRegion("cond", bv64(PTR_A), bv64(COND_SIZE), writable=False),
        MemRegion("ext", bv64(PTR_B), bv64(OPRPC_EXT_SIZE), writable=True),
    ]


def _post_sync_rpc_ext(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, bv64(PTR_B + OPRPC_EXT_COND_EN), 8)
        == load_le(entry.mem, bv64(PTR_A + COND_ENABLED), 8),
        load_le(st.mem, bv64(PTR_B + OPRPC_EXT_LEADER_OVRD), 8)
        == load_le(entry.mem, bv64(PTR_A + COND_LEADER_OVERRIDDEN), 8),
    )


register_spec(ProofSpec(
    name="mako_cond_sync_rpc_ext",
    setup=_setup_sync_rpc_ext,
    postcond=_post_sync_rpc_ext,
))


# ---------------------------------------------------------------------------
# 9. mako_seq_set_recovery_mode
# ---------------------------------------------------------------------------
def _setup_set_recovery(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regions = [MemRegion("seq", bv64(PTR_A), bv64(SEQ_SIZE), writable=True)]


def _post_set_recovery(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, bv64(PTR_A + SEQ_RECOVERY_MODE), 8) == _norm_bool(entry.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_seq_set_recovery_mode",
    setup=_setup_set_recovery,
    postcond=_post_set_recovery,
))


# ---------------------------------------------------------------------------
# 10. mako_seq_pool_enabled
# ---------------------------------------------------------------------------
_SPE_DRIFT = z3.BitVec("spe_drift", 64)
_SPE_MASK = z3.BitVec("spe_act_mask", 64)
_SPE_GRAN = z3.BitVec("spe_is_granite", 64)
_SPE_HOLO = z3.BitVec("spe_is_holocene", 64)


def _setup_pool_enabled(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regions = [MemRegion("cfg", bv64(PTR_A), bv64(256), writable=False)]


def _call_pool_enabled(st: SymState, target: str, obligations: ObligList) -> None:
    if target == "mako_rollup_max_seq_drift":
        _assert(st, obligations, "spe_drift_cfg", st.regs[0] == bv64(PTR_A))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _SPE_DRIFT
    elif target == "mako_upgrade_activation_mask":
        _assert(st, obligations, "spe_mask_cfg", st.regs[0] == bv64(PTR_A))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _SPE_MASK
    elif target == "mako_rollup_is_first_fork_block":
        fork_id = st.regs[1]
        _assert(st, obligations, "spe_fork_cfg", st.regs[0] == bv64(PTR_A))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = z3.If(fork_id == bv64(MAKO_FORK_GRANITE), _SPE_GRAN, _SPE_HOLO)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_pool_enabled(entry: SymState, st: SymState) -> z3.BoolRef:
    rec = entry.regs[1]
    l1_ts = entry.regs[2]
    next_ts = entry.regs[4]
    max_ts = l1_ts + _SPE_DRIFT
    within_drift = z3.Or(z3.ULT(max_ts, l1_ts), z3.ULE(next_ts, max_ts))
    enabled = z3.And(
        rec == bv64(0),
        within_drift,
        _SPE_MASK == bv64(0),
        _SPE_GRAN == bv64(0),
        _SPE_HOLO == bv64(0),
    )
    return st.regs[0] == z3.If(enabled, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_seq_pool_enabled",
    setup=_setup_pool_enabled,
    postcond=_post_pool_enabled,
    call_handler=_call_pool_enabled,
))


# ---------------------------------------------------------------------------
# 11. mako_cond_sealer_begin
# ---------------------------------------------------------------------------
def _setup_sealer_begin(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regs[2] = bv64(PTR_B)
    st.regions = [
        MemRegion("cond", bv64(PTR_A), bv64(COND_SIZE), writable=True),
        MemRegion("hash", bv64(PTR_B), bv64(32), writable=False),
    ]


def _post_sealer_begin(entry: SymState, st: SymState) -> z3.BoolRef:
    old_st = load_le(entry.mem, bv64(PTR_A + COND_SEAL_STATE), 8)
    priv = _norm_bool(entry.regs[3])
    exp_st = z3.If(entry.regs[3] != bv64(0), bv64(MAKO_SEAL_PRIVATE), bv64(MAKO_SEAL_SEALED))
    hash_eq = z3.And(*[
        load_le(st.mem, bv64(PTR_A + COND_SEAL_BLK_HASH + 8 * i), 8)
        == load_le(entry.mem, bv64(PTR_B + 8 * i), 8)
        for i in range(4)
    ])
    return z3.And(
        z3.Implies(old_st != bv64(0), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(old_st == bv64(0), z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_STATE), 8) == exp_st,
            load_le(st.mem, bv64(PTR_A + COND_SEAL_PRIVATE), 8) == priv,
            load_le(st.mem, bv64(PTR_A + COND_SEAL_BLK_NUM), 8) == entry.regs[1],
            hash_eq,
            load_le(st.mem, bv64(PTR_A + COND_SEAL_RETRIES), 8) == bv64(0),
        )),
    )


register_spec(ProofSpec(
    name="mako_cond_sealer_begin",
    setup=_setup_sealer_begin,
    postcond=_post_sealer_begin,
))


# ---------------------------------------------------------------------------
# 12. mako_cond_sealer_step
# ---------------------------------------------------------------------------
_CSS_COMMIT_RC = z3.BitVec("css_commit_rc", 64)


def _setup_sealer_step(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regions = [MemRegion("cond", bv64(PTR_A), bv64(COND_SIZE), writable=True)]


def _call_sealer_step(st: SymState, target: str, obligations: ObligList) -> None:
    assert target == "mako_cond_commit_unsafe", f"unexpected call {target}"
    _assert(st, obligations, "css_c", st.regs[0] == bv64(PTR_A))
    _assert(st, obligations, "css_h", st.regs[3] == bv64(PTR_A + COND_SEAL_BLK_HASH))
    clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
    st.regs[0] = _CSS_COMMIT_RC


def _post_sealer_step(entry: SymState, st: SymState) -> z3.BoolRef:
    s0 = load_le(entry.mem, bv64(PTR_A + COND_SEAL_STATE), 8)
    r0 = load_le(entry.mem, bv64(PTR_A + COND_SEAL_RETRIES), 8)
    ps0 = load_le(entry.mem, bv64(PTR_A + COND_PENDING_STOP), 8)
    ok = entry.regs[2] != bv64(0)
    is_ins_st = z3.Or(s0 == bv64(MAKO_SEAL_GOSSIPED), s0 == bv64(MAKO_SEAL_PRIVATE))
    is_known_act = z3.Or(s0 == bv64(MAKO_SEAL_SEALED), s0 == bv64(MAKO_SEAL_COMMITTED), is_ins_st)
    return z3.And(
        z3.Implies(z3.Not(is_known_act), st.regs[0] == bv64(MAKO_SEAL_OUT_IDLE)),
        z3.Implies(z3.And(s0 == bv64(MAKO_SEAL_SEALED), ok, _CSS_COMMIT_RC == bv64(0)), z3.And(
            st.regs[0] == bv64(MAKO_SEAL_OUT_PENDING),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_STATE), 8) == bv64(MAKO_SEAL_COMMITTED),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_RETRIES), 8) == bv64(0),
        )),
        z3.Implies(
            z3.And(s0 == bv64(MAKO_SEAL_SEALED), z3.Or(z3.Not(ok), _CSS_COMMIT_RC != bv64(0))),
            z3.And(
                st.regs[0] == bv64(MAKO_SEAL_OUT_RETRY),
                load_le(st.mem, bv64(PTR_A + COND_SEAL_RETRIES), 8) == r0 + bv64(1),
            ),
        ),
        z3.Implies(z3.And(s0 == bv64(MAKO_SEAL_COMMITTED), ok), z3.And(
            st.regs[0] == bv64(MAKO_SEAL_OUT_PENDING),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_STATE), 8) == bv64(MAKO_SEAL_GOSSIPED),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_RETRIES), 8) == bv64(0),
        )),
        z3.Implies(z3.And(s0 == bv64(MAKO_SEAL_COMMITTED), z3.Not(ok)), z3.And(
            st.regs[0] == bv64(MAKO_SEAL_OUT_RETRY),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_RETRIES), 8) == r0 + bv64(1),
        )),
        z3.Implies(z3.And(is_ins_st, ok), z3.And(
            st.regs[0] == bv64(MAKO_SEAL_OUT_INSERTED),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_STATE), 8) == bv64(MAKO_SEAL_IDLE),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_RETRIES), 8) == bv64(0),
            load_le(st.mem, bv64(PTR_A + COND_PENDING_STOP), 8) == ps0,
        )),
        z3.Implies(z3.And(is_ins_st, z3.Not(ok)), z3.And(
            st.regs[0] == bv64(MAKO_SEAL_OUT_RETRY),
            load_le(st.mem, bv64(PTR_A + COND_SEAL_RETRIES), 8) == r0 + bv64(1),
        )),
    )


register_spec(ProofSpec(
    name="mako_cond_sealer_step",
    setup=_setup_sealer_step,
    postcond=_post_sealer_step,
    call_handler=_call_sealer_step,
))


# ---------------------------------------------------------------------------
# 13. mako_cond_request_stop
# ---------------------------------------------------------------------------
def _setup_request_stop(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regs[1] = bv64(PTR_B)
    st.regions = [
        MemRegion("cond", bv64(PTR_A), bv64(COND_SIZE), writable=True),
        MemRegion("seq", bv64(PTR_B), bv64(SEQ_SIZE), writable=True),
    ]


def _call_request_stop(st: SymState, target: str, obligations: ObligList) -> None:
    assert target == "mako_seq_stop", f"unexpected call {target}"
    _assert(st, obligations, "crs_seq", st.regs[0] == bv64(PTR_B))
    clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
    st.regs[0] = bv64(MAKO_OK)


def _post_request_stop(entry: SymState, st: SymState) -> z3.BoolRef:
    s0 = load_le(entry.mem, bv64(PTR_A + COND_SEAL_STATE), 8)
    return z3.And(
        z3.Implies(s0 != bv64(0), z3.And(
            st.regs[0] == bv64(1),
            load_le(st.mem, bv64(PTR_A + COND_PENDING_STOP), 8) == bv64(1),
        )),
        z3.Implies(s0 == bv64(0), z3.And(
            st.regs[0] == bv64(0),
            load_le(st.mem, bv64(PTR_A + COND_PENDING_STOP), 8) == bv64(0),
        )),
    )


register_spec(ProofSpec(
    name="mako_cond_request_stop",
    setup=_setup_request_stop,
    postcond=_post_request_stop,
    call_handler=_call_request_stop,
))


# ---------------------------------------------------------------------------
# 14. mako_cnode_step_conducted
# ---------------------------------------------------------------------------
_CSC_NOW = z3.BitVec("csc_now_ns", 64)
_CSC_LEASE = z3.BitVec("csc_lease_role", 64)
_CSC_MS = z3.BitVec("csc_ms", 64)
_CSC_SEC = z3.BitVec("csc_sec", 64)
_CSC_POOL = z3.BitVec("csc_pool_en", 64)
_CSC_ACT = z3.BitVec("csc_step_act", 64)


def _setup_step_conducted(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regs[1] = bv64(PTR_B)
    st.regs[2] = bv64(PTR_C)
    st.regions = [
        MemRegion("node", bv64(PTR_A), bv64(CNODE_SIZE), writable=True),
        MemRegion("cond", bv64(PTR_B), bv64(COND_SIZE), writable=True),
        MemRegion("out", bv64(PTR_C), bv64(8), writable=True),
    ]


def _call_step_conducted(st: SymState, target: str, obligations: ObligList) -> None:
    if target == "mako_seq_stop":
        _assert(st, obligations, "csc_stop", st.regs[0] == bv64(PTR_A + CNODE_SEQ))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = bv64(MAKO_OK)
    elif target == "mako_slot_now_ns":
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CSC_NOW
    elif target == "mako_cond_check_lease":
        _assert(st, obligations, "csc_lc", st.regs[0] == bv64(PTR_B))
        _assert(st, obligations, "csc_ln", st.regs[1] == _CSC_NOW)
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CSC_LEASE
    elif target == "mako_time_ns_to_ms":
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CSC_MS
    elif target == "mako_cnode_ms_to_sec":
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CSC_SEC
    elif target == "mako_seq_pool_enabled":
        _assert(st, obligations, "csc_pn", st.regs[4] == _CSC_SEC)
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CSC_POOL
    elif target == "mako_cnode_step_sequencer":
        _assert(st, obligations, "csc_sn", st.regs[0] == bv64(PTR_A))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CSC_ACT
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_step_conducted(entry: SymState, st: SymState) -> z3.BoolRef:
    need_rst = load_le(entry.mem, bv64(PTR_A + CNODE_ENG + ENG_NEED_RESET), 8)
    pstop = load_le(entry.mem, bv64(PTR_B + COND_PENDING_STOP), 8)
    sstate = load_le(entry.mem, bv64(PTR_B + COND_SEAL_STATE), 8)
    mode = load_le(entry.mem, bv64(PTR_A + CNODE_MODE), 8)
    rec = load_le(entry.mem, bv64(PTR_A + CNODE_SEQ + SEQ_RECOVERY_MODE), 8)
    old_rec_blks = load_le(entry.mem, bv64(PTR_B + COND_RECOVERY_BLOCKS), 8)

    c_rst = need_rst != bv64(0)
    c_stop = z3.And(need_rst == bv64(0), pstop != bv64(0), sstate == bv64(0))
    c_live = z3.And(need_rst == bv64(0), z3.Or(pstop == bv64(0), sstate != bv64(0)))
    c_nonseq = z3.And(c_live, mode != bv64(MAKO_NODE_MODE_SEQUENCER))
    c_notldr = z3.And(c_live, mode == bv64(MAKO_NODE_MODE_SEQUENCER),
                      _CSC_LEASE != bv64(MAKO_COND_ROLE_LEADER))
    c_ldr = z3.And(c_live, mode == bv64(MAKO_NODE_MODE_SEQUENCER),
                   _CSC_LEASE == bv64(MAKO_COND_ROLE_LEADER))
    no_pool = z3.If(_CSC_POOL == bv64(0), bv64(1), bv64(0))
    return z3.And(
        z3.Implies(c_rst, z3.And(
            st.regs[0] == bv64(MAKO_CNODE_ACT_RESET),
            load_le(st.mem, bv64(PTR_B + COND_SEAL_STATE), 8) == bv64(0),
            load_le(st.mem, bv64(PTR_B + COND_SEAL_RETRIES), 8) == bv64(0),
            load_le(st.mem, bv64(PTR_B + COND_PENDING_STOP), 8) == bv64(0),
            load_le(st.mem, bv64(PTR_C), 8) == bv64(0),
        )),
        z3.Implies(c_stop, z3.And(
            st.regs[0] == bv64(MAKO_CNODE_ACT_NONE),
            load_le(st.mem, bv64(PTR_B + COND_PENDING_STOP), 8) == bv64(0),
            load_le(st.mem, bv64(PTR_C), 8) == bv64(0),
        )),
        z3.Implies(z3.Or(c_nonseq, c_notldr), z3.And(
            st.regs[0] == bv64(MAKO_CNODE_ACT_NONE),
            load_le(st.mem, bv64(PTR_C), 8) == bv64(0),
        )),
        z3.Implies(c_ldr, z3.And(
            st.regs[0] == _CSC_ACT,
            load_le(st.mem, bv64(PTR_C), 8) == no_pool,
            z3.Implies(z3.And(_CSC_ACT == bv64(MAKO_CNODE_ACT_SEQ_BUILD), _CSC_POOL == bv64(0)),
                       load_le(st.mem, bv64(PTR_A + CNODE_SEQ + SEQ_NEXT_NO_TX_POOL), 8)
                       == bv64(1)),
            z3.Implies(z3.And(_CSC_ACT == bv64(MAKO_CNODE_ACT_SEQ_BUILD), rec != bv64(0)),
                       load_le(st.mem, bv64(PTR_B + COND_RECOVERY_BLOCKS), 8)
                       == old_rec_blks + bv64(1)),
        )),
    )


register_spec(ProofSpec(
    name="mako_cnode_step_conducted",
    setup=_setup_step_conducted,
    postcond=_post_step_conducted,
    call_handler=_call_step_conducted,
))


# ---------------------------------------------------------------------------
# 15. mako_cdst_hash32_eq
# ---------------------------------------------------------------------------
def _setup_hash32_eq(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regs[1] = bv64(PTR_B)
    st.regions = [
        MemRegion("a", bv64(PTR_A), bv64(32), writable=False),
        MemRegion("b", bv64(PTR_B), bv64(32), writable=False),
    ]


def _post_hash32_eq(entry: SymState, st: SymState) -> z3.BoolRef:
    eq = z3.And(*[
        load_le(entry.mem, bv64(PTR_A + 8 * i), 8) == load_le(entry.mem, bv64(PTR_B + 8 * i), 8)
        for i in range(4)
    ])
    return st.regs[0] == z3.If(eq, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_cdst_hash32_eq",
    setup=_setup_hash32_eq,
    postcond=_post_hash32_eq,
))


# ---------------------------------------------------------------------------
# 16. mako_cdst_node_heads_valid
# ---------------------------------------------------------------------------
def _setup_node_ro(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regions = [MemRegion("node", bv64(PTR_A), bv64(CNODE_SIZE), writable=False)]


def _post_node_heads_valid(entry: SymState, st: SymState) -> z3.BoolRef:
    fin = load_le(entry.mem, bv64(PTR_A + CNODE_ENG + ENG_FINALIZED_HEAD + L2BINFO_NUMBER), 8)
    safe = load_le(entry.mem, bv64(PTR_A + CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER), 8)
    lsafe = load_le(entry.mem, bv64(PTR_A + CNODE_ENG + ENG_LOCAL_SAFE_HEAD + L2BINFO_NUMBER), 8)
    uns = load_le(entry.mem, bv64(PTR_A + CNODE_ENG + ENG_UNSAFE_HEAD + L2BINFO_NUMBER), 8)
    ok = z3.And(z3.ULE(fin, safe), z3.ULE(safe, lsafe), z3.ULE(lsafe, uns))
    return st.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_cdst_node_heads_valid",
    setup=_setup_node_ro,
    postcond=_post_node_heads_valid,
))


# ---------------------------------------------------------------------------
# 17. mako_cdst_encode_block_pkt
# ---------------------------------------------------------------------------
def _setup_encode_pkt(st: SymState) -> None:
    st.regs[0] = bv64(PTR_A)
    st.regs[3] = bv64(PTR_B)
    st.regions = [
        MemRegion("pkt", bv64(PTR_A), bv64(CDST_PKT_SIZE), writable=True),
        MemRegion("blk", bv64(PTR_B), bv64(L2BINFO_SIZE), writable=False),
    ]


def _post_encode_pkt(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, bv64(PTR_A + CDST_PKT_KIND), 8) == entry.regs[1],
        load_le(st.mem, bv64(PTR_A + CDST_PKT_TERM), 8) == entry.regs[2],
        load_le(st.mem, bv64(PTR_A + CDST_PKT_BLK_NUM), 8)
        == load_le(entry.mem, bv64(PTR_B + L2BINFO_NUMBER), 8),
        load_le(st.mem, bv64(PTR_A + CDST_PKT_TIMESTAMP), 8)
        == load_le(entry.mem, bv64(PTR_B + L2BINFO_TIMESTAMP), 8),
        load_le(st.mem, bv64(PTR_A + CDST_PKT_L1_NUM), 8)
        == load_le(entry.mem, bv64(PTR_B + L2BINFO_L1_NUMBER), 8),
        *[
            load_le(st.mem, bv64(PTR_A + CDST_PKT_BLK_HASH + 8 * i), 8)
            == load_le(entry.mem, bv64(PTR_B + L2BINFO_HASH + 8 * i), 8)
            for i in range(4)
        ],
        load_le(st.mem, bv64(PTR_A + CDST_PKT_PARENT_LO), 8)
        == load_le(entry.mem, bv64(PTR_B + L2BINFO_PARENT_HASH), 8),
        load_le(st.mem, bv64(PTR_A + CDST_PKT_L1_HASH_LO), 8)
        == load_le(entry.mem, bv64(PTR_B + L2BINFO_L1_HASH), 8),
    )


register_spec(ProofSpec(
    name="mako_cdst_encode_block_pkt",
    setup=_setup_encode_pkt,
    postcond=_post_encode_pkt,
))


# ---------------------------------------------------------------------------
# 18. mako_cdst_broadcast_block (inductive loop over dst in [0..node_cnt))
# ---------------------------------------------------------------------------
_CBB_COUNTER = [0]


def _setup_broadcast(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regs[3] = bv64(PTR_B)
    st.regions = [
        MemRegion("world", bv64(PTR_A), bv64(SIMW_SIZE), writable=True),
        MemRegion("pkt", bv64(PTR_B), bv64(CDST_PKT_SIZE), writable=False),
    ]


def _inv_broadcast(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_saved_frame_inv(entry, st, 64, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == bv64(PTR_A),
        st.regs[20] == entry.regs[1],
        st.regs[21] == entry.regs[2],
        st.regs[22] == bv64(PTR_B),
        z3.ULE(st.regs[21], bv64(MAKO_CDST_SIM_MAX_NODES)),
        z3.ULE(st.regs[23], st.regs[21]),
        z3.ULE(st.regs[24], st.regs[23]),
    )


def _var_broadcast(entry: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[21] - st.regs[23]


def _call_broadcast(st: SymState, target: str, obligations: ObligList) -> None:
    assert target == "mako_sim_net_send", f"unexpected call {target}"
    _assert(st, obligations, "cbb_w", st.regs[0] == bv64(PTR_A))
    _assert(st, obligations, "cbb_pkt", st.regs[3] == bv64(PTR_B))
    _assert(st, obligations, "cbb_len", st.regs[4] == bv64(CDST_PKT_SIZE))
    _assert(st, obligations, "cbb_noself", st.regs[2] != st.regs[1])
    clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
    _CBB_COUNTER[0] += 1
    st.regs[0] = z3.BitVec(f"cbb_send_rc_{_CBB_COUNTER[0]}", 64)


def _post_broadcast(entry: SymState, st: SymState) -> z3.BoolRef:
    nc = entry.regs[2]
    return z3.And(
        z3.Implies(z3.UGT(nc, bv64(MAKO_CDST_SIM_MAX_NODES)), st.regs[0] == bv64(0)),
        z3.Implies(z3.ULE(nc, bv64(MAKO_CDST_SIM_MAX_NODES)), z3.ULE(st.regs[0], nc)),
    )


register_spec(ProofSpec(
    name="mako_cdst_broadcast_block",
    setup=_setup_broadcast,
    postcond=_post_broadcast,
    loops=(LoopInvariant(
        label=".Lcbb_loop",
        invariant=_inv_broadcast,
        variant=_var_broadcast,
        havoc_regs=tuple(range(19)) + (23, 24),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    call_handler=_call_broadcast,
))


# ---------------------------------------------------------------------------
# 19. mako_cdst_apply_pkt
# ---------------------------------------------------------------------------
_CAP_SEEN_RC = z3.BitVec("cap_seen_rc", 64)
_CAP_UNS_RC = z3.BitVec("cap_uns_rc", 64)
_CAP_SAFE_RC = z3.BitVec("cap_safe_rc", 64)


def _setup_apply_pkt(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regs[1] = bv64(PTR_B)
    st.regions = [
        MemRegion("node", bv64(PTR_A), bv64(CNODE_SIZE), writable=True),
        MemRegion("pkt", bv64(PTR_B), bv64(CDST_PKT_SIZE), writable=False),
    ]


def _call_apply_pkt(st: SymState, target: str, obligations: ObligList) -> None:
    if target == "mako_p2p_seen_check_and_insert":
        _assert(st, obligations, "cap_seen_p", st.regs[0] == bv64(PTR_A + CNODE_SEEN))
        _assert(st, obligations, "cap_seen_h", st.regs[2] == st.sp + bv64(64))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CAP_SEEN_RC
    elif target == "mako_engine_promote_unsafe":
        _assert(st, obligations, "cap_uns_e", st.regs[0] == bv64(PTR_A + CNODE_ENG))
        _assert(st, obligations, "cap_uns_b", st.regs[1] == st.sp + bv64(64))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CAP_UNS_RC
    elif target == "mako_cnode_commit_safe_block":
        _assert(st, obligations, "cap_safe_n", st.regs[0] == bv64(PTR_A))
        _assert(st, obligations, "cap_safe_b", st.regs[1] == st.sp + bv64(64))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = _CAP_SAFE_RC
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_apply_pkt(entry: SymState, st: SymState) -> z3.BoolRef:
    kind = load_le(entry.mem, bv64(PTR_B + CDST_PKT_KIND), 8)
    term = load_le(entry.mem, bv64(PTR_B + CDST_PKT_TERM), 8)
    min_term = entry.regs[2]
    stale = z3.ULT(term, min_term)
    is_uns = kind == bv64(MAKO_CDST_KIND_UNSAFE_BLK)
    is_safe = kind == bv64(MAKO_CDST_KIND_L1_SAFE)
    bad = z3.Or(stale, z3.And(z3.Not(is_uns), z3.Not(is_safe)))
    seen_neg = z3.Extract(63, 63, _CAP_SEEN_RC) == z3.BitVecVal(1, 1)
    return z3.And(
        z3.Implies(bad, st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.And(z3.Not(stale), is_safe), st.regs[0] == _CAP_SAFE_RC),
        z3.Implies(z3.And(z3.Not(stale), is_uns, _CAP_SEEN_RC == bv64(MAKO_ERR_INVALID)),
                   st.regs[0] == bv64(1)),
        z3.Implies(z3.And(z3.Not(stale), is_uns, _CAP_SEEN_RC != bv64(MAKO_ERR_INVALID), seen_neg),
                   st.regs[0] == _CAP_SEEN_RC),
        z3.Implies(z3.And(z3.Not(stale), is_uns, z3.Not(seen_neg)),
                   st.regs[0] == _CAP_UNS_RC),
    )


register_spec(ProofSpec(
    name="mako_cdst_apply_pkt",
    stack_limit=256,
    setup=_setup_apply_pkt,
    postcond=_post_apply_pkt,
    call_handler=_call_apply_pkt,
))


# ---------------------------------------------------------------------------
# 20. mako_cdst_drain_node_net (inductive loop over iter in [0..64))
# ---------------------------------------------------------------------------
_CDN_COUNTER = [0]


def _setup_drain_net(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regs[2] = bv64(PTR_B)
    st.regions = [
        MemRegion("world", bv64(PTR_A), bv64(SIMW_SIZE), writable=True),
        MemRegion("node", bv64(PTR_B), bv64(CNODE_SIZE), writable=True),
    ]


def _inv_drain_net(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        *_saved_frame_inv(entry, st, 176, (19, 20, 21, 22, 23, 24)),
        st.regs[19] == bv64(PTR_A),
        st.regs[20] == entry.regs[1],
        st.regs[21] == bv64(PTR_B),
        st.regs[22] == entry.regs[3],
        z3.ULE(st.regs[23], bv64(MAKO_CDST_MAX_DRAIN)),
        z3.ULE(st.regs[24], st.regs[23]),
    )


def _var_drain_net(entry: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(MAKO_CDST_MAX_DRAIN) - st.regs[23]


def _call_drain_net(st: SymState, target: str, obligations: ObligList) -> None:
    _CDN_COUNTER[0] += 1
    k = _CDN_COUNTER[0]
    if target == "mako_sim_net_recv":
        _assert(st, obligations, "cdn_rw", st.regs[0] == bv64(PTR_A))
        _assert(st, obligations, "cdn_rs", st.regs[2] == st.sp + bv64(64))
        _assert(st, obligations, "cdn_rb", st.regs[3] == st.sp + bv64(80))
        _assert(st, obligations, "cdn_rc", st.regs[4] == bv64(CDST_PKT_SIZE))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = z3.BitVec(f"cdn_recv_rc_{k}", 64)
    elif target == "mako_cdst_apply_pkt":
        _assert(st, obligations, "cdn_an", st.regs[0] == bv64(PTR_B))
        _assert(st, obligations, "cdn_ap", st.regs[1] == st.sp + bv64(80))
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = z3.BitVec(f"cdn_app_rc_{k}", 64)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_drain_net(entry: SymState, st: SymState) -> z3.BoolRef:
    return z3.ULE(st.regs[0], bv64(MAKO_CDST_MAX_DRAIN))


register_spec(ProofSpec(
    name="mako_cdst_drain_node_net",
    stack_limit=256,
    setup=_setup_drain_net,
    postcond=_post_drain_net,
    loops=(LoopInvariant(
        label=".Lcdn_loop",
        invariant=_inv_drain_net,
        variant=_var_drain_net,
        havoc_regs=tuple(range(19)) + (23, 24),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    call_handler=_call_drain_net,
))


# ---------------------------------------------------------------------------
# 21. mako_cdst_check_convergence
# ---------------------------------------------------------------------------
_CCC_V0 = z3.BitVec("ccc_v_seq", 64)
_CCC_V1 = z3.BitVec("ccc_v_v1", 64)
_CCC_V2 = z3.BitVec("ccc_v_v2", 64)
_CCC_HS1 = z3.BitVec("ccc_eq_s1", 64)
_CCC_HS2 = z3.BitVec("ccc_eq_s2", 64)
_CCC_HF1 = z3.BitVec("ccc_eq_f1", 64)
_CCC_HF2 = z3.BitVec("ccc_eq_f2", 64)


def _setup_convergence(st: SymState) -> None:
    _pin_stack(st)
    st.regs[0] = bv64(PTR_A)
    st.regs[1] = bv64(PTR_B)
    st.regs[2] = bv64(PTR_C)
    st.regions = [
        MemRegion("seq", bv64(PTR_A), bv64(CNODE_SIZE), writable=False),
        MemRegion("v1", bv64(PTR_B), bv64(CNODE_SIZE), writable=False),
        MemRegion("v2", bv64(PTR_C), bv64(CNODE_SIZE), writable=False),
    ]
    st.path_conds.append(z3.Or(_CCC_HF2 == bv64(0), _CCC_HF2 == bv64(1)))


def _call_convergence(st: SymState, target: str, obligations: ObligList) -> None:
    if target == "mako_cdst_node_heads_valid":
        ptr = st.regs[0]
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = z3.If(
            ptr == bv64(PTR_A), _CCC_V0,
            z3.If(ptr == bv64(PTR_B), _CCC_V1, _CCC_V2),
        )
    elif target == "mako_cdst_hash32_eq":
        p0 = st.regs[0]
        p1 = st.regs[1]
        is_safe = p0 == bv64(PTR_A + CNODE_ENG + ENG_SAFE_HEAD)
        is_v1 = z3.Or(
            p1 == bv64(PTR_B + CNODE_ENG + ENG_SAFE_HEAD),
            p1 == bv64(PTR_B + CNODE_ENG + ENG_FINALIZED_HEAD),
        )
        clobber_caller_saved(st, f"{target}_0x{st.pc:x}")
        st.regs[0] = z3.If(
            is_safe,
            z3.If(is_v1, _CCC_HS1, _CCC_HS2),
            z3.If(is_v1, _CCC_HF1, _CCC_HF2),
        )
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_convergence(entry: SymState, st: SymState) -> z3.BoolRef:
    s_off = CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER
    f_off = CNODE_ENG + ENG_FINALIZED_HEAD + L2BINFO_NUMBER
    s0 = load_le(entry.mem, bv64(PTR_A + s_off), 8)
    s1 = load_le(entry.mem, bv64(PTR_B + s_off), 8)
    s2 = load_le(entry.mem, bv64(PTR_C + s_off), 8)
    f0 = load_le(entry.mem, bv64(PTR_A + f_off), 8)
    f1 = load_le(entry.mem, bv64(PTR_B + f_off), 8)
    f2 = load_le(entry.mem, bv64(PTR_C + f_off), 8)
    converged = z3.And(
        _CCC_V0 != bv64(0),
        _CCC_V1 != bv64(0),
        _CCC_V2 != bv64(0),
        s0 == s1,
        s0 == s2,
        f0 == f1,
        f0 == f2,
        _CCC_HS1 != bv64(0),
        _CCC_HS2 != bv64(0),
        _CCC_HF1 != bv64(0),
        _CCC_HF2 != bv64(0),
    )
    return st.regs[0] == z3.If(converged, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_cdst_check_convergence",
    setup=_setup_convergence,
    postcond=_post_convergence,
    call_handler=_call_convergence,
))
