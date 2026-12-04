/* Sequencer Conductor, Recovery-Mode / PoolActivation, PayloadSealer, and Multi-Node
 * Deterministic Simulation (mako-sim) consensus network bridge in pure AArch64 assembly.
 * Mirrors base/base crates/consensus/service/src/actors/sequencer/{conductor,recovery,pool,seal}.
 * Zero heap allocation, zero .rodata, all time/network via IoVtable / MakoSimWorld. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* u64 mako_cond_init(CondState *c, u64 enabled, u64 lease_timeout_ns) -> 0.
 * Zeroes all 192 bytes and initializes conductor enabled/active flags and lease timeout. */
FN_BEGIN mako_cond_init
    mov     x3, #0
    cmp     x1, #0
    cset    x4, ne                          /* norm_enabled = (enabled != 0) */
.Lci_zero:
    cmp     x3, #COND_SIZE
    b.hs    .Lci_set
    add     x5, x0, x3
    stp     xzr, xzr, [x5, #0]
    add     x3, x3, #16
    b       .Lci_zero
.Lci_set:
    stp     x4, x4, [x0, #COND_ENABLED]     /* enabled = norm, active = norm */
    str     x2, [x0, #COND_LEASE_TIMEOUT_NS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_cond_init

/* i64 mako_cond_set_leader(CondState *c, u64 is_leader, u64 term, u64 now_ns) -> 0 or -1.
 * Updates conductor leadership with strict monotonic Raft term fencing (rejects term < cur). */
FN_BEGIN mako_cond_set_leader
    ldr     x4, [x0, #COND_TERM]
    cmp     x2, x4
    b.lo    .Lcsl_stale
    ldr     x5, [x0, #COND_IS_LEADER]
    cmp     x1, #0
    cset    x6, ne                          /* norm_leader */
    cmp     x2, x4
    cset    x7, ne
    cmp     x6, x5
    cset    x8, ne
    orr     x7, x7, x8                      /* transitioned = (term != old) || (leader != old) */
    ldr     x9, [x0, #COND_FAILOVERS]
    add     x9, x9, x7
    str     x6, [x0, #COND_IS_LEADER]
    stp     x2, x3, [x0, #COND_TERM]        /* term, last_heartbeat_ns */
    str     x9, [x0, #COND_FAILOVERS]
    str     xzr, [x0, #COND_LAST_ERR]
    mov     x0, #MAKO_OK
    ret
.Lcsl_stale:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cond_set_leader

/* u64 mako_cond_can_sequence(const CondState *c, u64 now_ns) -> 0 or 1.
 * Read-only predicate: 1 iff conductor disabled, overridden, or active leader within lease. */
FN_BEGIN mako_cond_can_sequence
    ldp     x2, x3, [x0, #COND_ENABLED]     /* x2 = enabled, x3 = active */
    cbz     x2, .Lccs_yes
    ldp     x4, x5, [x0, #COND_IS_LEADER]   /* x4 = is_leader, x5 = leader_overridden */
    cbnz    x5, .Lccs_yes
    cbz     x3, .Lccs_no
    cbz     x4, .Lccs_no
    ldp     x6, x7, [x0, #COND_LAST_HEARTBEAT_NS] /* x6 = last_hb, x7 = lease_timeout */
    cbz     x7, .Lccs_yes
    subs    x8, x1, x6                      /* elapsed = now_ns - last_hb */
    b.lo    .Lccs_no                        /* clock behind heartbeat -> lease invalid */
    cmp     x8, x7
    b.hi    .Lccs_no
.Lccs_yes:
    mov     x0, #1
    ret
.Lccs_no:
    mov     x0, #0
    ret
FN_END mako_cond_can_sequence

/* u64 mako_cond_check_lease(CondState *c, u64 now_ns) -> ROLE_FOLLOWER|LEADER|DEGRADED.
 * Evaluates live conductor leadership; degrades expired leader lease and records failover. */
FN_BEGIN mako_cond_check_lease
    ldp     x2, x3, [x0, #COND_ENABLED]     /* x2 = enabled, x3 = active */
    cbz     x2, .Lccl_leader
    ldp     x4, x5, [x0, #COND_IS_LEADER]   /* x4 = is_leader, x5 = leader_overridden */
    cbnz    x5, .Lccl_leader
    cbz     x3, .Lccl_follower
    cbz     x4, .Lccl_follower
    ldp     x6, x7, [x0, #COND_LAST_HEARTBEAT_NS]
    cbz     x7, .Lccl_leader
    subs    x8, x1, x6
    b.lo    .Lccl_degraded
    cmp     x8, x7
    b.hi    .Lccl_degraded
.Lccl_leader:
    mov     x0, #MAKO_COND_ROLE_LEADER
    ret
.Lccl_follower:
    mov     x0, #MAKO_COND_ROLE_FOLLOWER
    ret
.Lccl_degraded:
    ldr     x9, [x0, #COND_FAILOVERS]
    add     x9, x9, #1
    mov     x10, #MAKO_COND_ERR_NOT_LEADER
    str     xzr, [x0, #COND_IS_LEADER]
    str     x9, [x0, #COND_FAILOVERS]
    str     x10, [x0, #COND_LAST_ERR]
    mov     x0, #MAKO_COND_ROLE_DEGRADED
    ret
FN_END mako_cond_check_lease

/* u64 mako_cond_override_leader(CondState *c, u64 enable) -> 0.
 * Mirrors admin_overrideLeader / Conductor::override_leader. */
FN_BEGIN mako_cond_override_leader
    cmp     x1, #0
    cset    x2, ne
    str     x2, [x0, #COND_LEADER_OVERRIDDEN]
    str     xzr, [x0, #COND_LAST_ERR]
    mov     x0, #MAKO_OK
    ret
FN_END mako_cond_override_leader

/* u64 mako_cond_set_active(CondState *c, u64 active) -> 0.
 * Pauses or resumes the conductor active state. */
FN_BEGIN mako_cond_set_active
    cmp     x1, #0
    cset    x2, ne
    str     x2, [x0, #COND_ACTIVE]
    mov     x0, #MAKO_OK
    ret
FN_END mako_cond_set_active

/* u64 mako_cond_commit_unsafe(CondState *c, u64 now_ns, u64 blk_num,
 *                             const u8 blk_hash[32]) -> MAKO_COND_OK or MAKO_COND_ERR_*.
 * Commits a sealed unsafe block payload to the conductor after verifying leadership lease. */
FN_BEGIN mako_cond_commit_unsafe
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* c */
    mov     x20, x2                         /* blk_num */
    mov     x21, x3                         /* blk_hash */
    ldp     x4, x5, [x19, #COND_ENABLED]    /* enabled, active */
    ldr     x6, [x19, #COND_LEADER_OVERRIDDEN]
    cbz     x4, .Lccu_accept
    cbnz    x6, .Lccu_accept
    cbz     x5, .Lccu_inactive
    bl      SYM(mako_cond_check_lease)
    cmp     x0, #MAKO_COND_ROLE_LEADER
    b.ne    .Lccu_not_leader
.Lccu_accept:
    ldp     x4, x5, [x21, #0]
    ldp     x6, x7, [x21, #16]
    ldr     x8, [x19, #COND_COMMITS_OK]
    add     x8, x8, #1
    mov     x9, x19
    mov     x10, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x8, [x9, #COND_COMMITS_OK]
    str     x10, [x9, #COND_SEAL_BLK_NUM]
    stp     x4, x5, [x9, #COND_SEAL_BLK_HASH]
    stp     x6, x7, [x9, #(COND_SEAL_BLK_HASH + 16)]
    str     xzr, [x9, #COND_LAST_ERR]
    mov     x0, #MAKO_COND_OK
    ret
.Lccu_inactive:
    mov     x22, #MAKO_COND_ERR_INACTIVE
    b       .Lccu_fail
.Lccu_not_leader:
    mov     x22, #MAKO_COND_ERR_NOT_LEADER
.Lccu_fail:
    ldr     x8, [x19, #COND_COMMITS_ERR]
    add     x8, x8, #1
    mov     x9, x19
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x8, [x9, #COND_COMMITS_ERR]
    str     x0, [x9, #COND_LAST_ERR]
    ret
FN_END mako_cond_commit_unsafe

/* u64 mako_cond_sync_rpc_ext(const CondState *c, OpRpcExtCtx *ext) -> 0.
 * Mirrors live CondState flags into OpRpcExtCtx for admin_conductorEnabled / overrideLeader. */
FN_BEGIN mako_cond_sync_rpc_ext
    ldr     x2, [x0, #COND_ENABLED]
    ldr     x3, [x0, #COND_LEADER_OVERRIDDEN]
    stp     x2, x3, [x1, #OPRPC_EXT_COND_EN]
    mov     x0, #MAKO_OK
    ret
FN_END mako_cond_sync_rpc_ext

/* u64 mako_seq_set_recovery_mode(Sequencer *seq, u64 enabled) -> 0.
 * Mirrors base-ref RecoveryModeGuard::set. */
FN_BEGIN mako_seq_set_recovery_mode
    cmp     x1, #0
    cset    x2, ne
    str     x2, [x0, #SEQ_RECOVERY_MODE]
    mov     x0, #MAKO_OK
    ret
FN_END mako_seq_set_recovery_mode

/* u64 mako_seq_pool_enabled(const RollupConfig *cfg, u64 recovery_mode, u64 l1_ts,
 *                           u64 parent_ts, u64 next_ts) -> 0 (empty block) or 1 (pool on).
 * Mirrors base-ref PoolActivation::is_enabled: recovery mode, max_sequencer_drift, and
 * Ecotone/Fjord/Granite/Holocene/Isthmus/Jovian activation blocks force no_tx_pool. */
FN_BEGIN mako_seq_pool_enabled
    cbnz    x1, .Lspe_off_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* cfg */
    mov     x20, x2                         /* l1_ts */
    mov     x21, x3                         /* parent_ts */
    mov     x22, x4                         /* next_ts */
    mov     x1, x20
    bl      SYM(mako_rollup_max_seq_drift)
    adds    x1, x20, x0
    b.cs    .Lspe_forks                     /* l1_ts + drift saturates -> within drift */
    cmp     x22, x1
    b.hi    .Lspe_off
.Lspe_forks:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    bl      SYM(mako_upgrade_activation_mask)
    cbnz    x0, .Lspe_off
    mov     x0, x19
    mov     x1, #MAKO_FORK_GRANITE
    mov     x2, x22
    mov     x3, x21
    bl      SYM(mako_rollup_is_first_fork_block)
    cbnz    x0, .Lspe_off
    mov     x0, x19
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x22
    mov     x3, x21
    bl      SYM(mako_rollup_is_first_fork_block)
    cbnz    x0, .Lspe_off
    mov     x0, #1
    b       .Lspe_ret
.Lspe_off:
    mov     x0, #0
.Lspe_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lspe_off_fast:
    mov     x0, #0
    ret
FN_END mako_seq_pool_enabled

/* i64 mako_cond_sealer_begin(CondState *c, u64 blk_num, const u8 blk_hash[32],
 *                            u64 is_private) -> 0 or -1.
 * Starts the commit -> gossip -> insert (or private -> insert) PayloadSealer pipeline. */
FN_BEGIN mako_cond_sealer_begin
    ldr     x4, [x0, #COND_SEAL_STATE]
    cbnz    x4, .Lcsb_busy
    ldp     x5, x6, [x2, #0]
    ldp     x7, x8, [x2, #16]
    cmp     x3, #0
    cset    x9, ne                          /* norm_priv */
    mov     x10, #MAKO_SEAL_PRIVATE
    mov     x11, #MAKO_SEAL_SEALED
    csel    x10, x10, x11, ne
    stp     x10, x9, [x0, #COND_SEAL_STATE] /* seal_state, seal_private */
    str     x1, [x0, #COND_SEAL_BLK_NUM]
    stp     x5, x6, [x0, #COND_SEAL_BLK_HASH]
    stp     x7, x8, [x0, #(COND_SEAL_BLK_HASH + 16)]
    str     xzr, [x0, #COND_SEAL_RETRIES]
    mov     x0, #MAKO_OK
    ret
.Lcsb_busy:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cond_sealer_begin

/* u64 mako_cond_sealer_step(CondState *c, u64 now_ns, u64 step_ok) -> MAKO_SEAL_OUT_*.
 * Drives one step of PayloadSealer (Sealed -> Committed -> Gossiped -> Idle; Private -> Idle).
 * On failure leaves state unchanged and increments seal_retries for idempotent retry. */
FN_BEGIN mako_cond_sealer_step
    ldr     x3, [x0, #COND_SEAL_STATE]
    cbz     x3, .Lcss_idle
    cmp     x3, #MAKO_SEAL_SEALED
    b.eq    .Lcss_sealed
    cmp     x3, #MAKO_SEAL_COMMITTED
    b.eq    .Lcss_committed
    cmp     x3, #MAKO_SEAL_GOSSIPED
    b.eq    .Lcss_insert
    cmp     x3, #MAKO_SEAL_PRIVATE
    b.eq    .Lcss_insert
.Lcss_idle:
    mov     x0, #MAKO_SEAL_OUT_IDLE
    ret
.Lcss_sealed:
    cbz     x2, .Lcss_retry_leaf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    ldr     x2, [x19, #COND_SEAL_BLK_NUM]
    add     x3, x19, #COND_SEAL_BLK_HASH
    bl      SYM(mako_cond_commit_unsafe)
    mov     x4, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    cbnz    x0, .Lcss_retry_reg4
    mov     x5, #MAKO_SEAL_COMMITTED
    str     x5, [x4, #COND_SEAL_STATE]
    str     xzr, [x4, #COND_SEAL_RETRIES]
    mov     x0, #MAKO_SEAL_OUT_PENDING
    ret
.Lcss_committed:
    cbz     x2, .Lcss_retry_leaf
    mov     x5, #MAKO_SEAL_GOSSIPED
    str     x5, [x0, #COND_SEAL_STATE]
    str     xzr, [x0, #COND_SEAL_RETRIES]
    mov     x0, #MAKO_SEAL_OUT_PENDING
    ret
.Lcss_insert:
    cbz     x2, .Lcss_retry_leaf
    str     xzr, [x0, #COND_SEAL_STATE]
    str     xzr, [x0, #COND_SEAL_RETRIES]       /* keep pending_stop for drain */
    mov     x0, #MAKO_SEAL_OUT_INSERTED
    ret
.Lcss_retry_leaf:
    mov     x4, x0
.Lcss_retry_reg4:
    ldr     x6, [x4, #COND_SEAL_RETRIES]
    add     x6, x6, #1
    str     x6, [x4, #COND_SEAL_RETRIES]
    mov     x0, #MAKO_SEAL_OUT_RETRY
    ret
FN_END mako_cond_sealer_step

/* u64 mako_cond_request_stop(CondState *c, Sequencer *seq) -> 0 (stopped) or 1 (deferred).
 * Stops immediately if sealer idle; otherwise sets pending_stop to drain in-flight seal. */
FN_BEGIN mako_cond_request_stop
    ldr     x2, [x0, #COND_SEAL_STATE]
    cbnz    x2, .Lcrs_defer
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    bl      SYM(mako_seq_stop)
    mov     x3, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     xzr, [x3, #COND_PENDING_STOP]
    mov     x0, #0
    ret
.Lcrs_defer:
    mov     x3, #1
    str     x3, [x0, #COND_PENDING_STOP]
    mov     x0, #1
    ret
FN_END mako_cond_request_stop

/* u64 mako_cnode_step_conducted(ConsensusNode *n, CondState *c, u64 *out_no_tx_pool) -> ACT_*.
 * Conductor-gated ConsensusNode step: enforces ACT_RESET priority (aborting in-flight seal),
 * pending_stop drain, HA leadership lease check, PoolActivation/recovery mode, and 200ms build. */
FN_BEGIN mako_cnode_step_conducted
    ldr     x3, [x0, #(CNODE_ENG + ENG_NEED_RESET)]
    cbnz    x3, .Lcsc_reset_fast
    ldr     x4, [x1, #COND_PENDING_STOP]
    ldr     x5, [x1, #COND_SEAL_STATE]
    cbz     x4, .Lcsc_check_mode
    cbnz    x5, .Lcsc_check_mode
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1
    mov     x20, x2
    add     x0, x0, #CNODE_SEQ
    bl      SYM(mako_seq_stop)
    mov     x3, x19
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     xzr, [x3, #COND_PENDING_STOP]
    b       .Lcsc_none_fast
.Lcsc_check_mode:
    ldr     x6, [x0, #CNODE_MODE]
    cmp     x6, #MAKO_NODE_MODE_SEQUENCER
    b.ne    .Lcsc_none_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* n */
    mov     x20, x1                         /* c */
    mov     x21, x2                         /* out_no_tx_pool */
    ldr     x0, [x19, #CNODE_IO]
    bl      SYM(mako_slot_now_ns)
    mov     x22, x0                         /* now_ns */
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_cond_check_lease)
    cmp     x0, #MAKO_COND_ROLE_LEADER
    b.ne    .Lcsc_not_leader
    mov     x0, x22
    bl      SYM(mako_time_ns_to_ms)
    bl      SYM(mako_cnode_ms_to_sec)
    mov     x4, x0                          /* next_ts_sec */
    ldr     x0, [x19, #CNODE_CFG]
    ldr     x23, [x19, #(CNODE_SEQ + SEQ_RECOVERY_MODE)]
    mov     x1, x23
    ldr     x2, [x19, #(CNODE_SEQ + SEQ_CUR_L1 + BINFO_TIMESTAMP)]
    ldr     x3, [x19, #(CNODE_ENG + ENG_UNSAFE_HEAD + L2BINFO_TIMESTAMP)]
    bl      SYM(mako_seq_pool_enabled)
    cmp     x0, #0
    cset    x24, eq                         /* no_tx_pool = (pool_enabled == 0) */
    mov     x0, x19
    bl      SYM(mako_cnode_step_sequencer)
    b       .Lcsc_epilogue
.Lcsc_not_leader:
    mov     x0, #MAKO_CNODE_ACT_NONE
    mov     x24, #0
.Lcsc_epilogue:
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    mov     x6, x23
    mov     x7, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x7, [x5, #0]
    cmp     x0, #MAKO_CNODE_ACT_SEQ_BUILD
    b.ne    .Lcsc_ret_ok
    cbz     x7, .Lcsc_chk_rec
    str     x7, [x3, #(CNODE_SEQ + SEQ_NEXT_NO_TX_POOL)]
.Lcsc_chk_rec:
    cbz     x6, .Lcsc_ret_ok
    ldr     x8, [x4, #COND_RECOVERY_BLOCKS]
    add     x8, x8, #1
    str     x8, [x4, #COND_RECOVERY_BLOCKS]
.Lcsc_ret_ok:
    ret
.Lcsc_reset_fast:
    str     xzr, [x1, #COND_SEAL_STATE]
    stp     xzr, xzr, [x1, #COND_SEAL_RETRIES]
    str     xzr, [x2, #0]
    mov     x0, #MAKO_CNODE_ACT_RESET
    ret
.Lcsc_none_fast:
    str     xzr, [x2, #0]
    mov     x0, #MAKO_CNODE_ACT_NONE
    ret
FN_END mako_cnode_step_conducted

/* u64 mako_cdst_hash32_eq(const u8 a[32], const u8 b[32]) -> 0 or 1.
 * Constant-time 32-byte hash equality comparator for multi-node convergence invariants. */
FN_BEGIN mako_cdst_hash32_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_cdst_hash32_eq

/* u64 mako_cdst_node_heads_valid(const ConsensusNode *n) -> 0 or 1.
 * Verifies head monotonicity invariant: finalized <= safe <= local_safe <= unsafe. */
FN_BEGIN mako_cdst_node_heads_valid
    ldr     x1, [x0, #(CNODE_ENG + ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    ldr     x2, [x0, #(CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x3, [x0, #(CNODE_ENG + ENG_LOCAL_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x4, [x0, #(CNODE_ENG + ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x1, x2
    b.hi    .Lnhv_bad
    cmp     x2, x3
    b.hi    .Lnhv_bad
    cmp     x3, x4
    b.hi    .Lnhv_bad
    mov     x0, #1
    ret
.Lnhv_bad:
    mov     x0, #0
    ret
FN_END mako_cdst_node_heads_valid

/* u64 mako_cdst_encode_block_pkt(CdstGossipPkt *pkt, u64 kind, u64 term,
 *                                const L2BlockInfo *blk) -> 0.
 * Packs an L2BlockInfo + kind + term into an 88-byte MakoSimWorld wire packet. */
FN_BEGIN mako_cdst_encode_block_pkt
    ldp     x4, x5, [x3, #L2BINFO_HASH]
    ldp     x6, x7, [x3, #(L2BINFO_HASH + 16)]
    ldr     x8, [x3, #L2BINFO_PARENT_HASH]
    ldp     x9, x10, [x3, #L2BINFO_NUMBER]      /* number, timestamp */
    ldr     x11, [x3, #L2BINFO_L1_HASH]
    ldr     x12, [x3, #L2BINFO_L1_NUMBER]       /* l1_num */
    stp     x1, x2, [x0, #CDST_PKT_KIND]        /* kind, term */
    stp     x9, x10, [x0, #CDST_PKT_BLK_NUM]    /* blk_num, timestamp */
    str     x12, [x0, #CDST_PKT_L1_NUM]         /* l1_num */
    stp     x4, x5, [x0, #CDST_PKT_BLK_HASH]
    stp     x6, x7, [x0, #(CDST_PKT_BLK_HASH + 16)]
    stp     x8, x11, [x0, #CDST_PKT_PARENT_LO]  /* parent_lo, l1_hash_lo */
    mov     x0, #MAKO_OK
    ret
FN_END mako_cdst_encode_block_pkt

/* u64 mako_cdst_broadcast_block(MakoSimWorld *w, u64 src_id, u64 node_cnt,
 *                               const CdstGossipPkt *pkt) -> sent_count.
 * Broadcasts a 96-byte packet to all peers dst in [0..node_cnt), dst != src_id via MakoSimWorld. */
FN_BEGIN mako_cdst_broadcast_block
    cmp     x2, #MAKO_CDST_SIM_MAX_NODES
    b.hi    .Lcbb_zero_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* src_id */
    mov     x21, x2                         /* node_cnt */
    mov     x22, x3                         /* pkt */
    mov     x23, #0                         /* dst */
    mov     x24, #0                         /* sent_count */
.Lcbb_loop:
    cmp     x23, x21
    b.hs    .Lcbb_done
    cmp     x23, x20
    b.eq    .Lcbb_next
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x22
    mov     x4, #CDST_PKT_SIZE
    bl      SYM(mako_sim_net_send)
    tbnz    x0, #63, .Lcbb_next
    add     x24, x24, #1
.Lcbb_next:
    add     x23, x23, #1
    b       .Lcbb_loop
.Lcbb_done:
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lcbb_zero_fast:
    mov     x0, #0
    ret
FN_END mako_cdst_broadcast_block

/* i64 mako_cdst_apply_pkt(ConsensusNode *n, const CdstGossipPkt *pkt, u64 min_term)
 *   -> 0 (applied), 1 (duplicate/ignored), or < 0 (rejected/error).
 * Enforces Raft term fencing, SeenCache anti-replay on unsafe gossip, and SafeDb commit on L1. */
FN_BEGIN mako_cdst_apply_pkt
    ldp     x3, x4, [x1, #CDST_PKT_KIND]    /* x3 = kind, x4 = term */
    cmp     x4, x2
    b.lo    .Lcap_inv_fast
    cmp     x3, #MAKO_CDST_KIND_UNSAFE_BLK
    b.eq    .Lcap_valid_kind
    cmp     x3, #MAKO_CDST_KIND_L1_SAFE
    b.ne    .Lcap_inv_fast
.Lcap_valid_kind:
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Reconstruct stack L2BlockInfo (128B) at [sp, #64..192]. */
    mov     x19, x0                         /* n */
    mov     x20, x3                         /* kind */
    ldp     x5, x6, [x1, #CDST_PKT_BLK_HASH]
    ldp     x7, x8, [x1, #(CDST_PKT_BLK_HASH + 16)]
    ldp     x9, x10, [x1, #CDST_PKT_BLK_NUM]    /* number, timestamp */
    ldr     x11, [x1, #CDST_PKT_L1_NUM]         /* l1_num */
    ldp     x13, x14, [x1, #CDST_PKT_PARENT_LO] /* parent_lo, l1_hash_lo */
    stp     x5, x6, [sp, #(64 + L2BINFO_HASH)]
    stp     x7, x8, [sp, #(64 + L2BINFO_HASH + 16)]
    stp     x13, xzr, [sp, #(64 + L2BINFO_PARENT_HASH)]
    stp     xzr, xzr, [sp, #(64 + L2BINFO_PARENT_HASH + 16)]
    stp     x9, x10, [sp, #(64 + L2BINFO_NUMBER)]
    stp     x14, xzr, [sp, #(64 + L2BINFO_L1_HASH)]
    stp     xzr, xzr, [sp, #(64 + L2BINFO_L1_HASH + 16)]
    stp     x11, xzr, [sp, #(64 + L2BINFO_L1_NUMBER)]
    mov     x21, x9                         /* blk_num */
    cmp     x20, #MAKO_CDST_KIND_L1_SAFE
    b.eq    .Lcap_safe
    /* UNSAFE_BLK: check SeenCache anti-replay before promoting unsafe head. */
    add     x0, x19, #CNODE_SEEN
    mov     x1, x21
    add     x2, sp, #64
    bl      SYM(mako_p2p_seen_check_and_insert)
    cmn     x0, #1                          /* MAKO_ERR_INVALID -> duplicate ignored */
    b.eq    .Lcap_dup
    tbnz    x0, #63, .Lcap_ret
    add     x0, x19, #CNODE_ENG
    add     x1, sp, #64
    bl      SYM(mako_engine_promote_unsafe)
    b       .Lcap_ret
.Lcap_safe:
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_cnode_commit_safe_block)
    b       .Lcap_ret
.Lcap_dup:
    mov     x0, #1
.Lcap_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
.Lcap_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cdst_apply_pkt

/* u64 mako_cdst_drain_node_net(MakoSimWorld *w, u64 node_id, ConsensusNode *n,
 *                              u64 min_term) -> applied_count (0..MAKO_CDST_MAX_DRAIN).
 * Drains up to 64 ready simulated network packets for node_id and applies valid ones. */
FN_BEGIN mako_cdst_drain_node_net
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* locals: out_sender=[sp,#64], pkt_buf[96]=[sp,#80..176] */
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* node_id */
    mov     x21, x2                         /* n */
    mov     x22, x3                         /* min_term */
    mov     x23, #0                         /* iter */
    mov     x24, #0                         /* applied */
.Lcdn_loop:
    cmp     x23, #MAKO_CDST_MAX_DRAIN
    b.hs    .Lcdn_done
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #80
    mov     x4, #CDST_PKT_SIZE
    bl      SYM(mako_sim_net_recv)
    tbnz    x0, #63, .Lcdn_done
    cmp     x0, #CDST_PKT_SIZE
    b.ne    .Lcdn_next
    mov     x0, x21
    add     x1, sp, #80
    mov     x2, x22
    bl      SYM(mako_cdst_apply_pkt)
    cbnz    x0, .Lcdn_next
    add     x24, x24, #1
.Lcdn_next:
    add     x23, x23, #1
    b       .Lcdn_loop
.Lcdn_done:
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_cdst_drain_node_net

/* u64 mako_cdst_check_convergence(const ConsensusNode *seq, const ConsensusNode *v1,
 *                                 const ConsensusNode *v2) -> 0 (diverged) or 1 (converged).
 * Verifies all 3 nodes satisfy head monotonicity and agree on safe & finalized (num, hash). */
FN_BEGIN mako_cdst_check_convergence
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* seq */
    mov     x20, x1                         /* v1 */
    mov     x21, x2                         /* v2 */
    bl      SYM(mako_cdst_node_heads_valid)
    cbz     x0, .Lccc_no
    mov     x0, x20
    bl      SYM(mako_cdst_node_heads_valid)
    cbz     x0, .Lccc_no
    mov     x0, x21
    bl      SYM(mako_cdst_node_heads_valid)
    cbz     x0, .Lccc_no
    /* Compare safe_head.number across seq == v1 == v2. */
    ldr     x3, [x19, #(CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x4, [x20, #(CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    ldr     x5, [x21, #(CNODE_ENG + ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    cmp     x3, x4
    b.ne    .Lccc_no
    cmp     x3, x5
    b.ne    .Lccc_no
    /* Compare finalized_head.number across seq == v1 == v2. */
    ldr     x3, [x19, #(CNODE_ENG + ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    ldr     x4, [x20, #(CNODE_ENG + ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    ldr     x5, [x21, #(CNODE_ENG + ENG_FINALIZED_HEAD + L2BINFO_NUMBER)]
    cmp     x3, x4
    b.ne    .Lccc_no
    cmp     x3, x5
    b.ne    .Lccc_no
    /* Compare safe_head.hash[32] across seq == v1 and seq == v2. */
    add     x0, x19, #(CNODE_ENG + ENG_SAFE_HEAD)
    add     x1, x20, #(CNODE_ENG + ENG_SAFE_HEAD)
    bl      SYM(mako_cdst_hash32_eq)
    cbz     x0, .Lccc_no
    add     x0, x19, #(CNODE_ENG + ENG_SAFE_HEAD)
    add     x1, x21, #(CNODE_ENG + ENG_SAFE_HEAD)
    bl      SYM(mako_cdst_hash32_eq)
    cbz     x0, .Lccc_no
    /* Compare finalized_head.hash[32] across seq == v1 and seq == v2. */
    add     x0, x19, #(CNODE_ENG + ENG_FINALIZED_HEAD)
    add     x1, x20, #(CNODE_ENG + ENG_FINALIZED_HEAD)
    bl      SYM(mako_cdst_hash32_eq)
    cbz     x0, .Lccc_no
    add     x0, x19, #(CNODE_ENG + ENG_FINALIZED_HEAD)
    add     x1, x21, #(CNODE_ENG + ENG_FINALIZED_HEAD)
    bl      SYM(mako_cdst_hash32_eq)
    b       .Lccc_ret
.Lccc_no:
    mov     x0, #0
.Lccc_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cdst_check_convergence
