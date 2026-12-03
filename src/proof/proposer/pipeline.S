/* OP Stack Proposer interval planner, recovery cache, and submission revert classifier.
 *
 * Parity with base-proof-proposer (proposal_intervals.rs, proof_target.rs, proof_recovery.rs)
 * and base-proof-submission (classifier.rs). Pure AArch64, zero external deps.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text
.p2align 2

/* --------------------------------------------------------------------------
 * mako_prop_resolve_intervals(const MakoIntervalCfg *cfg, u64 starting_block,
 *                             u64 *out_block_iv, u64 *out_inter_iv) -> i64
 * Resolves Denim fork-aware (block_interval, intermediate_block_interval).
 * Returns MAKO_OK (0) or MAKO_ERR_INVALID (-1) if either interval is zero.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_prop_resolve_intervals
    ldr     x4, [x0, #PIV_DENIM_BLOCK]
    ldp     x5, x6, [x0, #PIV_SLOW_BLOCK_IV]
    ldp     x7, x8, [x0, #PIV_FAST_BLOCK_IV]
    cmp     x1, x4
    csel    x5, x7, x5, hs
    csel    x6, x8, x6, hs
    cbz     x5, .Lpi_inval
    cbz     x6, .Lpi_inval
    str     x5, [x2, #0]
    str     x6, [x3, #0]
    mov     x0, #MAKO_OK
    ret
.Lpi_inval:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_prop_resolve_intervals

/* --------------------------------------------------------------------------
 * mako_prop_next_target(const MakoIntervalCfg *cfg, u64 current_block,
 *                       u64 finalized_head, MakoProofTarget *out_target) -> i64
 * Computes next proposal target <= finalized_head with overflow protection.
 * Returns 1 (Some target written), 0 (None: past finalized_head or overflow),
 * or MAKO_ERR_INVALID (-1) if configured interval is zero.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_prop_next_target
    ldr     x4, [x0, #PIV_DENIM_BLOCK]
    ldp     x5, x6, [x0, #PIV_SLOW_BLOCK_IV]
    ldp     x7, x8, [x0, #PIV_FAST_BLOCK_IV]
    cmp     x1, x4
    csel    x5, x7, x5, hs
    csel    x6, x8, x6, hs
    cbz     x5, .Lnt_inval
    cbz     x6, .Lnt_inval
    adds    x9, x1, x5
    b.cs    .Lnt_none
    cmp     x9, x2
    b.hi    .Lnt_none
    stp     x1, x9, [x3, #PTGT_START_BLOCK]
    stp     x5, x6, [x3, #PTGT_BLOCK_IV]
    mov     x0, #1
    ret
.Lnt_none:
    mov     x0, #0
    ret
.Lnt_inval:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_prop_next_target

/* --------------------------------------------------------------------------
 * mako_prop_plan_queue(const MakoIntervalCfg *cfg, u64 start_block,
 *                      u64 finalized_head, MakoProofTarget *out_arr,
 *                      u64 max_out) -> i64
 * Plans up to min(max_out, cfg->max_pending, 16) contiguous targets across
 * the Denim fork cadence transition. Returns count [0..cap] or <0 on error.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_prop_plan_queue
    ldr     x5, [x0, #PIV_MAX_PENDING]
    cmp     x4, x5
    csel    x4, x4, x5, ls
    mov     x6, #PIV_MAX_QUEUE_CAP
    cmp     x4, x6
    csel    x4, x4, x6, ls
    cbz     x4, .Lpq_zero
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0         /* cfg */
    mov     x20, x1         /* cur_block */
    mov     x21, x2         /* finalized_head */
    mov     x22, x3         /* out_arr */
    mov     x23, x4         /* cap (1..16) */
    mov     x24, #0         /* count */
.Lpq_loop:
    cmp     x24, x23
    b.hs    .Lpq_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x22, x24, lsl #5
    bl      SYM(mako_prop_next_target)
    cmp     x0, #0
    b.lt    .Lpq_err
    cbz     x0, .Lpq_done
    add     x25, x22, x24, lsl #5
    ldr     x20, [x25, #PTGT_TARGET_BLOCK]
    add     x24, x24, #1
    b       .Lpq_loop
.Lpq_done:
    mov     x0, x24
.Lpq_err:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpq_zero:
    mov     x0, #0
    ret
FN_END mako_prop_plan_queue

/* --------------------------------------------------------------------------
 * mako_prop_recovery_decide(const MakoRecoveryCache *cache, u64 anchor_block,
 *                           u64 game_count, u64 has_next_target) -> u64
 * ProofRecoveryCache freshness policy (proof_recovery.rs):
 *   - invalid or anchor_block > tip_block or game_count < cached -> RESET (2)
 *   - game_count == cached && !has_next_target                   -> USE_CACHED (0)
 *   - otherwise                                                  -> RESUME_WALK (1)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_prop_recovery_decide
    ldp     x4, x5, [x0, #PRC_VALID]       /* x4=valid, x5=cached_count */
    ldr     x6, [x0, #PRC_TIP_BLOCK]
    cbz     x4, .Lrd_reset
    cmp     x1, x6
    b.hi    .Lrd_reset
    cmp     x2, x5
    b.lo    .Lrd_reset
    b.hi    .Lrd_resume
    cbnz    x3, .Lrd_resume
    mov     x0, #PRC_ACT_USE_CACHED
    ret
.Lrd_resume:
    mov     x0, #PRC_ACT_RESUME_WALK
    ret
.Lrd_reset:
    mov     x0, #PRC_ACT_RESET_TO_ANCHOR
    ret
FN_END mako_prop_recovery_decide

/* --------------------------------------------------------------------------
 * mako_prop_recovery_update(MakoRecoveryCache *cache, u64 game_count,
 *                           u64 tip_block, u64 anchor_block,
 *                           const u8 parent_addr[20]) -> i64
 * Updates recovery cache iff tip_block >= anchor_block; else MAKO_ERR_INVALID.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_prop_recovery_update
    cmp     x2, x3
    b.lo    .Lru_inval
    /* Hoist parent_addr loads before writing cache. */
    ldp     x5, x6, [x4, #0]
    ldr     w7, [x4, #16]
    mov     x8, #1
    stp     x8, x1, [x0, #PRC_VALID]
    stp     x2, x3, [x0, #PRC_TIP_BLOCK]
    stp     x5, x6, [x0, #PRC_PARENT_ADDR]
    str     w7, [x0, #(PRC_PARENT_ADDR + 16)]
    mov     x0, #MAKO_OK
    ret
.Lru_inval:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_prop_recovery_update

/* --------------------------------------------------------------------------
 * mako_subm_classify_revert(const u8 *data, u64 len) -> u64
 * Classifies the 6 KnownRevert Solidity custom-error selectors from
 * base-proof-submission (classifier.rs); returns SUBM_REV_RETRYABLE (0) otherwise.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_subm_classify_revert
    cmp     x1, #4
    b.lo    .Lsr_retry
    ldr     w2, [x0, #0]
    rev     x2, x2
    lsr     x2, x2, #32
    mov     x0, #SUBM_REV_GAME_EXISTS
    movz    w3, #0x6fe5
    movk    w3, #0x014f, lsl #16
    cmp     w2, w3
    b.eq    .Lsr_ret
    mov     x0, #SUBM_REV_ALREADY_PROVEN
    movz    w3, #0x297a
    movk    w3, #0x7141, lsl #16
    cmp     w2, w3
    b.eq    .Lsr_ret
    mov     x0, #SUBM_REV_L1_ORIGIN_OLD
    movz    w3, #0x8f81
    movk    w3, #0x0f0b, lsl #16
    cmp     w2, w3
    b.eq    .Lsr_ret
    mov     x0, #SUBM_REV_INVALID_PARENT
    movz    w3, #0x19f7
    movk    w3, #0x3461, lsl #16
    cmp     w2, w3
    b.eq    .Lsr_ret
    mov     x0, #SUBM_REV_INVALID_SIGNER
    movz    w3, #0xaf43
    movk    w3, #0xbf18, lsl #16
    cmp     w2, w3
    b.eq    .Lsr_ret
    mov     x0, #SUBM_REV_INVALID_PROOF
    movz    w3, #0xe339
    movk    w3, #0x09bd, lsl #16
    cmp     w2, w3
    b.eq    .Lsr_ret
.Lsr_retry:
    mov     x0, #SUBM_REV_RETRYABLE
.Lsr_ret:
    ret
FN_END mako_subm_classify_revert

/* --------------------------------------------------------------------------
 * mako_subm_revert_action(u64 rev_class) -> u64
 * Maps SUBM_REV_* to pipeline recovery action SUBM_ACT_*.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_subm_revert_action
    cbz     x0, .Lsa_retry
    cmp     x0, #SUBM_REV_ALREADY_PROVEN
    b.ls    .Lsa_adv
    cmp     x0, #SUBM_REV_L1_ORIGIN_OLD
    b.eq    .Lsa_reprove
    cmp     x0, #SUBM_REV_INVALID_PARENT
    b.eq    .Lsa_recover
    mov     x0, #SUBM_ACT_ABORT
    ret
.Lsa_retry:
    mov     x0, #SUBM_ACT_RETRY
    ret
.Lsa_adv:
    mov     x0, #SUBM_ACT_ADVANCE
    ret
.Lsa_reprove:
    mov     x0, #SUBM_ACT_REPROVE
    ret
.Lsa_recover:
    mov     x0, #SUBM_ACT_RECOVER
    ret
FN_END mako_subm_revert_action
