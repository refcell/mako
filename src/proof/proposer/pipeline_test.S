/* Tests for proposer interval planner, recovery cache, and submission classifier. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proposer_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_proposer_pipeline
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    sub     sp, sp, #768
    /* Stack layout:
     *   [0..63]    MakoIntervalCfg (64B)
     *   [64..575]  MakoProofTarget[16] (512B)
     *   [576..639] MakoRecoveryCache (64B)
     *   [640..671] parent_addr[20] + scratch (32B)
     *   [672..703] out_iv scratch (32B) */

    /* Configure Denim at block 200: slow=(100, 50), fast=(20, 10), max_pending=8. */
    mov     x1, #200
    str     x1, [sp, #PIV_DENIM_BLOCK]
    mov     x1, #100
    mov     x2, #50
    stp     x1, x2, [sp, #PIV_SLOW_BLOCK_IV]
    mov     x1, #20
    mov     x2, #10
    stp     x1, x2, [sp, #PIV_FAST_BLOCK_IV]
    mov     x1, #260
    mov     x2, #8
    stp     x1, x2, [sp, #PIV_FINALIZED_HEAD]

    /* 1. Resolve intervals before and at Denim activation. */
    mov     x0, sp
    mov     x1, #100
    add     x2, sp, #672
    add     x3, sp, #680
    bl      SYM(mako_prop_resolve_intervals)
    cbnz    x0, .Lfail
    add     x4, sp, #672
    ldp     x1, x2, [x4]
    cmp     x1, #100
    b.ne    .Lfail
    cmp     x2, #50
    b.ne    .Lfail

    mov     x0, sp
    mov     x1, #200
    add     x2, sp, #672
    add     x3, sp, #680
    bl      SYM(mako_prop_resolve_intervals)
    cbnz    x0, .Lfail
    add     x4, sp, #672
    ldp     x1, x2, [x4]
    cmp     x1, #20
    b.ne    .Lfail
    cmp     x2, #10
    b.ne    .Lfail

    /* 2. next_target stops at finalized_head and handles u64::MAX overflow. */
    mov     x0, sp
    mov     x1, #100
    mov     x2, #199
    add     x3, sp, #64
    bl      SYM(mako_prop_next_target)
    cbnz    x0, .Lfail
    mov     x0, sp
    mov     x1, #-10
    mov     x2, #-1
    add     x3, sp, #64
    bl      SYM(mako_prop_next_target)
    cbnz    x0, .Lfail

    /* 3. plan_queue across Denim boundary: 0->100(slow), 100->200(slow),
     * 200->220(fast), 220->240(fast), 240->260(fast) => 5 targets! */
    mov     x0, sp
    mov     x1, #0
    mov     x2, #265
    add     x3, sp, #64
    mov     x4, #16
    bl      SYM(mako_prop_plan_queue)
    cmp     x0, #5
    b.ne    .Lfail
    /* Target[1]: 100 -> 200, iv=100. */
    ldr     x1, [sp, #(64 + 32 + PTGT_TARGET_BLOCK)]
    cmp     x1, #200
    b.ne    .Lfail
    /* Target[2]: 200 -> 220, iv=20 (switched to fast Denim cadence!). */
    ldr     x1, [sp, #(64 + 64 + PTGT_TARGET_BLOCK)]
    cmp     x1, #220
    b.ne    .Lfail
    ldr     x1, [sp, #(64 + 64 + PTGT_BLOCK_IV)]
    cmp     x1, #20
    b.ne    .Lfail
    /* Target[4]: 240 -> 260. */
    ldr     x1, [sp, #(64 + 128 + PTGT_TARGET_BLOCK)]
    cmp     x1, #260
    b.ne    .Lfail

    /* Zero interval rejected by plan_queue. */
    str     xzr, [sp, #PIV_FAST_BLOCK_IV]
    mov     x0, sp
    mov     x1, #200
    mov     x2, #300
    add     x3, sp, #64
    mov     x4, #4
    bl      SYM(mako_prop_plan_queue)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* 4. Recovery cache update + decision matrix. */
    add     x0, sp, #576
    str     xzr, [x0, #PRC_VALID]
    mov     x1, #100
    mov     x2, #5
    mov     x3, #0
    bl      SYM(mako_prop_recovery_decide)
    cmp     x0, #PRC_ACT_RESET_TO_ANCHOR
    b.ne    .Lfail

    /* Reject tip < anchor. */
    add     x0, sp, #576
    mov     x1, #5
    mov     x2, #90
    mov     x3, #100
    add     x4, sp, #640
    bl      SYM(mako_prop_recovery_update)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lfail

    /* Populate cache: count=5, tip=200, anchor=100. */
    mov     w1, #0xca
    strb    w1, [sp, #640]
    add     x0, sp, #576
    mov     x1, #5
    mov     x2, #200
    mov     x3, #100
    add     x4, sp, #640
    bl      SYM(mako_prop_recovery_update)
    cbnz    x0, .Lfail

    /* Same count, no new target -> USE_CACHED (0). */
    add     x0, sp, #576
    mov     x1, #100
    mov     x2, #5
    mov     x3, #0
    bl      SYM(mako_prop_recovery_decide)
    cmp     x0, #PRC_ACT_USE_CACHED
    b.ne    .Lfail

    /* Same count, finalized_head rose (has_next=1) -> RESUME_WALK (1). */
    add     x0, sp, #576
    mov     x1, #100
    mov     x2, #5
    mov     x3, #1
    bl      SYM(mako_prop_recovery_decide)
    cmp     x0, #PRC_ACT_RESUME_WALK
    b.ne    .Lfail

    /* Anchor jumped past cached tip (250 > 200) -> RESET (2). */
    add     x0, sp, #576
    mov     x1, #250
    mov     x2, #6
    mov     x3, #0
    bl      SYM(mako_prop_recovery_decide)
    cmp     x0, #PRC_ACT_RESET_TO_ANCHOR
    b.ne    .Lfail

    /* L1 reorg reduced game_count (4 < 5) -> RESET (2). */
    add     x0, sp, #576
    mov     x1, #100
    mov     x2, #4
    mov     x3, #0
    bl      SYM(mako_prop_recovery_decide)
    cmp     x0, #PRC_ACT_RESET_TO_ANCHOR
    b.ne    .Lfail

    /* 5. Submission KnownRevert classifier + action mapping. */
    /* GameAlreadyExists = 0x014f6fe5 -> class 1 -> ADVANCE (1). */
    movz    w1, #0x4f01
    movk    w1, #0xe56f, lsl #16
    str     w1, [sp, #640]
    add     x0, sp, #640
    mov     x1, #36
    bl      SYM(mako_subm_classify_revert)
    cmp     x0, #SUBM_REV_GAME_EXISTS
    b.ne    .Lfail
    bl      SYM(mako_subm_revert_action)
    cmp     x0, #SUBM_ACT_ADVANCE
    b.ne    .Lfail

    /* L1OriginTooOld = 0x0f0b8f81 -> class 3 -> REPROVE (2). */
    movz    w1, #0x0b0f
    movk    w1, #0x818f, lsl #16
    str     w1, [sp, #640]
    add     x0, sp, #640
    mov     x1, #4
    bl      SYM(mako_subm_classify_revert)
    cmp     x0, #SUBM_REV_L1_ORIGIN_OLD
    b.ne    .Lfail
    bl      SYM(mako_subm_revert_action)
    cmp     x0, #SUBM_ACT_REPROVE
    b.ne    .Lfail

    /* InvalidProof = 0x09bde339 -> class 6 -> ABORT (4). */
    movz    w1, #0xbd09
    movk    w1, #0x39e3, lsl #16
    str     w1, [sp, #640]
    add     x0, sp, #640
    mov     x1, #4
    bl      SYM(mako_subm_classify_revert)
    cmp     x0, #SUBM_REV_INVALID_PROOF
    b.ne    .Lfail
    bl      SYM(mako_subm_revert_action)
    cmp     x0, #SUBM_ACT_ABORT
    b.ne    .Lfail

    /* Unknown selector -> RETRYABLE (0) -> RETRY (0). */
    str     wzr, [sp, #640]
    add     x0, sp, #640
    mov     x1, #4
    bl      SYM(mako_subm_classify_revert)
    cbnz    x0, .Lfail
    bl      SYM(mako_subm_revert_action)
    cbnz    x0, .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    add     sp, sp, #768
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_proposer_pipeline
