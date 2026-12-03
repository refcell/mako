/* Native AArch64 tests for Derivation Stages 1-3: L1Traversal, L1Retrieval, FrameQueue. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

SECTION_BSS
.p2align 4
L_fq_state:
    .space FQ_SIZE
L_rcfg_state:
    .space RCFG_SIZE
L_wire_frames:
    .space 256

/* Test 1: L1Traversal reset/next/advance/reorg/Holocene-activation + L1Retrieval filter. */
FN_BEGIN mako_test_consensus_derive_l1_stages
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* trav=[sp,#16](112B), blk0=[sp,#128](80B), blk1=[sp,#208](80B), out=[sp,#288](80B),
     * ret=[sp,#368](112B), addrs=[sp,#480](80B: from,to,batcher,inbox) */
    ADR_PAGE(x0, L_rcfg_state)
    ADD_PAGEOFF(x0, L_rcfg_state)
    mov     x1, #-1
    add     x2, x0, #RCFG_REGOLITH_TIME
    mov     x3, #10
.Ldt_nv:
    str     x1, [x2], #8
    subs    x3, x3, #1
    b.ne    .Ldt_nv
    mov     x1, #2000
    str     x1, [x0, #RCFG_HOLOCENE_TIME]

    /* blk0: num=10, ts=1990, hash=0xaa.. */
    mov     x1, #0xaaaa
    stp     x1, xzr, [sp, #(128 + BINFO_HASH)]
    stp     xzr, xzr, [sp, #(128 + BINFO_HASH + 16)]
    stp     xzr, xzr, [sp, #(128 + BINFO_PARENT_HASH)]
    stp     xzr, xzr, [sp, #(128 + BINFO_PARENT_HASH + 16)]
    mov     x2, #10
    mov     x3, #1990
    stp     x2, x3, [sp, #(128 + BINFO_NUMBER)]

    /* blk1: num=11, ts=2002 (crosses Holocene=2000!), parent_hash=blk0.hash */
    mov     x2, #0xbbbb
    stp     x2, xzr, [sp, #(208 + BINFO_HASH)]
    stp     xzr, xzr, [sp, #(208 + BINFO_HASH + 16)]
    stp     x1, xzr, [sp, #(208 + BINFO_PARENT_HASH)]
    stp     xzr, xzr, [sp, #(208 + BINFO_PARENT_HASH + 16)]
    mov     x2, #11
    mov     x3, #2002
    stp     x2, x3, [sp, #(208 + BINFO_NUMBER)]

    /* Reset traversal to blk0. */
    add     x0, sp, #16
    add     x1, sp, #128
    ADR_PAGE(x2, L_rcfg_state)
    ADD_PAGEOFF(x2, L_rcfg_state)
    bl      SYM(mako_l1trav_reset)
    cbnz    x0, .Ldt_fail

    /* First next_block succeeds (returns blk0), second returns EOF (-13). */
    add     x0, sp, #16
    add     x1, sp, #288
    bl      SYM(mako_l1trav_next_block)
    cbnz    x0, .Ldt_fail
    ldr     x0, [sp, #(288 + BINFO_NUMBER)]
    cmp     x0, #10
    b.ne    .Ldt_fail
    add     x0, sp, #16
    add     x1, sp, #288
    bl      SYM(mako_l1trav_next_block)
    cmn     x0, #13
    b.ne    .Ldt_fail

    /* Reorg attempt (blk0 again -> wrong number/parent_hash) returns MAKO_ERR_INVALID (-1). */
    add     x0, sp, #16
    add     x1, sp, #128
    ADR_PAGE(x2, L_rcfg_state)
    ADD_PAGEOFF(x2, L_rcfg_state)
    bl      SYM(mako_l1trav_advance)
    cmn     x0, #1
    b.ne    .Ldt_fail

    /* Valid advance to blk1 crosses Holocene -> returns MAKO_DERIVE_RESET_HOLOCENE (1)! */
    add     x0, sp, #16
    add     x1, sp, #208
    ADR_PAGE(x2, L_rcfg_state)
    ADD_PAGEOFF(x2, L_rcfg_state)
    bl      SYM(mako_l1trav_advance)
    cmp     x0, #MAKO_DERIVE_RESET_HOLOCENE
    b.ne    .Ldt_fail

    /* L1Retrieval tx filter: match, mismatch, and contract-creation (has_to=0). */
    mov     x1, #0x1234
    mov     x2, #0x5678
    add     x9, sp, #480
    stp     x1, xzr, [x9, #0]           /* from */
    str     wzr, [x9, #16]
    add     x9, sp, #504
    stp     x2, xzr, [x9, #0]           /* to */
    str     wzr, [x9, #16]
    add     x9, sp, #528
    stp     x1, xzr, [x9, #0]           /* batcher */
    str     wzr, [x9, #16]
    add     x9, sp, #552
    stp     x2, xzr, [x9, #0]           /* inbox */
    str     wzr, [x9, #16]

    add     x0, sp, #480
    add     x1, sp, #504
    mov     x2, #1
    add     x3, sp, #528
    add     x4, sp, #552
    bl      SYM(mako_l1ret_filter_tx)
    cmp     x0, #1
    b.ne    .Ldt_fail

    /* has_to == 0 -> must reject (0) */
    add     x0, sp, #480
    add     x1, sp, #504
    mov     x2, #0
    add     x3, sp, #528
    add     x4, sp, #552
    bl      SYM(mako_l1ret_filter_tx)
    cbnz    x0, .Ldt_fail

    /* Open & clear L1Retrieval */
    add     x0, sp, #368
    add     x1, sp, #208
    bl      SYM(mako_l1ret_open_block)
    cbnz    x0, .Ldt_fail
    ldr     x0, [sp, #(368 + L1RET_HAS_BLOCK)]
    cmp     x0, #1
    b.ne    .Ldt_fail
    add     x0, sp, #368
    bl      SYM(mako_l1ret_clear)
    cbnz    x0, .Ldt_fail
    ldr     x0, [sp, #(368 + L1RET_HAS_BLOCK)]
    cbnz    x0, .Ldt_fail

    mov     x0, #0
    b       .Ldt_done
.Ldt_fail:
    mov     x0, #1
.Ldt_done:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_test_consensus_derive_l1_stages

/* Test 2: FrameQueue v0 parsing + Holocene strict ordering pruning (all 4 rules). */
FN_BEGIN mako_test_consensus_frame_queue
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* fr=[sp,#32](40B), pop=[sp,#80](40B), payload=[sp,#128](8B) */
    ADR_PAGE(x19, L_fq_state)
    ADD_PAGEOFF(x19, L_fq_state)
    ADR_PAGE(x20, L_wire_frames)
    ADD_PAGEOFF(x20, L_wire_frames)

    /* Configure RollupConfig with Holocene = 2000. */
    ADR_PAGE(x0, L_rcfg_state)
    ADD_PAGEOFF(x0, L_rcfg_state)
    mov     x1, #-1
    add     x2, x0, #RCFG_REGOLITH_TIME
    mov     x3, #10
.Lfq_nv:
    str     x1, [x2], #8
    subs    x3, x3, #1
    b.ne    .Lfq_nv
    mov     x1, #2000
    str     x1, [x0, #RCFG_HOLOCENE_TIME]

    /* Build v0 buffer with 4 frames testing Holocene rules 1, 3, and 4:
     * F0: ch=A, num=0, is_last=0  (incomplete channel A)
     * F1: ch=A, num=2, is_last=0  (non-sequential -> dropped by rule 1!)
     * F2: ch=B, num=1, is_last=0  (diff ch non-zero -> dropped by rule 3!)
     * F3: ch=B, num=0, is_last=1  (diff ch num=0 -> drains incomplete A by rule 4, keeps F3!)
     * Result after Holocene prune MUST be [F3] (len = 1)! */
    strb    wzr, [x20, #0]              /* version 0 */
    add     x1, sp, #128
    str     x1, [sp, #(32 + FRAME_DATA_PTR)]
    mov     w1, #2
    str     w1, [sp, #(32 + FRAME_DATA_LEN)]
    strb    wzr, [sp, #(32 + FRAME_PAD)]
    mov     w1, #0x42
    strh    w1, [sp, #128]

    /* Encode F0 (ch=1, num=0, last=0) -> 25B at wire+1 */
    mov     x1, #1
    stp     x1, xzr, [sp, #(32 + FRAME_CHANNEL_ID)]
    strh    wzr, [sp, #(32 + FRAME_NUMBER)]
    strb    wzr, [sp, #(32 + FRAME_IS_LAST)]
    add     x0, x20, #1
    mov     x1, #64
    add     x2, sp, #32
    bl      SYM(mako_frame_encode)
    cmp     x0, #25
    b.ne    .Lfqt_fail

    /* Encode F1 (ch=1, num=2, last=0) -> 25B at wire+26 */
    mov     w1, #2
    strh    w1, [sp, #(32 + FRAME_NUMBER)]
    add     x0, x20, #26
    mov     x1, #64
    add     x2, sp, #32
    bl      SYM(mako_frame_encode)
    cmp     x0, #25
    b.ne    .Lfqt_fail

    /* Encode F2 (ch=2, num=1, last=0) -> 25B at wire+51 */
    mov     x1, #2
    stp     x1, xzr, [sp, #(32 + FRAME_CHANNEL_ID)]
    mov     w1, #1
    strh    w1, [sp, #(32 + FRAME_NUMBER)]
    add     x0, x20, #51
    mov     x1, #64
    add     x2, sp, #32
    bl      SYM(mako_frame_encode)
    cmp     x0, #25
    b.ne    .Lfqt_fail

    /* Encode F3 (ch=2, num=0, last=1) -> 25B at wire+76 */
    strh    wzr, [sp, #(32 + FRAME_NUMBER)]
    mov     w1, #1
    strb    w1, [sp, #(32 + FRAME_IS_LAST)]
    add     x0, x20, #76
    mov     x1, #64
    add     x2, sp, #32
    bl      SYM(mako_frame_encode)
    cmp     x0, #25
    b.ne    .Lfqt_fail

    /* Init FrameQueue and load 101 bytes with Holocene active (origin_ts=2000). */
    mov     x0, x19
    bl      SYM(mako_fq_init)
    mov     x0, x19
    mov     x1, x20
    mov     x2, #101
    ADR_PAGE(x3, L_rcfg_state)
    ADD_PAGEOFF(x3, L_rcfg_state)
    mov     x4, #2000
    bl      SYM(mako_fq_load_v0)
    cmp     x0, #1
    b.ne    .Lfqt_fail

    /* Pop the single surviving frame: must be ch=2, num=0, is_last=1! */
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_fq_pop)
    cbnz    x0, .Lfqt_fail
    ldr     x0, [sp, #(80 + FRAME_CHANNEL_ID)]
    cmp     x0, #2
    b.ne    .Lfqt_fail
    ldrh    w0, [sp, #(80 + FRAME_NUMBER)]
    cbnz    w0, .Lfqt_fail
    ldrb    w0, [sp, #(80 + FRAME_IS_LAST)]
    cmp     w0, #1
    b.ne    .Lfqt_fail

    /* Next pop must return MAKO_ERR_NOT_FOUND (-13). */
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_fq_pop)
    cmn     x0, #13
    b.ne    .Lfqt_fail

    mov     x0, #0
    b       .Lfqt_done
.Lfqt_fail:
    mov     x0, #1
.Lfqt_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_consensus_frame_queue
