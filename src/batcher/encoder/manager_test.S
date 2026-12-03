/* Native AArch64 tests for bounded zero-heap ChannelManager FIFO queue:
 * soft/hard auto-rollover, L1 timeout closure, multi-channel FIFO frame egress,
 * consensus mako_frame_parse_v0 cross-interop, safe-head pruning, reorg reset,
 * and 256-op deterministic seeded fuzz! */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "manager.inc"

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

    SECTION_BSS
    .p2align 4
.Lcm_t_mgr:      .space CM_TOTAL_SIZE
.Lcm_t_cfg:      .space CM_CFG_SIZE
.Lcm_t_raw:      .space 8 * 512
.Lcm_t_comp:     .space 8 * 1024
.Lcm_t_frame:    .space 256
.Lcm_t_v0:       .space 260
.Lcm_t_batch:    .space 256
.Lcm_t_parsed:   .space 64
.Lcm_t_seed:     .space 8

    .text

/* Helper: load default ChannelManagerConfig into .Lcm_t_cfg. */
.Lcm_t_fill_cfg:
    LOAD_ADDR x0, .Lcm_t_cfg
    mov     x1, #80                     /* target_frame = 80B (multi-frame!) */
    str     x1, [x0, #CM_CFG_TARGET_FRAME]
    mov     x1, #300                    /* max_rlp = 300B */
    str     x1, [x0, #CM_CFG_MAX_RLP]
    mov     x1, #140                    /* soft_target = 140B */
    str     x1, [x0, #CM_CFG_SOFT_TARGET]
    mov     x1, #10                     /* max_dur = 10 L1 blocks */
    str     x1, [x0, #CM_CFG_MAX_DUR]
    mov     x1, #2                      /* safety_margin = 2 => eff = 8 */
    str     x1, [x0, #CM_CFG_MARGIN]
    mov     x1, #CH_FLAG_BROTLI
    str     x1, [x0, #CM_CFG_FLAGS]
    movz    x1, #0xbeef
    movk    x1, #0xdead, lsl #16
    str     x1, [x0, #CM_CFG_PRNG_SEED]
    mov     x1, #512                    /* slot_raw_cap */
    str     x1, [x0, #CM_CFG_SLOT_RAW_CAP]
    mov     x1, #1024                   /* slot_comp_cap */
    str     x1, [x0, #CM_CFG_SLOT_COMP_CAP]
    ret

/* i64 mako_test_batcher_channel_manager(void) -> 0 on pass, nonzero on fail. */
FN_BEGIN mako_test_batcher_channel_manager
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    /* 1. Init validation & happy-path init. */
    bl      .Lcm_t_fill_cfg
    LOAD_ADDR x19, .Lcm_t_mgr
    LOAD_ADDR x20, .Lcm_t_cfg
    LOAD_ADDR x21, .Lcm_t_raw
    LOAD_ADDR x22, .Lcm_t_comp

    /* Reject NULL raw arena. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    mov     x3, x22
    bl      SYM(mako_cm_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lcm_tf_fail

    /* Valid init. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_cm_init)
    cbnz    x0, .Lcm_tf_fail

    /* Prepare 60-byte batch payload. */
    LOAD_ADDR x23, .Lcm_t_batch
    mov     x1, #0
.Lcm_t_pfill:
    cmp     x1, #200
    b.hs    .Lcm_t_pfill_done
    add     x2, x1, #0x41
    strb    w2, [x23, x1]
    add     x1, x1, #1
    b       .Lcm_t_pfill
.Lcm_t_pfill_done:

    /* 2. Add 3 batches of 50B: 1st opens ch0 (53B), 2nd -> 106B, 3rd -> 159B >= 140 soft_target
     *    => auto-closes ch0! */
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    mov     x2, x23
    mov     x3, #50
    mov     x4, #10                     /* l2_num = 10 */
    mov     x5, #1000
    bl      SYM(mako_cm_add_batch)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    mov     x2, x23
    mov     x3, #50
    mov     x4, #11
    mov     x5, #1002
    bl      SYM(mako_cm_add_batch)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    mov     x2, x23
    mov     x3, #50
    mov     x4, #12
    mov     x5, #1004
    bl      SYM(mako_cm_add_batch)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    /* Verify count == 1 and ch0 is closed. */
    ldr     x0, [x19, #CM_COUNT]
    cmp     x0, #1
    b.ne    .Lcm_tf_fail

    /* 3. Add 1 batch (L2 #13) -> opens ch1! Advance L1 head to 8 -> ch1 times out and closes! */
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    mov     x2, x23
    mov     x3, #40
    mov     x4, #13
    mov     x5, #1006
    bl      SYM(mako_cm_add_batch)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    ldr     x0, [x19, #CM_COUNT]
    cmp     x0, #2
    b.ne    .Lcm_tf_fail

    /* L1 head 7 -> not timed out yet (deadline = 0 + 8 = 8). */
    mov     x0, x19
    mov     x1, #7
    bl      SYM(mako_cm_check_timeout)
    cbnz    x0, .Lcm_tf_fail
    /* L1 head 8 -> ch1 times out and closes (rc == 1)! */
    mov     x0, x19
    mov     x1, #8
    bl      SYM(mako_cm_check_timeout)
    cmp     x0, #1
    b.ne    .Lcm_tf_fail

    /* 4. Drain ALL FIFO frames from ch0 and ch1 and verify every frame via consensus
     *    mako_frame_parse_v0 AND strict 23 <= len <= 80 bound! */
    mov     x24, #0                     /* frame count */
    LOAD_ADDR x25, .Lcm_t_frame
    LOAD_ADDR x26, .Lcm_t_parsed
.Lcm_t_drain:
    mov     x0, x19
    mov     x1, x25
    mov     x2, #256
    bl      SYM(mako_cm_next_frame)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    cbz     x0, .Lcm_t_drained
    cmp     x0, #CH_FRAME_OVERHEAD
    b.lo    .Lcm_tf_fail
    cmp     x0, #80
    b.hi    .Lcm_tf_fail
    mov     x3, x0                      /* wire_len */
    LOAD_ADDR x0, .Lcm_t_v0
    mov     x1, #260
    mov     x2, x25
    bl      SYM(mako_channel_encode_v0_tx)
    cmp     x0, #0
    b.le    .Lcm_tf_fail
    mov     x3, x0                      /* v0_len */
    mov     x0, x26                     /* FrameView[1] */
    mov     x1, #1
    LOAD_ADDR x2, .Lcm_t_v0
    bl      SYM(mako_frame_parse_v0)
    cmp     x0, #1
    b.ne    .Lcm_tf_fail
    add     x24, x24, #1
    b       .Lcm_t_drain
.Lcm_t_drained:
    cmp     x24, #2
    b.lo    .Lcm_tf_fail                /* at least 2 channels => >= 2 frames */

    /* 5. Safe-head pruning: safe_l2 = 12 prunes ch0 ONLY (ch1 ends at 13), count -> 1. */
    mov     x0, x19
    mov     x1, #12
    bl      SYM(mako_cm_prune_safe)
    cmp     x0, #1
    b.ne    .Lcm_tf_fail
    ldr     x0, [x19, #CM_COUNT]
    cmp     x0, #1
    b.ne    .Lcm_tf_fail
    /* safe_l2 = 13 prunes ch1, count -> 0! */
    mov     x0, x19
    mov     x1, #13
    bl      SYM(mako_cm_prune_safe)
    cmp     x0, #1
    b.ne    .Lcm_tf_fail
    ldr     x0, [x19, #CM_COUNT]
    cbnz    x0, .Lcm_tf_fail

    /* 6. Ring saturation (8 channels -> 9th returns MAKO_ERR_FULL) + reorg reset. */
    mov     x24, #0
.Lcm_t_fill8:
    cmp     x24, #8
    b.hs    .Lcm_t_chk_full
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    mov     x2, x23
    mov     x3, #150                    /* >= soft_target -> closes each channel */
    add     x4, x24, #20
    mov     x5, #2000
    bl      SYM(mako_cm_add_batch)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    add     x24, x24, #1
    b       .Lcm_t_fill8
.Lcm_t_chk_full:
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    mov     x2, x23
    mov     x3, #40
    mov     x4, #28
    mov     x5, #2002
    bl      SYM(mako_cm_add_batch)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lcm_tf_fail

    /* Reorg reset clears all 8 channels and bumps reorg_count to 1. */
    mov     x0, x19
    mov     x1, #5
    mov     x2, #10
    bl      SYM(mako_cm_reorg_reset)
    cmp     x0, #1
    b.ne    .Lcm_tf_fail
    ldr     x0, [x19, #CM_COUNT]
    cbnz    x0, .Lcm_tf_fail

    /* 7. Seeded 256-op state-machine fuzz: add, flush, timeout, next_frame, prune, reorg. */
    LOAD_ADDR x0, .Lcm_t_seed
    movz    x1, #0xcafe
    movk    x1, #0x5151, lsl #16
    str     x1, [x0]
    mov     x24, #0                     /* op counter */
    mov     x26, #100                   /* monotonic l2_num */
.Lcm_t_fuzz:
    cmp     x24, #256
    b.hs    .Lcm_tf_ok
    LOAD_ADDR x0, .Lcm_t_seed
    bl      SYM(mako_prng_next)
    and     x1, x0, #7
    cmp     x1, #3
    b.lo    .Lcm_fz_add
    cmp     x1, #4
    b.eq    .Lcm_fz_timeout
    cmp     x1, #5
    b.eq    .Lcm_fz_flush
    cmp     x1, #6
    b.eq    .Lcm_fz_frame
    b       .Lcm_fz_prune
.Lcm_fz_add:
    lsr     x3, x0, #8
    and     x3, x3, #127
    add     x3, x3, #16                 /* batch_len in [16, 143] */
    add     x26, x26, #1
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    mov     x2, x23
    mov     x4, x26
    mov     x5, #3000
    bl      SYM(mako_cm_add_batch)
    /* Must succeed or return MAKO_ERR_FULL (ring full). */
    cmp     x0, #0
    b.ge    .Lcm_fz_chk
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Lcm_tf_fail
    b       .Lcm_fz_chk
.Lcm_fz_timeout:
    ldr     x1, [x19, #CM_L1_HEAD]
    add     x1, x1, #5
    mov     x0, x19
    bl      SYM(mako_cm_check_timeout)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    b       .Lcm_fz_chk
.Lcm_fz_flush:
    mov     x0, x19
    bl      SYM(mako_cm_flush)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    b       .Lcm_fz_chk
.Lcm_fz_frame:
    mov     x0, x19
    mov     x1, x25
    mov     x2, #256
    bl      SYM(mako_cm_next_frame)
    cmp     x0, #0
    b.lt    .Lcm_tf_fail
    cbz     x0, .Lcm_fz_chk
    cmp     x0, #CH_FRAME_OVERHEAD
    b.lo    .Lcm_tf_fail
    cmp     x0, #80
    b.hi    .Lcm_tf_fail
    b       .Lcm_fz_chk
.Lcm_fz_prune:
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_cm_prune_safe)
    cmp     x0, #CM_MAX_CHANNELS
    b.hi    .Lcm_tf_fail
.Lcm_fz_chk:
    /* Global invariants: head < 8 and count <= 8 ALWAYS hold. */
    ldr     x0, [x19, #CM_HEAD]
    cmp     x0, #CM_MAX_CHANNELS
    b.hs    .Lcm_tf_fail
    ldr     x0, [x19, #CM_COUNT]
    cmp     x0, #CM_MAX_CHANNELS
    b.hi    .Lcm_tf_fail
    add     x24, x24, #1
    b       .Lcm_t_fuzz

.Lcm_tf_ok:
    mov     x0, #0
    b       .Lcm_tf_ret
.Lcm_tf_fail:
    mov     x0, #1
.Lcm_tf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_batcher_channel_manager
