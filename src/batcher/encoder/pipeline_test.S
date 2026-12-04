/* Unit & seeded PRNG fuzz tests for pure-ASM BatchPipeline state machine. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "pipeline.inc"

SECTION_BSS
    .balign 16
g_bpipe:        .skip BPIPE_SIZE
g_bpipe_cfg:    .skip BPIPCFG_SIZE
g_bpipe_ledger: .skip BLEA_SIZE
g_bpipe_shadow: .skip BSHD_SIZE
g_bpipe_met:    .skip BMET_SIZE
g_bpipe_blk:    .skip BPIPB_SIZE
g_bpipe_ids:    .skip 48
g_bpipe_subid:  .skip 8
g_bpipe_h0:     .skip 32
g_bpipe_h1:     .skip 32
g_bpipe_h2:     .skip 32
g_bpipe_h3:     .skip 32
g_bpipe_hbad:   .skip 32
g_bpipe_rng:    .skip 32

.macro ADR_SYM reg, sym
#if defined(__APPLE__)
    adrp    \reg, \sym@PAGE
    add     \reg, \reg, \sym@PAGEOFF
#else
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
#endif
.endm

.text

/* Helper: fill 32B hash buffer x0 with deterministic pattern from u64 x1. */
.Lbpt_mkhash:
    str     x1, [x0, #0]
    movz    x5, #0x5a5a
    eor     x2, x1, x5
    str     x2, [x0, #8]
    movz    x5, #0x1337
    add     x3, x1, x5
    str     x3, [x0, #16]
    lsl     x4, x1, #3
    str     x4, [x0, #24]
    ret

/* Helper: populate g_bpipe_blk (num=x0, raw=x1, est_da=x2, hash=x3, parent=x4). */
.Lbpt_mkblk:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ADR_SYM x19, g_bpipe_blk
    str     x0, [x19, #BPIPB_NUMBER]
    mov     x5, #1000
    str     x5, [x19, #BPIPB_TIMESTAMP]
    str     x1, [x19, #BPIPB_RAW_BYTES]
    str     x2, [x19, #BPIPB_EST_DA_BYTES]
    mov     x20, x3
    mov     x21, x4
    add     x0, x19, #BPIPB_HASH
    mov     x1, x20
    bl      SYM(mako_bpipe_copy32)
    add     x0, x19, #BPIPB_PARENT_HASH
    mov     x1, x21
    bl      SYM(mako_bpipe_copy32)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: init default pipeline (da_type=x0, max_dur=x1, conf_to=x2, max_rlp=x3, soft=x4). */
.Lbpt_init_def:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    ADR_SYM x19, g_bpipe_cfg
    str     x0, [x19, #BPIPCFG_DA_TYPE]
    mov     x5, #6
    str     x5, [x19, #BPIPCFG_MAX_BLOBS]
    str     x1, [x19, #BPIPCFG_MAX_CHAN_DUR]
    str     x2, [x19, #BPIPCFG_CONF_TIMEOUT]
    str     x3, [x19, #BPIPCFG_MAX_RLP]
    str     x4, [x19, #BPIPCFG_SOFT_TARGET]
    movz    x5, #0xfbe0                         /* 130016 */
    movk    x5, #1, lsl #16
    str     x5, [x19, #BPIPCFG_TARGET_FRAME]
    ADR_SYM x5, g_bpipe_ledger
    str     x5, [x19, #BPIPCFG_LEDGER_PTR]
    ADR_SYM x5, g_bpipe_shadow
    str     x5, [x19, #BPIPCFG_SHADOW_PTR]
    ADR_SYM x5, g_bpipe_met
    str     x5, [x19, #BPIPCFG_METRICS_PTR]
    mov     x0, x5
    bl      SYM(mako_bmet_init)
    ADR_SYM x0, g_bpipe
    mov     x1, x19
    bl      SYM(mako_bpipe_init)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* i64 mako_test_batcher_encoder_pipeline() -> 0 on pass, nonzero fail code. */
FN_BEGIN mako_test_batcher_encoder_pipeline
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]

    ADR_SYM x19, g_bpipe
    ADR_SYM x0, g_bpipe_h0
    mov     x1, #0x100
    bl      .Lbpt_mkhash
    ADR_SYM x0, g_bpipe_h1
    mov     x1, #0x101
    bl      .Lbpt_mkhash
    ADR_SYM x0, g_bpipe_h2
    mov     x1, #0x102
    bl      .Lbpt_mkhash
    ADR_SYM x0, g_bpipe_h3
    mov     x1, #0x103
    bl      .Lbpt_mkhash
    ADR_SYM x0, g_bpipe_hbad
    mov     x1, #0x999
    bl      .Lbpt_mkhash

    /* 1. Invalid config rejected */
    mov     x0, #0
    mov     x1, #0
    bl      SYM(mako_bpipe_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lf1

    /* 2. Valid init (CALLDATA, dur=5, conf_to=10, max_rlp=10000, soft=2000) */
    mov     x0, #BPIPE_DA_CALLDATA
    mov     x1, #5
    mov     x2, #10
    mov     x3, #10000
    mov     x4, #2000
    bl      .Lbpt_init_def
    cbnz    x0, .Lf2

    /* 3. effective_da_type & set_blob_override */
    mov     x0, x19
    bl      SYM(mako_bpipe_effective_da_type)
    cmp     x0, #BPIPE_DA_CALLDATA
    b.ne    .Lf3
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_bpipe_set_blob_override)
    mov     x0, x19
    bl      SYM(mako_bpipe_effective_da_type)
    cmp     x0, #BPIPE_DA_BLOB
    b.ne    .Lf3
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_bpipe_set_blob_override)

    /* 4. Add block #10, verify parent mismatch rejects without mutation */
    mov     x0, #10
    mov     x1, #1000
    mov     x2, #600
    ADR_SYM x3, g_bpipe_h1
    ADR_SYM x4, g_bpipe_h0
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cbnz    x0, .Lf4

    mov     x0, #11
    mov     x1, #1000
    mov     x2, #600
    ADR_SYM x3, g_bpipe_h2
    ADR_SYM x4, g_bpipe_hbad
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lf4

    /* 5. Add block #11 (reaches soft target 2000 -> ChannelClosed) & #12 */
    mov     x0, #11
    mov     x1, #2600
    mov     x2, #1500
    ADR_SYM x3, g_bpipe_h2
    ADR_SYM x4, g_bpipe_h1
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cbnz    x0, .Lf5

    mov     x0, #12
    mov     x1, #800
    mov     x2, #500
    ADR_SYM x3, g_bpipe_h3
    ADR_SYM x4, g_bpipe_h2
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cbnz    x0, .Lf5

    /* DA backlog before encoding = 600 + 1500 + 500 = 2600 */
    mov     x0, x19
    bl      SYM(mako_bpipe_da_backlog_bytes)
    cmp     x0, #2600
    b.ne    .Lf5

    /* 6. Step 1 -> BlockEncoded, Step 2 -> ChannelClosed (soft target), Step 3 -> BlockEncoded,
     *    Step 4 -> Idle */
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    cmp     x0, #BPIPE_STEP_BLOCK_ENCODED
    b.ne    .Lf6
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    cmp     x0, #BPIPE_STEP_CHANNEL_CLOSED
    b.ne    .Lf6
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    cmp     x0, #BPIPE_STEP_BLOCK_ENCODED
    b.ne    .Lf6
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    cmp     x0, #BPIPE_STEP_IDLE
    b.ne    .Lf6

    /* 7. Lease submission for channel 1, requeue, re-lease, confirm at L1=100 */
    mov     x0, x19
    ADR_SYM x1, g_bpipe_ids
    ADR_SYM x2, g_bpipe_subid
    bl      SYM(mako_bpipe_next_submission)
    cmp     x0, #1
    b.ne    .Lf7
    ADR_SYM x1, g_bpipe_subid
    ldr     x20, [x1]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bpipe_requeue)
    cbz     x0, .Lf7
    mov     x0, x19
    ADR_SYM x1, g_bpipe_ids
    ADR_SYM x2, g_bpipe_subid
    bl      SYM(mako_bpipe_next_submission)
    cmp     x0, #1
    b.ne    .Lf7
    ADR_SYM x1, g_bpipe_subid
    ldr     x21, [x1]
    cmp     x21, x20
    b.ls    .Lf7                                /* monotonic sub_id */
    mov     x0, x19
    mov     x1, x21
    mov     x2, #100
    bl      SYM(mako_bpipe_confirm)
    cmp     x0, #1
    b.ne    .Lf7

    /* Backlog drops from 2600 to 500 (only channel 2 unconfirmed) */
    mov     x0, x19
    bl      SYM(mako_bpipe_da_backlog_bytes)
    cmp     x0, #500
    b.ne    .Lf7

    /* 8. Reconciliation:
     *    - Wrong hash at safe=11 -> SafeHeadMismatch
     *    - Valid safe=10 at current_l1=101 -> StalledChannel (ch1 ended at blk #11, conf L1=100)
     *    - Valid safe=11 at current_l1=101 -> Consistent (prunes blk #10..#11 & ch1!) */
    mov     x0, x19
    mov     x1, #11
    ADR_SYM x2, g_bpipe_hbad
    mov     x3, #101
    bl      SYM(mako_bpipe_reconcile)
    cmp     x0, #BPIPE_RECON_SAFE_MISMATCH
    b.ne    .Lf8

    mov     x0, x19
    mov     x1, #10
    ADR_SYM x2, g_bpipe_h1
    mov     x3, #101
    bl      SYM(mako_bpipe_reconcile)
    cmp     x0, #BPIPE_RECON_STALLED_CHANNEL
    b.ne    .Lf8

    mov     x0, x19
    mov     x1, #11
    ADR_SYM x2, g_bpipe_h2
    mov     x3, #101
    bl      SYM(mako_bpipe_reconcile)
    cmp     x0, #BPIPE_RECON_CONSISTENT
    b.ne    .Lf8
    ldr     x0, [x19, #BPIPE_BLK_LEN]
    cmp     x0, #1
    b.ne    .Lf8
    ldr     x0, [x19, #BPIPE_CH_LEN]
    cmp     x0, #1
    b.ne    .Lf8

    /* 9. Timeout close via advance_l1_head + flush + confirmation timeout replay */
    mov     x0, #BPIPE_DA_BLOB
    mov     x1, #5
    mov     x2, #10
    movz    x3, #(400000 & 0xffff)
    movk    x3, #(400000 >> 16), lsl #16
    movz    x4, #(300000 & 0xffff)
    movk    x4, #(300000 >> 16), lsl #16
    bl      .Lbpt_init_def
    cbnz    x0, .Lf9

    /* Block > 260 KB produces 2 blobs in one channel; confirm 1 blob, then expire timeout */
    mov     x0, #20
    movz    x1, #(260000 & 0xffff)
    movk    x1, #(260000 >> 16), lsl #16
    mov     x2, x1
    ADR_SYM x3, g_bpipe_h1
    ADR_SYM x4, g_bpipe_h0
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cbnz    x0, .Lf9
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    cmp     x0, #BPIPE_STEP_BLOCK_ENCODED
    b.ne    .Lf9
    /* Advance L1 head to 5 -> closes open channel on duration timeout! */
    mov     x0, x19
    mov     x1, #5
    bl      SYM(mako_bpipe_advance_l1_head)
    /* Limit max_blobs=1 temporarily to confirm only 1 of the 2 blobs */
    mov     x1, #1
    str     x1, [x19, #BPIPE_MAX_BLOBS]
    mov     x0, x19
    ADR_SYM x1, g_bpipe_ids
    ADR_SYM x2, g_bpipe_subid
    bl      SYM(mako_bpipe_next_submission)
    cmp     x0, #1
    b.ne    .Lf9
    ADR_SYM x1, g_bpipe_subid
    ldr     x1, [x1]
    mov     x0, x19
    mov     x2, #10
    bl      SYM(mako_bpipe_confirm)
    cmp     x0, #1
    b.ne    .Lf9
    /* Advance L1 head past first(10) + conf_timeout(10) = 21 -> replays incomplete channel! */
    mov     x0, x19
    mov     x1, #21
    bl      SYM(mako_bpipe_advance_l1_head)
    ldr     x0, [x19, #BPIPE_REPLAY_CNT]
    cmp     x0, #1
    b.ne    .Lf9
    ldr     x0, [x19, #BPIPE_CH_LEN]
    cbnz    x0, .Lf9
    ldr     x0, [x19, #BPIPE_BLK_CURSOR]
    cbnz    x0, .Lf9

    /* 10. BlockExceedsChannelLimit on empty channel & reset preserving monotonic tags */
    mov     x0, x19
    bl      SYM(mako_bpipe_reset)
    ldr     x20, [x19, #BPIPE_NEXT_CHAN_TAG]
    cmp     x20, #2
    b.lo    .Lf10
    mov     x0, #30
    movz    x1, #(500000 & 0xffff)
    movk    x1, #(500000 >> 16), lsl #16
    mov     x2, #1000
    ADR_SYM x3, g_bpipe_h1
    ADR_SYM x4, g_bpipe_h0
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cbnz    x0, .Lf10
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lf10
    ldr     x0, [x19, #BPIPE_CH_LEN]
    cbnz    x0, .Lf10

    /* 10b. Flush + atomic multi-channel transitive replay:
     *      ch1 (1 blob, blk#40) & ch2 (2 blobs, blk#41); sub1 packs [ch1_b0, ch2_b0],
     *      confirm sub1 at L1=10; advance L1=21 -> ch2 incomplete expires and expands
     *      replay back to ch1 because sub1 atomically coupled ch1 and ch2! */
    mov     x0, #BPIPE_DA_BLOB
    mov     x1, #100
    mov     x2, #10
    movz    x3, #(400000 & 0xffff)
    movk    x3, #(400000 >> 16), lsl #16
    movz    x4, #(300000 & 0xffff)
    movk    x4, #(300000 >> 16), lsl #16
    bl      .Lbpt_init_def
    cbnz    x0, .Lf10
    mov     x0, #40
    movz    x1, #10000
    mov     x2, #10000
    ADR_SYM x3, g_bpipe_h1
    ADR_SYM x4, g_bpipe_h0
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cbnz    x0, .Lf10
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    cmp     x0, #BPIPE_STEP_BLOCK_ENCODED
    b.ne    .Lf10
    mov     x0, x19
    bl      SYM(mako_bpipe_flush)
    cbnz    x0, .Lf10
    mov     x0, #41
    movz    x1, #(260000 & 0xffff)
    movk    x1, #(260000 >> 16), lsl #16
    mov     x2, x1
    ADR_SYM x3, g_bpipe_h2
    ADR_SYM x4, g_bpipe_h1
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cbnz    x0, .Lf10
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    cmp     x0, #BPIPE_STEP_BLOCK_ENCODED
    b.ne    .Lf10
    mov     x0, x19
    bl      SYM(mako_bpipe_flush)
    cbnz    x0, .Lf10
    /* Clear HAS_LAST on ch1.b0 so max_blobs=2 packs [ch1.b0, ch2.b0] atomically into sub1 */
    ADR_SYM x0, g_bpipe_ledger
    ldr     x1, [x0, #(BLEA_ENTRIES + BLEE_KIND_STATE)]
    bic     x1, x1, #BLEA_FLAG_HAS_LAST
    str     x1, [x0, #(BLEA_ENTRIES + BLEE_KIND_STATE)]
    mov     x1, #2
    str     x1, [x19, #BPIPE_MAX_BLOBS]
    mov     x0, x19
    ADR_SYM x1, g_bpipe_ids
    ADR_SYM x2, g_bpipe_subid
    bl      SYM(mako_bpipe_next_submission)
    cmp     x0, #2
    b.ne    .Lf10
    ADR_SYM x1, g_bpipe_subid
    ldr     x1, [x1]
    mov     x0, x19
    mov     x2, #10
    bl      SYM(mako_bpipe_confirm)
    cmp     x0, #2
    b.ne    .Lf10
    mov     x0, x19
    mov     x1, #21
    bl      SYM(mako_bpipe_advance_l1_head)
    /* Replay must expand back to index 0 (ch1 + ch2 both dropped, cursor=0)! */
    ldr     x0, [x19, #BPIPE_CH_LEN]
    cbnz    x0, .Lf10
    ldr     x0, [x19, #BPIPE_BLK_CURSOR]
    cbnz    x0, .Lf10
    ldr     x0, [x19, #BPIPE_REPLAY_CNT]
    cmp     x0, #1
    b.ne    .Lf10

    /* 11. 64-round seeded PRNG DST fuzz across add/step/flush/lease/confirm/requeue/advance */
    ADR_SYM x22, g_bpipe_rng
    movz    x0, #0x4219
    movk    x0, #0xbeef, lsl #16
    str     x0, [x22, #0]
    add     x0, x0, #1
    str     x0, [x22, #8]
    add     x0, x0, #1
    str     x0, [x22, #16]
    add     x0, x0, #1
    str     x0, [x22, #24]

    mov     x0, #BPIPE_DA_BLOB
    mov     x1, #4
    mov     x2, #8
    mov     x3, #20000
    mov     x4, #4000
    bl      .Lbpt_init_def
    cbnz    x0, .Lf11

    mov     x23, #0                             /* round */
    mov     x24, #1                             /* next block num */
    mov     x25, #1                             /* l1 head */
    mov     x26, #0                             /* last sub_id */
.Lfuzz_lp:
    cmp     x23, #64
    b.hs    .Lpass
    mov     x0, x22
    bl      SYM(mako_prng_next)
    and     x1, x0, #7
    cmp     x1, #2
    b.lo    .Lfuzz_add
    cmp     x1, #4
    b.lo    .Lfuzz_step
    cmp     x1, #5
    b.eq    .Lfuzz_lease
    cmp     x1, #6
    b.eq    .Lfuzz_conf
    b       .Lfuzz_adv
.Lfuzz_add:
    ADR_SYM x0, g_bpipe_h0
    sub     x1, x24, #1
    bl      .Lbpt_mkhash
    ADR_SYM x0, g_bpipe_h1
    mov     x1, x24
    bl      .Lbpt_mkhash
    mov     x0, x24
    mov     x1, #2000
    mov     x2, #1200
    ADR_SYM x3, g_bpipe_h1
    ADR_SYM x4, g_bpipe_h0
    bl      .Lbpt_mkblk
    mov     x0, x19
    ADR_SYM x1, g_bpipe_blk
    bl      SYM(mako_bpipe_add_block)
    cbnz    x0, .Lfuzz_next
    add     x24, x24, #1
    b       .Lfuzz_next
.Lfuzz_step:
    mov     x0, x19
    bl      SYM(mako_bpipe_step)
    b       .Lfuzz_next
.Lfuzz_lease:
    mov     x0, x19
    ADR_SYM x1, g_bpipe_ids
    ADR_SYM x2, g_bpipe_subid
    bl      SYM(mako_bpipe_next_submission)
    cbz     x0, .Lfuzz_next
    ADR_SYM x1, g_bpipe_subid
    ldr     x26, [x1]
    b       .Lfuzz_next
.Lfuzz_conf:
    cbz     x26, .Lfuzz_next
    mov     x0, x19
    mov     x1, x26
    mov     x2, x25
    bl      SYM(mako_bpipe_confirm)
    mov     x26, #0
    b       .Lfuzz_next
.Lfuzz_adv:
    add     x25, x25, #1
    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_bpipe_advance_l1_head)
.Lfuzz_next:
    /* Invariant check: blk_len <= 64, blk_cursor <= blk_len, ch_len <= 8 */
    ldr     x0, [x19, #BPIPE_BLK_LEN]
    cmp     x0, #BPIPE_MAX_BLOCKS
    b.hi    .Lf11
    ldr     x1, [x19, #BPIPE_BLK_CURSOR]
    cmp     x1, x0
    b.hi    .Lf11
    ldr     x0, [x19, #BPIPE_CH_LEN]
    cmp     x0, #BPIPE_MAX_CHANNELS
    b.hi    .Lf11
    add     x23, x23, #1
    b       .Lfuzz_lp

.Lpass:
    mov     x0, #0
    b       .Ldone
.Lf1:   mov x0, #1
    b       .Ldone
.Lf2:   mov x0, #2
    b       .Ldone
.Lf3:   mov x0, #3
    b       .Ldone
.Lf4:   mov x0, #4
    b       .Ldone
.Lf5:   mov x0, #5
    b       .Ldone
.Lf6:   mov x0, #6
    b       .Ldone
.Lf7:   mov x0, #7
    b       .Ldone
.Lf8:   mov x0, #8
    b       .Ldone
.Lf9:   mov x0, #9
    b       .Ldone
.Lf10:  mov x0, #10
    b       .Ldone
.Lf11:  mov x0, #11
.Ldone:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_batcher_encoder_pipeline
