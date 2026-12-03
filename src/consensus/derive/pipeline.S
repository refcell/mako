/* OP Stack Unified 7-Stage Derivation Pipeline & Channel Frame Reassembler in AArch64.
 * Wires L1Traversal -> L1Retrieval -> FrameQueue -> ChannelBank -> ChannelReader ->
 * BatchQueue -> AttributesQueue with zero heap allocation and explicit bounds. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

/* i64 mako_ch_assemble(const ChannelSlot *ch, u8 *dst, u64 dst_cap) -> assembled_len or < 0.
 * Concatenates frames 0..last_frame from a ready ChannelSlot into dst[0..dst_cap]. */
FN_BEGIN mako_ch_assemble
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                     /* ch */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* dst_cap */
    bl      SYM(mako_ch_is_ready)
    cbz     x0, .Lcha_not_ready
    ldrh    w22, [x19, #CBCH_LAST_FRAME]
    cmp     w22, #MAKO_CH_MAX_FRAMES
    b.hs    .Lcha_not_ready
    add     x22, x22, #1                /* nframes in 1..64 */
    mov     x23, #0                     /* i */
    mov     x24, #0                     /* off */
    add     x25, x19, #CBCH_FRAMES
.Lcha_loop:
    cmp     x23, x22
    b.hs    .Lcha_ok
    lsl     x4, x23, #4
    add     x4, x25, x4
    ldp     x1, x2, [x4, #0]            /* ptr, len */
    adds    x5, x24, x2
    b.cs    .Lcha_bounds
    cmp     x5, x21
    b.hi    .Lcha_bounds
    add     x0, x20, x24
    mov     x24, x5
    bl      SYM(mako_batcher_memcpy)
    add     x23, x23, #1
    b       .Lcha_loop
.Lcha_ok:
    mov     x0, x24
    b       .Lcha_ret
.Lcha_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lcha_ret
.Lcha_not_ready:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lcha_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ch_assemble

/* u64 mako_pipe_init(DerivePipeline *p, const RollupConfig *cfg, const BlockInfo *l1_orig) -> 0.
 * Initializes all 7 derivation stages anchored at l1_orig. */
FN_BEGIN mako_pipe_init
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* cfg */
    mov     x21, x2                     /* l1_orig */
    str     x20, [x19, #DPIPE_CFG]
    add     x0, x19, #DPIPE_TRAV
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_l1trav_reset)
    add     x0, x19, #DPIPE_RET
    bl      SYM(mako_l1ret_clear)
    add     x0, x19, #DPIPE_FQ
    bl      SYM(mako_fq_init)
    ldr     x22, [x21, #BINFO_TIMESTAMP]
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_rollup_max_rlp_bytes)
    mov     x23, x0                     /* max_cb */
    mov     x0, x20
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x22
    bl      SYM(mako_rollup_fork_active)
    mov     x2, x0                      /* holocene_mode */
    add     x0, x19, #DPIPE_CB
    mov     x1, x23
    bl      SYM(mako_cb_init)
    mov     x4, #DPIPE_L1_WIN
    add     x0, x19, x4
    mov     x1, x21
    bl      SYM(mako_binfo_copy80)
    mov     x4, #DPIPE_INCL
    add     x0, x19, x4
    mov     x1, x21
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x4, #DPIPE_CURSOR
    add     x5, x3, x4
    stp     xzr, xzr, [x5, #0]
    mov     x4, #DPIPE_L1_COUNT
    mov     x6, #1
    str     x6, [x3, x4]
    mov     x0, #MAKO_OK
    ret
FN_END mako_pipe_init

/* u64 mako_pipe_reset(DerivePipeline *p, const BlockInfo *l1_orig) -> 0.
 * Resets entire derivation pipeline to l1_orig after an L1 reorg. */
FN_BEGIN mako_pipe_reset
    stp     x29, x30, [sp, #-16]!
    mov     x2, x1
    ldr     x1, [x0, #DPIPE_CFG]
    bl      SYM(mako_pipe_init)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_pipe_reset

/* u64 mako_pipe_push_l1_win(DerivePipeline *p, const BlockInfo *next_l1) -> new_count (1 or 2).
 * Maintains sliding 2-block L1 epoch window [epoch0, epoch1] and inclusion block. */
FN_BEGIN mako_pipe_push_l1_win
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* next_l1 */
    mov     x4, #DPIPE_L1_COUNT
    ldr     x21, [x19, x4]
    cbz     x21, .Lpplw_slot0
    cmp     x21, #1
    b.eq    .Lpplw_slot1
    /* Shift l1_win[1] -> l1_win[0], then store next_l1 at l1_win[1]. */
    mov     x4, #DPIPE_L1_WIN
    add     x0, x19, x4
    add     x1, x0, #BINFO_SIZE
    bl      SYM(mako_binfo_copy80)
.Lpplw_slot1:
    mov     x4, #(DPIPE_L1_WIN + BINFO_SIZE)
    add     x0, x19, x4
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x21, #2
    b       .Lpplw_incl
.Lpplw_slot0:
    mov     x4, #DPIPE_L1_WIN
    add     x0, x19, x4
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x21, #1
.Lpplw_incl:
    mov     x4, #DPIPE_INCL
    add     x0, x19, x4
    mov     x1, x20
    bl      SYM(mako_binfo_copy80)
    mov     x3, x19
    mov     x0, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x4, #DPIPE_L1_COUNT
    str     x0, [x3, x4]
    ret
FN_END mako_pipe_push_l1_win

/* i64 mako_pipe_advance_l1(DerivePipeline *p, const BlockInfo *next_l1) -> 0|1 (Holocene)|<0.
 * Advances L1Traversal (rejects L1 reorgs with MAKO_ERR_INVALID), opens L1Retrieval,
 * updates sliding L1 epoch window, and resets FQ+CB on Holocene boundary. */
FN_BEGIN mako_pipe_advance_l1
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* next_l1 */
    ldr     x21, [x19, #DPIPE_CFG]
    add     x0, x19, #DPIPE_TRAV
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_l1trav_advance)
    tbnz    x0, #63, .Lpal_ret
    mov     x22, x0                     /* 0 or 1 (Holocene reset signal) */
    add     x0, x19, #DPIPE_RET
    mov     x1, x20
    bl      SYM(mako_l1ret_open_block)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_pipe_push_l1_win)
    cbz     x22, .Lpal_ok
    /* Holocene activated: clear FQ, switch CB to strict single-channel FIFO, clear cursor. */
    add     x0, x19, #DPIPE_FQ
    bl      SYM(mako_fq_init)
    mov     x0, x21
    ldr     x1, [x20, #BINFO_TIMESTAMP]
    bl      SYM(mako_rollup_max_rlp_bytes)
    mov     x1, x0
    add     x0, x19, #DPIPE_CB
    mov     x2, #1
    bl      SYM(mako_cb_init)
    mov     x4, #DPIPE_CURSOR
    add     x5, x19, x4
    stp     xzr, xzr, [x5, #0]
.Lpal_ok:
    mov     x0, x22
.Lpal_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_pipe_advance_l1

/* u64 mako_pipe_ingest_frame_data(DerivePipeline *p, const u8 *v0_data, u64 v0_len) -> count.
 * Runs Stage 3 (FrameQueue v0 parse + Holocene prune) and drains frames into Stage 4 CB. */
FN_BEGIN mako_pipe_ingest_frame_data
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* local FrameView (40B) at [sp, #64..104] */
    mov     x19, x0                     /* p */
    ldr     x20, [x19, #DPIPE_CFG]
    mov     x4, #DPIPE_INCL
    add     x5, x19, x4
    ldr     x21, [x5, #BINFO_NUMBER]    /* incl_num */
    ldr     x22, [x5, #BINFO_TIMESTAMP] /* incl_ts */
    add     x0, x19, #DPIPE_FQ
    mov     x3, x20
    mov     x4, x22
    bl      SYM(mako_fq_load_v0)
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_rollup_channel_timeout)
    mov     x23, x0                     /* ch_timeout */
    mov     x24, #0                     /* ingested count */
.Lpif_loop:
    cmp     x24, #MAKO_FQ_CAP
    b.hs    .Lpif_done
    add     x0, x19, #DPIPE_FQ
    add     x1, sp, #64
    bl      SYM(mako_fq_pop)
    tbnz    x0, #63, .Lpif_done
    add     x0, x19, #DPIPE_CB
    add     x1, sp, #64
    mov     x2, x21
    mov     x3, x23
    bl      SYM(mako_cb_ingest_frame)
    add     x24, x24, #1
    b       .Lpif_loop
.Lpif_done:
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_pipe_ingest_frame_data

/* i64 mako_pipe_pull_channel(DerivePipeline *p, u8 *comp, u64 comp_cap,
 *                            u8 *rlp, u64 rlp_cap) -> rlp_len or < 0.
 * Pops next ready channel from CB, assembles frames, decompresses (zlib/Brotli), sets cursor. */
FN_BEGIN mako_pipe_pull_channel
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* comp */
    mov     x21, x2                     /* comp_cap */
    mov     x22, x3                     /* rlp */
    mov     x23, x4                     /* rlp_cap */
    ldr     x24, [x19, #DPIPE_CFG]
    mov     x4, #DPIPE_INCL
    add     x5, x19, x4
    ldr     x25, [x5, #BINFO_NUMBER]    /* incl_num */
    ldr     x26, [x5, #BINFO_TIMESTAMP] /* incl_ts */
    mov     x0, x24
    mov     x1, x26
    bl      SYM(mako_rollup_channel_timeout)
    mov     x27, x0                     /* ch_timeout */
    mov     x0, x24
    mov     x1, #MAKO_FORK_CANYON
    mov     x2, x26
    bl      SYM(mako_rollup_fork_active)
    mov     x3, x0                      /* canyon */
    add     x0, x19, #DPIPE_CB
    mov     x1, x25
    mov     x2, x27
    bl      SYM(mako_cb_find_ready)
    tbnz    x0, #63, .Lppc_ret
    mov     x27, x0                     /* fifo_idx in 0..15 */
    add     x4, x19, #(DPIPE_CB + CB_FIFO)
    ldr     x5, [x4, x27, lsl #3]       /* slot_idx */
    cmp     x5, #MAKO_CB_CAP
    b.hs    .Lppc_nf
    lsl     x0, x5, #10
    add     x0, x0, x5, lsl #6          /* x5 * 1088 (CBCH_SIZE = 1024 + 64) */
    add     x0, x19, x0
    add     x0, x0, #(DPIPE_CB + CB_SLOTS)
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ch_assemble)
    tbnz    x0, #63, .Lppc_ret
    mov     x25, x0                     /* comp_len */
    add     x0, x19, #DPIPE_CB
    mov     x1, x27
    bl      SYM(mako_cb_evict_at)
    mov     x0, x20
    mov     x1, x25
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x26
    bl      SYM(mako_chread_decompress)
    tbnz    x0, #63, .Lppc_ret
    mov     x4, #DPIPE_CURSOR
    add     x5, x19, x4
    mov     x6, x22
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x6, x0, [x5, #0]
    ret
.Lppc_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lppc_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_pipe_pull_channel

/* i64 mako_pipe_try_next_batch(DerivePipeline *p, SingleBatchView *out_batch,
 *                              const L2BlockInfo *safe_head) -> 0 (ACCEPT), 1 (DROP), or < 0.
 * Consumes one RLP batch from p->cursor, decodes SingleBatch, validates Stage 6 rules. */
FN_BEGIN mako_pipe_try_next_batch
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* local Slice raw_batch at [sp, #48..64] */
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* out_batch */
    mov     x21, x2                     /* safe_head */
    ldr     x22, [x19, #DPIPE_CFG]
    mov     x4, #DPIPE_CURSOR
    add     x0, x19, x4
    add     x1, sp, #48
    bl      SYM(mako_chread_next_batch)
    tbnz    x0, #63, .Lptnb_ret
    mov     x0, x20
    ldp     x1, x2, [sp, #48]
    bl      SYM(mako_single_batch_decode)
    tbnz    x0, #63, .Lptnb_drop
    mov     x0, x20
    mov     x1, x22
    mov     x4, #DPIPE_L1_WIN
    add     x2, x19, x4
    mov     x4, #DPIPE_L1_COUNT
    ldr     x3, [x19, x4]
    mov     x4, x21
    mov     x6, #DPIPE_INCL
    add     x5, x19, x6
    bl      SYM(mako_batch_validate_single)
    cmp     x0, #MAKO_BATCH_ACCEPT
    b.eq    .Lptnb_ok
    cmp     x0, #MAKO_BATCH_DROP
    b.eq    .Lptnb_drop
    cmp     x0, #MAKO_BATCH_PAST
    b.eq    .Lptnb_drop
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lptnb_ret
.Lptnb_drop:
    mov     x0, #1
    b       .Lptnb_ret
.Lptnb_ok:
    mov     x0, #MAKO_OK
.Lptnb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_pipe_try_next_batch

/* i64 mako_pipe_next_valid_batch(DerivePipeline *p, SingleBatchView *out_batch,
 *                                const L2BlockInfo *safe_head) -> MAKO_OK or < 0.
 * Bounded loop skipping DROP/PAST batches (up to 4096 batches/channel) until ACCEPT or EOF. */
FN_BEGIN mako_pipe_next_valid_batch
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* out_batch */
    mov     x21, x2                     /* safe_head */
    mov     x22, #4096                  /* explicit upper bound */
.Lpnvb_loop:
    cbz     x22, .Lpnvb_eof
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_pipe_try_next_batch)
    cmp     x0, #1
    b.ne    .Lpnvb_ret
    sub     x22, x22, #1
    b       .Lpnvb_loop
.Lpnvb_eof:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lpnvb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_pipe_next_valid_batch
