/* OP Stack Derivation Stage 4: ChannelBank & Holocene ChannelAssembler in AArch64.
 * Bounded static channel map (16 channels x 64 frames), O(1) bitmask ordering/dup check,
 * overflow-safe timeout pruning, FIFO size eviction, and Holocene strict FIFO mode. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_ch_init(ChannelSlot *ch, const u8 id[16], u64 open_block_num) -> 0. */
FN_BEGIN mako_ch_init
    ldp     x3, x4, [x1, #0]
    stp     x3, x4, [x0, #CBCH_ID]
    stp     x2, xzr, [x0, #CBCH_OPEN_BLOCK_NUM]
    stp     x2, xzr, [x0, #CBCH_HIGHEST_L1_NUM]
    str     xzr, [x0, #CBCH_CLOSED]
    mov     w5, #1
    strb    w5, [x0, #CBCH_ACTIVE]
    mov     x0, #0
    ret
FN_END mako_ch_init

/* u64 mako_ch_is_ready(const ChannelSlot *ch) -> 1 iff active, closed, and 0..last present. */
FN_BEGIN mako_ch_is_ready
    ldrb    w1, [x0, #CBCH_ACTIVE]
    cbz     w1, .Lchir_no
    ldrb    w2, [x0, #CBCH_CLOSED]
    cbz     w2, .Lchir_no
    ldrh    w3, [x0, #CBCH_LAST_FRAME]
    cmp     w3, #MAKO_CH_MAX_FRAMES
    b.hs    .Lchir_no
    ldr     x4, [x0, #CBCH_FRAME_MASK]
    mov     x5, #63
    sub     x5, x5, x3
    mov     x6, #-1
    lsr     x6, x6, x5
    cmp     x4, x6
    cset    x0, eq
    ret
.Lchir_no:
    mov     x0, #0
    ret
FN_END mako_ch_is_ready

/* u64 mako_ch_is_timed_out(const ChannelSlot *ch, u64 l1_num, u64 timeout) -> 0 or 1.
 * Overflow-safe open_block_num + timeout < l1_num check. */
FN_BEGIN mako_ch_is_timed_out
    ldr     x3, [x0, #CBCH_OPEN_BLOCK_NUM]
    cmp     x1, x3
    b.ls    .Lchto_no
    sub     x4, x1, x3
    cmp     x4, x2
    cset    x0, hi
    ret
.Lchto_no:
    mov     x0, #0
    ret
FN_END mako_ch_is_timed_out

/* u64 mako_ch_prune_after(ChannelSlot *ch, u64 last_num) -> bytes_freed.
 * Removes frames with number > last_num (< 64), updating est_size, frame_mask, frame_count. */
FN_BEGIN mako_ch_prune_after
    add     x2, x1, #1
    ldr     x3, [x0, #CBCH_EST_SIZE]
    ldr     x4, [x0, #CBCH_FRAME_MASK]
    ldrh    w5, [x0, #CBCH_FRAME_COUNT]
    mov     x6, #0
    add     x7, x0, #CBCH_FRAMES
.Lchpa_loop:
    cmp     x2, #MAKO_CH_MAX_FRAMES
    b.hs    .Lchpa_done
    lsr     x8, x4, x2
    tbz     x8, #0, .Lchpa_next
    mov     x9, #1
    lsl     x9, x9, x2
    bic     x4, x4, x9
    lsl     x10, x2, #4
    add     x10, x7, x10
    ldr     x11, [x10, #8]
    add     x11, x11, #MAKO_FRAME_CHANNEL_OVERHEAD
    cmp     x11, x3
    csel    x11, x3, x11, hi
    sub     x3, x3, x11
    add     x6, x6, x11
    cmp     x5, #0
    cset    x12, ne
    sub     x5, x5, x12
.Lchpa_next:
    add     x2, x2, #1
    b       .Lchpa_loop
.Lchpa_done:
    str     x3, [x0, #CBCH_EST_SIZE]
    str     x4, [x0, #CBCH_FRAME_MASK]
    strh    w5, [x0, #CBCH_FRAME_COUNT]
    mov     x0, x6
    ret
FN_END mako_ch_prune_after

/* i64 mako_ch_add_frame(ChannelSlot *ch, const FrameView *frame, u64 l1_num) -> est_size or <0.
 * Exact OP Stack Channel::add_frame with pre-store epilogue and hoisted loads. */
FN_BEGIN mako_ch_add_frame
    ldp     x3, x4, [x0, #CBCH_ID]
    ldp     x5, x6, [x1, #FRAME_CHANNEL_ID]
    eor     x3, x3, x5
    eor     x4, x4, x6
    orr     x3, x3, x4
    cbnz    x3, .Lchaf_invalid
    ldrh    w7, [x1, #FRAME_NUMBER]
    cmp     w7, #MAKO_CH_MAX_FRAMES
    b.hs    .Lchaf_full
    ldrb    w8, [x1, #FRAME_IS_LAST]
    ldrb    w9, [x0, #CBCH_CLOSED]
    cbz     w8, .Lchaf_not_dup_close
    cbnz    w9, .Lchaf_invalid
.Lchaf_not_dup_close:
    ldr     x10, [x0, #CBCH_FRAME_MASK]
    lsr     x11, x10, x7
    tbnz    x11, #0, .Lchaf_invalid
    cbz     w9, .Lchaf_accept
    ldrh    w12, [x0, #CBCH_LAST_FRAME]
    cmp     w7, w12
    b.hs    .Lchaf_invalid
.Lchaf_accept:
    ldr     x13, [x1, #FRAME_DATA_PTR]
    ldr     w14, [x1, #FRAME_DATA_LEN]
    ldrh    w15, [x0, #CBCH_HIGHEST_FRAME]
    cbz     w8, .Lchaf_commit
    cmp     w7, w15
    b.hs    .Lchaf_commit
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x7
    mov     x22, x8
    mov     x23, x13
    mov     x24, x14
    mov     x1, x7
    bl      SYM(mako_ch_prune_after)
    mov     x0, x19
    mov     x2, x20
    mov     x7, x21
    mov     x8, x22
    mov     x13, x23
    mov     x14, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x15, x7
.Lchaf_commit:
    ldr     x3, [x0, #CBCH_HIGHEST_L1_NUM]
    ldr     x4, [x0, #CBCH_FRAME_MASK]
    ldrh    w5, [x0, #CBCH_FRAME_COUNT]
    ldr     x6, [x0, #CBCH_EST_SIZE]
    cbz     w8, .Lchaf_finish
    strh    w7, [x0, #CBCH_LAST_FRAME]
    mov     w9, #1
    strb    w9, [x0, #CBCH_CLOSED]
.Lchaf_finish:
    cmp     w7, w15
    csel    w15, w7, w15, hi
    cmp     x2, x3
    csel    x3, x2, x3, hi
    mov     x9, #1
    lsl     x9, x9, x7
    orr     x4, x4, x9
    add     w5, w5, #1
    add     x10, x14, #MAKO_FRAME_CHANNEL_OVERHEAD
    add     x6, x6, x10
    strh    w15, [x0, #CBCH_HIGHEST_FRAME]
    str     x3, [x0, #CBCH_HIGHEST_L1_NUM]
    str     x4, [x0, #CBCH_FRAME_MASK]
    strh    w5, [x0, #CBCH_FRAME_COUNT]
    str     x6, [x0, #CBCH_EST_SIZE]
    add     x11, x0, #CBCH_FRAMES
    lsl     x12, x7, #4
    add     x11, x11, x12
    stp     x13, x14, [x11, #0]
    mov     x0, x6
    ret
.Lchaf_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lchaf_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ch_add_frame

/* u64 mako_cb_init(ChannelBank *cb, u64 max_size, u64 holocene_mode) -> 0. */
FN_BEGIN mako_cb_init
    stp     xzr, xzr, [x0, #CB_COUNT]
    stp     x1, x2, [x0, #CB_MAX_SIZE]
    mov     x3, #0
    mov     x4, #CBCH_SIZE
    add     x5, x0, #CB_SLOTS
.Lcbi_loop:
    cmp     x3, #MAKO_CB_CAP
    b.hs    .Lcbi_done
    mul     x6, x3, x4
    add     x6, x5, x6
    strb    wzr, [x6, #CBCH_ACTIVE]
    add     x3, x3, #1
    b       .Lcbi_loop
.Lcbi_done:
    mov     x0, #0
    ret
FN_END mako_cb_init

/* i64 mako_cb_find_slot(const ChannelBank *cb, const u8 id[16]) -> fifo_idx or -13. */
FN_BEGIN mako_cb_find_slot
    ldr     x2, [x0, #CB_COUNT]
    cmp     x2, #MAKO_CB_CAP
    b.hi    .Lcbf_nf
    ldp     x3, x4, [x1, #0]
    mov     x5, #0
    add     x6, x0, #CB_FIFO
    add     x7, x0, #CB_SLOTS
    mov     x8, #CBCH_SIZE
.Lcbf_loop:
    cmp     x5, x2
    b.hs    .Lcbf_nf
    ldr     x9, [x6, x5, lsl #3]
    cmp     x9, #MAKO_CB_CAP
    b.hs    .Lcbf_next
    mul     x10, x9, x8
    add     x10, x7, x10
    ldp     x11, x12, [x10, #CBCH_ID]
    eor     x11, x11, x3
    eor     x12, x12, x4
    orr     x11, x11, x12
    cbz     x11, .Lcbf_found
.Lcbf_next:
    add     x5, x5, #1
    b       .Lcbf_loop
.Lcbf_found:
    mov     x0, x5
    ret
.Lcbf_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_cb_find_slot

/* i64 mako_cb_alloc_slot(const ChannelBank *cb) -> slot_idx (0..15) or MAKO_ERR_FULL (-14). */
FN_BEGIN mako_cb_alloc_slot
    mov     x1, #0
    add     x2, x0, #CB_SLOTS
    mov     x3, #CBCH_SIZE
.Lcba_loop:
    cmp     x1, #MAKO_CB_CAP
    b.hs    .Lcba_full
    mul     x4, x1, x3
    add     x4, x2, x4
    ldrb    w5, [x4, #CBCH_ACTIVE]
    cbz     w5, .Lcba_ok
    add     x1, x1, #1
    b       .Lcba_loop
.Lcba_ok:
    mov     x0, x1
    ret
.Lcba_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_cb_alloc_slot

/* u64 mako_cb_evict_at(ChannelBank *cb, u64 fifo_idx) -> freed_bytes.
 * Removes FIFO entry fifo_idx, marks its ChannelSlot inactive, subtracts its est_size. */
FN_BEGIN mako_cb_evict_at
    ldr     x2, [x0, #CB_COUNT]
    cmp     x2, #MAKO_CB_CAP
    b.hi    .Lcbe_zero
    cmp     x1, x2
    b.hs    .Lcbe_zero
    add     x3, x0, #CB_FIFO
    ldr     x4, [x3, x1, lsl #3]
    cmp     x4, #MAKO_CB_CAP
    b.hs    .Lcbe_zero
    mov     x5, #CBCH_SIZE
    mul     x6, x4, x5
    add     x6, x0, x6
    add     x6, x6, #CB_SLOTS
    ldr     x7, [x6, #CBCH_EST_SIZE]
    strb    wzr, [x6, #CBCH_ACTIVE]
    ldr     x8, [x0, #CB_TOTAL_SIZE]
    cmp     x7, x8
    csel    x9, x8, x7, hi
    sub     x8, x8, x9
    str     x8, [x0, #CB_TOTAL_SIZE]
    sub     x2, x2, #1
    str     x2, [x0, #CB_COUNT]
    mov     x10, x1
.Lcbe_shift:
    cmp     x10, x2
    b.hs    .Lcbe_done
    add     x11, x10, #1
    ldr     x12, [x3, x11, lsl #3]
    str     x12, [x3, x10, lsl #3]
    mov     x10, x11
    b       .Lcbe_shift
.Lcbe_done:
    mov     x0, x7
    ret
.Lcbe_zero:
    mov     x0, #0
    ret
FN_END mako_cb_evict_at

/* u64 mako_cb_prune_size(ChannelBank *cb) -> evicted_count.
 * FIFO-evicts oldest channels until total_size <= max_size or bank empty. */
FN_BEGIN mako_cb_prune_size
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, #0
    ldr     x21, [x19, #CB_MAX_SIZE]
.Lcbps_loop:
    ldp     x1, x2, [x19, #CB_COUNT]
    cbz     x1, .Lcbps_done
    cmp     x1, #MAKO_CB_CAP
    b.hi    .Lcbps_done
    cmp     x2, x21
    b.ls    .Lcbps_done
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_cb_evict_at)
    add     x20, x20, #1
    b       .Lcbps_loop
.Lcbps_done:
    mov     x0, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cb_prune_size

/* u64 mako_cb_holocene_prepare(ChannelBank *cb, const FrameView *frame, u64 l1_num, u64 timeout).
 * Evicts timed-out channel; if frame.number == 0, opens a fresh channel in slot 0. */
FN_BEGIN mako_cb_holocene_prepare
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ldr     x4, [x19, #CB_COUNT]
    cbz     x4, .Lcbhp_open_chk
    add     x0, x19, #CB_SLOTS
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ch_is_timed_out)
    cbz     x0, .Lcbhp_open_chk
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_cb_evict_at)
.Lcbhp_open_chk:
    ldrh    w4, [x20, #FRAME_NUMBER]
    cbnz    w4, .Lcbhp_done
    ldr     x5, [x19, #CB_COUNT]
    cbz     x5, .Lcbhp_init
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_cb_evict_at)
.Lcbhp_init:
    add     x0, x19, #CB_SLOTS
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ch_init)
    mov     x3, x19
    mov     x5, #1
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x5, xzr, [x3, #CB_COUNT]
    str     xzr, [x3, #CB_FIFO]
    mov     x0, #0
    ret
.Lcbhp_done:
    mov     x0, #0
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cb_holocene_prepare

/* i64 mako_cb_ingest_holocene(ChannelBank *cb, const FrameView *frame, u64 l1_num, u64 timeout).
 * Holocene strict single-channel FIFO assembler (drops stale on num==0, enforces sequential). */
FN_BEGIN mako_cb_ingest_holocene
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_cb_holocene_prepare)
    ldr     x5, [x19, #CB_COUNT]
    cbz     x5, .Lcbh_ok
    add     x0, x19, #CB_SLOTS
    ldrh    w4, [x20, #FRAME_NUMBER]
    ldrh    w6, [x0, #CBCH_FRAME_COUNT]
    cmp     w4, w6
    b.ne    .Lcbh_ok
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ch_add_frame)
    tbnz    x0, #63, .Lcbh_ok
    str     x0, [x19, #CB_TOTAL_SIZE]
    mov     x0, x19
    bl      SYM(mako_cb_prune_size)
.Lcbh_ok:
    mov     x0, #MAKO_OK
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cb_ingest_holocene

/* i64 mako_cb_open_channel(ChannelBank *cb, const FrameView *frame, u64 l1_num) -> slot or -14.
 * Evicts oldest if full, allocates a free ChannelSlot, initializes it, and appends to FIFO. */
FN_BEGIN mako_cb_open_channel
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x4, [x19, #CB_COUNT]
    cmp     x4, #MAKO_CB_CAP
    b.lo    .Lcboc_alloc
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_cb_evict_at)
.Lcboc_alloc:
    mov     x0, x19
    bl      SYM(mako_cb_alloc_slot)
    tbnz    x0, #63, .Lcboc_err
    mov     x22, x0
    mov     x5, #CBCH_SIZE
    mul     x0, x22, x5
    add     x0, x19, x0
    add     x0, x0, #CB_SLOTS
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ch_init)
    mov     x3, x19
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ldr     x4, [x3, #CB_COUNT]
    add     x5, x3, #CB_FIFO
    str     x0, [x5, x4, lsl #3]
    add     x4, x4, #1
    str     x4, [x3, #CB_COUNT]
    ret
.Lcboc_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_cb_open_channel

/* i64 mako_cb_ingest_frame(ChannelBank *cb, const FrameView *frame, u64 l1_num, u64 timeout).
 * Dispatches Holocene strict FIFO mode or pre-Holocene multi-channel FIFO bank + size prune. */
FN_BEGIN mako_cb_ingest_frame
    ldr     x4, [x0, #CB_HOLOCENE_MODE]
    cbnz    x4, .Lcbif_holocene
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      SYM(mako_cb_find_slot)
    tbnz    x0, #63, .Lcbif_new
    add     x4, x19, #CB_FIFO
    ldr     x23, [x4, x0, lsl #3]
    cmp     x23, #MAKO_CB_CAP
    b.hs    .Lcbif_ok
    b       .Lcbif_got
.Lcbif_new:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_cb_open_channel)
    tbnz    x0, #63, .Lcbif_ok
    mov     x23, x0
.Lcbif_got:
    mov     x5, #CBCH_SIZE
    mul     x24, x23, x5
    add     x24, x19, x24
    add     x24, x24, #CB_SLOTS
    mov     x0, x24
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ch_is_timed_out)
    cbnz    x0, .Lcbif_ok
    ldr     x25, [x24, #CBCH_EST_SIZE]
    mov     x0, x24
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ch_add_frame)
    tbnz    x0, #63, .Lcbif_ok
    ldr     x4, [x19, #CB_TOTAL_SIZE]
    sub     x4, x4, x25
    add     x4, x4, x0
    str     x4, [x19, #CB_TOTAL_SIZE]
    mov     x0, x19
    bl      SYM(mako_cb_prune_size)
.Lcbif_ok:
    mov     x0, #MAKO_OK
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lcbif_holocene:
    stp     x29, x30, [sp, #-16]!
    bl      SYM(mako_cb_ingest_holocene)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_cb_ingest_frame

/* i64 mako_cb_find_ready(ChannelBank *cb, u64 l1_num, u64 timeout, u64 canyon) -> idx or -13.
 * Prunes timed-out front channels, then returns FIFO index of first ready channel. */
FN_BEGIN mako_cb_find_ready
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
.Lcbfr_prune:
    ldr     x4, [x19, #CB_COUNT]
    cbz     x4, .Lcbfr_eof
    cmp     x4, #MAKO_CB_CAP
    b.hi    .Lcbfr_eof
    ldr     x5, [x19, #CB_FIFO]
    cmp     x5, #MAKO_CB_CAP
    b.hs    .Lcbfr_eof
    mov     x6, #CBCH_SIZE
    mul     x0, x5, x6
    add     x0, x19, x0
    add     x0, x0, #CB_SLOTS
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ch_is_timed_out)
    cbz     x0, .Lcbfr_scan_init
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_cb_evict_at)
    b       .Lcbfr_prune
.Lcbfr_scan_init:
    ldr     x24, [x19, #CB_COUNT]
    mov     x5, #1
    cmp     x22, #0
    csel    x24, x5, x24, eq
    mov     x23, #0
.Lcbfr_scan:
    cmp     x23, x24
    b.hs    .Lcbfr_eof
    add     x4, x19, #CB_FIFO
    ldr     x5, [x4, x23, lsl #3]
    cmp     x5, #MAKO_CB_CAP
    b.hs    .Lcbfr_next
    mov     x6, #CBCH_SIZE
    mul     x0, x5, x6
    add     x0, x19, x0
    add     x0, x0, #CB_SLOTS
    mov     x1, x20
    mov     x2, x21
    stp     x0, xzr, [sp, #-16]!
    bl      SYM(mako_ch_is_timed_out)
    ldp     x4, xzr, [sp], #16
    cbnz    x0, .Lcbfr_next
    mov     x0, x4
    bl      SYM(mako_ch_is_ready)
    cbnz    x0, .Lcbfr_found
.Lcbfr_next:
    add     x23, x23, #1
    b       .Lcbfr_scan
.Lcbfr_found:
    mov     x0, x23
    b       .Lcbfr_ret
.Lcbfr_eof:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lcbfr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cb_find_ready
