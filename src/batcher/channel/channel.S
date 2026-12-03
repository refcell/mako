/* OP Stack ChannelBuilder state machine and frame emitter in pure AArch64 assembly.
 *
 * Accumulates L2 blocks (SingularBatch 0x00 / SpanBatch 0x01) with RLP framing,
 * tracks max_channel_duration / sub_safety_margin deadlines, compresses via verified
 * Brotli (0x01) or zlib (0x78), and emits strictly size-bounded ordered OP Stack frames.
 *
 * Exports:
 *   u64 mako_channel_deadline(opened_l1, max_duration, safety_margin) -> deadline_l1
 *   u64 mako_channel_is_timed_out(l1_head, deadline_l1, max_duration) -> 0|1
 *   i64 mako_channel_frame_data_cap(target_frame_size) -> max_data | err
 *   u64 mako_channel_rlp_hdr_len(payload_len) -> 1..5
 *   u64 mako_channel_write_rlp_hdr(dst, payload_len) -> hdr_len (1..5)
 *   u64 mako_channel_encode_frame_raw(dst, id16, fnum, data, dlen, is_last) -> dlen+23
 *   i64 mako_channel_init(cb, id16, raw_buf, raw_cap, comp_buf, comp_cap, target_frame, flags)
 *   u64 mako_channel_set_timing(cb, opened_l1, max_dur, margin, max_rlp) -> deadline
 *   i64 mako_channel_add_batch(cb, batch_type, batch_rlp, batch_len, l2_time) -> raw_len | err
 *   i64 mako_channel_close(cb) -> comp_len | err
 *   i64 mako_channel_next_frame(cb, out_buf, out_cap) -> wire_len | 0(done) | err
 *   i64 mako_channel_encode_v0_tx(dst, dst_cap, frames, frames_len) -> frames_len+1 | err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "channel.inc"

/* u64 mako_channel_deadline(u64 opened_l1, u64 max_dur, u64 margin) -> deadline.
 * Computes opened_l1.saturating_add(max_dur.saturating_sub(margin)). */
FN_BEGIN mako_channel_deadline
    subs    x3, x1, x2
    csel    x3, x3, xzr, hs
    adds    x4, x0, x3
    mov     x5, #-1
    csel    x0, x5, x4, cs
    ret
FN_END mako_channel_deadline

/* u64 mako_channel_is_timed_out(u64 l1_head, u64 deadline, u64 max_dur) -> 0|1. */
FN_BEGIN mako_channel_is_timed_out
    cbz     x2, .Lcto_no
    cmp     x0, x1
    cset    x0, hs
    ret
.Lcto_no:
    mov     x0, #0
    ret
FN_END mako_channel_is_timed_out

/* i64 mako_channel_frame_data_cap(u64 target_frame_size) -> max_data or MAKO_ERR_INVALID.
 * Valid iff 24 <= target_frame_size <= 1_000_000. */
FN_BEGIN mako_channel_frame_data_cap
    cmp     x0, #(CH_FRAME_OVERHEAD + 1)
    b.lo    .Lcfc_inv
    movz    x1, #0x4240
    movk    x1, #0x000f, lsl #16    /* 1_000_000 */
    cmp     x0, x1
    b.hi    .Lcfc_inv
    sub     x0, x0, #CH_FRAME_OVERHEAD
    ret
.Lcfc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_channel_frame_data_cap

/* u64 mako_channel_rlp_hdr_len(u64 payload_len) -> 1..5 (for payload_len in [2, 2^32-1]). */
FN_BEGIN mako_channel_rlp_hdr_len
    cmp     x0, #55
    b.ls    .Lrh_1
    cmp     x0, #255
    b.ls    .Lrh_2
    movz    x1, #65535
    cmp     x0, x1
    b.ls    .Lrh_3
    movz    x1, #0xffff
    movk    x1, #0x00ff, lsl #16    /* 0xffffff */
    cmp     x0, x1
    b.ls    .Lrh_4
    mov     x0, #5
    ret
.Lrh_1:
    mov     x0, #1
    ret
.Lrh_2:
    mov     x0, #2
    ret
.Lrh_3:
    mov     x0, #3
    ret
.Lrh_4:
    mov     x0, #4
    ret
FN_END mako_channel_rlp_hdr_len

/* u64 mako_channel_write_rlp_hdr(u8 *dst, u64 payload_len) -> hdr_len (1..5).
 * Writes canonical Ethereum RLP byte-string prefix for payload_len in [2, 2^32-1]. */
FN_BEGIN mako_channel_write_rlp_hdr
    cmp     x1, #55
    b.hi    .Lwrh_gt55
    add     w2, w1, #0x80
    strb    w2, [x0, #0]
    mov     x0, #1
    ret
.Lwrh_gt55:
    cmp     x1, #255
    b.hi    .Lwrh_gt255
    mov     w2, #0xb8
    strb    w2, [x0, #0]
    strb    w1, [x0, #1]
    mov     x0, #2
    ret
.Lwrh_gt255:
    movz    x3, #65535
    cmp     x1, x3
    b.hi    .Lwrh_gt64k
    mov     w2, #0xb9
    strb    w2, [x0, #0]
    lsr     w2, w1, #8
    strb    w2, [x0, #1]
    strb    w1, [x0, #2]
    mov     x0, #3
    ret
.Lwrh_gt64k:
    movz    x3, #0xffff
    movk    x3, #0x00ff, lsl #16
    cmp     x1, x3
    b.hi    .Lwrh_4b
    mov     w2, #0xba
    strb    w2, [x0, #0]
    lsr     w2, w1, #16
    strb    w2, [x0, #1]
    lsr     w2, w1, #8
    strb    w2, [x0, #2]
    strb    w1, [x0, #3]
    mov     x0, #4
    ret
.Lwrh_4b:
    mov     w2, #0xbb
    strb    w2, [x0, #0]
    lsr     w2, w1, #24
    strb    w2, [x0, #1]
    lsr     w2, w1, #16
    strb    w2, [x0, #2]
    lsr     w2, w1, #8
    strb    w2, [x0, #3]
    strb    w1, [x0, #4]
    mov     x0, #5
    ret
FN_END mako_channel_write_rlp_hdr

/* u64 mako_channel_encode_frame_raw(dst, id16, fnum, data, dlen, is_last) -> dlen+23.
 * Writes exact OP Stack frame: id[16] || fnum[2 BE] || dlen[4 BE] || data[dlen] || is_last[1]. */
FN_BEGIN mako_channel_encode_frame_raw
    ldp     x6, x7, [x1, #0]
    stp     x6, x7, [x0, #0]
    lsr     w8, w2, #8
    strb    w8, [x0, #16]
    strb    w2, [x0, #17]
    lsr     w8, w4, #24
    strb    w8, [x0, #18]
    lsr     w8, w4, #16
    strb    w8, [x0, #19]
    lsr     w8, w4, #8
    strb    w8, [x0, #20]
    strb    w4, [x0, #21]
    add     x9, x0, #22
    mov     x10, #0
.Lcefr_cp:
    cmp     x10, x4
    b.hs    .Lcefr_tail
    ldrb    w11, [x3, x10]
    strb    w11, [x9, x10]
    add     x10, x10, #1
    b       .Lcefr_cp
.Lcefr_tail:
    and     w5, w5, #1
    strb    w5, [x9, x4]
    add     x0, x4, #CH_FRAME_OVERHEAD
    ret
FN_END mako_channel_encode_frame_raw

/* i64 mako_channel_init(cb, id16, raw_buf, raw_cap, comp_buf, comp_cap, target_frame, flags). */
FN_BEGIN mako_channel_init
    cmp     x6, #(CH_FRAME_OVERHEAD + 1)
    b.lo    .Lci_inv
    movz    x8, #0x4240
    movk    x8, #0x000f, lsl #16
    cmp     x6, x8
    b.hi    .Lci_inv
    ldp     x8, x9, [x1, #0]
    stp     x8, x9, [x0, #CH_ID]
    stp     x2, x3, [x0, #CH_RAW_BUF]
    str     xzr, [x0, #CH_RAW_LEN]
    stp     x4, x5, [x0, #CH_COMP_BUF]
    stp     xzr, xzr, [x0, #CH_COMP_LEN]
    str     x6, [x0, #CH_TARGET_FRAME]
    movz    x8, #0xe100
    movk    x8, #0x05f5, lsl #16    /* 100_000_000 (Fjord default) */
    str     x8, [x0, #CH_MAX_RLP_BYTES]
    stp     xzr, xzr, [x0, #CH_OPENED_L1]
    stp     xzr, xzr, [x0, #CH_BLOCKS_ADDED]
    and     x7, x7, #(CH_FLAG_BROTLI | CH_FLAG_SPAN_BATCH)
    str     x7, [x0, #CH_FLAGS]
    stp     xzr, xzr, [x0, #CH_FIRST_EPOCH]
    mov     x0, #MAKO_OK
    ret
.Lci_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_channel_init

/* u64 mako_channel_set_timing(cb, opened_l1, max_dur, margin, max_rlp) -> deadline. */
FN_BEGIN mako_channel_set_timing
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_channel_deadline)
    str     x20, [x19, #CH_OPENED_L1]
    str     x0, [x19, #CH_DEADLINE_L1]
    cbz     x21, .Lcst_ret
    str     x21, [x19, #CH_MAX_RLP_BYTES]
.Lcst_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_channel_set_timing

/* u64 mako_channel_load_u64(const void *p, u64 off) -> u64. Leaf helper. */
FN_BEGIN mako_channel_load_u64
    ldr     x0, [x0, x1]
    ret
FN_END mako_channel_load_u64

/* void mako_channel_store_u64(void *p, u64 off, u64 val). Leaf helper. */
FN_BEGIN mako_channel_store_u64
    str     x2, [x0, x1]
    ret
FN_END mako_channel_store_u64

/* i64 mako_channel_add_batch(cb, batch_type, batch_rlp, batch_len, l2_time) -> raw_len | err. */
FN_BEGIN mako_channel_add_batch
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    cmp     x1, #1
    b.hi    .Lcab_inv
    cbz     x3, .Lcab_inv
    mov     x19, x0             /* cb */
    mov     x20, x1             /* batch_type */
    mov     x21, x2             /* batch_rlp */
    mov     x22, x3             /* batch_len */
    mov     x28, x4             /* l2_time */
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_load_u64)
    tbnz    x0, #0, .Lcab_inv   /* already closed */
    mov     x0, x19
    mov     x1, #CH_RAW_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0             /* raw_buf */
    mov     x0, x19
    mov     x1, #CH_RAW_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0             /* raw_cap */
    mov     x0, x19
    mov     x1, #CH_RAW_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0             /* raw_len */
    mov     x0, x19
    mov     x1, #CH_MAX_RLP_BYTES
    bl      SYM(mako_channel_load_u64)
    cmp     x0, x24
    csel    x24, x0, x24, lo    /* effective_cap = min(raw_cap, max_rlp_bytes) */
    add     x0, x22, #1         /* payload_len = 1 + batch_len */
    bl      SYM(mako_channel_rlp_hdr_len)
    add     x26, x0, x22
    add     x26, x26, #1        /* total_add = hdr_len + 1 + batch_len */
    sub     x5, x24, x25
    cmp     x26, x5
    b.hi    .Lcab_full
    /* Write RLP header, batch_type byte, and batch_rlp payload */
    add     x0, x23, x25
    add     x1, x22, #1
    bl      SYM(mako_channel_write_rlp_hdr)
    add     x27, x25, x0
    mov     x0, x23
    mov     x1, x27
    mov     x2, x20
    bl      SYM(mako_batcher_store_u8)
    add     x27, x27, #1
    add     x0, x23, x27
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batcher_memcpy)
    add     x25, x25, x26       /* new raw_len */
    mov     x0, x19
    mov     x1, #CH_RAW_LEN
    mov     x2, x25
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #CH_BLOCKS_ADDED
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #CH_BLOCKS_ADDED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #CH_LAST_L2_TIME
    mov     x2, x28
    bl      SYM(mako_channel_store_u64)
    mov     x0, x25
    b       .Lcab_ret
.Lcab_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lcab_ret
.Lcab_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcab_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_channel_add_batch

/* i64 mako_channel_close(ChannelBuilder *cb) -> comp_len | err.
 * Marks closed and compresses raw_buf[0..raw_len) via Brotli (0x01) or zlib. */
FN_BEGIN mako_channel_close
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_load_u64)
    tbnz    x0, #0, .Lcc_inv    /* already closed */
    mov     x20, x0             /* flags */
    mov     x0, x19
    mov     x1, #CH_RAW_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x19
    mov     x1, #CH_RAW_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #CH_COMP_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #CH_COMP_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x3, x0
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    tbnz    x20, #2, .Lcc_brotli
    bl      SYM(mako_zlib_compress)
    b       .Lcc_done
.Lcc_brotli:
    bl      SYM(mako_brotli_channel_compress)
.Lcc_done:
    cmp     x0, #0
    b.lt    .Lcc_ret
    mov     x24, x0             /* comp_len */
    mov     x0, x19
    mov     x1, #CH_COMP_LEN
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #CH_COMP_POS
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    orr     x2, x20, #CH_FLAG_CLOSED
    mov     x0, x19
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_store_u64)
    mov     x0, x24
    b       .Lcc_ret
.Lcc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_channel_close

/* i64 mako_channel_next_frame(ChannelBuilder *cb, u8 *out_buf, u64 out_cap) -> wire_len|0|err.
 * Emits next ordered OP Stack frame with proven 23 <= wire_len <= target_frame_size <= 1MB. */
FN_BEGIN mako_channel_next_frame
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0             /* cb */
    mov     x20, x1             /* out_buf */
    mov     x21, x2             /* out_cap */
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0             /* flags */
    tbz     x22, #0, .Lcnf_inv  /* must be closed */
    tbnz    x22, #1, .Lcnf_done /* terminal already emitted -> 0 */
    mov     x0, x19
    mov     x1, #CH_NEXT_FRAME_NUM
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0             /* fnum */
    movz    x5, #CH_MAX_FRAMES
    cmp     x23, x5
    b.hs    .Lcnf_full
    mov     x0, x19
    mov     x1, #CH_TARGET_FRAME
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_channel_frame_data_cap)
    cmp     x0, #0
    b.lt    .Lcnf_ret
    mov     x24, x0             /* max_data in [1, 999977] */
    mov     x0, x19
    mov     x1, #CH_COMP_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0             /* comp_len */
    mov     x0, x19
    mov     x1, #CH_COMP_POS
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0             /* comp_pos */
    sub     x5, x25, x26        /* rem */
    cmp     x5, x24
    csel    x27, x24, x5, hi    /* chunk = min(rem, max_data) */
    add     x6, x26, x27
    cmp     x6, x25
    cset    x28, eq             /* is_last */
    add     x7, x27, #CH_FRAME_OVERHEAD
    cmp     x7, x21
    b.hi    .Lcnf_full
    mov     x0, x19
    mov     x1, #CH_COMP_BUF
    bl      SYM(mako_channel_load_u64)
    add     x3, x0, x26         /* data = comp_buf + comp_pos */
    mov     x0, x20             /* out_buf */
    mov     x1, x19             /* id16 at offset 0 of cb */
    mov     x2, x23             /* fnum */
    mov     x4, x27             /* dlen = chunk */
    mov     x5, x28             /* is_last */
    bl      SYM(mako_channel_encode_frame_raw)
    mov     x24, x0             /* wire_len = chunk + 23 */
    add     x2, x26, x27
    mov     x0, x19
    mov     x1, #CH_COMP_POS
    bl      SYM(mako_channel_store_u64)
    add     x2, x23, #1
    mov     x0, x19
    mov     x1, #CH_NEXT_FRAME_NUM
    bl      SYM(mako_channel_store_u64)
    cbz     x28, .Lcnf_ok
    orr     x2, x22, #CH_FLAG_TERMINAL
    mov     x0, x19
    mov     x1, #CH_FLAGS
    bl      SYM(mako_channel_store_u64)
.Lcnf_ok:
    mov     x0, x24
    b       .Lcnf_ret
.Lcnf_done:
    mov     x0, #0
    b       .Lcnf_ret
.Lcnf_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lcnf_ret
.Lcnf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcnf_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_channel_next_frame

/* i64 mako_channel_encode_v0_tx(dst, dst_cap, frames, frames_len) -> frames_len+1 | err.
 * Prepends DerivationVersion0 (0x00) to concatenated frames for L1 submission. */
FN_BEGIN mako_channel_encode_v0_tx
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x3, .Lcv0_inv
    cmp     x1, #1
    b.lo    .Lcv0_full
    sub     x4, x1, #1
    cmp     x3, x4
    b.hi    .Lcv0_full
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x1, #0
    mov     x2, #CH_DERIVATION_V0
    bl      SYM(mako_batcher_store_u8)
    add     x0, x19, #1
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_batcher_memcpy)
    add     x0, x21, #1
    b       .Lcv0_ret
.Lcv0_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lcv0_ret
.Lcv0_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lcv0_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_channel_encode_v0_tx
