/* OP Stack Frame binary wire codec (v0 derivation format) in pure AArch64 assembly.
 * Wire layout: channel_id[16] || frame_number[2 BE] || data_len[4 BE] || data || is_last[1]. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* u64 mako_frame_encoded_len(const FrameView *frame) -> 23 + data_len. */
FN_BEGIN mako_frame_encoded_len
    ldr     w0, [x0, #FRAME_DATA_LEN]
    add     x0, x0, #MAKO_FRAME_OVERHEAD
    ret
FN_END mako_frame_encoded_len

/* u64 mako_frame_channel_size(const FrameView *frame) -> 200 + data_len (ChannelBank sizing). */
FN_BEGIN mako_frame_channel_size
    ldr     w0, [x0, #FRAME_DATA_LEN]
    add     x0, x0, #MAKO_FRAME_CHANNEL_OVERHEAD
    ret
FN_END mako_frame_channel_size

/* i64 mako_frame_decode(FrameView *out, const u8 *buf, u64 buf_len) -> wire_len or < 0.
 * Zero-copy parser: populates out->data_ptr = buf + 22 and returns bytes consumed (>= 23). */
FN_BEGIN mako_frame_decode
    cmp     x2, #MAKO_FRAME_OVERHEAD
    b.lo    .Lfdec_bounds
    ldp     x3, x4, [x1, #0]
    ldrh    w5, [x1, #16]
    rev16   w5, w5
    uxth    w5, w5
    ldr     w6, [x1, #18]
    rev     x6, x6
    lsr     x6, x6, #32
    movz    x7, #0x4240
    movk    x7, #0x000f, lsl #16
    cmp     x6, x7
    b.hi    .Lfdec_bounds
    sub     x7, x2, #MAKO_FRAME_OVERHEAD
    cmp     x6, x7
    b.hi    .Lfdec_bounds
    add     x8, x1, #22
    ldrb    w9, [x8, x6]
    cmp     w9, #1
    b.hi    .Lfdec_invalid
    stp     x3, x4, [x0, #FRAME_CHANNEL_ID]
    str     x8, [x0, #FRAME_DATA_PTR]
    str     w6, [x0, #FRAME_DATA_LEN]
    strh    w5, [x0, #FRAME_NUMBER]
    strb    w9, [x0, #FRAME_IS_LAST]
    strb    wzr, [x0, #FRAME_PAD]
    add     x7, x6, #MAKO_FRAME_OVERHEAD
    str     x7, [x0, #FRAME_WIRE_LEN]
    mov     x0, x7
    ret
.Lfdec_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lfdec_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_frame_decode

/* i64 mako_frame_encode(u8 *dst, u64 dst_cap, const FrameView *frame) -> wire_len or < 0.
 * Copies payload first, then commits header/trailer so all invariants hold cleanly. */
FN_BEGIN mako_frame_encode
    ldr     w3, [x2, #FRAME_DATA_LEN]
    ldrb    w4, [x2, #FRAME_IS_LAST]
    movz    x5, #0x4240
    movk    x5, #0x000f, lsl #16
    cmp     x3, x5
    b.hi    .Lfenc_bounds
    cmp     w4, #1
    b.hi    .Lfenc_invalid
    add     x5, x3, #MAKO_FRAME_OVERHEAD
    cmp     x1, x5
    b.lo    .Lfenc_bounds
    ldr     x6, [x2, #FRAME_DATA_PTR]
    ldp     x7, x8, [x2, #FRAME_CHANNEL_ID]
    ldrh    w9, [x2, #FRAME_NUMBER]
    add     x11, x0, #22
    mov     x10, #0
.Lframe_enc_copy:
    cmp     x10, x3
    b.hs    .Lframe_enc_tail
    ldrb    w12, [x6, x10]
    strb    w12, [x11, x10]
    add     x10, x10, #1
    b       .Lframe_enc_copy
.Lframe_enc_tail:
    stp     x7, x8, [x0, #0]
    rev16   w9, w9
    strh    w9, [x0, #16]
    rev     x12, x3
    lsr     x12, x12, #32
    str     w12, [x0, #18]
    strb    w4, [x11, x3]
    mov     x0, x5
    ret
.Lfenc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lfenc_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_frame_encode

/* i64 mako_frame_parse_v0(FrameView *out, u64 max_frames, const u8 *buf, u64 buf_len) -> count.
 * Parses DerivationVersion0 (0x00) ++ Frame+ from an L1 batcher payload. */
FN_BEGIN mako_frame_parse_v0
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x3, .Lpv0_bounds
    ldrb    w4, [x2, #0]
    cbnz    w4, .Lpv0_unsup
    cmp     x3, #1
    b.eq    .Lpv0_invalid
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, #1
    mov     x24, #0
.Lpv0_loop:
    cmp     x23, x22
    b.hs    .Lpv0_done
    cmp     x24, x20
    b.hs    .Lpv0_full
    mov     x0, x19
    add     x1, x21, x23
    sub     x2, x22, x23
    bl      SYM(mako_frame_decode)
    cmp     x0, #0
    b.lt    .Lpv0_ret
    add     x23, x23, x0
    add     x19, x19, #FRAME_SIZE
    add     x24, x24, #1
    b       .Lpv0_loop
.Lpv0_done:
    mov     x0, x24
    b       .Lpv0_ret
.Lpv0_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lpv0_ret
.Lpv0_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lpv0_ret
.Lpv0_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lpv0_ret
.Lpv0_full:
    mov     x0, #MAKO_ERR_FULL
.Lpv0_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_frame_parse_v0
