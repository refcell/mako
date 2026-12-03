/* OP Stack unsigned varint (LEB128) and SpanBatchBits (BE bitlist) codecs in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

/* i64 mako_uvarint_decode(u64 *out_val, const u8 *buf, u64 buf_len) -> bytes (1..10) or < 0.
 * Canonical minimal unsigned LEB128 decoder matching Go binary.Uvarint / unsigned-varint. */
FN_BEGIN mako_uvarint_decode
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
.Luvar_dec_loop:
    cmp     x5, x2
    b.hs    .Luvar_dec_bounds
    ldrb    w6, [x1, x5]
    cmp     x5, #9
    b.ne    .Luvar_dec_not9
    cmp     w6, #1
    b.hi    .Luvar_dec_ovf
    cbz     w6, .Luvar_dec_invalid
    orr     x3, x3, x6, lsl #63
    str     x3, [x0, #0]
    mov     x0, #10
    ret
.Luvar_dec_not9:
    tst     w6, #0x80
    b.eq    .Luvar_dec_last
    and     x7, x6, #0x7f
    lsl     x7, x7, x4
    orr     x3, x3, x7
    add     x4, x4, #7
    add     x5, x5, #1
    b       .Luvar_dec_loop
.Luvar_dec_last:
    cbz     x5, .Luvar_dec_ok
    cbz     w6, .Luvar_dec_invalid
.Luvar_dec_ok:
    lsl     x7, x6, x4
    orr     x3, x3, x7
    str     x3, [x0, #0]
    add     x0, x5, #1
    ret
.Luvar_dec_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Luvar_dec_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Luvar_dec_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_uvarint_decode

/* i64 mako_uvarint_encode(u8 *dst, u64 dst_cap, u64 val) -> bytes (1..10) or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_uvarint_encode
    mov     x3, #0
.Luvar_enc_loop:
    cmp     x3, x1
    b.hs    .Luvar_enc_bounds
    cmp     x2, #0x80
    b.lo    .Luvar_enc_last
    and     x4, x2, #0x7f
    orr     x4, x4, #0x80
    strb    w4, [x0, x3]
    lsr     x2, x2, #7
    add     x3, x3, #1
    b       .Luvar_enc_loop
.Luvar_enc_last:
    strb    w2, [x0, x3]
    add     x0, x3, #1
    ret
.Luvar_enc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_uvarint_encode

/* u64 mako_span_bits_byte_len(u64 bit_length) -> ceil(bit_length / 8), overflow-safe. */
FN_BEGIN mako_span_bits_byte_len
    lsr     x1, x0, #3
    tst     x0, #7
    cset    x2, ne
    add     x0, x1, x2
    ret
FN_END mako_span_bits_byte_len

/* i64 mako_span_bits_get(const u8 *buf, u64 buf_len, u64 bit_idx) -> 0, 1, or MAKO_ERR_BOUNDS.
 * OP Stack SpanBatchBits uses big-endian byte order: bit 0 is LSB of buf[buf_len - 1]. */
FN_BEGIN mako_span_bits_get
    lsr     x3, x2, #3
    cmp     x3, x1
    b.hs    .Lsbg_bounds
    sub     x4, x1, x3
    sub     x4, x4, #1
    ldrb    w5, [x0, x4]
    and     x6, x2, #7
    lsr     x5, x5, x6
    and     x0, x5, #1
    ret
.Lsbg_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_span_bits_get

/* i64 mako_span_bits_set(u8 *buf, u64 buf_len, u64 bit_idx, u64 val) -> 0 or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_span_bits_set
    lsr     x4, x2, #3
    cmp     x4, x1
    b.hs    .Lsbs_bounds
    sub     x5, x1, x4
    sub     x5, x5, #1
    ldrb    w6, [x0, x5]
    and     x7, x2, #7
    mov     x8, #1
    lsl     x8, x8, x7
    bic     x6, x6, x8
    cmp     x3, #0
    csel    x8, x8, xzr, ne
    orr     x6, x6, x8
    strb    w6, [x0, x5]
    mov     x0, #MAKO_OK
    ret
.Lsbs_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_span_bits_set

/* i64 mako_span_bits_validate(const u8 *buf, u64 buf_len, u64 bit_length) -> 0 or -1.
 * Verifies exact wire byte length and zero left-padding bits above bit_length. */
FN_BEGIN mako_span_bits_validate
    lsr     x3, x2, #3
    and     x4, x2, #7
    cmp     x4, #0
    cset    x5, ne
    add     x3, x3, x5
    cmp     x1, x3
    b.ne    .Lsbv_invalid
    cbz     x4, .Lsbv_ok
    ldrb    w6, [x0, #0]
    lsr     x6, x6, x4
    cbnz    x6, .Lsbv_invalid
.Lsbv_ok:
    mov     x0, #MAKO_OK
    ret
.Lsbv_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_span_bits_validate

/* u64 mako_popcount8(u8 byte) -> number of set bits in low 8 bits (0..8), branchless SWAR. */
FN_BEGIN mako_popcount8
    and     w0, w0, #0xff
    lsr     w1, w0, #1
    and     w1, w1, #0x55555555
    sub     w0, w0, w1
    and     w1, w0, #0x33333333
    lsr     w2, w0, #2
    and     w2, w2, #0x33333333
    add     w0, w1, w2
    lsr     w1, w0, #4
    add     w0, w0, w1
    and     x0, x0, #0x0f
    ret
FN_END mako_popcount8

/* u64 mako_span_bits_popcount(const u8 *buf, u64 buf_len) -> total set bits in buf[0..buf_len]. */
FN_BEGIN mako_span_bits_popcount
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, #0
    mov     x22, #0
.Lsbp_loop:
    cmp     x21, x20
    b.hs    .Lsbp_done
    ldrb    w0, [x19, x21]
    bl      SYM(mako_popcount8)
    add     x22, x22, x0
    add     x21, x21, #1
    b       .Lsbp_loop
.Lsbp_done:
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_span_bits_popcount
