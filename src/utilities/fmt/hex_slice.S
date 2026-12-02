/* Branchless hex byte-slice encode/decode and nibble decode in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* i64 mako_hex_decode_nibble(u8 ch) -> 0..15 or MAKO_ERR_INVALID (-1).
 * Constant-time branchless ASCII hex nibble decoder (accepts 0-9, a-f, A-F). */
FN_BEGIN mako_hex_decode_nibble
    and     x0, x0, #0xff
    sub     x1, x0, #48                 /* '0'..'9' -> 0..9 */
    orr     x2, x0, #0x20               /* fold 'A'..'F' -> 'a'..'f' */
    sub     x2, x2, #97                 /* 'a'..'f' -> 0..5 */
    add     x3, x2, #10                 /* 10..15 */
    mov     x4, #MAKO_ERR_INVALID
    cmp     x2, #6
    csel    x3, x3, x4, lo
    cmp     x1, #10
    csel    x0, x1, x3, lo
    ret
FN_END mako_hex_decode_nibble

/* u64 mako_hex_encode(u8 *dst, const u8 *src, u64 len) -> 2 * len.
 * Writes 2*len lowercase ASCII hex bytes from src[0..len-1] into dst[0..2*len-1].
 * Caller must ensure dst[0..2*len) and src[0..len) are disjoint and len <= 2^62. */
FN_BEGIN mako_hex_encode
    mov     x3, #0                      /* i = 0 */
.Lhex_enc_loop:
    cmp     x3, x2
    b.hs    .Lhex_enc_done
    ldrb    w4, [x1, x3]
    lsr     w5, w4, #4                  /* hi nibble */
    and     w4, w4, #0xf                /* lo nibble */
    cmp     w5, #10
    add     w6, w5, #48
    add     w7, w5, #87
    csel    w6, w6, w7, lo
    cmp     w4, #10
    add     w7, w4, #48
    add     w8, w4, #87
    csel    w7, w7, w8, lo
    lsl     x9, x3, #1
    strb    w6, [x0, x9]
    add     x9, x9, #1
    strb    w7, [x0, x9]
    add     x3, x3, #1
    b       .Lhex_enc_loop
.Lhex_enc_done:
    lsl     x0, x2, #1
    ret
FN_END mako_hex_encode

/* i64 mako_hex_decode(u8 *dst, const u8 *src, u64 src_len) -> src_len/2 or MAKO_ERR_INVALID.
 * Decodes src_len ASCII hex digits (0-9, a-f, A-F) into dst[0..src_len/2-1].
 * Rejects odd src_len or any non-hex character. */
FN_BEGIN mako_hex_decode
    tbnz    x2, #0, .Lhex_dec_err
    lsr     x3, x2, #1                  /* out_len = src_len >> 1 */
    mov     x4, #0                      /* i = 0 */
    mov     x12, #MAKO_ERR_INVALID
.Lhex_dec_loop:
    cmp     x4, x3
    b.hs    .Lhex_dec_ok
    lsl     x5, x4, #1
    ldrb    w6, [x1, x5]                /* hi char */
    add     x5, x5, #1
    ldrb    w7, [x1, x5]                /* lo char */
    sub     x9, x6, #48
    orr     x10, x6, #0x20
    sub     x10, x10, #97
    add     x11, x10, #10
    cmp     x10, #6
    csel    x11, x11, x12, lo
    cmp     x9, #10
    csel    x8, x9, x11, lo
    tbnz    x8, #63, .Lhex_dec_err
    sub     x10, x7, #48
    orr     x11, x7, #0x20
    sub     x11, x11, #97
    add     x13, x11, #10
    cmp     x11, #6
    csel    x13, x13, x12, lo
    cmp     x10, #10
    csel    x9, x10, x13, lo
    tbnz    x9, #63, .Lhex_dec_err
    orr     w8, w9, w8, lsl #4
    strb    w8, [x0, x4]
    add     x4, x4, #1
    b       .Lhex_dec_loop
.Lhex_dec_ok:
    mov     x0, x3
    ret
.Lhex_dec_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_hex_decode
