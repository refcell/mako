/* RFC 1950/1951 zlib header & table-free DEFLATE Fixed Huffman / LZ77 codecs.
 *
 * Exports:
 *   i64 mako_zlib_parse_header(u64 cmf, u64 flg) -> 0 or MAKO_ERR_INVALID
 *   u64 mako_deflate_bitrev5(u64 val) -> reversed low 5 bits
 *   i64 mako_deflate_fixed_encode_sym(u64 sym) -> (nbits<<16)|rev_code or -1
 *   u64 mako_deflate_fixed_decode_sym(u64 bits9) -> (nbits<<16)|sym
 *   i64 mako_deflate_encode_len(u64 len) -> (sym<<16)|(extra_bits<<8)|extra_val or -1
 *   i64 mako_deflate_decode_len(u64 sym) -> (extra_bits<<16)|base_len or -1
 *   i64 mako_deflate_encode_dist(u64 dist) -> (dcode<<24)|(extra_bits<<16)|extra_val or -1
 *   i64 mako_deflate_decode_dist(u64 dcode) -> (extra_bits<<16)|base_dist or -1
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* i64 mako_zlib_parse_header(u64 cmf, u64 flg) -> MAKO_OK or MAKO_ERR_INVALID.
 * Checks CM==8 (DEFLATE), CINFO<=7 (<=32K window), FDICT==0, (CMF*256+FLG)%31==0. */
FN_BEGIN mako_zlib_parse_header
    and     w0, w0, #0xff
    and     w1, w1, #0xff
    and     w2, w0, #0x0f
    cmp     w2, #8
    b.ne    .Lzhdr_err
    lsr     w2, w0, #4
    cmp     w2, #7
    b.hi    .Lzhdr_err
    tbnz    w1, #5, .Lzhdr_err
    orr     w2, w1, w0, lsl #8
    mov     w3, #31
    udiv    w4, w2, w3
    msub    w4, w4, w3, w2
    cbnz    w4, .Lzhdr_err
    mov     x0, #MAKO_OK
    ret
.Lzhdr_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_zlib_parse_header

/* u64 mako_deflate_bitrev5(u64 val) -> 5-bit reverse of (val & 31). */
FN_BEGIN mako_deflate_bitrev5
    rbit    w0, w0
    lsr     w0, w0, #27
    ret
FN_END mako_deflate_bitrev5

/* i64 mako_deflate_fixed_encode_sym(u64 sym) -> (nbits<<16)|rev_code or -1.
 * RFC 1951 Section 3.2.6 fixed Huffman literal/length alphabet (0..287). */
FN_BEGIN mako_deflate_fixed_encode_sym
    cmp     x0, #288
    b.hs    .Lfenc_err
    cmp     w0, #144
    b.hs    .Lfenc_ge144
    add     w1, w0, #0x30
    mov     w2, #8
    b       .Lfenc_rev
.Lfenc_ge144:
    cmp     w0, #256
    b.hs    .Lfenc_ge256
    add     w1, w0, #0x100
    mov     w2, #9
    b       .Lfenc_rev
.Lfenc_ge256:
    cmp     w0, #280
    b.hs    .Lfenc_ge280
    sub     w1, w0, #256
    mov     w2, #7
    b       .Lfenc_rev
.Lfenc_ge280:
    sub     w1, w0, #0x58
    mov     w2, #8
.Lfenc_rev:
    rbit    w1, w1
    mov     w3, #32
    sub     w3, w3, w2
    lsr     w1, w1, w3
    orr     w0, w1, w2, lsl #16
    ret
.Lfenc_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_deflate_fixed_encode_sym

/* u64 mako_deflate_fixed_decode_sym(u64 bits9) -> (nbits<<16)|sym.
 * Decodes 7..9 bit RFC 1951 fixed Huffman code from LSB-first bitstream bits9. */
FN_BEGIN mako_deflate_fixed_decode_sym
    rbit    w1, w0
    lsr     w1, w1, #23
    lsr     w2, w1, #2
    cmp     w2, #24
    b.lo    .Lfdec_7
    lsr     w2, w1, #1
    cmp     w2, #0xc0
    b.lo    .Lfdec_8a
    cmp     w2, #0xc8
    b.lo    .Lfdec_8b
    sub     w0, w1, #0x100
    mov     w3, #9
    b       .Lfdec_pack
.Lfdec_7:
    add     w0, w2, #256
    mov     w3, #7
    b       .Lfdec_pack
.Lfdec_8a:
    sub     w0, w2, #0x30
    mov     w3, #8
    b       .Lfdec_pack
.Lfdec_8b:
    add     w0, w2, #0x58
    mov     w3, #8
.Lfdec_pack:
    orr     w0, w0, w3, lsl #16
    ret
FN_END mako_deflate_fixed_decode_sym

/* i64 mako_deflate_encode_len(u64 len) -> (sym<<16)|(extra_bits<<8)|extra_val or -1.
 * Encodes LZ77 match length in [3, 258] per RFC 1951 Section 3.2.5. */
FN_BEGIN mako_deflate_encode_len
    sub     x1, x0, #3
    cmp     x1, #255
    b.hi    .Lelen_err
    b.eq    .Lelen_258
    cmp     x1, #8
    b.lo    .Lelen_small
    clz     w2, w1
    mov     w3, #29
    sub     w3, w3, w2
    lsr     w4, w1, w3
    and     w4, w4, #3
    add     w5, w3, #1
    orr     w4, w4, w5, lsl #2
    add     w4, w4, #257
    mov     w6, #1
    lsl     w6, w6, w3
    sub     w6, w6, #1
    and     w5, w1, w6
    orr     w0, w5, w3, lsl #8
    orr     x0, x0, x4, lsl #16
    ret
.Lelen_small:
    add     x2, x1, #257
    lsl     x0, x2, #16
    ret
.Lelen_258:
    movz    x0, #285, lsl #16
    ret
.Lelen_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_deflate_encode_len

/* i64 mako_deflate_decode_len(u64 sym) -> (extra_bits<<16)|base_len or -1.
 * Decodes length symbol in [257, 285] per RFC 1951 Section 3.2.5. */
FN_BEGIN mako_deflate_decode_len
    sub     x1, x0, #257
    cmp     x1, #28
    b.hi    .Ldlen_err
    b.eq    .Ldlen_258
    cmp     x1, #8
    b.lo    .Ldlen_small
    sub     w2, w1, #4
    lsr     w2, w2, #2
    and     w3, w1, #3
    add     w3, w3, #4
    lsl     w3, w3, w2
    add     w3, w3, #3
    orr     w0, w3, w2, lsl #16
    ret
.Ldlen_small:
    add     w0, w1, #3
    ret
.Ldlen_258:
    movz    x0, #258
    ret
.Ldlen_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_deflate_decode_len

/* i64 mako_deflate_encode_dist(u64 dist) -> (dcode<<24)|(extra_bits<<16)|extra_val or -1.
 * Encodes LZ77 match distance in [1, 32768] per RFC 1951 Section 3.2.5. */
FN_BEGIN mako_deflate_encode_dist
    sub     x1, x0, #1
    movz    x2, #32767
    cmp     x1, x2
    b.hi    .Ledist_err
    cmp     x1, #4
    b.lo    .Ledist_small
    clz     w2, w1
    mov     w3, #30
    sub     w3, w3, w2
    lsr     w4, w1, w3
    and     w4, w4, #1
    add     w5, w3, #1
    orr     w4, w4, w5, lsl #1
    mov     w6, #1
    lsl     w6, w6, w3
    sub     w6, w6, #1
    and     w5, w1, w6
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Ledist_small:
    lsl     x0, x1, #24
    ret
.Ledist_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_deflate_encode_dist

/* i64 mako_deflate_decode_dist(u64 dcode) -> (extra_bits<<16)|base_dist or -1.
 * Decodes distance code in [0, 29] per RFC 1951 Section 3.2.5. */
FN_BEGIN mako_deflate_decode_dist
    cmp     x0, #30
    b.hs    .Lddist_err
    cmp     x0, #4
    b.lo    .Lddist_small
    sub     w1, w0, #2
    lsr     w1, w1, #1
    and     w2, w0, #1
    add     w2, w2, #2
    lsl     w2, w2, w1
    add     w2, w2, #1
    orr     w0, w2, w1, lsl #16
    ret
.Lddist_small:
    add     w0, w0, #1
    ret
.Lddist_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_deflate_decode_dist
