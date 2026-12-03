/* Table-free RFC 7932 Brotli codec primitives in pure AArch64 assembly.
 *
 * Exports:
 *   i64 mako_brotli_decode_wbits(u64 bits7) -> (nbits<<8)|wbits or -1
 *   i64 mako_brotli_decode_copy_len(u64 ccode) -> (eb<<16)|base or -1
 *   i64 mako_brotli_encode_copy_len(u64 clen) -> (ccode<<24)|(eb<<16)|ev or -1
 *   i64 mako_brotli_decode_insert_len(u64 icode) -> (eb<<16)|base or -1
 *   i64 mako_brotli_decode_ic_sym(u64 sym) -> (dist0<<16)|(icode<<8)|ccode or -1
 *   i64 mako_brotli_decode_dist_code(u64 dcode) -> (ndistbits<<32)|base_dist or -1
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* i64 mako_brotli_decode_wbits(u64 bits7) -> (nbits<<8)|wbits or MAKO_ERR_INVALID.
 * RFC 7932 Section 9.1 window size encoding (rejects reserved 0b0010001). */
FN_BEGIN mako_brotli_decode_wbits
    and     w0, w0, #0x7f
    tbz     w0, #0, .Lbw_16
    lsr     w1, w0, #1
    and     w1, w1, #7
    cbz     w1, .Lbw_7bit
    add     w2, w1, #17
    mov     w3, #4
    orr     w0, w2, w3, lsl #8
    ret
.Lbw_16:
    movz    w0, #((1 << 8) | 16)
    ret
.Lbw_7bit:
    lsr     w1, w0, #4
    cbz     w1, .Lbw_17
    cmp     w1, #1
    b.eq    .Lbw_inv
    add     w2, w1, #8
    mov     w3, #7
    orr     w0, w2, w3, lsl #8
    ret
.Lbw_17:
    movz    w0, #((7 << 8) | 17)
    ret
.Lbw_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brotli_decode_wbits

/* i64 mako_brotli_decode_copy_len(u64 ccode) -> (eb<<16)|base or -1.
 * RFC 7932 Section 5 Copy Length table (codes 0..23). */
FN_BEGIN mako_brotli_decode_copy_len
    cmp     x0, #24
    b.hs    .Lbdc_err
    cmp     w0, #8
    b.lo    .Lbdc_small
    cmp     w0, #18
    b.lo    .Lbdc_mid
    sub     w1, w0, #12
    mov     w2, #1
    lsl     w2, w2, w1
    add     w2, w2, #70
    cmp     w0, #23
    mov     w3, #24
    csel    w1, w3, w1, eq
    orr     w0, w2, w1, lsl #16
    ret
.Lbdc_mid:
    sub     w1, w0, #6
    lsr     w1, w1, #1
    and     w2, w0, #1
    add     w2, w2, #2
    lsl     w2, w2, w1
    add     w2, w2, #6
    orr     w0, w2, w1, lsl #16
    ret
.Lbdc_small:
    add     w0, w0, #2
    ret
.Lbdc_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brotli_decode_copy_len

/* i64 mako_brotli_encode_copy_len(u64 clen) -> (ccode<<24)|(eb<<16)|ev or -1.
 * Encodes copy length in [2, 65536] per RFC 7932 Section 5. */
FN_BEGIN mako_brotli_encode_copy_len
    sub     x1, x0, #2
    movz    x2, #65534
    cmp     x1, x2
    b.hi    .Lbec_err
    cmp     x0, #10
    b.lo    .Lbec_small
    cmp     x0, #134
    b.lo    .Lbec_mid
    movz    x2, #2118
    cmp     x0, x2
    b.hs    .Lbec_big
    sub     w1, w0, #70
    clz     w2, w1
    mov     w3, #31
    sub     w3, w3, w2          /* eb = msb in 6..10 */
    add     w4, w3, #12         /* ccode in 18..22 */
    mov     w5, #1
    lsl     w5, w5, w3
    sub     w5, w1, w5          /* ev */
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Lbec_mid:
    sub     w1, w0, #6
    clz     w2, w1
    mov     w3, #30
    sub     w3, w3, w2          /* g = msb - 1 in 1..5 */
    lsr     w4, w1, w3
    and     w4, w4, #1          /* r */
    add     w4, w4, w3, lsl #1
    add     w4, w4, #6          /* ccode in 8..17 */
    mov     w5, #1
    lsl     w5, w5, w3
    sub     w5, w5, #1
    and     w5, w1, w5          /* ev */
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Lbec_small:
    lsl     x0, x1, #24
    ret
.Lbec_big:
    sub     w5, w0, w2
    mov     w3, #24
    mov     w4, #23
    orr     w0, w5, w3, lsl #16
    orr     x0, x0, x4, lsl #24
    ret
.Lbec_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brotli_encode_copy_len

/* i64 mako_brotli_decode_insert_len(u64 icode) -> (eb<<16)|base or -1.
 * RFC 7932 Section 5 Insert Length table (codes 0..23). */
FN_BEGIN mako_brotli_decode_insert_len
    cmp     x0, #24
    b.hs    .Lbdi_err
    cmp     w0, #6
    b.lo    .Lbdi_small
    cmp     w0, #16
    b.lo    .Lbdi_mid
    cmp     w0, #21
    b.hs    .Lbdi_hi
    sub     w1, w0, #10
    mov     w2, #1
    lsl     w2, w2, w1
    add     w2, w2, #66
    orr     w0, w2, w1, lsl #16
    ret
.Lbdi_mid:
    sub     w1, w0, #4
    lsr     w1, w1, #1
    and     w2, w0, #1
    add     w2, w2, #2
    lsl     w2, w2, w1
    add     w2, w2, #2
    orr     w0, w2, w1, lsl #16
    ret
.Lbdi_hi:
    cmp     w0, #21
    b.eq    .Lbdi_21
    cmp     w0, #22
    b.eq    .Lbdi_22
    movz    w2, #22594
    mov     w1, #24
    orr     w0, w2, w1, lsl #16
    ret
.Lbdi_21:
    movz    w2, #2114
    mov     w1, #12
    orr     w0, w2, w1, lsl #16
    ret
.Lbdi_22:
    movz    w2, #6210
    mov     w1, #14
    orr     w0, w2, w1, lsl #16
    ret
.Lbdi_small:
    ret
.Lbdi_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brotli_decode_insert_len

/* i64 mako_brotli_decode_ic_sym(u64 sym) -> (dist0<<16)|(icode<<8)|ccode or -1.
 * RFC 7932 Section 5 Insert-and-Copy Length alphabet (0..703). */
FN_BEGIN mako_brotli_decode_ic_sym
    cmp     x0, #704
    b.hs    .Lbic_err
    lsr     w1, w0, #6          /* row 0..10 */
    lsr     w2, w0, #3
    and     w2, w2, #7          /* local_i */
    and     w3, w0, #7          /* local_c */
    cmp     w1, #2
    cset    w4, lo              /* implicit dist0 = (row < 2) */
    mov     w5, #0              /* ins_base */
    mov     w6, #0              /* copy_base */
    cmp     w1, #1
    b.eq    .Lbic_c8
    cmp     w1, #3
    b.eq    .Lbic_c8
    cmp     w1, #4
    b.eq    .Lbic_i8
    cmp     w1, #5
    b.eq    .Lbic_i8_c8
    cmp     w1, #6
    b.eq    .Lbic_c16
    cmp     w1, #7
    b.eq    .Lbic_i16
    cmp     w1, #8
    b.eq    .Lbic_i8_c16
    cmp     w1, #9
    b.eq    .Lbic_i16_c8
    cmp     w1, #10
    b.eq    .Lbic_i16_c16
    b       .Lbic_pack
.Lbic_c8:
    mov     w6, #8
    b       .Lbic_pack
.Lbic_i8:
    mov     w5, #8
    b       .Lbic_pack
.Lbic_i8_c8:
    mov     w5, #8
    mov     w6, #8
    b       .Lbic_pack
.Lbic_c16:
    mov     w6, #16
    b       .Lbic_pack
.Lbic_i16:
    mov     w5, #16
    b       .Lbic_pack
.Lbic_i8_c16:
    mov     w5, #8
    mov     w6, #16
    b       .Lbic_pack
.Lbic_i16_c8:
    mov     w5, #16
    mov     w6, #8
    b       .Lbic_pack
.Lbic_i16_c16:
    mov     w5, #16
    mov     w6, #16
.Lbic_pack:
    add     w2, w2, w5
    add     w3, w3, w6
    orr     w0, w3, w2, lsl #8
    orr     w0, w0, w4, lsl #16
    ret
.Lbic_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brotli_decode_ic_sym

/* i64 mako_brotli_decode_dist_code(u64 dcode) -> (ndistbits<<32)|base_dist or -1.
 * RFC 7932 Section 4 explicit distances (NPOSTFIX=0, NDIRECT=0, dcode in 16..45). */
FN_BEGIN mako_brotli_decode_dist_code
    sub     x1, x0, #16
    cmp     x1, #29
    b.hi    .Lbdd_err
    lsr     x2, x1, #1
    add     x2, x2, #1          /* ndistbits in 1..15 */
    and     x3, x1, #1
    add     x3, x3, #2          /* 2 + lcode */
    lsl     x3, x3, x2
    sub     x3, x3, #3          /* offset + 1 = ((2+lcode)<<ndistbits) - 3 */
    orr     x0, x3, x2, lsl #32
    ret
.Lbdd_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brotli_decode_dist_code
