/* Constant-time Base64URL (RFC 4648 §5, unpadded) codec in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* Max input size for bounded JWT/auth Base64URL transforms (4 KiB). */
#define B64URL_MAX_LEN 4096

/* u8 mako_b64url_enc6(u8 v) -> RFC 4648 §5 Base64URL char for 6-bit index v & 0x3f.
 * Branchless mapping: 0..25 -> 'A'..'Z', 26..51 -> 'a'..'z', 52..61 -> '0'..'9',
 * 62 -> '-' (45), 63 -> '_' (95). */
FN_BEGIN mako_b64url_enc6
    and     x0, x0, #0x3f
    add     x1, x0, #65                 /* 'A' + v */
    add     x2, x0, #71                 /* 'a' + (v - 26) = 97 - 26 + v = 71 + v */
    cmp     x0, #26
    csel    x1, x1, x2, lo
    sub     x2, x0, #4                  /* '0' + (v - 52) = 48 - 52 + v = v - 4 */
    cmp     x0, #52
    csel    x1, x1, x2, lo
    mov     x2, #45                     /* '-' */
    cmp     x0, #62
    csel    x1, x2, x1, eq
    mov     x2, #95                     /* '_' */
    cmp     x0, #63
    csel    x0, x2, x1, eq
    ret
FN_END mako_b64url_enc6

/* i64 mako_b64url_dec6(u8 ch) -> 0..63 or MAKO_ERR_INVALID (-1).
 * Branchless constant-time RFC 4648 §5 Base64URL decoder. */
FN_BEGIN mako_b64url_dec6
    and     x0, x0, #0xff
    mov     x1, #MAKO_ERR_INVALID
    sub     x2, x0, #65                 /* 'A'..'Z' -> 0..25 */
    cmp     x2, #26
    csel    x1, x2, x1, lo
    sub     x2, x0, #97                 /* 'a'..'z' -> 26..51 */
    add     x3, x2, #26
    cmp     x2, #26
    csel    x1, x3, x1, lo
    sub     x2, x0, #48                 /* '0'..'9' -> 52..61 */
    add     x3, x2, #52
    cmp     x2, #10
    csel    x1, x3, x1, lo
    mov     x3, #62                     /* '-' (45) -> 62 */
    cmp     x0, #45
    csel    x1, x3, x1, eq
    mov     x3, #63                     /* '_' (95) -> 63 */
    cmp     x0, #95
    csel    x0, x3, x1, eq
    ret
FN_END mako_b64url_dec6

/* void mako_b64url_enc_blk3(u8 dst[4], u8 b0, u8 b1, u8 b2).
 * Encodes 3 input bytes into 4 Base64URL ASCII characters. */
FN_BEGIN mako_b64url_enc_blk3
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* dst */
    and     x20, x1, #0xff              /* b0 */
    and     x21, x2, #0xff              /* b1 */
    and     x22, x3, #0xff              /* b2 */
    lsr     x0, x20, #2
    bl      SYM(mako_b64url_enc6)
    strb    w0, [x19, #0]
    lsl     x0, x20, #4
    orr     x0, x0, x21, lsr #4
    bl      SYM(mako_b64url_enc6)
    strb    w0, [x19, #1]
    lsl     x0, x21, #2
    orr     x0, x0, x22, lsr #6
    bl      SYM(mako_b64url_enc6)
    strb    w0, [x19, #2]
    mov     x0, x22
    bl      SYM(mako_b64url_enc6)
    strb    w0, [x19, #3]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_b64url_enc_blk3

/* void mako_b64url_enc_tail(u8 *dst, const u8 *src, u64 rem). rem in {1, 2}. */
FN_BEGIN mako_b64url_enc_tail
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* dst */
    ldrb    w20, [x1, #0]               /* b0 */
    cmp     x2, #1
    b.eq    .Lb64et_1
    ldrb    w21, [x1, #1]               /* b1 */
    lsr     x0, x20, #2
    bl      SYM(mako_b64url_enc6)
    mov     x22, x0                     /* c0 */
    lsl     x0, x20, #4
    orr     x0, x0, x21, lsr #4
    bl      SYM(mako_b64url_enc6)
    mov     x20, x0                     /* c1 */
    lsl     x0, x21, #2
    bl      SYM(mako_b64url_enc6)
    mov     x3, x0                      /* c2 */
    mov     x1, x22                     /* c0 */
    mov     x2, x20                     /* c1 */
    mov     x4, x19                     /* dst */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    strb    w1, [x4, #0]
    strb    w2, [x4, #1]
    strb    w3, [x4, #2]
    ret
.Lb64et_1:
    lsr     x0, x20, #2
    bl      SYM(mako_b64url_enc6)
    mov     x21, x0                     /* c0 */
    lsl     x0, x20, #4
    bl      SYM(mako_b64url_enc6)
    mov     x2, x0                      /* c1 */
    mov     x1, x21                     /* c0 */
    mov     x4, x19                     /* dst */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    strb    w1, [x4, #0]
    strb    w2, [x4, #1]
    ret
FN_END mako_b64url_enc_tail

/* i64 mako_b64url_encode(u8 *dst, u64 dst_cap, const u8 *src, u64 src_len)
 *   -> encoded length, MAKO_ERR_INVALID (> 4096), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_b64url_encode
    mov     x4, #B64URL_MAX_LEN
    cmp     x3, x4
    b.hi    .Lb64e_inv
    movz    x5, #0x5556                 /* exact floor(n / 3) = (n * 0x5556) >> 16 for n<=4096 */
    mul     x6, x3, x5
    lsr     x6, x6, #16                 /* q = src_len / 3 */
    add     x7, x6, x6, lsl #1          /* 3 * q */
    sub     x7, x3, x7                  /* rem = src_len % 3 in {0, 1, 2} */
    lsl     x8, x6, #2                  /* 4 * q */
    add     x9, x7, #1
    cmp     x7, #0
    csel    x9, xzr, x9, eq
    add     x8, x8, x9                  /* out_len = 4*q + (rem ? rem+1 : 0) */
    cmp     x1, x8
    b.lo    .Lb64e_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x2                     /* src */
    mov     x21, x3                     /* src_len */
    mov     x22, #0                     /* si = 0 */
    mov     x23, #0                     /* di = 0 */
    mov     x24, x8                     /* out_len */
.Lb64e_loop:
    add     x4, x22, #3
    cmp     x4, x21
    b.hi    .Lb64e_tail
    add     x0, x19, x23
    ldrb    w1, [x20, x22]
    add     x5, x22, #1
    ldrb    w2, [x20, x5]
    add     x5, x22, #2
    ldrb    w3, [x20, x5]
    bl      SYM(mako_b64url_enc_blk3)
    add     x22, x22, #3
    add     x23, x23, #4
    b       .Lb64e_loop
.Lb64e_tail:
    sub     x2, x21, x22                /* rem in {0, 1, 2} */
    cbz     x2, .Lb64e_done
    add     x0, x19, x23
    add     x1, x20, x22
    bl      SYM(mako_b64url_enc_tail)
.Lb64e_done:
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lb64e_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lb64e_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_b64url_encode

/* i64 mako_b64url_dec_blk4(u8 dst[3], const u8 src[4]) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_b64url_dec_blk4
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* src */
    ldrb    w0, [x20, #0]
    bl      SYM(mako_b64url_dec6)
    tbnz    x0, #63, .Lb64d4_inv
    mov     x21, x0                     /* s0 */
    ldrb    w0, [x20, #1]
    bl      SYM(mako_b64url_dec6)
    tbnz    x0, #63, .Lb64d4_inv
    mov     x22, x0                     /* s1 */
    ldrb    w0, [x20, #2]
    bl      SYM(mako_b64url_dec6)
    tbnz    x0, #63, .Lb64d4_inv
    mov     x23, x0                     /* s2 */
    ldrb    w0, [x20, #3]
    bl      SYM(mako_b64url_dec6)
    tbnz    x0, #63, .Lb64d4_inv
    mov     x24, x0                     /* s3 */
    lsl     x1, x21, #2
    orr     x1, x1, x22, lsr #4
    lsl     x2, x22, #4
    orr     x2, x2, x23, lsr #2
    lsl     x3, x23, #6
    orr     x3, x3, x24
    mov     x4, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    strb    w1, [x4, #0]
    strb    w2, [x4, #1]
    strb    w3, [x4, #2]
    mov     x0, #MAKO_OK
    ret
.Lb64d4_inv:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_b64url_dec_blk4

/* i64 mako_b64url_dec_tail(u8 *dst, const u8 *src, u64 rem) -> MAKO_OK or MAKO_ERR_INVALID.
 * Decodes rem in {2, 3} trailing Base64URL chars with strict zero-trailing-bits check. */
FN_BEGIN mako_b64url_dec_tail
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* rem (2 or 3) */
    ldrb    w0, [x20, #0]
    bl      SYM(mako_b64url_dec6)
    tbnz    x0, #63, .Lb64dt_inv
    mov     x22, x0                     /* s0 */
    ldrb    w0, [x20, #1]
    bl      SYM(mako_b64url_dec6)
    tbnz    x0, #63, .Lb64dt_inv
    mov     x23, x0                     /* s1 */
    cmp     x21, #2
    b.ne    .Lb64dt_3
    tst     x23, #0xf                   /* RFC 4648 §3.5: low 4 bits must be 0 */
    b.ne    .Lb64dt_inv
    lsl     x1, x22, #2
    orr     x1, x1, x23, lsr #4
    mov     x4, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    strb    w1, [x4, #0]
    mov     x0, #MAKO_OK
    ret
.Lb64dt_3:
    ldrb    w0, [x20, #2]
    bl      SYM(mako_b64url_dec6)
    tbnz    x0, #63, .Lb64dt_inv
    mov     x24, x0                     /* s2 */
    tst     x24, #0x3                   /* RFC 4648 §3.5: low 2 bits must be 0 */
    b.ne    .Lb64dt_inv
    lsl     x1, x22, #2
    orr     x1, x1, x23, lsr #4
    lsl     x2, x23, #4
    orr     x2, x2, x24, lsr #2
    mov     x4, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    strb    w1, [x4, #0]
    strb    w2, [x4, #1]
    mov     x0, #MAKO_OK
    ret
.Lb64dt_inv:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_b64url_dec_tail

/* i64 mako_b64url_decode(u8 *dst, u64 dst_cap, const u8 *src, u64 src_len)
 *   -> decoded length, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_b64url_decode
    mov     x4, #B64URL_MAX_LEN
    cmp     x3, x4
    b.hi    .Lb64d_inv
    and     x5, x3, #3                  /* rem = src_len % 4 */
    cmp     x5, #1                      /* rem == 1 is invalid */
    b.eq    .Lb64d_inv
    lsr     x6, x3, #2                  /* q = src_len / 4 */
    add     x7, x6, x6, lsl #1          /* 3 * q */
    sub     x8, x5, #1
    cmp     x5, #0
    csel    x8, xzr, x8, eq
    add     x7, x7, x8                  /* out_len = 3*q + (rem ? rem-1 : 0) */
    cmp     x1, x7
    b.lo    .Lb64d_bnd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x2                     /* src */
    mov     x21, x3                     /* src_len */
    mov     x22, #0                     /* si = 0 */
    mov     x23, #0                     /* di = 0 */
    mov     x24, x7                     /* out_len */
.Lb64d_loop:
    add     x4, x22, #4
    cmp     x4, x21
    b.hi    .Lb64d_tail
    add     x0, x19, x23
    add     x1, x20, x22
    bl      SYM(mako_b64url_dec_blk4)
    cbnz    x0, .Lb64d_err_pop
    add     x22, x22, #4
    add     x23, x23, #3
    b       .Lb64d_loop
.Lb64d_tail:
    sub     x2, x21, x22                /* rem in {0, 2, 3} */
    cbz     x2, .Lb64d_ok
    add     x0, x19, x23
    add     x1, x20, x22
    bl      SYM(mako_b64url_dec_tail)
    cbnz    x0, .Lb64d_err_pop
.Lb64d_ok:
    mov     x0, x24
    b       .Lb64d_ret
.Lb64d_err_pop:
    mov     x0, #MAKO_ERR_INVALID
.Lb64d_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lb64d_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lb64d_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_b64url_decode
