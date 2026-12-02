/* Canonical decimal u64/i64 encode and strict parse in pure AArch64 assembly. */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* u64 mako_u64_divmod10(u64 val, u64 *rem_out) -> q = val / 10; *rem_out = val % 10. */
FN_BEGIN mako_u64_divmod10
    mov     x2, #10
    udiv    x3, x0, x2                  /* q = val / 10 */
    add     x4, x3, x3, lsl #2          /* 5 * q */
    sub     x4, x0, x4, lsl #1          /* r = val - 10 * q */
    str     x4, [x1]
    mov     x0, x3
    ret
FN_END mako_u64_divmod10

/* i64 mako_u64_mul10_add(u64 acc, u64 digit, u64 *out) -> MAKO_OK or MAKO_ERR_OVERFLOW.
 * Precondition: digit < 10. Computes *out = acc * 10 + digit with exact overflow check. */
FN_BEGIN mako_u64_mul10_add
    movz    x3, #0x9999                 /* UINT64_MAX / 10 = 0x1999999999999999 */
    movk    x3, #0x9999, lsl #16
    movk    x3, #0x9999, lsl #32
    movk    x3, #0x1999, lsl #48
    cmp     x0, x3
    b.hi    .Lmul10_ovf
    add     x4, x0, x0, lsl #2          /* 5 * acc */
    lsl     x4, x4, #1                  /* 10 * acc (no overflow since acc <= MAX/10) */
    adds    x4, x4, x1                  /* 10 * acc + digit */
    b.cs    .Lmul10_ovf
    str     x4, [x2]
    mov     x0, #MAKO_OK
    ret
.Lmul10_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_u64_mul10_add

/* u64 mako_u64_to_dec(u64 val, u8 *dst) -> len in [1, 20].
 * Writes canonical unsigned decimal ASCII (no leading zeros) into dst[0..len-1]. */
FN_BEGIN mako_u64_to_dec
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbnz    x0, .Lu64_dec_nz
    mov     w2, #48                     /* '0' */
    strb    w2, [x1]
    mov     x0, #1
    b       .Lu64_dec_ret
.Lu64_dec_nz:
    mov     x19, x0                     /* cur = val */
    mov     x20, x1                     /* dst */
    mov     x21, #20                    /* pos = 20 (fills buf[pos..19]) */
    add     x22, sp, #56                /* buf = sp + 56 (20 bytes) */
.Lu64_dec_div:
    cbz     x19, .Lu64_dec_copy_init
    mov     x0, x19
    add     x1, sp, #48                 /* rem_out = sp + 48 */
    bl      SYM(mako_u64_divmod10)
    mov     x19, x0                     /* cur = q */
    ldr     x2, [sp, #48]               /* r in [0, 9] */
    add     x2, x2, #48                 /* '0' + r */
    sub     x21, x21, #1
    strb    w2, [x22, x21]
    b       .Lu64_dec_div
.Lu64_dec_copy_init:
    mov     x3, #20
    sub     x3, x3, x21                 /* len = 20 - pos */
    mov     x4, #0                      /* i = 0 */
.Lu64_dec_copy:
    cmp     x4, x3
    b.hs    .Lu64_dec_done
    add     x5, x21, x4
    ldrb    w6, [x22, x5]
    strb    w6, [x20, x4]
    add     x4, x4, #1
    b       .Lu64_dec_copy
.Lu64_dec_done:
    mov     x0, x3
.Lu64_dec_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_u64_to_dec

/* i64 mako_dec_to_u64(const u8 *src, u64 len, u64 *out)
 *   -> MAKO_OK (0), MAKO_ERR_INVALID (-1), or MAKO_ERR_OVERFLOW (-2).
 * Strict canonical parser: rejects empty, non-digits, leading zeros (len > 1),
 * and unsigned overflow past UINT64_MAX. */
FN_BEGIN mako_dec_to_u64
    cbz     x1, .Ldec_u64_inv
    ldrb    w3, [x0]
    cmp     x1, #1
    b.eq    .Ldec_u64_start
    cmp     w3, #48                     /* reject leading '0' when len > 1 */
    b.eq    .Ldec_u64_inv
.Ldec_u64_start:
    movz    x8, #0x9999                 /* UINT64_MAX / 10 = 0x1999999999999999 */
    movk    x8, #0x9999, lsl #16
    movk    x8, #0x9999, lsl #32
    movk    x8, #0x1999, lsl #48
    mov     x4, #0                      /* acc = 0 */
    mov     x5, #0                      /* i = 0 */
.Ldec_u64_loop:
    cmp     x5, x1
    b.hs    .Ldec_u64_ok
    ldrb    w6, [x0, x5]
    sub     w6, w6, #48
    cmp     w6, #10
    b.hs    .Ldec_u64_inv
    cmp     x4, x8
    b.hi    .Ldec_u64_ovf
    add     x7, x4, x4, lsl #2          /* 5 * acc */
    lsl     x7, x7, #1                  /* 10 * acc */
    adds    x7, x7, x6
    b.cs    .Ldec_u64_ovf
    mov     x4, x7
    add     x5, x5, #1
    b       .Ldec_u64_loop
.Ldec_u64_ok:
    str     x4, [x2]
    mov     x0, #MAKO_OK
    ret
.Ldec_u64_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldec_u64_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_dec_to_u64

/* u64 mako_i64_to_dec(i64 val, u8 *dst) -> len in [1, 20].
 * Writes canonical signed decimal ASCII into dst[0..len-1] (handles INT64_MIN). */
FN_BEGIN mako_i64_to_dec
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    tbz     x0, #63, .Li64_dec_pos
    mov     w2, #45                     /* '-' */
    strb    w2, [x1]
    add     x1, x1, #1
    neg     x0, x0                      /* unsigned |val| (exact for INT64_MIN) */
    bl      SYM(mako_u64_to_dec)
    add     x0, x0, #1
    ldp     x29, x30, [sp], #16
    ret
.Li64_dec_pos:
    bl      SYM(mako_u64_to_dec)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_i64_to_dec

/* i64 mako_dec_to_i64(const u8 *src, u64 len, i64 *out)
 *   -> MAKO_OK (0), MAKO_ERR_INVALID (-1), or MAKO_ERR_OVERFLOW (-2).
 * Strict canonical signed decimal parser (rejects "-", "-0", leading zeros, overflow). */
FN_BEGIN mako_dec_to_i64
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                     /* out ptr */
    cbz     x1, .Ldec_i64_inv
    ldrb    w3, [x0]
    cmp     w3, #45                     /* '-' */
    b.eq    .Ldec_i64_neg
    add     x2, sp, #32
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Ldec_i64_ret
    ldr     x3, [sp, #32]
    tbnz    x3, #63, .Ldec_i64_ovf      /* > INT64_MAX */
    str     x3, [x19]
    mov     x0, #MAKO_OK
    b       .Ldec_i64_ret
.Ldec_i64_neg:
    cmp     x1, #2
    b.lo    .Ldec_i64_inv               /* bare "-" */
    ldrb    w3, [x0, #1]
    cmp     w3, #48                     /* reject "-0" and "-0..." */
    b.eq    .Ldec_i64_inv
    add     x0, x0, #1
    sub     x1, x1, #1
    add     x2, sp, #32
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Ldec_i64_ret
    ldr     x3, [sp, #32]
    mov     x4, #1
    lsl     x4, x4, #63                 /* |INT64_MIN| = 0x8000000000000000 */
    cmp     x3, x4
    b.hi    .Ldec_i64_ovf
    neg     x3, x3
    str     x3, [x19]
    mov     x0, #MAKO_OK
    b       .Ldec_i64_ret
.Ldec_i64_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ldec_i64_ret
.Ldec_i64_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Ldec_i64_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_dec_to_i64
