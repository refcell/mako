/* Pure AArch64 BLS12-381 Granger-Scott cyclotomic F_p12 squaring, complex F_p12 squaring,
 * sparse 014 Miller line mul, and direct Frobenius p^2 fast paths.
 *
 * Tower (Montgomery F_p, R = 2^384 mod p):
 *   BlsFp2  = F_p[u]  / (u^2 + 1)             (96B:  c0@0,  c1@48)
 *   BlsFp6  = F_p2[v] / (v^3 - xi), xi = 1+u  (288B: c0@0,  c1@96,  c2@192)
 *   BlsFp12 = F_p6[w] / (w^2 - v)             (576B: c0@0,  c1@288)
 *
 * Register ABI (AAPCS64):
 *   void mako_bls_fp6_mul_by_01(BlsFp6 *dst, const BlsFp6 *a,
 *                               const BlsFp2 *b0, const BlsFp2 *b1)
 *   void mako_bls_fp6_mul_by_1(BlsFp6 *dst, const BlsFp6 *a, const BlsFp2 *b1)
 *   void mako_bls_fp12_sqr_complex(BlsFp12 *dst, const BlsFp12 *a)
 *   void mako_bls_fp4_sqr(BlsFp2 *r0, BlsFp2 *r1, const BlsFp2 *x, const BlsFp2 *y)
 *   void mako_bls_fp2_3a_sub_2b(BlsFp2 *dst, const BlsFp2 *a, const BlsFp2 *b)
 *   void mako_bls_fp2_3a_add_2b(BlsFp2 *dst, const BlsFp2 *a, const BlsFp2 *b)
 *   void mako_bls_fp12_cyclotomic_sqr(BlsFp12 *dst, const BlsFp12 *a)
 *   void mako_bls_fp12_frob_p2(BlsFp12 *dst, const BlsFp12 *a)
 *   void mako_bls_fp12_mul_by_014(BlsFp12 *dst, const BlsFp12 *a, const BlsFp12 *line)
 */
#include "mako/abi.inc"

SECTION_RODATA
.p2align 3

/* Frobenius p^2 constants: (1 + u)^(k*(p^2-1)/6) in Montgomery F_p (48B each; g23 == -1). */
L_bls_frob_g21:
    .quad 0xecfb361b798dba3a, 0xc100ddb891865a2c, 0x0ec08ff1232bda8e
    .quad 0xd5c13cc6f1ca4721, 0x47222a47bf7b5c04, 0x0110f184e51c5f59
L_bls_frob_g22:
    .quad 0x30f1361b798a64e8, 0xf3b8ddab7ece5a2a, 0x16a8ca3ac61577f7
    .quad 0xc26a2ff874fd029b, 0x3636b76660701c6e, 0x051ba4ab241b6160
L_bls_frob_g24:
    .quad 0xcd03c9e48671f071, 0x5dab22461fcda5d2, 0x587042afd3851b95
    .quad 0x8eb60ebe01bacb9e, 0x03f97d6e83d050d2, 0x18f0206554638741
L_bls_frob_g25:
    .quad 0x890dc9e4867545c3, 0x2af322533285a5d5, 0x50880866309b7e2c
    .quad 0xa20d1b8c7e881024, 0x14e4f04fe2db9068, 0x14e56d3f1564853a

.text

/* Sparse BlsFp6 mul by (b0 + b1*v): 5 BlsFp2 muls. Alias-safe dst == a. */
FN_BEGIN mako_bls_fp6_mul_by_01
    sub     sp, sp, #528
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* t0=#48(96), t1=#144(96), t2=#240(96), t3=#336(96), t4=#432(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul)           /* t0 = a0*b0 */
    add     x0, sp, #144
    add     x1, x20, #96
    mov     x2, x22
    bl      SYM(mako_bls_fp2_mul)           /* t1 = a1*b1 */
    add     x0, sp, #240
    add     x1, x20, #192
    mov     x2, x22
    bl      SYM(mako_bls_fp2_mul)           /* t2 = a2*b1 */
    add     x0, sp, #240
    add     x1, sp, #240
    bl      SYM(mako_bls_fp2_mul_xi)        /* t2 = xi*a2*b1 */
    add     x0, sp, #336
    add     x1, x20, #192
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul)           /* t3 = a2*b0 */
    add     x0, sp, #432
    mov     x1, x20
    add     x2, x20, #96
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_bls_fp2_sum_mul)       /* t4 = (a0+a1)*(b0+b1) */

    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #240
    bl      SYM(mako_bls_fp2_add)           /* dst.c0 = t0 + xi*a2*b1 */
    add     x0, sp, #432
    add     x1, sp, #432
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_sub)
    add     x0, x19, #96
    add     x1, sp, #432
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_sub)           /* dst.c1 = t4 - t0 - t1 */
    add     x0, x19, #192
    add     x1, sp, #336
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_add)           /* dst.c2 = a2*b0 + a1*b1 */

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #528
    ret
FN_END mako_bls_fp6_mul_by_01

/* Sparse BlsFp6 mul by (b1*v): (xi*a2*b1, a0*b1, a1*b1), 3 BlsFp2 muls. Alias-safe dst == a. */
FN_BEGIN mako_bls_fp6_mul_by_1
    sub     sp, sp, #240
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* t0=#48(96), t1=#144(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    add     x1, x20, #192
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul)           /* t0 = a2*b1 */
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_bls_fp2_mul_xi)        /* t0 = xi*a2*b1 */
    add     x0, sp, #144
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul)           /* t1 = a0*b1 */
    add     x0, x19, #192
    add     x1, x20, #96
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul)           /* dst.c2 = a1*b1 (a2 already consumed) */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)     /* dst.c0 = t0, dst.c1 = t1 */

    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #240
    ret
FN_END mako_bls_fp6_mul_by_1

/* General complex BlsFp12 squaring (2 BlsFp6 muls = 36 F_p muls vs 54). Alias-safe. */
FN_BEGIN mako_bls_fp12_sqr_complex
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* ab=#32(288), t0=#320(288), t1=#608(288) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    add     x2, x20, #288
    bl      SYM(mako_bls_fp6_mul)           /* ab = a0 * a1 */
    add     x0, sp, #320
    mov     x1, x20
    add     x2, x20, #288
    bl      SYM(mako_bls_fp6_add)           /* t0 = a0 + a1 */
    add     x0, sp, #608
    add     x1, x20, #288
    bl      SYM(mako_bls_fp6_mul_v)         /* t1 = v * a1 */
    add     x0, sp, #608
    mov     x1, x20
    add     x2, sp, #608
    bl      SYM(mako_bls_fp6_add)           /* t1 = a0 + v * a1 */
    add     x0, sp, #320
    add     x1, sp, #320
    add     x2, sp, #608
    bl      SYM(mako_bls_fp6_mul)           /* t0 = (a0+a1)*(a0+v*a1) */
    add     x0, sp, #320
    add     x1, sp, #320
    add     x2, sp, #32
    bl      SYM(mako_bls_fp6_sub)           /* t0 -= ab */
    add     x0, sp, #608
    add     x1, sp, #32
    bl      SYM(mako_bls_fp6_mul_v)         /* t1 = v * ab */
    mov     x0, x19
    add     x1, sp, #320
    add     x2, sp, #608
    bl      SYM(mako_bls_fp6_sub)           /* dst.c0 = t0 - v*ab */
    add     x0, x19, #288
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_bls_fp6_add)           /* dst.c1 = 2 * ab */

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_bls_fp12_sqr_complex

/* BlsFp4 squaring: (x + y*tau)^2 mod (tau^2 - xi) -> (r0, r1) in 3 BlsFp2 sqrs (6 F_p muls). */
FN_BEGIN mako_bls_fp4_sqr
    sub     sp, sp, #336
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* t0=#48(96), t1=#144(96), t2=#240(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_bls_fp2_sqr)           /* t0 = x^2 */
    add     x0, sp, #144
    mov     x1, x22
    bl      SYM(mako_bls_fp2_sqr)           /* t1 = y^2 */
    add     x0, sp, #240
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bls_fp2_add)           /* t2 = x + y */
    add     x0, sp, #240
    add     x1, sp, #240
    bl      SYM(mako_bls_fp2_sqr)           /* t2 = (x + y)^2 */
    add     x0, sp, #240
    add     x1, sp, #240
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_sub)
    mov     x0, x20
    add     x1, sp, #240
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_sub)           /* r1 = (x+y)^2 - x^2 - y^2 */
    add     x0, sp, #144
    add     x1, sp, #144
    bl      SYM(mako_bls_fp2_mul_xi)        /* xi * y^2 */
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_add)           /* r0 = x^2 + xi*y^2 */

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #336
    ret
FN_END mako_bls_fp4_sqr

/* dst = 3*a - 2*b = 2*(a - b) + a in BlsFp2. Alias-safe. */
FN_BEGIN mako_bls_fp2_3a_sub_2b
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t=#48(96) */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #48
    bl      SYM(mako_bls_fp2_sub)           /* t = a - b */
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_add)           /* t = 2*(a - b) */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bls_fp2_add)           /* dst = 3*a - 2*b */
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_fp2_3a_sub_2b

/* dst = 3*a + 2*b = 2*(a + b) + a in BlsFp2. Alias-safe. */
FN_BEGIN mako_bls_fp2_3a_add_2b
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t=#48(96) */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #48
    bl      SYM(mako_bls_fp2_add)           /* t = a + b */
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_add)           /* t = 2*(a + b) */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bls_fp2_add)           /* dst = 3*a + 2*b */
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_fp2_3a_add_2b

/* Granger-Scott cyclotomic BlsFp12 squaring (3 BlsFp4 sqrs = 9 BlsFp2 sqrs = 18 F_p muls).
 * Valid for a in G_{Phi_6}(F_p2). Alias-safe (dst == a). */
FN_BEGIN mako_bls_fp12_cyclotomic_sqr
    sub     sp, sp, #416
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32(96), t1=#128(96), t2=#224(96), t3=#320(96) */
    mov     x19, x0
    mov     x20, x1

    /* A = fp4_sqr(a00, a11) -> c00 = 3*A0 - 2*a00, c11 = 3*A1 + 2*a11 */
    add     x0, sp, #32
    add     x1, sp, #128
    mov     x2, x20
    add     x3, x20, #384
    bl      SYM(mako_bls_fp4_sqr)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_bls_fp2_3a_sub_2b)
    add     x0, x19, #384
    add     x1, sp, #128
    add     x2, x20, #384
    bl      SYM(mako_bls_fp2_3a_add_2b)

    /* B = fp4_sqr(a10, a02), C = fp4_sqr(a01, a12) before overwriting a01/a12/a02/a10 */
    add     x0, sp, #32
    add     x1, sp, #128
    add     x2, x20, #288
    add     x3, x20, #192
    bl      SYM(mako_bls_fp4_sqr)
    add     x0, sp, #224
    add     x1, sp, #320
    add     x2, x20, #96
    add     x3, x20, #480
    bl      SYM(mako_bls_fp4_sqr)

    /* c01 = 3*B0 - 2*a01, c12 = 3*B1 + 2*a12, c02 = 3*C0 - 2*a02, c10 = 3*xi*C1 + 2*a10 */
    add     x0, x19, #96
    add     x1, sp, #32
    add     x2, x20, #96
    bl      SYM(mako_bls_fp2_3a_sub_2b)
    add     x0, x19, #480
    add     x1, sp, #128
    add     x2, x20, #480
    bl      SYM(mako_bls_fp2_3a_add_2b)
    add     x0, x19, #192
    add     x1, sp, #224
    add     x2, x20, #192
    bl      SYM(mako_bls_fp2_3a_sub_2b)
    add     x0, sp, #320
    add     x1, sp, #320
    bl      SYM(mako_bls_fp2_mul_xi)
    add     x0, x19, #288
    add     x1, sp, #320
    add     x2, x20, #288
    bl      SYM(mako_bls_fp2_3a_add_2b)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #416
    ret
FN_END mako_bls_fp12_cyclotomic_sqr

/* Direct Frobenius p^2 on BLS12-381 F_p12: 4 scalar F_p2*F_p muls + 1 neg (8 F_p muls). */
FN_BEGIN mako_bls_fp12_frob_p2
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    cmp     x19, x20
    b.eq    .Lbls_fp2_c01
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)
.Lbls_fp2_c01:
    add     x0, x19, #96
    add     x1, x20, #96
    ADR_PAGE(x2, L_bls_frob_g22)
    ADD_PAGEOFF(x2, L_bls_frob_g22)
    bl      SYM(mako_bls_fp2_mul_fp)
    add     x0, x19, #192
    add     x1, x20, #192
    ADR_PAGE(x2, L_bls_frob_g24)
    ADD_PAGEOFF(x2, L_bls_frob_g24)
    bl      SYM(mako_bls_fp2_mul_fp)
    add     x0, x19, #288
    add     x1, x20, #288
    ADR_PAGE(x2, L_bls_frob_g21)
    ADD_PAGEOFF(x2, L_bls_frob_g21)
    bl      SYM(mako_bls_fp2_mul_fp)
    add     x0, x19, #384
    add     x1, x20, #384
    bl      SYM(mako_bls_fp2_neg)
    add     x0, x19, #480
    add     x1, x20, #480
    ADR_PAGE(x2, L_bls_frob_g25)
    ADD_PAGEOFF(x2, L_bls_frob_g25)
    bl      SYM(mako_bls_fp2_mul_fp)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp12_frob_p2

/* Sparse BLS12-381 Miller line mul: line has c0=(l00, l01, 0), c1=(0, l11, 0).
 * Uses 13 BlsFp2 muls = 39 F_p muls vs 54. Alias-safe dst == a. */
FN_BEGIN mako_bls_fp12_mul_by_014
    sub     sp, sp, #1008
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* t0=#48(288), t1=#336(288), sa=#624(288), sb1=#912(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    add     x3, x21, #96
    bl      SYM(mako_bls_fp6_mul_by_01)     /* t0 = a0 * (l00 + l01*v) */
    add     x0, sp, #336
    add     x1, x20, #288
    add     x2, x21, #384
    bl      SYM(mako_bls_fp6_mul_by_1)      /* t1 = a1 * (l11*v) */
    add     x0, sp, #624
    mov     x1, x20
    add     x2, x20, #288
    bl      SYM(mako_bls_fp6_add)           /* sa = a0 + a1 */
    add     x0, sp, #912
    add     x1, x21, #96
    add     x2, x21, #384
    bl      SYM(mako_bls_fp2_add)           /* sb1 = l01 + l11 */
    add     x0, sp, #624
    add     x1, sp, #624
    mov     x2, x21
    add     x3, sp, #912
    bl      SYM(mako_bls_fp6_mul_by_01)     /* sa = (a0+a1)*(l00 + (l01+l11)*v) */

    /* dst.c1 = sa - t0 - t1; dst.c0 = t0 + v*t1 */
    add     x0, sp, #624
    add     x1, sp, #624
    add     x2, sp, #48
    bl      SYM(mako_bls_fp6_sub)
    add     x0, x19, #288
    add     x1, sp, #624
    add     x2, sp, #336
    bl      SYM(mako_bls_fp6_sub)
    add     x0, sp, #336
    add     x1, sp, #336
    bl      SYM(mako_bls_fp6_mul_v)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #336
    bl      SYM(mako_bls_fp6_add)

    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1008
    ret
FN_END mako_bls_fp12_mul_by_014
