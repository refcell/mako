/* Pure AArch64 BN254 Granger-Scott cyclotomic F_p12 squaring, Karatsuba F_p6 mul,
 * complex F_p12 squaring, sparse 034 Miller line mul, NAF cyclotomic pow_u, and direct
 * Frobenius p^2 / p^3 fast paths.
 *
 * Tower (Montgomery F_p, R = 2^256 mod p):
 *   F_p2  = F_p[i]  / (i^2 + 1)            (64B:  c0@0,  c1@32)
 *   F_p6  = F_p2[v] / (v^3 - xi), xi=9+i   (192B: c0@0,  c1@64,  c2@128)
 *   F_p12 = F_p6[w] / (w^2 - v)            (384B: c0@0,  c1@192)
 *
 * Register ABI (AAPCS64):
 *   void mako_bn254_fp2_mul_fp(Fp2 *dst, const Fp2 *a, const U256 *s)
 *   void mako_bn254_fp2_sum_mul(Fp2 *dst, const Fp2 *a0, const Fp2 *a1,
 *                               const Fp2 *b0, const Fp2 *b1)
 *   void mako_bn254_fp6_mul_karatsuba(Fp6 *dst, const Fp6 *a, const Fp6 *b)
 *   void mako_bn254_fp6_mul_by_01(Fp6 *dst, const Fp6 *a, const Fp2 *b0, const Fp2 *b1)
 *   void mako_bn254_fp12_sqr_complex(Fp12 *dst, const Fp12 *a)
 *   void mako_bn254_fp4_sqr(Fp2 *r0, Fp2 *r1, const Fp2 *x, const Fp2 *y)
 *   void mako_bn254_fp2_3a_sub_2b(Fp2 *dst, const Fp2 *a, const Fp2 *b)
 *   void mako_bn254_fp2_3a_add_2b(Fp2 *dst, const Fp2 *a, const Fp2 *b)
 *   void mako_bn254_fp12_cyclotomic_sqr(Fp12 *dst, const Fp12 *a)
 *   void mako_bn254_fp12_pow_u_cyc(Fp12 *dst, const Fp12 *a)
 *   void mako_bn254_fp12_frob_p2(Fp12 *dst, const Fp12 *a)
 *   void mako_bn254_fp12_frob_p3(Fp12 *dst, const Fp12 *a)
 *   void mako_bn254_fp12_mul_by_034(Fp12 *dst, const Fp12 *a, const Fp12 *line)
 */
#include "mako/abi.inc"

SECTION_RODATA
.p2align 3

/* Frobenius p^2 constants: xi^(k*(p^2-1)/6) in Montgomery F_p (32B each; g23 == -1). */
L_bn_frob_g21:
    .quad 0xca8d800500fa1bf2, 0xf0c5d61468b39769, 0x0e201271ad0d4418, 0x04290f65bad856e6
L_bn_frob_g22:
    .quad 0x3350c88e13e80b9c, 0x7dce557cdb5e56b9, 0x6001b4b8b615564a, 0x2682e617020217e0
L_bn_frob_g24:
    .quad 0x71930c11d782e155, 0xa6bb947cffbe3323, 0xaa303344d4741444, 0x2c3b3f0d26594943
L_bn_frob_g25:
    .quad 0x08cfc388c494f1ab, 0x19b315148d1373d4, 0x584e90fdcb6c0213, 0x09e1685bdf2f8849

/* Frobenius p^3 constants: xi^(k*(p^3-1)/6) in Montgomery F_p2 (64B each). */
L_bn_frob_g31:
    .quad 0x365316184e46d97d, 0x0af7129ed4c96d9f, 0x659da72fca1009b5, 0x08116d8983a20d23
    .quad 0xb1df4af7c39c1939, 0x3d9f02878a73bf7f, 0x9b2220928caf0ae0, 0x26684515eff054a6
L_bn_frob_g32:
    .quad 0xc9af22f716ad6bad, 0xb311782a4aa662b2, 0x19eeaf64e248c7f4, 0x20273e77e3439f82
    .quad 0xacc02860f7ce93ac, 0x3933d5817ba76b4c, 0x69e6188b446c8467, 0x0a46036d4417cc55
L_bn_frob_g33:
    .quad 0x5764af0aaf46471e, 0xdc50792e873e0fc1, 0x86a673ff881d04f6, 0x0b2eddb43c30a74c
    .quad 0x9a490f32787e8580, 0x8fd16d7ff04af8b1, 0x4b39888ec6027bf2, 0x03dd2e705b52a15d
L_bn_frob_g34:
    .quad 0x448a93a57b6762df, 0xbfd62df528fdeadf, 0xd858f5d00e9bd47a, 0x06b03d4d3476ec58
    .quad 0x2b19daf4bcc936d1, 0xa1a54e7a56f4299f, 0xb533eee05adeaef1, 0x170c812b84dda0b2
L_bn_frob_g35:
    .quad 0xe0bc4b2275cf559f, 0xc238b945c154e60f, 0x803982a5929a7d5e, 0x15ce052df7e4a37e
    .quad 0x2d28efbdbf3799a7, 0x9b097e3c1ad60773, 0x982d4113af4a535b, 0x24e18991e3056063

.text

/* void mako_bn254_fp2_mul_fp(Fp2 *dst, const Fp2 *a, const U256 *s). Alias-safe dst == a. */
FN_BEGIN mako_bn254_fp2_mul_fp
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #32
    add     x1, x20, #32
    mov     x2, x21
    bl      SYM(mako_bn254_fp_mul)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bn254_fp2_mul_fp

/* void mako_bn254_fp2_sum_mul(Fp2 *dst, const Fp2 *a0, const Fp2 *a1,
 *                             const Fp2 *b0, const Fp2 *b1) -> (a0 + a1) * (b0 + b1). */
FN_BEGIN mako_bn254_fp2_sum_mul
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* sa=#64(64), sb=#128(64) */
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4

    add     x0, sp, #64
    bl      SYM(mako_bn254_fp2_add)
    add     x0, sp, #128
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_add)
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_mul)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_fp2_sum_mul

/* Karatsuba F_p6 multiplication (6 F_p2 muls = 18 F_p muls vs 27). Alias-safe. */
FN_BEGIN mako_bn254_fp6_mul_karatsuba
    sub     sp, sp, #384
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul)         /* t0 = a0*b0 */
    add     x0, sp, #112
    add     x1, x20, #64
    add     x2, x21, #64
    bl      SYM(mako_bn254_fp2_mul)         /* t1 = a1*b1 */
    add     x0, sp, #176
    add     x1, x20, #128
    add     x2, x21, #128
    bl      SYM(mako_bn254_fp2_mul)         /* t2 = a2*b2 */

    add     x0, sp, #240
    add     x1, x20, #64
    add     x2, x20, #128
    add     x3, x21, #64
    add     x4, x21, #128
    bl      SYM(mako_bn254_fp2_sum_mul)
    add     x0, sp, #240
    add     x1, sp, #240
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #240
    add     x1, sp, #240
    add     x2, sp, #176
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #240
    add     x1, sp, #240
    bl      SYM(mako_bn254_fp2_mul_xi)

    add     x0, sp, #304
    mov     x1, x20
    add     x2, x20, #64
    mov     x3, x21
    add     x4, x21, #64
    bl      SYM(mako_bn254_fp2_sum_mul)
    add     x0, sp, #304
    add     x1, sp, #304
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #304
    add     x1, sp, #304
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_sub)

    add     x0, x19, #128
    mov     x1, x20
    add     x2, x20, #128
    mov     x3, x21
    add     x4, x21, #128
    bl      SYM(mako_bn254_fp2_sum_mul)
    add     x0, x19, #128
    add     x1, x19, #128
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, x19, #128
    add     x1, x19, #128
    add     x2, sp, #176
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, x19, #128
    add     x1, x19, #128
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_add)

    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #240
    bl      SYM(mako_bn254_fp2_add)
    add     x0, sp, #176
    add     x1, sp, #176
    bl      SYM(mako_bn254_fp2_mul_xi)
    add     x0, x19, #64
    add     x1, sp, #304
    add     x2, sp, #176
    bl      SYM(mako_bn254_fp2_add)

    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #384
    ret
FN_END mako_bn254_fp6_mul_karatsuba

/* Sparse F_p6 mul by (b0 + b1*v): 5 F_p2 muls. Alias-safe dst == a. */
FN_BEGIN mako_bn254_fp6_mul_by_01
    sub     sp, sp, #384
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* t0=#48(64), t1=#112(64), t2=#176(64), t3=#240(64), t4=#304(64) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul)         /* t0 = a0*b0 */
    add     x0, sp, #112
    add     x1, x20, #64
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_mul)         /* t1 = a1*b1 */
    add     x0, sp, #176
    add     x1, x20, #128
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_mul)         /* t2 = a2*b1 */
    add     x0, sp, #176
    add     x1, sp, #176
    bl      SYM(mako_bn254_fp2_mul_xi)      /* t2 = xi*a2*b1 */
    add     x0, sp, #240
    add     x1, x20, #128
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul)         /* t3 = a2*b0 */
    add     x0, sp, #304
    mov     x1, x20
    add     x2, x20, #64
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_bn254_fp2_sum_mul)     /* t4 = (a0+a1)*(b0+b1) */

    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #176
    bl      SYM(mako_bn254_fp2_add)         /* dst.c0 = t0 + xi*a2*b1 */
    add     x0, sp, #304
    add     x1, sp, #304
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, x19, #64
    add     x1, sp, #304
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_sub)         /* dst.c1 = t4 - t0 - t1 */
    add     x0, x19, #128
    add     x1, sp, #240
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_add)         /* dst.c2 = a2*b0 + a1*b1 */

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #384
    ret
FN_END mako_bn254_fp6_mul_by_01

/* General complex F_p12 squaring (2 F_p6 muls = 36 F_p muls vs 81). Alias-safe. */
FN_BEGIN mako_bn254_fp12_sqr_complex
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* ab=#32(192), t0=#224(192), t1=#416(192) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    add     x2, x20, #192
    bl      SYM(mako_bn254_fp6_mul_karatsuba)   /* ab = a0 * a1 */
    add     x0, sp, #224
    mov     x1, x20
    add     x2, x20, #192
    bl      SYM(mako_bn254_fp6_add)             /* t0 = a0 + a1 */
    add     x0, sp, #416
    add     x1, x20, #192
    bl      SYM(mako_bn254_fp6_mul_v)           /* t1 = v * a1 */
    add     x0, sp, #416
    mov     x1, x20
    add     x2, sp, #416
    bl      SYM(mako_bn254_fp6_add)             /* t1 = a0 + v * a1 */
    add     x0, sp, #224
    add     x1, sp, #224
    add     x2, sp, #416
    bl      SYM(mako_bn254_fp6_mul_karatsuba)   /* t0 = (a0+a1)*(a0+v*a1) */
    add     x0, sp, #224
    add     x1, sp, #224
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp6_sub)             /* t0 -= ab */
    add     x0, sp, #416
    add     x1, sp, #32
    bl      SYM(mako_bn254_fp6_mul_v)           /* t1 = v * ab */
    mov     x0, x19
    add     x1, sp, #224
    add     x2, sp, #416
    bl      SYM(mako_bn254_fp6_sub)             /* dst.c0 = t0 - v*ab */
    add     x0, x19, #192
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp6_add)             /* dst.c1 = 2 * ab */

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret
FN_END mako_bn254_fp12_sqr_complex

/* F_p4 squaring: (x + y*tau)^2 mod (tau^2 - xi) -> (r0, r1) in 3 F_p2 sqrs (6 F_p muls). */
FN_BEGIN mako_bn254_fp4_sqr
    sub     sp, sp, #240
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* t0=#48(64), t1=#112(64), t2=#176(64) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_bn254_fp2_sqr)         /* t0 = x^2 */
    add     x0, sp, #112
    mov     x1, x22
    bl      SYM(mako_bn254_fp2_sqr)         /* t1 = y^2 */
    add     x0, sp, #176
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_add)         /* t2 = x + y */
    add     x0, sp, #176
    add     x1, sp, #176
    bl      SYM(mako_bn254_fp2_sqr)         /* t2 = (x + y)^2 */
    add     x0, sp, #176
    add     x1, sp, #176
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp2_sub)
    mov     x0, x20
    add     x1, sp, #176
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_sub)         /* r1 = (x+y)^2 - x^2 - y^2 */
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bn254_fp2_mul_xi)      /* xi * y^2 */
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_add)         /* r0 = x^2 + xi*y^2 */

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #240
    ret
FN_END mako_bn254_fp4_sqr

/* dst = 3*a - 2*b = 2*(a - b) + a in F_p2. Alias-safe. */
FN_BEGIN mako_bn254_fp2_3a_sub_2b
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t=#48(64) */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #48
    bl      SYM(mako_bn254_fp2_sub)         /* t = a - b */
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp2_add)         /* t = 2*(a - b) */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_add)         /* dst = 3*a - 2*b */
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bn254_fp2_3a_sub_2b

/* dst = 3*a + 2*b = 2*(a + b) + a in F_p2. Alias-safe. */
FN_BEGIN mako_bn254_fp2_3a_add_2b
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t=#48(64) */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #48
    bl      SYM(mako_bn254_fp2_add)         /* t = a + b */
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp2_add)         /* t = 2*(a + b) */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_add)         /* dst = 3*a + 2*b */
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bn254_fp2_3a_add_2b

/* Granger-Scott cyclotomic F_p12 squaring (3 F_p4 sqrs = 9 F_p2 sqrs = 18 F_p muls).
 * Valid for a in G_{Phi_6}(F_p2). Alias-safe (dst == a). */
FN_BEGIN mako_bn254_fp12_cyclotomic_sqr
    sub     sp, sp, #288
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32(64), t1=#96(64), t2=#160(64), t3=#224(64) */
    mov     x19, x0
    mov     x20, x1

    /* A = fp4_sqr(a00, a11) -> c00 = 3*A0 - 2*a00, c11 = 3*A1 + 2*a11 */
    add     x0, sp, #32
    add     x1, sp, #96
    mov     x2, x20
    add     x3, x20, #256
    bl      SYM(mako_bn254_fp4_sqr)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_3a_sub_2b)
    add     x0, x19, #256
    add     x1, sp, #96
    add     x2, x20, #256
    bl      SYM(mako_bn254_fp2_3a_add_2b)

    /* B = fp4_sqr(a10, a02), C = fp4_sqr(a01, a12) before overwriting a01/a12/a02/a10 */
    add     x0, sp, #32
    add     x1, sp, #96
    add     x2, x20, #192
    add     x3, x20, #128
    bl      SYM(mako_bn254_fp4_sqr)
    add     x0, sp, #160
    add     x1, sp, #224
    add     x2, x20, #64
    add     x3, x20, #320
    bl      SYM(mako_bn254_fp4_sqr)

    /* c01 = 3*B0 - 2*a01, c12 = 3*B1 + 2*a12, c02 = 3*C0 - 2*a02, c10 = 3*xi*C1 + 2*a10 */
    add     x0, x19, #64
    add     x1, sp, #32
    add     x2, x20, #64
    bl      SYM(mako_bn254_fp2_3a_sub_2b)
    add     x0, x19, #320
    add     x1, sp, #96
    add     x2, x20, #320
    bl      SYM(mako_bn254_fp2_3a_add_2b)
    add     x0, x19, #128
    add     x1, sp, #160
    add     x2, x20, #128
    bl      SYM(mako_bn254_fp2_3a_sub_2b)
    add     x0, sp, #224
    add     x1, sp, #224
    bl      SYM(mako_bn254_fp2_mul_xi)
    add     x0, x19, #192
    add     x1, sp, #224
    add     x2, x20, #192
    bl      SYM(mako_bn254_fp2_3a_add_2b)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #288
    ret
FN_END mako_bn254_fp12_cyclotomic_sqr

/* Cyclotomic NAF exponentiation dst = a^u (u = 0x44e992b44a6909f1 = u_pos - u_neg).
 * 62 Granger-Scott squarings + 23 F_p12 muls using free conjugation a^-1 = conj(a). */
FN_BEGIN mako_bn254_fp12_pow_u_cyc
    sub     sp, sp, #1216
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* base=#64(384), base_inv=#448(384), acc=#832(384) */
    mov     x19, x0
    add     x0, sp, #64
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #448
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp12_conj)
    add     x0, sp, #832
    add     x1, sp, #64
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)

    /* u_pos = 0x450a14044a890a01 (bit 62 == 1), u_neg = 0x0020815000200010 */
    movz    x20, #0x0a01
    movk    x20, #0x4a89, lsl #16
    movk    x20, #0x1404, lsl #32
    movk    x20, #0x450a, lsl #48
    movz    x21, #0x0010
    movk    x21, #0x0020, lsl #16
    movk    x21, #0x8150, lsl #32
    movk    x21, #0x0020, lsl #48
    mov     x22, #62
.Lbn_puc_loop:
    cbz     x22, .Lbn_puc_done
    sub     x22, x22, #1
    add     x0, sp, #832
    add     x1, sp, #832
    bl      SYM(mako_bn254_fp12_cyclotomic_sqr)
    lsr     x9, x20, x22
    tbz     x9, #0, .Lbn_puc_neg
    add     x0, sp, #832
    add     x1, sp, #832
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp12_mul)
    b       .Lbn_puc_loop
.Lbn_puc_neg:
    lsr     x9, x21, x22
    tbz     x9, #0, .Lbn_puc_loop
    add     x0, sp, #832
    add     x1, sp, #832
    add     x2, sp, #448
    bl      SYM(mako_bn254_fp12_mul)
    b       .Lbn_puc_loop
.Lbn_puc_done:
    mov     x0, x19
    add     x1, sp, #832
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1216
    ret
FN_END mako_bn254_fp12_pow_u_cyc

/* Direct Frobenius p^2 on BN254 F_p12: 4 scalar F_p2*F_p muls + 1 neg (8 F_p muls). Alias-safe. */
FN_BEGIN mako_bn254_fp12_frob_p2
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    cmp     x19, x20
    b.eq    .Lbn_fp2_c01
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
.Lbn_fp2_c01:
    add     x0, x19, #64
    add     x1, x20, #64
    ADR_PAGE(x2, L_bn_frob_g22)
    ADD_PAGEOFF(x2, L_bn_frob_g22)
    bl      SYM(mako_bn254_fp2_mul_fp)
    add     x0, x19, #128
    add     x1, x20, #128
    ADR_PAGE(x2, L_bn_frob_g24)
    ADD_PAGEOFF(x2, L_bn_frob_g24)
    bl      SYM(mako_bn254_fp2_mul_fp)
    add     x0, x19, #192
    add     x1, x20, #192
    ADR_PAGE(x2, L_bn_frob_g21)
    ADD_PAGEOFF(x2, L_bn_frob_g21)
    bl      SYM(mako_bn254_fp2_mul_fp)
    add     x0, x19, #256
    add     x1, x20, #256
    bl      SYM(mako_bn254_fp2_neg)
    add     x0, x19, #320
    add     x1, x20, #320
    ADR_PAGE(x2, L_bn_frob_g25)
    ADD_PAGEOFF(x2, L_bn_frob_g25)
    bl      SYM(mako_bn254_fp2_mul_fp)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp12_frob_p2

/* Direct Frobenius p^3 on BN254 F_p12: 5 F_p2 muls (15 F_p muls vs 45). Alias-safe. */
FN_BEGIN mako_bn254_fp12_frob_p3
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #64
    add     x1, x20, #64
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #64
    add     x1, x19, #64
    ADR_PAGE(x2, L_bn_frob_g32)
    ADD_PAGEOFF(x2, L_bn_frob_g32)
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, x19, #128
    add     x1, x20, #128
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #128
    add     x1, x19, #128
    ADR_PAGE(x2, L_bn_frob_g34)
    ADD_PAGEOFF(x2, L_bn_frob_g34)
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, x19, #192
    add     x1, x20, #192
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #192
    add     x1, x19, #192
    ADR_PAGE(x2, L_bn_frob_g31)
    ADD_PAGEOFF(x2, L_bn_frob_g31)
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, x19, #256
    add     x1, x20, #256
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #256
    add     x1, x19, #256
    ADR_PAGE(x2, L_bn_frob_g33)
    ADD_PAGEOFF(x2, L_bn_frob_g33)
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, x19, #320
    add     x1, x20, #320
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #320
    add     x1, x19, #320
    ADR_PAGE(x2, L_bn_frob_g35)
    ADD_PAGEOFF(x2, L_bn_frob_g35)
    bl      SYM(mako_bn254_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp12_frob_p3

/* Sparse BN254 Miller line mul: line has c0=((d0_fp, 0), 0, 0), c1=(d3, d4, 0).
 * Uses 36 F_p muls vs 81 (2.25x fewer). Alias-safe dst == a. */
FN_BEGIN mako_bn254_fp12_mul_by_034
    sub     sp, sp, #688
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* t0=#48(192), t1=#240(192), sa=#432(192), d0p3=#624(64) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    /* t0 = a0 * d0_fp (3 F_p2*F_p muls = 6 F_p muls) */
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul_fp)
    add     x0, sp, #112
    add     x1, x20, #64
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul_fp)
    add     x0, sp, #176
    add     x1, x20, #128
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul_fp)

    /* t1 = a1 * (d3 + d4*v) (5 F_p2 muls = 15 F_p muls) */
    add     x0, sp, #240
    add     x1, x20, #192
    add     x2, x21, #192
    add     x3, x21, #256
    bl      SYM(mako_bn254_fp6_mul_by_01)

    /* d0p3 = (d0_fp + d3.c0, d3.c1), sa = (a0 + a1) * (d0p3 + d4*v) */
    add     x0, sp, #624
    mov     x1, x21
    add     x2, x21, #192
    bl      SYM(mako_bn254_fp_add)
    ldp     x2, x3, [x21, #224]
    ldp     x4, x5, [x21, #240]
    add     x0, sp, #656
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    add     x0, sp, #432
    mov     x1, x20
    add     x2, x20, #192
    bl      SYM(mako_bn254_fp6_add)
    add     x0, sp, #432
    add     x1, sp, #432
    add     x2, sp, #624
    add     x3, x21, #256
    bl      SYM(mako_bn254_fp6_mul_by_01)

    /* dst.c1 = sa - t0 - t1; dst.c0 = t0 + v*t1 */
    add     x0, sp, #432
    add     x1, sp, #432
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp6_sub)
    add     x0, x19, #192
    add     x1, sp, #432
    add     x2, sp, #240
    bl      SYM(mako_bn254_fp6_sub)
    add     x0, sp, #240
    add     x1, sp, #240
    bl      SYM(mako_bn254_fp6_mul_v)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #240
    bl      SYM(mako_bn254_fp6_add)

    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #688
    ret
FN_END mako_bn254_fp12_mul_by_034
