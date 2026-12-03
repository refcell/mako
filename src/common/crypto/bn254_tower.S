/* Pure AArch64 BN254 extension field tower: F_p2, F_p6, and F_p12 (Montgomery F_p).
 *
 * Tower definition:
 *   F_p2  = F_p[i]  / (i^2 + 1)            (64B:  c0=#0, c1=#32)
 *   F_p6  = F_p2[v] / (v^3 - xi), xi=9+i   (192B: c0=#0, c1=#64, c2=#128)
 *   F_p12 = F_p6[w] / (w^2 - v)            (384B: c0=#0, c1=#192)
 *
 * Register ABI (AAPCS64):
 *   void mako_bn254_fp2_{add,sub,mul}(Fp2 *dst, const Fp2 *a, const Fp2 *b)
 *   void mako_bn254_fp2_{neg,conj,sqr,mul_xi,inv}(Fp2 *dst, const Fp2 *a)
 *   u64  mako_bn254_fp2_is_zero(const Fp2 *a) -> 1 if zero else 0
 *   u64  mako_bn254_fp2_eq(const Fp2 *a, const Fp2 *b) -> 1 if eq else 0
 *   void mako_bn254_fp6_{add,sub,mul}(Fp6 *dst, const Fp6 *a, const Fp6 *b)
 *   void mako_bn254_fp6_{neg,mul_v,inv}(Fp6 *dst, const Fp6 *a)
 *   void mako_bn254_fp12_{mul,sqr,conj,inv,frob_p,pow_u}(Fp12 *dst, ...)
 *   u64  mako_bn254_fp12_is_one(const Fp12 *a) -> 1 if a == 1_Fp12 else 0
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Frobenius p constants: xi^(k*(p-1)/6) for k = 1..5 in Montgomery F_p2 (64B each). */
.globl SYM(mako_bn254_frob_g11)
SYM(mako_bn254_frob_g11):
    .quad 0xaf9ba69633144907, 0xca6b1d7387afb78a, 0x11bded5ef08a2087, 0x02f34d751a1f3a7c
    .quad 0xa222ae234c492d72, 0xd00f02a4565de15b, 0xdc2ff3a253dfc926, 0x10a75716b3899551
.globl SYM(mako_bn254_frob_g12)
SYM(mako_bn254_frob_g12):
    .quad 0xb5773b104563ab30, 0x347f91c8a9aa6454, 0x7a007127242e0991, 0x1956bcd8118214ec
    .quad 0x6e849f1ea0aa4757, 0xaa1c7b6d89f89141, 0xb6e713cdfae0ca3a, 0x26694fbb4e82ebc3
.globl SYM(mako_bn254_frob_g13)
SYM(mako_bn254_frob_g13):
    .quad 0xe4bbdd0c2936b629, 0xbb30f162e133bacb, 0x31a9d1b6f9645366, 0x253570bea500f8dd
    .quad 0xa1d77ce45ffe77c7, 0x07affd117826d1db, 0x6d16bd27bb7edc6b, 0x2c87200285defecc
.globl SYM(mako_bn254_frob_g14)
SYM(mako_bn254_frob_g14):
    .quad 0x7361d77f843abe92, 0xa5bb2bd3273411fb, 0x9c941f314b3e2399, 0x15df9cddbb9fd3ec
    .quad 0x5dddfd154bd8c949, 0x62cb29a5a4445b60, 0x37bc870a0c7dd2b9, 0x24830a9d3171f0fd
.globl SYM(mako_bn254_frob_g15)
SYM(mako_bn254_frob_g15):
    .quad 0xc970692f41690fe7, 0xe240342127694b0b, 0x32bee66b83c459e8, 0x12aabced0ab08841
    .quad 0x0d485d2340aebfa9, 0x05193418ab2fcc57, 0xd3b0a40b8a4910f5, 0x2f21ebb535d2925a

/* ========================== F_p2 (64 bytes) =============================== */

FN_BEGIN mako_bn254_fp2_add
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bn254_fp_add)
    add     x0, x19, #32
    add     x1, x20, #32
    add     x2, x21, #32
    bl      SYM(mako_bn254_fp_add)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bn254_fp2_add

FN_BEGIN mako_bn254_fp2_sub
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bn254_fp_sub)
    add     x0, x19, #32
    add     x1, x20, #32
    add     x2, x21, #32
    bl      SYM(mako_bn254_fp_sub)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bn254_fp2_sub

FN_BEGIN mako_bn254_fp2_neg
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bn254_fp_neg)
    add     x0, x19, #32
    add     x1, x20, #32
    bl      SYM(mako_bn254_fp_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp2_neg

FN_BEGIN mako_bn254_fp2_conj
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldp     x2, x3, [x20, #0]
    ldp     x4, x5, [x20, #16]
    stp     x2, x3, [x19, #0]
    stp     x4, x5, [x19, #16]
    add     x0, x19, #32
    add     x1, x20, #32
    bl      SYM(mako_bn254_fp_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp2_conj

/* Karatsuba F_p2 mul: c0 = a0*b0 - a1*b1, c1 = (a0+a1)*(b0+b1) - a0*b0 - a1*b1. Alias-safe. */
FN_BEGIN mako_bn254_fp2_mul
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* aa=#48, bb=#80, t0=#112, t1=#144 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_fp_mul)     /* a0*b0 */
    add     x0, sp, #80
    add     x1, x20, #32
    add     x2, x21, #32
    bl      SYM(mako_bn254_fp_mul)     /* a1*b1 */

    add     x0, sp, #112
    mov     x1, x20
    add     x2, x20, #32
    bl      SYM(mako_bn254_fp_add)     /* a0 + a1 */
    add     x0, sp, #144
    mov     x1, x21
    add     x2, x21, #32
    bl      SYM(mako_bn254_fp_add)     /* b0 + b1 */
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #144
    bl      SYM(mako_bn254_fp_mul)     /* (a0+a1)*(b0+b1) */
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp_sub)
    add     x0, x19, #32
    add     x1, sp, #112
    add     x2, sp, #80
    bl      SYM(mako_bn254_fp_sub)     /* dst.c1 */

    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_bn254_fp_sub)     /* dst.c0 */

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_bn254_fp2_mul

/* Complex squaring: c0 = (a0+a1)*(a0-a1), c1 = 2*a0*a1. Alias-safe. */
FN_BEGIN mako_bn254_fp2_sqr
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* ab=#32, sum=#64, diff=#96 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    add     x2, x20, #32
    bl      SYM(mako_bn254_fp_mul)     /* a0 * a1 */
    add     x0, sp, #64
    mov     x1, x20
    add     x2, x20, #32
    bl      SYM(mako_bn254_fp_add)     /* a0 + a1 */
    add     x0, sp, #96
    mov     x1, x20
    add     x2, x20, #32
    bl      SYM(mako_bn254_fp_sub)     /* a0 - a1 */

    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp_mul)     /* dst.c0 */
    add     x0, x19, #32
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_add)     /* dst.c1 */

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bn254_fp2_sqr

/* Multiply F_p2 by xi = 9 + i: c0 = 9*a0 - a1, c1 = a0 + 9*a1. Alias-safe. */
FN_BEGIN mako_bn254_fp2_mul_xi
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32, t1=#64, a0c=#96 */
    mov     x19, x0
    mov     x20, x1
    ldp     x2, x3, [x20, #0]
    ldp     x4, x5, [x20, #16]
    stp     x2, x3, [sp, #96]
    stp     x4, x5, [sp, #112]

    add     x0, sp, #32
    add     x1, sp, #96
    bl      SYM(mako_bn254_fp_mul8)    /* 8*a0 */
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp_add)     /* 9*a0 */
    add     x0, sp, #64
    add     x1, x20, #32
    bl      SYM(mako_bn254_fp_mul8)    /* 8*a1 */
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, x20, #32
    bl      SYM(mako_bn254_fp_add)     /* 9*a1 */

    mov     x0, x19
    add     x1, sp, #32
    add     x2, x20, #32
    bl      SYM(mako_bn254_fp_sub)     /* dst.c0 = 9*a0 - a1 */
    add     x0, x19, #32
    add     x1, sp, #96
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp_add)     /* dst.c1 = a0 + 9*a1 */

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bn254_fp2_mul_xi

/* F_p2 inverse: d = a0^2 + a1^2, dst = (a0*d^-1, -a1*d^-1). Alias-safe. */
FN_BEGIN mako_bn254_fp2_inv
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32, t1=#64 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #64
    add     x1, x20, #32
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp_add)
    add     x0, sp, #32
    add     x1, sp, #32
    bl      SYM(mako_bn254_fp_inv)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #32
    add     x1, x20, #32
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #32
    add     x1, x19, #32
    bl      SYM(mako_bn254_fp_neg)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bn254_fp2_inv

FN_BEGIN mako_bn254_fp2_is_zero
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_u256_is_zero)
    mov     x20, x0
    add     x0, x19, #32
    bl      SYM(mako_u256_is_zero)
    and     x0, x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp2_is_zero

FN_BEGIN mako_bn254_fp2_eq
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_u256_eq)
    mov     x21, x0
    add     x0, x19, #32
    add     x1, x20, #32
    bl      SYM(mako_u256_eq)
    and     x0, x0, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bn254_fp2_eq

/* ========================== F_p6 (192 bytes) ============================== */

FN_BEGIN mako_bn254_fp6_add
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bn254_fp2_add)
    add     x0, x19, #64
    add     x1, x20, #64
    add     x2, x21, #64
    bl      SYM(mako_bn254_fp2_add)
    add     x0, x19, #128
    add     x1, x20, #128
    add     x2, x21, #128
    bl      SYM(mako_bn254_fp2_add)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bn254_fp6_add

FN_BEGIN mako_bn254_fp6_sub
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, x19, #64
    add     x1, x20, #64
    add     x2, x21, #64
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, x19, #128
    add     x1, x20, #128
    add     x2, x21, #128
    bl      SYM(mako_bn254_fp2_sub)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bn254_fp6_sub

FN_BEGIN mako_bn254_fp6_neg
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bn254_fp2_neg)
    add     x0, x19, #64
    add     x1, x20, #64
    bl      SYM(mako_bn254_fp2_neg)
    add     x0, x19, #128
    add     x1, x20, #128
    bl      SYM(mako_bn254_fp2_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp6_neg

/* Multiply F_p6 by v: (a0, a1, a2) * v = (xi*a2, a0, a1). Alias-safe. */
FN_BEGIN mako_bn254_fp6_mul_v
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmp[192] at [sp, #32] */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #32
    add     x1, x20, #128
    bl      SYM(mako_bn254_fp2_mul_xi)
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_bn254_fp6_mul_v

/* void mako_bn254_fp2_cross(Fp2 *dst, const Fp2 *a0, const Fp2 *a1,
 *                           const Fp2 *b0, const Fp2 *b1) -> a0*b1 + a1*b0. */
FN_BEGIN mako_bn254_fp2_cross
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* t0=#64(64), t1=#128(64) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #128
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_mul)
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_add)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_fp2_cross

/* F_p6 mul: c0=a0*b0+xi*(a1*b2+a2*b1), c1=(a0*b1+a1*b0)+xi*(a2*b2), c2=(a0*b2+a2*b0)+a1*b1. */
FN_BEGIN mako_bn254_fp6_mul
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* v0=#48, v1=#112, v2=#176, tmp=#240, out=#304..495 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #112
    add     x1, x20, #64
    add     x2, x21, #64
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #176
    add     x1, x20, #128
    add     x2, x21, #128
    bl      SYM(mako_bn254_fp2_mul)

    /* out.c0 = v0 + xi*(a1*b2 + a2*b1) */
    add     x0, sp, #240
    add     x1, x20, #64
    add     x2, x20, #128
    add     x3, x21, #64
    add     x4, x21, #128
    bl      SYM(mako_bn254_fp2_cross)
    add     x0, sp, #240
    add     x1, sp, #240
    bl      SYM(mako_bn254_fp2_mul_xi)
    add     x0, sp, #304
    add     x1, sp, #48
    add     x2, sp, #240
    bl      SYM(mako_bn254_fp2_add)

    /* out.c1 = (a0*b1 + a1*b0) + xi*v2 */
    add     x0, sp, #240
    mov     x1, x20
    add     x2, x20, #64
    mov     x3, x21
    add     x4, x21, #64
    bl      SYM(mako_bn254_fp2_cross)
    add     x0, sp, #176
    add     x1, sp, #176
    bl      SYM(mako_bn254_fp2_mul_xi)
    add     x0, sp, #368
    add     x1, sp, #240
    add     x2, sp, #176
    bl      SYM(mako_bn254_fp2_add)

    /* out.c2 = (a0*b2 + a2*b0) + v1 */
    add     x0, sp, #240
    mov     x1, x20
    add     x2, x20, #128
    mov     x3, x21
    add     x4, x21, #128
    bl      SYM(mako_bn254_fp2_cross)
    add     x0, sp, #432
    add     x1, sp, #240
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_add)

    mov     x0, x19
    add     x1, sp, #304
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_bn254_fp6_mul

/* F_p6 inverse: A=a0^2-xi*a1*a2, B=xi*a2^2-a0*a1, C=a1^2-a0*a2, F=a0*A+xi*(a2*B+a1*C). */
FN_BEGIN mako_bn254_fp6_inv
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* A=#32, B=#96, C=#160, t0=#224, F=#288 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #224
    add     x1, x20, #64
    add     x2, x20, #128
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #224
    add     x1, sp, #224
    bl      SYM(mako_bn254_fp2_mul_xi)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #224
    bl      SYM(mako_bn254_fp2_sub)    /* A */

    add     x0, sp, #96
    add     x1, x20, #128
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_bn254_fp2_mul_xi)
    add     x0, sp, #224
    mov     x1, x20
    add     x2, x20, #64
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #224
    bl      SYM(mako_bn254_fp2_sub)    /* B */

    add     x0, sp, #160
    add     x1, x20, #64
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #224
    mov     x1, x20
    add     x2, x20, #128
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #160
    add     x1, sp, #160
    add     x2, sp, #224
    bl      SYM(mako_bn254_fp2_sub)    /* C */

    add     x0, sp, #288
    add     x1, x20, #128
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp2_mul)    /* a2 * B */
    add     x0, sp, #224
    add     x1, x20, #64
    add     x2, sp, #160
    bl      SYM(mako_bn254_fp2_mul)    /* a1 * C */
    add     x0, sp, #288
    add     x1, sp, #288
    add     x2, sp, #224
    bl      SYM(mako_bn254_fp2_add)
    add     x0, sp, #288
    add     x1, sp, #288
    bl      SYM(mako_bn254_fp2_mul_xi)
    add     x0, sp, #224
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp2_mul)    /* a0 * A */
    add     x0, sp, #288
    add     x1, sp, #288
    add     x2, sp, #224
    bl      SYM(mako_bn254_fp2_add)    /* F */
    add     x0, sp, #288
    add     x1, sp, #288
    bl      SYM(mako_bn254_fp2_inv)    /* F^-1 */

    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #288
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, x19, #64
    add     x1, sp, #96
    add     x2, sp, #288
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, x19, #128
    add     x1, sp, #160
    add     x2, sp, #288
    bl      SYM(mako_bn254_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_bn254_fp6_inv

/* ========================== F_p12 (384 bytes) ============================= */

/* F_p12 Karatsuba mul (3 F_p6 muls): c0=a0*b0+v*a1*b1, c1=(a0+a1)*(b0+b1)-a0*b0-a1*b1. */
FN_BEGIN mako_bn254_fp12_mul
    sub     sp, sp, #832
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* aa=#48(192), bb=#240(192), t0=#432(192), t1=#624(192) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_fp6_mul)
    add     x0, sp, #240
    add     x1, x20, #192
    add     x2, x21, #192
    bl      SYM(mako_bn254_fp6_mul)

    add     x0, sp, #432
    mov     x1, x20
    add     x2, x20, #192
    bl      SYM(mako_bn254_fp6_add)
    add     x0, sp, #624
    mov     x1, x21
    add     x2, x21, #192
    bl      SYM(mako_bn254_fp6_add)
    add     x0, sp, #432
    add     x1, sp, #432
    add     x2, sp, #624
    bl      SYM(mako_bn254_fp6_mul)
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

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #832
    ret
FN_END mako_bn254_fp12_mul

FN_BEGIN mako_bn254_fp12_sqr
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    bl      SYM(mako_bn254_fp12_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bn254_fp12_sqr

FN_BEGIN mako_bn254_fp12_conj
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    cmp     x19, x20
    b.eq    .Lf12c_neg
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
.Lf12c_neg:
    add     x0, x19, #192
    add     x1, x20, #192
    bl      SYM(mako_bn254_fp6_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp12_conj

/* F_p12 inverse: t = c0^2 - v*c1^2, dst = (c0*t^-1, -c1*t^-1). Alias-safe. */
FN_BEGIN mako_bn254_fp12_inv
    stp     x29, x30, [sp, #-416]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32(192), t1=#224(192) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    mov     x2, x20
    bl      SYM(mako_bn254_fp6_mul)
    add     x0, sp, #224
    add     x1, x20, #192
    add     x2, x20, #192
    bl      SYM(mako_bn254_fp6_mul)
    add     x0, sp, #224
    add     x1, sp, #224
    bl      SYM(mako_bn254_fp6_mul_v)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #224
    bl      SYM(mako_bn254_fp6_sub)
    add     x0, sp, #32
    add     x1, sp, #32
    bl      SYM(mako_bn254_fp6_inv)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp6_mul)
    add     x0, x19, #192
    add     x1, x20, #192
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp6_mul)
    add     x0, x19, #192
    add     x1, x19, #192
    bl      SYM(mako_bn254_fp6_neg)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #416
    ret
FN_END mako_bn254_fp12_inv

/* Frobenius map pi_p on F_p12: conjugates each F_p2 coeff and multiplies by g11..g15. */
FN_BEGIN mako_bn254_fp12_frob_p
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    /* c00 = conj(a00) */
    bl      SYM(mako_bn254_fp2_conj)
    /* c01 = conj(a01) * g12 */
    add     x0, x19, #64
    add     x1, x20, #64
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #64
    add     x1, x19, #64
    ADR_PAGE(x2, SYM(mako_bn254_frob_g12))
    ADD_PAGEOFF(x2, SYM(mako_bn254_frob_g12))
    bl      SYM(mako_bn254_fp2_mul)
    /* c02 = conj(a02) * g14 */
    add     x0, x19, #128
    add     x1, x20, #128
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #128
    add     x1, x19, #128
    ADR_PAGE(x2, SYM(mako_bn254_frob_g14))
    ADD_PAGEOFF(x2, SYM(mako_bn254_frob_g14))
    bl      SYM(mako_bn254_fp2_mul)
    /* c10 = conj(a10) * g11 */
    add     x0, x19, #192
    add     x1, x20, #192
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #192
    add     x1, x19, #192
    ADR_PAGE(x2, SYM(mako_bn254_frob_g11))
    ADD_PAGEOFF(x2, SYM(mako_bn254_frob_g11))
    bl      SYM(mako_bn254_fp2_mul)
    /* c11 = conj(a11) * g13 */
    add     x0, x19, #256
    add     x1, x20, #256
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #256
    add     x1, x19, #256
    ADR_PAGE(x2, SYM(mako_bn254_frob_g13))
    ADD_PAGEOFF(x2, SYM(mako_bn254_frob_g13))
    bl      SYM(mako_bn254_fp2_mul)
    /* c12 = conj(a12) * g15 */
    add     x0, x19, #320
    add     x1, x20, #320
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #320
    add     x1, x19, #320
    ADR_PAGE(x2, SYM(mako_bn254_frob_g15))
    ADD_PAGEOFF(x2, SYM(mako_bn254_frob_g15))
    bl      SYM(mako_bn254_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp12_frob_p

/* void mako_bn254_fp12_pow_u(Fp12 *dst, const Fp12 *a).
 * Computes a^u where u = 0x44e992b44a6909f1 (63 bits). Alias-safe. */
FN_BEGIN mako_bn254_fp12_pow_u
    sub     sp, sp, #816
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* base=#48(384), res=#432(384) */
    mov     x19, x0
    add     x0, sp, #48
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #432
    add     x1, sp, #48
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)

    movz    x20, #0x09f1
    movk    x20, #0x4a69, lsl #16
    movk    x20, #0x92b4, lsl #32
    movk    x20, #0x44e9, lsl #48      /* u (bit 62 == 1) */
    mov     x21, #62                   /* scan bits 61 down to 0 */
.Lf12_pu_loop:
    cbz     x21, .Lf12_pu_done
    sub     x21, x21, #1
    add     x0, sp, #432
    add     x1, sp, #432
    bl      SYM(mako_bn254_fp12_sqr)
    lsr     x3, x20, x21
    tbz     x3, #0, .Lf12_pu_loop
    add     x0, sp, #432
    add     x1, sp, #432
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp12_mul)
    b       .Lf12_pu_loop

.Lf12_pu_done:
    mov     x0, x19
    add     x1, sp, #432
    mov     x2, #384
    bl      SYM(mako_sha256_copy_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #816
    ret
FN_END mako_bn254_fp12_pow_u

/* u64 mako_bn254_fp12_is_one(const Fp12 *a) -> 1 iff a == (R1, 0, ..., 0). */
FN_BEGIN mako_bn254_fp12_is_one
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    ADR_PAGE(x1, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x1, SYM(mako_bn254_r1))
    bl      SYM(mako_u256_eq)
    mov     x20, x0
    mov     x21, #1
.Lf12_one_loop:
    cmp     x21, #12
    b.hs    .Lf12_one_done
    add     x0, x19, x21, lsl #5
    bl      SYM(mako_u256_is_zero)
    and     x20, x20, x0
    add     x21, x21, #1
    b       .Lf12_one_loop
.Lf12_one_done:
    mov     x0, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bn254_fp12_is_one
