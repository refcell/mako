/* Pure AArch64 BLS12-381 extension tower: F_p2 (96B), F_p6 (288B), F_p12 (576B).
 *
 * Tower over F_p (381-bit prime p, Montgomery form from bls12_381_fp.S):
 *   F_p2  = F_p[u]  / (u^2 + 1)            non-residue xi = 1 + u
 *   F_p6  = F_p2[v] / (v^3 - (1 + u))
 *   F_p12 = F_p6[w] / (w^2 - v)
 *
 * Layouts (all F_p elements in 48-byte Montgomery form):
 *   BlsFp2:  c0@0(48),  c1@48(48)                 = 96 bytes
 *   BlsFp6:  c0@0(96),  c1@96(96),  c2@192(96)    = 288 bytes
 *   BlsFp12: c0@0(288), c1@288(288)               = 576 bytes
 */

#include "mako/abi.inc"

SECTION_RODATA

.p2align 3
/* Twist curve b' = 4*(1 + u) = (4*R1, 4*R1) in Montgomery F_p2. */
.globl SYM(mako_bls_b_twist_m)
SYM(mako_bls_b_twist_m):
    .quad 0xaa270000000cfff3, 0x53cc0032fc34000a, 0x478fe97a6b0a807f
    .quad 0xb1d37ebee6ba24d7, 0x8ec9733bbf78ab2f, 0x09d645513d83de7e
    .quad 0xaa270000000cfff3, 0x53cc0032fc34000a, 0x478fe97a6b0a807f
    .quad 0xb1d37ebee6ba24d7, 0x8ec9733bbf78ab2f, 0x09d645513d83de7e

/* Frobenius constants gamma_{1,k} = (1 + u)^(k*(p-1)/6) in Montgomery F_p2. */
.globl SYM(mako_bls_frob_g11)
SYM(mako_bls_frob_g11):
    .quad 0x07089552b319d465, 0xc6695f92b50a8313, 0x97e83cccd117228f
    .quad 0xa35baecab2dc29ee, 0x1ce393ea5daace4d, 0x08f2220fb0fb66eb
    .quad 0xb2f66aad4ce5d646, 0x5842a06bfc497cec, 0xcf4895d42599d394
    .quad 0xc11b9cba40a8e8d0, 0x2e3813cbe5a0de89, 0x110eefda88847faf

.globl SYM(mako_bls_frob_g12)
SYM(mako_bls_frob_g12):
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0xcd03c9e48671f071, 0x5dab22461fcda5d2, 0x587042afd3851b95
    .quad 0x8eb60ebe01bacb9e, 0x03f97d6e83d050d2, 0x18f0206554638741

.globl SYM(mako_bls_frob_g13)
SYM(mako_bls_frob_g13):
    .quad 0x7bcfa7a25aa30fda, 0xdc17dec12a927e7c, 0x2f088dd86b4ebef1
    .quad 0xd1ca2087da74d4a7, 0x2da2596696cebc1d, 0x0e2b7eedbbfd87d2
    .quad 0x7bcfa7a25aa30fda, 0xdc17dec12a927e7c, 0x2f088dd86b4ebef1
    .quad 0xd1ca2087da74d4a7, 0x2da2596696cebc1d, 0x0e2b7eedbbfd87d2

.globl SYM(mako_bls_frob_g14)
SYM(mako_bls_frob_g14):
    .quad 0x890dc9e4867545c3, 0x2af322533285a5d5, 0x50880866309b7e2c
    .quad 0xa20d1b8c7e881024, 0x14e4f04fe2db9068, 0x14e56d3f1564853a
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000

.globl SYM(mako_bls_frob_g15)
SYM(mako_bls_frob_g15):
    .quad 0x82d83cf50dbce43f, 0xa2813e53df9d018f, 0xc6f0caa53c65e181
    .quad 0x7525cf528d50fe95, 0x4a85ed50f4798a6b, 0x171da0fd6cf8eebd
    .quad 0x3726c30af242c66c, 0x7c2ac1aad1b6fe70, 0xa04007fbba4b14a2
    .quad 0xef517c3266341429, 0x0095ba654ed2226b, 0x02e370eccc86f7dd

/* Untwist-Frobenius-twist psi endomorphism constants (g12^-1, g13^-1) in Mont F_p2. */
.globl SYM(mako_bls_psi_cx)
SYM(mako_bls_psi_cx):
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x0000000000000000, 0x0000000000000000, 0x0000000000000000
    .quad 0x890dc9e4867545c3, 0x2af322533285a5d5, 0x50880866309b7e2c
    .quad 0xa20d1b8c7e881024, 0x14e4f04fe2db9068, 0x14e56d3f1564853a

.globl SYM(mako_bls_psi_cy)
SYM(mako_bls_psi_cy):
    .quad 0x3e2f585da55c9ad1, 0x4294213d86c18183, 0x382844c88b623732
    .quad 0x92ad2afd19103e18, 0x1d794e4fac7cf0b9, 0x0bd592fc7d825ec8
    .quad 0x7bcfa7a25aa30fda, 0xdc17dec12a927e7c, 0x2f088dd86b4ebef1
    .quad 0xd1ca2087da74d4a7, 0x2da2596696cebc1d, 0x0e2b7eedbbfd87d2

.text

/* ====================== F_p2 (96 bytes) ====================== */

FN_BEGIN mako_bls_fp2_is_zero
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_bls_fp_is_zero)
    mov     x20, x0
    add     x0, x19, #48
    bl      SYM(mako_bls_fp_is_zero)
    and     x0, x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp2_is_zero

FN_BEGIN mako_bls_fp2_eq
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bls_fp_eq)
    mov     x21, x0
    add     x0, x19, #48
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_eq)
    and     x0, x0, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp2_eq

FN_BEGIN mako_bls_fp2_cmov
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bls_fp_cmov)
    add     x0, x19, #48
    add     x1, x20, #48
    mov     x2, x21
    bl      SYM(mako_bls_fp_cmov)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp2_cmov

FN_BEGIN mako_bls_fp2_add
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bls_fp_add)
    add     x0, x19, #48
    add     x1, x20, #48
    add     x2, x21, #48
    bl      SYM(mako_bls_fp_add)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp2_add

FN_BEGIN mako_bls_fp2_sub
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bls_fp_sub)
    add     x0, x19, #48
    add     x1, x20, #48
    add     x2, x21, #48
    bl      SYM(mako_bls_fp_sub)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp2_sub

FN_BEGIN mako_bls_fp2_neg
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bls_fp_neg)
    add     x0, x19, #48
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp2_neg

FN_BEGIN mako_bls_fp2_conj
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #48
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp2_conj

FN_BEGIN mako_bls_fp2_mul8
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bls_fp_mul8)
    add     x0, x19, #48
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_mul8)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp2_mul8

/* (c0 + c1*u) * (1 + u) = (c0 - c1) + (c0 + c1)*u. Alias-safe (dst == a allowed). */
FN_BEGIN mako_bls_fp2_mul_xi
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32(48), t1=#80(48) */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #32
    mov     x1, x20
    add     x2, x20, #48
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #80
    mov     x1, x20
    add     x2, x20, #48
    bl      SYM(mako_bls_fp_add)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_fp2_mul_xi

FN_BEGIN mako_bls_fp2_mul_fp
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #48
    add     x1, x20, #48
    mov     x2, x21
    bl      SYM(mako_bls_fp_mul)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp2_mul_fp

/* Karatsuba F_p2 multiplication (3 F_p muls). Alias-safe. */
FN_BEGIN mako_bls_fp2_mul
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* aa=#48(48), bb=#96(48), sa=#144(48), sb=#192(48), sc=#240(48) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #96
    add     x1, x20, #48
    add     x2, x21, #48
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #144
    mov     x1, x20
    add     x2, x20, #48
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #192
    mov     x1, x21
    add     x2, x21, #48
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #240
    add     x1, sp, #144
    add     x2, sp, #192
    bl      SYM(mako_bls_fp_mul)

    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #240
    add     x1, sp, #240
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_sub)
    add     x0, x19, #48
    add     x1, sp, #240
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_sub)

    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_bls_fp2_mul

/* F_p2 squaring: c0 = (a0+a1)(a0-a1), c1 = 2*a0*a1 (2 F_p muls). Alias-safe. */
FN_BEGIN mako_bls_fp2_sqr
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32(48), t1=#80(48), t2=#128(48) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    add     x2, x20, #48
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #80
    mov     x1, x20
    add     x2, x20, #48
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #128
    mov     x1, x20
    add     x2, x20, #48
    bl      SYM(mako_bls_fp_mul)

    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #80
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #48
    add     x1, sp, #128
    add     x2, sp, #128
    bl      SYM(mako_bls_fp_add)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bls_fp2_sqr

/* F_p2 inversion: (a0 - a1*u) / (a0^2 + a1^2). Alias-safe. */
FN_BEGIN mako_bls_fp2_inv
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32(48), t1=#80(48), inv=#128(48) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #80
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #80
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #128
    add     x1, sp, #32
    bl      SYM(mako_bls_fp_inv)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #128
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #32
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_neg)
    add     x0, x19, #48
    add     x1, sp, #32
    add     x2, sp, #128
    bl      SYM(mako_bls_fp_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bls_fp2_inv

/* EIP-2537 128B padded F_p2 decoder: c0@0(64) || c1@64(64). Returns 1 if canonical. */
FN_BEGIN mako_bls_fp2_from_pad128
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bls_fp_from_pad64)
    cbz     x0, .Lb2fp_err
    add     x0, x19, #48
    add     x1, x20, #64
    bl      SYM(mako_bls_fp_from_pad64)
    b       .Lb2fp_done
.Lb2fp_err:
    mov     x0, #0
.Lb2fp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp2_from_pad128

/* EIP-2537 128B padded F_p2 encoder: c0@0(64) || c1@64(64). */
FN_BEGIN mako_bls_fp2_to_pad128
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bls_fp_to_pad64)
    add     x0, x19, #64
    add     x1, x20, #48
    bl      SYM(mako_bls_fp_to_pad64)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp2_to_pad128

/* ====================== F_p6 (288 bytes) ====================== */

FN_BEGIN mako_bls_fp6_add
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bls_fp2_add)
    add     x0, x19, #96
    add     x1, x20, #96
    add     x2, x21, #96
    bl      SYM(mako_bls_fp2_add)
    add     x0, x19, #192
    add     x1, x20, #192
    add     x2, x21, #192
    bl      SYM(mako_bls_fp2_add)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp6_add

FN_BEGIN mako_bls_fp6_sub
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bls_fp2_sub)
    add     x0, x19, #96
    add     x1, x20, #96
    add     x2, x21, #96
    bl      SYM(mako_bls_fp2_sub)
    add     x0, x19, #192
    add     x1, x20, #192
    add     x2, x21, #192
    bl      SYM(mako_bls_fp2_sub)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp6_sub

FN_BEGIN mako_bls_fp6_neg
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bls_fp2_neg)
    add     x0, x19, #96
    add     x1, x20, #96
    bl      SYM(mako_bls_fp2_neg)
    add     x0, x19, #192
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp6_neg

/* Multiply F_p6 by v: (c0, c1, c2)*v = (c2*xi, c0, c1). Alias-safe. */
FN_BEGIN mako_bls_fp6_mul_v
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmp=#32(288) */
    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #32
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_mul_xi)
    add     x0, sp, #128
    mov     x1, x20
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_bls_fp6_mul_v

/* Helper: dst = (a0 + a1) * (b0 + b1) in F_p2. */
FN_BEGIN mako_bls_fp2_sum_mul
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* sa=#64(96), sb=#160(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #160
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_bls_fp2_add)
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #160
    bl      SYM(mako_bls_fp2_mul)
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_bls_fp2_sum_mul

/* Karatsuba F_p6 multiplication (6 F_p2 muls). Alias-safe. */
FN_BEGIN mako_bls_fp6_mul
    sub     sp, sp, #544
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* t0=#48(96), t1=#144(96), t2=#240(96), s=#336(96), u=#432(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #144
    add     x1, x20, #96
    add     x2, x21, #96
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #240
    add     x1, x20, #192
    add     x2, x21, #192
    bl      SYM(mako_bls_fp2_mul)

    /* c0 = t0 + xi * ((a1+a2)(b1+b2) - t1 - t2) */
    add     x0, sp, #336
    add     x1, x20, #96
    add     x2, x20, #192
    add     x3, x21, #96
    add     x4, x21, #192
    bl      SYM(mako_bls_fp2_sum_mul)
    add     x0, sp, #336
    add     x1, sp, #336
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #336
    add     x1, sp, #336
    add     x2, sp, #240
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #336
    add     x1, sp, #336
    bl      SYM(mako_bls_fp2_mul_xi)

    /* c1 = (a0+a1)(b0+b1) - t0 - t1 + xi*t2 */
    add     x0, sp, #432
    mov     x1, x20
    add     x2, x20, #96
    mov     x3, x21
    add     x4, x21, #96
    bl      SYM(mako_bls_fp2_sum_mul)
    add     x0, sp, #432
    add     x1, sp, #432
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #432
    add     x1, sp, #432
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_sub)

    /* c2 = (a0+a2)(b0+b2) - t0 - t2 + t1 -> write straight to dst+192 after reading a,b */
    add     x0, x19, #192
    mov     x1, x20
    add     x2, x20, #192
    mov     x3, x21
    add     x4, x21, #192
    bl      SYM(mako_bls_fp2_sum_mul)
    add     x0, x19, #192
    add     x1, x19, #192
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_sub)
    add     x0, x19, #192
    add     x1, x19, #192
    add     x2, sp, #240
    bl      SYM(mako_bls_fp2_sub)
    add     x0, x19, #192
    add     x1, x19, #192
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_add)

    /* Finalize c0 -> dst+0, c1 -> dst+96. */
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #336
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #240
    add     x1, sp, #240
    bl      SYM(mako_bls_fp2_mul_xi)
    add     x0, x19, #96
    add     x1, sp, #432
    add     x2, sp, #240
    bl      SYM(mako_bls_fp2_add)

    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #544
    ret
FN_END mako_bls_fp6_mul

/* Cofactors for F_p6 inversion: c0=a0^2-xi*a1*a2, c1=xi*a2^2-a0*a1, c2=a1^2-a0*a2. */
FN_BEGIN mako_bls_fp6_inv_c
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32(96), t1=#128(96) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #128
    add     x1, x20, #96
    add     x2, x20, #192
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #128
    add     x1, sp, #128
    bl      SYM(mako_bls_fp2_mul_xi)
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #128
    bl      SYM(mako_bls_fp2_sub)

    add     x0, sp, #32
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #32
    add     x1, sp, #32
    bl      SYM(mako_bls_fp2_mul_xi)
    add     x0, sp, #128
    mov     x1, x20
    add     x2, x20, #96
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #96
    add     x1, sp, #32
    add     x2, sp, #128
    bl      SYM(mako_bls_fp2_sub)

    add     x0, sp, #32
    add     x1, x20, #96
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #128
    mov     x1, x20
    add     x2, x20, #192
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #192
    add     x1, sp, #32
    add     x2, sp, #128
    bl      SYM(mako_bls_fp2_sub)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_bls_fp6_inv_c

/* F_p6 inversion. Alias-safe. */
FN_BEGIN mako_bls_fp6_inv
    sub     sp, sp, #624
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* c=#32(288), t0=#320(96), t1=#416(96), inv=#512(96) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bls_fp6_inv_c)

    add     x0, sp, #320
    add     x1, x20, #192
    add     x2, sp, #128
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #416
    add     x1, x20, #96
    add     x2, sp, #224
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #320
    add     x1, sp, #320
    add     x2, sp, #416
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #320
    add     x1, sp, #320
    bl      SYM(mako_bls_fp2_mul_xi)
    add     x0, sp, #416
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #320
    add     x1, sp, #320
    add     x2, sp, #416
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #512
    add     x1, sp, #320
    bl      SYM(mako_bls_fp2_inv)

    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #512
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #96
    add     x1, sp, #128
    add     x2, sp, #512
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #192
    add     x1, sp, #224
    add     x2, sp, #512
    bl      SYM(mako_bls_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #624
    ret
FN_END mako_bls_fp6_inv

/* ====================== F_p12 (576 bytes) ====================== */

/* Karatsuba F_p12 multiplication (3 F_p6 muls). Alias-safe. */
FN_BEGIN mako_bls_fp12_mul
    sub     sp, sp, #1488
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* t0=#48(288), t1=#336(288), sa=#624(288), sb=#912(288), vt=#1200(288) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_fp6_mul)
    add     x0, sp, #336
    add     x1, x20, #288
    add     x2, x21, #288
    bl      SYM(mako_bls_fp6_mul)
    add     x0, sp, #624
    mov     x1, x20
    add     x2, x20, #288
    bl      SYM(mako_bls_fp6_add)
    add     x0, sp, #912
    mov     x1, x21
    add     x2, x21, #288
    bl      SYM(mako_bls_fp6_add)
    add     x0, sp, #1200
    add     x1, sp, #624
    add     x2, sp, #912
    bl      SYM(mako_bls_fp6_mul)

    add     x0, sp, #1200
    add     x1, sp, #1200
    add     x2, sp, #48
    bl      SYM(mako_bls_fp6_sub)
    add     x0, x19, #288
    add     x1, sp, #1200
    add     x2, sp, #336
    bl      SYM(mako_bls_fp6_sub)

    add     x0, sp, #1200
    add     x1, sp, #336
    bl      SYM(mako_bls_fp6_mul_v)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #1200
    bl      SYM(mako_bls_fp6_add)

    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1488
    ret
FN_END mako_bls_fp12_mul

FN_BEGIN mako_bls_fp12_sqr
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    bl      SYM(mako_bls_fp12_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bls_fp12_sqr

FN_BEGIN mako_bls_fp12_conj
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #288
    add     x1, x20, #288
    bl      SYM(mako_bls_fp6_neg)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp12_conj

/* F_p12 inversion: (a0 - a1*w) / (a0^2 - v*a1^2). Alias-safe. */
FN_BEGIN mako_bls_fp12_inv
    sub     sp, sp, #912
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t0=#32(288), t1=#320(288), inv=#608(288) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    mov     x2, x20
    bl      SYM(mako_bls_fp6_mul)
    add     x0, sp, #320
    add     x1, x20, #288
    add     x2, x20, #288
    bl      SYM(mako_bls_fp6_mul)
    add     x0, sp, #320
    add     x1, sp, #320
    bl      SYM(mako_bls_fp6_mul_v)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #320
    bl      SYM(mako_bls_fp6_sub)
    add     x0, sp, #608
    add     x1, sp, #32
    bl      SYM(mako_bls_fp6_inv)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #608
    bl      SYM(mako_bls_fp6_mul)
    add     x0, sp, #32
    add     x1, x20, #288
    bl      SYM(mako_bls_fp6_neg)
    add     x0, x19, #288
    add     x1, sp, #32
    add     x2, sp, #608
    bl      SYM(mako_bls_fp6_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #912
    ret
FN_END mako_bls_fp12_inv

/* Frobenius map a -> a^p on F_p12. Alias-safe. */
FN_BEGIN mako_bls_fp12_frob
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmp=#32(96) */
    mov     x19, x0
    mov     x20, x1

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_fp2_conj)

    add     x0, sp, #32
    add     x1, x20, #96
    bl      SYM(mako_bls_fp2_conj)
    add     x0, x19, #96
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bls_frob_g12))
    ADD_PAGEOFF(x2, SYM(mako_bls_frob_g12))
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #32
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_conj)
    add     x0, x19, #192
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bls_frob_g14))
    ADD_PAGEOFF(x2, SYM(mako_bls_frob_g14))
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #32
    add     x1, x20, #288
    bl      SYM(mako_bls_fp2_conj)
    add     x0, x19, #288
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bls_frob_g11))
    ADD_PAGEOFF(x2, SYM(mako_bls_frob_g11))
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #32
    add     x1, x20, #384
    bl      SYM(mako_bls_fp2_conj)
    add     x0, x19, #384
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bls_frob_g13))
    ADD_PAGEOFF(x2, SYM(mako_bls_frob_g13))
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #32
    add     x1, x20, #480
    bl      SYM(mako_bls_fp2_conj)
    add     x0, x19, #480
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bls_frob_g15))
    ADD_PAGEOFF(x2, SYM(mako_bls_frob_g15))
    bl      SYM(mako_bls_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_fp12_frob

/* Cyclotomic exponentiation dst = a^x = conj(a^|x|), |x| = 0xd201000000010000. Alias-safe. */
FN_BEGIN mako_bls_fp12_pow_x
    sub     sp, sp, #1216
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(576), base=#640(576) */
    mov     x19, x0
    add     x0, sp, #640
    mov     x2, #576
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #64
    add     x1, sp, #640
    mov     x2, #576
    bl      SYM(mako_sha256_copy_bytes)

    /* x21 = |x| = 0xd201000000010000; bit 63 already loaded, loop bits 62..0. */
    movz    x21, #0x0001, lsl #16
    movk    x21, #0xd201, lsl #48
    mov     x22, #63
.Lbpx_loop:
    cbz     x22, .Lbpx_done
    sub     x22, x22, #1
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_sqr)
    lsr     x9, x21, x22
    tbz     x9, #0, .Lbpx_loop
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #640
    bl      SYM(mako_bls_fp12_mul)
    b       .Lbpx_loop
.Lbpx_done:

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_bls_fp12_conj)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1216
    ret
FN_END mako_bls_fp12_pow_x

/* u64 mako_bls_fp12_is_one(const BlsFp12 *a) -> 1 iff a == (R1, 0, ..., 0). */
FN_BEGIN mako_bls_fp12_is_one
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    bl      SYM(mako_bls_fp_eq)
    mov     x20, x0
    mov     x21, #48
.Lb1o_loop:
    cmp     x21, #528
    b.hi    .Lb1o_done
    add     x0, x19, x21
    bl      SYM(mako_bls_fp_is_zero)
    and     x20, x20, x0
    add     x21, x21, #48
    b       .Lb1o_loop
.Lb1o_done:
    mov     x0, x20
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_fp12_is_one
