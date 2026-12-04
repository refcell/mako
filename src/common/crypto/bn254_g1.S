/* Pure AArch64 constant-time BN254 (alt_bn128) F_p, G1 curve, and EIP-196 (0x06, 0x07).
 *
 * Prime p = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47 (254 bits).
 * Curve G1: y^2 = x^3 + 3 over F_p (a = 0, b = 3); Jacobian coordinates in Montgomery form.
 * Point at infinity in EIP-196 wire format is 64 zero bytes (0, 0); in Jacobian Z == 0.
 *
 * Register ABI (AAPCS64):
 *   u64  mako_bn254_fp_is_canonical(const U256 *a) -> 1 if a < p else 0
 *   void mako_bn254_fp_add(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_bn254_fp_sub(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_bn254_fp_neg(U256 *dst, const U256 *a)
 *   void mako_bn254_fp_mul(U256 *dst, const U256 *a, const U256 *b)  (Montgomery)
 *   void mako_bn254_fp_sqr(U256 *dst, const U256 *a)                 (Montgomery)
 *   void mako_bn254_fp_to_mont(U256 *dst, const U256 *a)
 *   void mako_bn254_fp_from_mont(U256 *dst, const U256 *a)
 *   void mako_bn254_fp_inv(U256 *dst, const U256 *a)                 (Montgomery)
 *   void mako_bn254_fp_mul8(U256 *dst, const U256 *a)
 *   void mako_bn254_g1_double(SecpJac *dst, const SecpJac *p)
 *   void mako_bn254_g1_add_prep(U256 vars[6], const SecpJac *p, const SecpJac *q)
 *   void mako_bn254_g1_add_core(SecpJac *dst, const U256 vars[6])
 *   void mako_bn254_g1_add(SecpJac *dst, const SecpJac *p, const SecpJac *q)
 *   u64  mako_bn254_g1_to_affine(SecpAffine *dst, const SecpJac *p) -> 1 if finite else 0
 *   u64  mako_bn254_g1_from_be(SecpJac *out, const u8 in64[64]) -> 1 if valid on G1 else 0
 *   void mako_bn254_g1_to_be(u8 out64[64], const SecpJac *p)
 *   void mako_bn254_g1_scalar_mul(SecpJac *dst, const U256 *k, const SecpJac *base)
 *   i64  mako_bn254_ecadd_precompile(u8 out64[64], const u8 *in, u64 in_len)
 *   i64  mako_bn254_ecmul_precompile(u8 out64[64], const u8 *in, u64 in_len)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_bn254_p)
SYM(mako_bn254_p):
    .quad 0x3c208c16d87cfd47, 0x97816a916871ca8d
    .quad 0xb85045b68181585d, 0x30644e72e131a029

.p2align 3
.globl SYM(mako_bn254_pm2)
SYM(mako_bn254_pm2):
    .quad 0x3c208c16d87cfd45, 0x97816a916871ca8d
    .quad 0xb85045b68181585d, 0x30644e72e131a029

.p2align 3
.globl SYM(mako_bn254_r1)
SYM(mako_bn254_r1):
    .quad 0xd35d438dc58f0d9d, 0x0a78eb28f5c70b3d
    .quad 0x666ea36f7879462c, 0x0e0a77c19a07df2f

.p2align 3
.globl SYM(mako_bn254_r2)
SYM(mako_bn254_r2):
    .quad 0xf32cfc5b538afa89, 0xb5e71911d44501fb
    .quad 0x47ab1eff0a417ff6, 0x06d89f71cab8351f

.p2align 3
.globl SYM(mako_bn254_b3_m)
SYM(mako_bn254_b3_m):
    .quad 0x7a17caa950ad28d7, 0x1f6ac17ae15521b9
    .quad 0x334bea4e696bd284, 0x2a1f6744ce179d8e

.p2align 3
.globl SYM(mako_bn254_one)
SYM(mako_bn254_one):
    .quad 1, 0, 0, 0

.p2align 3
.globl SYM(mako_bn254_inf_jac)
SYM(mako_bn254_inf_jac):
    .quad 0, 0, 0, 0
    .quad 0xd35d438dc58f0d9d, 0x0a78eb28f5c70b3d, 0x666ea36f7879462c, 0x0e0a77c19a07df2f
    .quad 0, 0, 0, 0

/* u64 mako_bn254_fp_is_canonical(const U256 *a) -> 1 if a < p else 0 (constant-time). */
FN_BEGIN mako_bn254_fp_is_canonical
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    /* tmp at [sp, #16] */
    mov     x1, x0
    add     x0, sp, #16
    ADR_PAGE(x2, SYM(mako_bn254_p))
    ADD_PAGEOFF(x2, SYM(mako_bn254_p))
    bl      SYM(mako_u256_sub)         /* returns 1 iff a < p */
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bn254_fp_is_canonical

/* void mako_bn254_fp_add(U256 *dst, const U256 *a, const U256 *b).
 * Constant-time (a + b) mod p for canonical a, b < p (< 2^254 => a + b < 2^255). */
FN_BEGIN mako_bn254_fp_add
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* sum=#32, sub=#64 */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_u256_add)
    add     x0, sp, #64
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bn254_p))
    ADD_PAGEOFF(x2, SYM(mako_bn254_p))
    bl      SYM(mako_u256_sub)         /* borrow == 1 iff sum < p */
    eor     x2, x0, #1                 /* 1 iff sum >= p */
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_secp_fp_cmov)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_bn254_fp_add

/* void mako_bn254_fp_sub(U256 *dst, const U256 *a, const U256 *b). Constant-time, alias-safe. */
FN_BEGIN mako_bn254_fp_sub
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* diff=#32, fixed=#64 */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_u256_sub)
    mov     x20, x0                    /* borrow */
    add     x0, sp, #64
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bn254_p))
    ADD_PAGEOFF(x2, SYM(mako_bn254_p))
    bl      SYM(mako_u256_add)
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_secp_fp_cmov)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_bn254_fp_sub

/* void mako_bn254_fp_neg(U256 *dst, const U256 *a). Constant-time, alias-safe. */
FN_BEGIN mako_bn254_fp_neg
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* diff=#32, zero=#64 */
    mov     x19, x0
    mov     x20, x1
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    add     x0, sp, #32
    ADR_PAGE(x1, SYM(mako_bn254_p))
    ADD_PAGEOFF(x1, SYM(mako_bn254_p))
    mov     x2, x20
    bl      SYM(mako_u256_sub)
    mov     x0, x20
    bl      SYM(mako_u256_is_zero)
    mov     x2, x0
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_secp_fp_cmov)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_bn254_fp_neg

/* void mako_bn254_fp_mul(U256 *dst, const U256 *a, const U256 *b).
 * 0-frame tail-call to 4-limb SOS Montgomery product a * b * R^(-1) mod p. Alias-safe. */
FN_BEGIN mako_bn254_fp_mul
    ADR_PAGE(x3, SYM(mako_bn254_p))
    ADD_PAGEOFF(x3, SYM(mako_bn254_p))
    movz    x4, #0x6389
    movk    x4, #0xe486, lsl #16
    movk    x4, #0x0782, lsl #32
    movk    x4, #0x87d2, lsl #48       /* BN254_N0INV = 0x87d20782e4866389 */
    b       SYM(mako_mont4_mul)
FN_END mako_bn254_fp_mul

/* void mako_bn254_fp_sqr(U256 *dst, const U256 *a). 0-frame symmetric Montgomery squaring. */
FN_BEGIN mako_bn254_fp_sqr
    ADR_PAGE(x2, SYM(mako_bn254_p))
    ADD_PAGEOFF(x2, SYM(mako_bn254_p))
    movz    x3, #0x6389
    movk    x3, #0xe486, lsl #16
    movk    x3, #0x0782, lsl #32
    movk    x3, #0x87d2, lsl #48       /* BN254_N0INV = 0x87d20782e4866389 */
    b       SYM(mako_mont4_sqr)
FN_END mako_bn254_fp_sqr

/* void mako_bn254_fp_to_mont(U256 *dst, const U256 *a). Computes a * R mod p. */
FN_BEGIN mako_bn254_fp_to_mont
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, SYM(mako_bn254_r2))
    ADD_PAGEOFF(x2, SYM(mako_bn254_r2))
    bl      SYM(mako_bn254_fp_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bn254_fp_to_mont

/* void mako_bn254_fp_from_mont(U256 *dst, const U256 *a). Computes a * R^(-1) mod p. */
FN_BEGIN mako_bn254_fp_from_mont
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, SYM(mako_bn254_one))
    ADD_PAGEOFF(x2, SYM(mako_bn254_one))
    bl      SYM(mako_bn254_fp_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bn254_fp_from_mont

/* void mako_bn254_fp_inv(U256 *dst, const U256 *a).
 * Constant-time Montgomery Fermat inversion a^(p-2) mod p (maps 0 -> 0). Alias-safe. */
FN_BEGIN mako_bn254_fp_inv
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* base=#48, res=#80, tmp=#112 */
    mov     x19, x0
    stp     x2, x3, [sp, #48]
    stp     x4, x5, [sp, #64]
    ADR_PAGE(x6, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x6, SYM(mako_bn254_r1))
    ldp     x2, x3, [x6, #0]
    ldp     x4, x5, [x6, #16]
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]
    ADR_PAGE(x20, SYM(mako_bn254_pm2))
    ADD_PAGEOFF(x20, SYM(mako_bn254_pm2))
    mov     x21, #254

.Lbn_inv_loop:
    cbz     x21, .Lbn_inv_done
    sub     x21, x21, #1
    add     x0, sp, #80
    add     x1, sp, #80
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #112
    add     x1, sp, #80
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp_mul)
    lsr     x3, x21, #6
    ldr     x4, [x20, x3, lsl #3]
    and     x5, x21, #63
    lsr     x4, x4, x5
    and     x2, x4, #1
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_secp_fp_cmov)
    b       .Lbn_inv_loop

.Lbn_inv_done:
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    mov     x0, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_bn254_fp_inv

/* void mako_bn254_fp_mul8(U256 *dst, const U256 *a). Computes 8 * a mod p. */
FN_BEGIN mako_bn254_fp_mul8
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x2, x1
    bl      SYM(mako_bn254_fp_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_bn254_fp_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_bn254_fp_add)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp_mul8

/* void mako_bn254_g1_double(SecpJac *dst, const SecpJac *p).
 * Complete constant-time BN254 G1 doubling (a=0, dbl-2009-l) in Montgomery F_p. */
FN_BEGIN mako_bn254_g1_double
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* A=#32, B=#64, C=#96, D=#128, E=#160, F=#192, T=#224, Z3=#256 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #256
    add     x1, x20, #SECP_JAC_Y
    add     x2, x20, #SECP_JAC_Z
    bl      SYM(mako_bn254_fp_mul)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #256
    bl      SYM(mako_bn254_fp_add)

    add     x0, sp, #32
    add     x1, x20, #SECP_JAC_X
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #64
    add     x1, x20, #SECP_JAC_Y
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp_sqr)

    add     x0, sp, #128
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp_add)
    add     x0, sp, #128
    add     x1, sp, #128
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_sub)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp_sub)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp_add)

    add     x0, sp, #160
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_add)
    add     x0, sp, #160
    add     x1, sp, #160
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_add)
    add     x0, sp, #192
    add     x1, sp, #160
    bl      SYM(mako_bn254_fp_sqr)

    add     x0, sp, #224
    add     x1, sp, #128
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp_add)
    add     x0, x19, #SECP_JAC_X
    add     x1, sp, #192
    add     x2, sp, #224
    bl      SYM(mako_bn254_fp_sub)

    add     x0, sp, #224
    add     x1, sp, #128
    add     x2, x19, #SECP_JAC_X
    bl      SYM(mako_bn254_fp_sub)
    add     x0, sp, #224
    add     x1, sp, #160
    add     x2, sp, #224
    bl      SYM(mako_bn254_fp_mul)
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_bn254_fp_mul8)
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #224
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp_sub)

    ldp     x2, x3, [sp, #256]
    ldp     x4, x5, [sp, #272]
    stp     x2, x3, [x19, #SECP_JAC_Z]
    stp     x4, x5, [x19, #(SECP_JAC_Z + 16)]

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_bn254_g1_double

/* void mako_bn254_g1_add_prep(U256 vars[6], const SecpJac *p, const SecpJac *q). */
FN_BEGIN mako_bn254_g1_add_prep
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    ldp     x3, x4, [x20, #SECP_JAC_Z]
    ldp     x5, x6, [x20, #(SECP_JAC_Z + 16)]
    stp     x3, x4, [x19, #128]
    stp     x5, x6, [x19, #144]
    ldp     x3, x4, [x21, #SECP_JAC_Z]
    ldp     x5, x6, [x21, #(SECP_JAC_Z + 16)]
    stp     x3, x4, [x19, #160]
    stp     x5, x6, [x19, #176]

    add     x0, sp, #48
    add     x1, x19, #128
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #80
    add     x1, x19, #160
    bl      SYM(mako_bn254_fp_sqr)

    mov     x0, x19
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #80
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #64
    add     x1, x21, #SECP_JAC_X
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #64
    add     x1, x19, #64
    mov     x2, x19
    bl      SYM(mako_bn254_fp_sub)

    add     x0, x19, #32
    add     x1, x20, #SECP_JAC_Y
    add     x2, x19, #160
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #32
    add     x1, x19, #32
    add     x2, sp, #80
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #96
    add     x1, x21, #SECP_JAC_Y
    add     x2, x19, #128
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, x19, #32
    bl      SYM(mako_bn254_fp_sub)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_bn254_g1_add_prep

/* void mako_bn254_g1_add_core(SecpJac *dst, const U256 vars[6]). */
FN_BEGIN mako_bn254_g1_add_core
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    add     x1, x20, #64
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #64
    add     x1, x20, #64
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_mul)
    add     x0, sp, #96
    add     x1, x20, #0
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_mul)

    add     x0, sp, #128
    add     x1, x20, #96
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp_sub)
    add     x0, sp, #160
    add     x1, sp, #96
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp_add)
    add     x0, x19, #SECP_JAC_X
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_bn254_fp_sub)

    add     x0, sp, #128
    add     x1, sp, #96
    add     x2, x19, #SECP_JAC_X
    bl      SYM(mako_bn254_fp_sub)
    add     x0, sp, #128
    add     x1, x20, #96
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp_mul)
    add     x0, sp, #160
    add     x1, x20, #32
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_bn254_fp_sub)

    add     x0, sp, #128
    add     x1, x20, #128
    add     x2, x20, #160
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #SECP_JAC_Z
    add     x1, sp, #128
    add     x2, x20, #64
    bl      SYM(mako_bn254_fp_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_g1_add_core

/* void mako_bn254_g1_add(SecpJac *dst, const SecpJac *p, const SecpJac *q).
 * Complete constant-time BN254 G1 addition (handles O, P==Q, P==-Q). Alias-safe. */
FN_BEGIN mako_bn254_g1_add
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_g1_add_prep)
    add     x0, sp, #256
    add     x1, sp, #64
    bl      SYM(mako_bn254_g1_add_core)
    add     x0, sp, #352
    mov     x1, x20
    bl      SYM(mako_bn254_g1_double)

    add     x0, sp, #128
    bl      SYM(mako_u256_is_zero)
    mov     x22, x0
    add     x0, sp, #160
    bl      SYM(mako_u256_is_zero)
    mov     x23, x0

    bic     x2, x22, x23
    add     x0, sp, #256
    ADR_PAGE(x1, SYM(mako_bn254_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_bn254_inf_jac))
    bl      SYM(mako_secp_jac_cmov)
    and     x2, x22, x23
    add     x0, sp, #256
    add     x1, sp, #352
    bl      SYM(mako_secp_jac_cmov)

    add     x0, sp, #192
    bl      SYM(mako_u256_is_zero)
    mov     x2, x0
    add     x0, sp, #256
    mov     x1, x21
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #224
    bl      SYM(mako_u256_is_zero)
    mov     x2, x0
    add     x0, sp, #256
    mov     x1, x20
    bl      SYM(mako_secp_jac_cmov)

    mov     x0, x19
    add     x1, sp, #256
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_bn254_g1_add

/* u64 mako_bn254_g1_to_affine(SecpAffine *dst, const SecpJac *p) -> 1 if finite else 0.
 * Outputs standard (non-Montgomery) canonical F_p coordinates (x, y). */
FN_BEGIN mako_bn254_g1_to_affine
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    add     x0, x20, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lbng_aff_inf

    add     x0, sp, #32
    add     x1, x20, #SECP_JAC_Z
    bl      SYM(mako_bn254_fp_inv)
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #96
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp_mul)

    mov     x0, x19
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp_mul)
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_bn254_fp_from_mont)

    add     x0, x19, #32
    add     x1, x20, #SECP_JAC_Y
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #32
    add     x1, x19, #32
    bl      SYM(mako_bn254_fp_from_mont)

    mov     x0, #1
    b       .Lbng_aff_done
.Lbng_aff_inf:
    mov     x0, #0
.Lbng_aff_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_bn254_g1_to_affine

/* u64 mako_bn254_g1_from_be(SecpJac *out, const u8 in64[64]) -> 1 if valid G1 point else 0.
 * EIP-196 validation: x, y < p; (0, 0) => infinity; else y^2 == x^3 + 3 mod p. */
FN_BEGIN mako_bn254_g1_from_be
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* x=#32, y=#64, lhs=#96, rhs=#128 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #64
    add     x1, x20, #32
    bl      SYM(mako_u256_from_be)

    add     x0, sp, #32
    bl      SYM(mako_bn254_fp_is_canonical)
    cbz     x0, .Lbng_fb_err
    add     x0, sp, #64
    bl      SYM(mako_bn254_fp_is_canonical)
    cbz     x0, .Lbng_fb_err

    /* Check (0, 0) => point at infinity. */
    add     x0, sp, #32
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Lbng_fb_finite
    add     x0, sp, #64
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Lbng_fb_finite
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_bn254_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_bn254_inf_jac))
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    mov     x0, #1
    b       .Lbng_fb_done

.Lbng_fb_finite:
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_bn254_fp_to_mont)
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp_to_mont)
    ADR_PAGE(x2, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x2, SYM(mako_bn254_r1))
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [x19, #SECP_JAC_Z]
    stp     x5, x6, [x19, #(SECP_JAC_Z + 16)]

    /* Verify y^2 == x^3 + 3 in Montgomery domain. */
    add     x0, sp, #96
    add     x1, x19, #SECP_JAC_Y
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #128
    mov     x1, x19
    bl      SYM(mako_bn254_fp_sqr)
    add     x0, sp, #128
    add     x1, sp, #128
    mov     x2, x19
    bl      SYM(mako_bn254_fp_mul)
    add     x0, sp, #128
    add     x1, sp, #128
    ADR_PAGE(x2, SYM(mako_bn254_b3_m))
    ADD_PAGEOFF(x2, SYM(mako_bn254_b3_m))
    bl      SYM(mako_bn254_fp_add)

    add     x0, sp, #96
    add     x1, sp, #128
    bl      SYM(mako_u256_eq)
    b       .Lbng_fb_done
.Lbng_fb_err:
    mov     x0, #0
.Lbng_fb_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_bn254_g1_from_be

/* void mako_bn254_g1_to_be(u8 out64[64], const SecpJac *p). EIP-196 encoding (O => 0..0). */
FN_BEGIN mako_bn254_g1_to_be
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* aff[64] at [sp, #32] */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_bn254_g1_to_affine)
    cbz     x0, .Lbng_tb_inf
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_u256_to_be)
    add     x0, x19, #32
    add     x1, sp, #64
    bl      SYM(mako_u256_to_be)
    b       .Lbng_tb_done
.Lbng_tb_inf:
    mov     x0, x19
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
.Lbng_tb_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bn254_g1_to_be

/* void mako_bn254_g1_scalar_mul(SecpJac *dst, const U256 *k, const SecpJac *base).
 * Constant-time 256-bit MSB-to-LSB scalar multiplication on BN254 G1. */
FN_BEGIN mako_bn254_g1_scalar_mul
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#48, tmp=#144, k_copy=#240 */
    mov     x19, x0
    mov     x20, x2
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    stp     x3, x4, [sp, #240]
    stp     x5, x6, [sp, #256]

    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_bn254_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_bn254_inf_jac))
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)

    mov     x21, #256
.Lbng_sm_loop:
    cbz     x21, .Lbng_sm_done
    sub     x21, x21, #1
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_bn254_g1_double)
    add     x0, sp, #144
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bn254_g1_add)
    lsr     x3, x21, #6
    add     x4, sp, #240
    ldr     x5, [x4, x3, lsl #3]
    and     x6, x21, #63
    lsr     x5, x5, x6
    and     x2, x5, #1
    add     x0, sp, #48
    add     x1, sp, #144
    bl      SYM(mako_secp_jac_cmov)
    b       .Lbng_sm_loop

.Lbng_sm_done:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_bn254_g1_scalar_mul

/* i64 mako_bn254_ecadd_precompile(u8 out64[64], const u8 *in, u64 in_len).
 * EIP-196 precompile 0x06: pads short input with zeros to 128B, validates P1, P2 on G1. */
FN_BEGIN mako_bn254_ecadd_precompile
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* buf128=#32, p1=#160, p2=#256 */
    mov     x19, x0
    mov     x3, x2                     /* in_len */
    mov     x2, x1                     /* in */
    add     x0, sp, #32
    mov     x1, #128
    mov     x4, #0
    bl      SYM(mako_modexp_read_slice)

    add     x0, sp, #160
    add     x1, sp, #32
    bl      SYM(mako_bn254_g1_from_be)
    cbz     x0, .Lbna_err
    add     x0, sp, #256
    add     x1, sp, #96
    bl      SYM(mako_bn254_g1_from_be)
    cbz     x0, .Lbna_err

    add     x0, sp, #160
    add     x1, sp, #160
    add     x2, sp, #256
    bl      SYM(mako_bn254_g1_add)
    mov     x0, x19
    add     x1, sp, #160
    bl      SYM(mako_bn254_g1_to_be)
    mov     x0, #MAKO_OK
    b       .Lbna_ret
.Lbna_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lbna_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_bn254_ecadd_precompile

/* i64 mako_bn254_ecmul_precompile(u8 out64[64], const u8 *in, u64 in_len).
 * EIP-196 precompile 0x07: pads short input to 96B (P(64B) || s(32B)), validates P on G1. */
FN_BEGIN mako_bn254_ecmul_precompile
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* buf96=#32, s=#128, p=#160 */
    mov     x19, x0
    mov     x3, x2
    mov     x2, x1
    add     x0, sp, #32
    mov     x1, #96
    mov     x4, #0
    bl      SYM(mako_modexp_read_slice)

    add     x0, sp, #160
    add     x1, sp, #32
    bl      SYM(mako_bn254_g1_from_be)
    cbz     x0, .Lbnm_err
    add     x0, sp, #128
    add     x1, sp, #96
    bl      SYM(mako_u256_from_be)

    add     x0, sp, #160
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_bn254_g1_scalar_mul)
    mov     x0, x19
    add     x1, sp, #160
    bl      SYM(mako_bn254_g1_to_be)
    mov     x0, #MAKO_OK
    b       .Lbnm_ret
.Lbnm_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lbnm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_bn254_ecmul_precompile
