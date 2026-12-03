/* Pure AArch64 constant-time secp256k1 curve ops, ECDSA ecrecover (0x01), and signing.
 *
 * Curve: y^2 = x^3 + 7 over F_p (a = 0, b = 7).
 * Jacobian coordinates (X, Y, Z) represent affine (X/Z^2, Y/Z^3); Z == 0 is infinity.
 *
 * Register ABI (AAPCS64):
 *   void mako_secp_jac_cmov(SecpJac *dst, const SecpJac *src, u64 cond)
 *   void mako_secp_jac_double(SecpJac *dst, const SecpJac *p)
 *   void mako_secp_jac_add_core(SecpJac *dst, const U256 vars[6])
 *   void mako_secp_jac_add(SecpJac *dst, const SecpJac *p, const SecpJac *q)
 *   u64  mako_secp_jac_to_affine(SecpAffine *dst, const SecpJac *p) -> 1 if finite else 0
 *   void mako_secp_scalar_mul(SecpJac *dst, const U256 *k, const SecpJac *base)
 *   void mako_secp_scalar_mul_g(SecpJac *dst, const U256 *k)
 *   u64  mako_secp_recover_r(SecpJac *out_r, const U256 *rx, u64 y_parity) -> 1 if ok
 *   void mako_secp_pub_to_addr(u8 addr20[20], const SecpAffine *pub)
 *   u64  mako_secp_ecrecover_raw(u8 addr20[20], const u8 h[32], const u8 r[32],
 *                                const u8 s[32], u64 recid, u64 enforce_low_s)
 *   u64  mako_secp_ecrecover_precompile(u8 out32[32], const u8 in128[128])
 *   u64  mako_secp_ecdsa_sign(u8 sig65[65], const u8 h[32], const u8 priv[32],
 *                             const u8 k[32])
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_secp_g_jac)
SYM(mako_secp_g_jac):
    /* Gx */
    .quad 0x59f2815b16f81798, 0x029bfcdb2dce28d9, 0x55a06295ce870b07, 0x79be667ef9dcbbac
    /* Gy */
    .quad 0x9c47d08ffb10d4b8, 0xfd17b448a6855419, 0x5da4fbfc0e1108a8, 0x483ada7726a3c465
    /* Gz = 1 */
    .quad 1, 0, 0, 0

.p2align 3
.globl SYM(mako_secp_inf_jac)
SYM(mako_secp_inf_jac):
    .quad 0, 0, 0, 0
    .quad 1, 0, 0, 0
    .quad 0, 0, 0, 0

.p2align 3
.globl SYM(mako_secp_b7)
SYM(mako_secp_b7):
    .quad 7, 0, 0, 0

/* void mako_secp_fp_mul8(U256 *dst, const U256 *a). Computes 8 * a mod p via 3 doublings. */
FN_BEGIN mako_secp_fp_mul8
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x2, x1
    bl      SYM(mako_secp_fp_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_secp_fp_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_secp_fp_add)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_secp_fp_mul8

/* u64 mako_secp_fn_is_valid_scalar(const U256 *a) -> 1 iff 1 <= a < n. */
FN_BEGIN mako_secp_fn_is_valid_scalar
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_u256_is_zero)
    mov     x20, x0
    mov     x0, x19
    bl      SYM(mako_secp_fn_is_canonical)
    bic     x0, x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_secp_fn_is_valid_scalar


/* void mako_secp_jac_cmov(SecpJac *dst, const SecpJac *src, u64 cond). Constant-time. */
FN_BEGIN mako_secp_jac_cmov
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_secp_fp_cmov)
    add     x0, x19, #SECP_JAC_Y
    add     x1, x20, #SECP_JAC_Y
    mov     x2, x21
    bl      SYM(mako_secp_fp_cmov)
    add     x0, x19, #SECP_JAC_Z
    add     x1, x20, #SECP_JAC_Z
    mov     x2, x21
    bl      SYM(mako_secp_fp_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_secp_jac_cmov

/* void mako_secp_jac_double(SecpJac *dst, const SecpJac *p).
 * Complete constant-time Jacobian doubling for a=0 (dbl-2009-l). Alias-safe. */
FN_BEGIN mako_secp_jac_double
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* A=#32, B=#64, C=#96, D=#128, E=#160, F=#192, T=#224, Z3=#256 */
    mov     x19, x0
    mov     x20, x1

    /* Z3 = 2 * Y1 * Z1 (computed first while p is untouched for dst == p aliasing) */
    add     x0, sp, #256
    add     x1, x20, #SECP_JAC_Y
    add     x2, x20, #SECP_JAC_Z
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #256
    bl      SYM(mako_secp_fp_add)

    /* A = X1^2, B = Y1^2, C = B^2 */
    add     x0, sp, #32
    add     x1, x20, #SECP_JAC_X
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #64
    add     x1, x20, #SECP_JAC_Y
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_secp_fp_sqr)

    /* D = 2 * ((X1 + B)^2 - A - C) */
    add     x0, sp, #128
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #64
    bl      SYM(mako_secp_fp_add)
    add     x0, sp, #128
    add     x1, sp, #128
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #32
    bl      SYM(mako_secp_fp_sub)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #96
    bl      SYM(mako_secp_fp_sub)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #128
    bl      SYM(mako_secp_fp_add)

    /* E = 3 * A, F = E^2 */
    add     x0, sp, #160
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_secp_fp_add)
    add     x0, sp, #160
    add     x1, sp, #160
    add     x2, sp, #32
    bl      SYM(mako_secp_fp_add)
    add     x0, sp, #192
    add     x1, sp, #160
    bl      SYM(mako_secp_fp_sqr)

    /* X3 = F - 2 * D -> dst->X */
    add     x0, sp, #224
    add     x1, sp, #128
    add     x2, sp, #128
    bl      SYM(mako_secp_fp_add)
    add     x0, x19, #SECP_JAC_X
    add     x1, sp, #192
    add     x2, sp, #224
    bl      SYM(mako_secp_fp_sub)

    /* Y3 = E * (D - X3) - 8 * C -> dst->Y */
    add     x0, sp, #224
    add     x1, sp, #128
    add     x2, x19, #SECP_JAC_X
    bl      SYM(mako_secp_fp_sub)
    add     x0, sp, #224
    add     x1, sp, #160
    add     x2, sp, #224
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_secp_fp_mul8)
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #224
    add     x2, sp, #96
    bl      SYM(mako_secp_fp_sub)

    /* Store Z3 -> dst->Z */
    ldp     x2, x3, [sp, #256]
    ldp     x4, x5, [sp, #272]
    stp     x2, x3, [x19, #SECP_JAC_Z]
    stp     x4, x5, [x19, #(SECP_JAC_Z + 16)]

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_secp_jac_double

/* void mako_secp_jac_add_core(SecpJac *dst, const U256 vars[6]).
 * General Jacobian addition core given vars = {U1, S1, H, R, Z1, Z2}. */
FN_BEGIN mako_secp_jac_add_core
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* H2=#32, H3=#64, V=#96, T0=#128, T1=#160 */
    mov     x19, x0
    mov     x20, x1

    /* H2 = H^2, H3 = H * H2, V = U1 * H2 */
    add     x0, sp, #32
    add     x1, x20, #64
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #64
    add     x1, x20, #64
    add     x2, sp, #32
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #96
    add     x1, x20, #0
    add     x2, sp, #32
    bl      SYM(mako_secp_fp_mul)

    /* X3 = R^2 - H3 - 2*V */
    add     x0, sp, #128
    add     x1, x20, #96
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #64
    bl      SYM(mako_secp_fp_sub)
    add     x0, sp, #160
    add     x1, sp, #96
    add     x2, sp, #96
    bl      SYM(mako_secp_fp_add)
    add     x0, x19, #SECP_JAC_X
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_secp_fp_sub)

    /* Y3 = R * (V - X3) - S1 * H3 */
    add     x0, sp, #128
    add     x1, sp, #96
    add     x2, x19, #SECP_JAC_X
    bl      SYM(mako_secp_fp_sub)
    add     x0, sp, #128
    add     x1, x20, #96
    add     x2, sp, #128
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #160
    add     x1, x20, #32
    add     x2, sp, #64
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_secp_fp_sub)

    /* Z3 = Z1 * Z2 * H */
    add     x0, sp, #128
    add     x1, x20, #128
    add     x2, x20, #160
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #SECP_JAC_Z
    add     x1, sp, #128
    add     x2, x20, #64
    bl      SYM(mako_secp_fp_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_secp_jac_add_core

/* void mako_secp_jac_add_prep(U256 vars[6], const SecpJac *p, const SecpJac *q).
 * Computes vars = {U1, S1, H, R, Z1, Z2} for Jacobian addition. */
FN_BEGIN mako_secp_jac_add_prep
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Z1Z1=#48, Z2Z2=#80 */
    mov     x19, x0                    /* vars[6] */
    mov     x20, x1                    /* p */
    mov     x21, x2                    /* q */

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
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #80
    add     x1, x19, #160
    bl      SYM(mako_secp_fp_sqr)

    /* U1 = X1 * Z2Z2, U2 = X2 * Z1Z1, H = U2 - U1 */
    mov     x0, x19
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #80
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #64
    add     x1, x21, #SECP_JAC_X
    add     x2, sp, #48
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #64
    add     x1, x19, #64
    mov     x2, x19
    bl      SYM(mako_secp_fp_sub)

    /* S1 = Y1 * Z2 * Z2Z2, S2 = Y2 * Z1 * Z1Z1, R = S2 - S1 */
    add     x0, x19, #32
    add     x1, x20, #SECP_JAC_Y
    add     x2, x19, #160
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #32
    add     x1, x19, #32
    add     x2, sp, #80
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #96
    add     x1, x21, #SECP_JAC_Y
    add     x2, x19, #128
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, sp, #48
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, x19, #32
    bl      SYM(mako_secp_fp_sub)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_secp_jac_add_prep

/* void mako_secp_jac_add(SecpJac *dst, const SecpJac *p, const SecpJac *q).
 * Complete constant-time Jacobian point addition (handles O, P==Q, P==-Q). Alias-safe. */
FN_BEGIN mako_secp_jac_add
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vars[6]=#64..255, out_add=#256..351, out_dbl=#352..447 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_secp_jac_add_prep)
    add     x0, sp, #256
    add     x1, sp, #64
    bl      SYM(mako_secp_jac_add_core)
    add     x0, sp, #352
    mov     x1, x20
    bl      SYM(mako_secp_jac_double)

    add     x0, sp, #128
    bl      SYM(mako_u256_is_zero)
    mov     x22, x0
    add     x0, sp, #160
    bl      SYM(mako_u256_is_zero)
    mov     x23, x0

    bic     x2, x22, x23
    add     x0, sp, #256
    ADR_PAGE(x1, SYM(mako_secp_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_secp_inf_jac))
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
FN_END mako_secp_jac_add

/* u64 mako_secp_jac_to_affine(SecpAffine *dst, const SecpJac *p) -> 1 if finite else 0. */
FN_BEGIN mako_secp_jac_to_affine
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* zinv=#32, zinv2=#64, zinv3=#96 */
    mov     x19, x0
    mov     x20, x1

    add     x0, x20, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ljac_aff_inf

    add     x0, sp, #32
    add     x1, x20, #SECP_JAC_Z
    bl      SYM(mako_secp_fp_inv)
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #96
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_secp_fp_mul)

    mov     x0, x19
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #64
    bl      SYM(mako_secp_fp_mul)
    add     x0, x19, #32
    add     x1, x20, #SECP_JAC_Y
    add     x2, sp, #96
    bl      SYM(mako_secp_fp_mul)

    mov     x0, #1
    b       .Ljac_aff_done
.Ljac_aff_inf:
    mov     x0, #0
.Ljac_aff_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_secp_jac_to_affine

/* void mako_secp_scalar_mul(SecpJac *dst, const U256 *k, const SecpJac *base).
 * Constant-time 256-bit MSB-to-LSB double-and-add scalar multiplication. Alias-safe. */
FN_BEGIN mako_secp_scalar_mul
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc[96]=#48, tmp[96]=#144, k_copy[32]=#240 */
    mov     x19, x0                    /* dst */
    mov     x20, x2                    /* base */
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    stp     x3, x4, [sp, #240]
    stp     x5, x6, [sp, #256]

    /* Initialize acc = INF. */
    add     x0, sp, #48
    ADR_PAGE(x1, SYM(mako_secp_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_secp_inf_jac))
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)

    mov     x21, #256
.Lsmul_loop:
    cbz     x21, .Lsmul_done
    sub     x21, x21, #1
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_secp_jac_double)
    add     x0, sp, #144
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_secp_jac_add)

    lsr     x3, x21, #6
    add     x4, sp, #240
    ldr     x5, [x4, x3, lsl #3]
    and     x6, x21, #63
    lsr     x5, x5, x6
    and     x2, x5, #1
    add     x0, sp, #48
    add     x1, sp, #144
    bl      SYM(mako_secp_jac_cmov)
    b       .Lsmul_loop

.Lsmul_done:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_secp_scalar_mul

/* void mako_secp_scalar_mul_g(SecpJac *dst, const U256 *k). Computes k * G. */
FN_BEGIN mako_secp_scalar_mul_g
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, SYM(mako_secp_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_secp_g_jac))
    bl      SYM(mako_secp_scalar_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_secp_scalar_mul_g

/* void mako_secp_shamir_mul(SecpJac *dst, const U256 *u1, const SecpJac *p1,
 *                           const U256 *u2, const SecpJac *p2).
 * Shamir's simultaneous double-scalar multiplication [u1]P1 + [u2]P2 for public verification. */
FN_BEGIN mako_secp_shamir_mul
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(96), tbl[3]=#160(288: p1,p2,p1+p2), u1_cp=#448(32), u2_cp=#480(32) */
    mov     x19, x0
    mov     x20, x2
    mov     x21, x4
    ldp     x5, x6, [x1, #U256_W0]
    ldp     x7, x8, [x1, #U256_W2]
    stp     x5, x6, [sp, #448]
    stp     x7, x8, [sp, #464]
    ldp     x5, x6, [x3, #U256_W0]
    ldp     x7, x8, [x3, #U256_W2]
    stp     x5, x6, [sp, #480]
    stp     x7, x8, [sp, #496]

    add     x0, sp, #160
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #256
    mov     x1, x21
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #352
    add     x1, sp, #160
    add     x2, sp, #256
    bl      SYM(mako_secp_jac_add)
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_secp_inf_jac))
    ADD_PAGEOFF(x1, SYM(mako_secp_inf_jac))
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)

    mov     x20, #256
.Lsecp_sh_loop:
    cbz     x20, .Lsecp_sh_done
    sub     x20, x20, #1
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_secp_jac_double)
    lsr     x3, x20, #6
    and     x4, x20, #63
    add     x5, sp, #448
    ldr     x6, [x5, x3, lsl #3]
    lsr     x6, x6, x4
    and     x6, x6, #1
    add     x5, sp, #480
    ldr     x7, [x5, x3, lsl #3]
    lsr     x7, x7, x4
    and     x7, x7, #1
    orr     x6, x6, x7, lsl #1
    cbz     x6, .Lsecp_sh_loop
    sub     x6, x6, #1
    add     x6, x6, x6, lsl #1
    add     x2, sp, #160
    add     x2, x2, x6, lsl #5
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_secp_jac_add)
    b       .Lsecp_sh_loop

.Lsecp_sh_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_secp_shamir_mul

/* u64 mako_secp_recover_r(SecpJac *out_r, const U256 *rx, u64 y_parity) -> 1 if on curve. */
FN_BEGIN mako_secp_recover_r
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* y2=#48, neg_y=#80 */
    mov     x19, x0                    /* out_r */
    mov     x20, x1                    /* rx */
    and     x21, x2, #1                /* parity */

    mov     x0, x20
    bl      SYM(mako_secp_fp_is_canonical)
    cbz     x0, .Lrec_r_fail

    /* y2 = rx^3 + 7 */
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_secp_fp_mul)
    add     x0, sp, #48
    add     x1, sp, #48
    ADR_PAGE(x2, SYM(mako_secp_b7))
    ADD_PAGEOFF(x2, SYM(mako_secp_b7))
    bl      SYM(mako_secp_fp_add)

    /* y = sqrt(y2) -> out_r->Y */
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #48
    bl      SYM(mako_secp_fp_sqrt)
    cbz     x0, .Lrec_r_fail

    /* Match y parity in constant time via neg + cmov. */
    add     x0, sp, #80
    add     x1, x19, #SECP_JAC_Y
    bl      SYM(mako_secp_fp_neg)
    ldr     x3, [x19, #SECP_JAC_Y]
    eor     x3, x3, x21
    and     x2, x3, #1
    add     x0, x19, #SECP_JAC_Y
    add     x1, sp, #80
    bl      SYM(mako_secp_fp_cmov)

    /* out_r->X = rx, out_r->Z = 1 */
    ldp     x3, x4, [x20, #U256_W0]
    ldp     x5, x6, [x20, #U256_W2]
    stp     x3, x4, [x19, #SECP_JAC_X]
    stp     x5, x6, [x19, #(SECP_JAC_X + 16)]
    mov     x3, #1
    stp     x3, xzr, [x19, #SECP_JAC_Z]
    stp     xzr, xzr, [x19, #(SECP_JAC_Z + 16)]
    mov     x0, #1
    b       .Lrec_r_done
.Lrec_r_fail:
    mov     x0, #0
.Lrec_r_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_secp_recover_r

/* void mako_secp_pub_to_addr(u8 addr20[20], const SecpAffine *pub).
 * Ethereum address = keccak256(BE(pub.x) || BE(pub.y))[12..31]. */
FN_BEGIN mako_secp_pub_to_addr
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* pub64=#32, digest32=#96 */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #64
    add     x1, x20, #32
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)

    mov     x0, x19
    add     x1, sp, #108               /* digest[12..31] */
    mov     x2, #20
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_secp_pub_to_addr

/* void mako_secp_ecrecover_scalars(U256 *u1, U256 *u2, const U256 *z,
 *                                  const U256 *r, const U256 *s).
 * Computes u1 = (-z * r^-1) mod n and u2 = (s * r^-1) mod n. */
FN_BEGIN mako_secp_ecrecover_scalars
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* rinv=#64, neg_z=#96 */
    mov     x19, x0                    /* u1 */
    mov     x20, x1                    /* u2 */
    mov     x21, x2                    /* z */
    mov     x22, x3                    /* r */
    mov     x23, x4                    /* s */

    add     x0, sp, #64
    mov     x1, x22
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #96
    mov     x1, x21
    mov     x2, #0
    bl      SYM(mako_secp_fn_reduce_once)
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_secp_fn_neg)
    mov     x0, x19
    add     x1, sp, #96
    add     x2, sp, #64
    bl      SYM(mako_secp_fn_mul)
    mov     x0, x20
    mov     x1, x23
    add     x2, sp, #64
    bl      SYM(mako_secp_fn_mul)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_secp_ecrecover_scalars

/* u64 mako_secp_ecrecover_raw(u8 addr20[20], const u8 h[32], const u8 r[32],
 *                             const u8 s[32], u64 recid, u64 enforce_low_s) -> 1 if ok. */
FN_BEGIN mako_secp_ecrecover_raw
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* z=#64, r=#96, s=#128, u1=#160, u2=#192, R=#224, P1=#320, P2=#416, aff=#512 */
    mov     x19, x0                    /* addr20 */
    mov     x20, x4                    /* recid */
    mov     x21, x5                    /* enforce_low_s */
    mov     x22, x2                    /* r_be */
    mov     x23, x3                    /* s_be */

    cmp     x20, #1
    b.hi    .Lecr_fail

    add     x0, sp, #64
    bl      SYM(mako_u256_from_be)     /* z */
    add     x0, sp, #96
    mov     x1, x22
    bl      SYM(mako_u256_from_be)     /* r */
    add     x0, sp, #128
    mov     x1, x23
    bl      SYM(mako_u256_from_be)     /* s */

    /* Require 1 <= r < n and 1 <= s < n; if enforce_low_s != 0, require s <= n/2. */
    add     x0, sp, #96
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lecr_fail
    add     x0, sp, #96
    bl      SYM(mako_secp_fn_is_canonical)
    cbz     x0, .Lecr_fail
    add     x0, sp, #128
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lecr_fail
    add     x0, sp, #128
    bl      SYM(mako_secp_fn_is_canonical)
    cbz     x0, .Lecr_fail
    cbz     x21, .Lecr_rec_r
    add     x0, sp, #128
    bl      SYM(mako_secp_fn_is_high)
    cbnz    x0, .Lecr_fail

.Lecr_rec_r:
    add     x0, sp, #224
    add     x1, sp, #96
    mov     x2, x20
    bl      SYM(mako_secp_recover_r)
    cbz     x0, .Lecr_fail

    add     x0, sp, #160
    add     x1, sp, #192
    add     x2, sp, #64
    add     x3, sp, #96
    add     x4, sp, #128
    bl      SYM(mako_secp_ecrecover_scalars)

    add     x0, sp, #320
    add     x1, sp, #160
    ADR_PAGE(x2, SYM(mako_secp_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_secp_g_jac))
    add     x3, sp, #192
    add     x4, sp, #224
    bl      SYM(mako_secp_shamir_mul)      /* P1 = [u1]G + [u2]R */

    add     x0, sp, #512
    add     x1, sp, #320
    bl      SYM(mako_secp_jac_to_affine)
    cbz     x0, .Lecr_fail

    mov     x0, x19
    add     x1, sp, #512
    bl      SYM(mako_secp_pub_to_addr)
    mov     x0, #1
    b       .Lecr_done
.Lecr_fail:
    mov     x0, #0
.Lecr_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_secp_ecrecover_raw

/* u64 mako_secp_ecrecover_precompile(u8 out32[32], const u8 in128[128]) -> 1 if recovered.
 * EVM precompile 0x01: in128 = hash(32) || v(32 BE) || r(32) || s(32).
 * Accepts v in {27, 28}; writes 12 zero bytes || addr20 to out32 and returns 1 on success. */
FN_BEGIN mako_secp_ecrecover_precompile
    /* Validate v: in[32..62] must be 0 and in[63] in {27, 28}. */
    ldp     x2, x3, [x1, #32]
    ldr     x4, [x1, #48]
    ldr     x5, [x1, #56]
    orr     x2, x2, x3
    orr     x2, x2, x4
    rev     x5, x5                     /* big-endian last 8 bytes of v */
    sub     x6, x5, #27
    cmp     x6, #1
    b.hi    .Lecp_fail
    cbnz    x2, .Lecp_fail

    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0

    add     x0, x19, #12               /* addr20 */
    /* x1 already points to hash (in + 0) */
    add     x2, x1, #64                /* r */
    add     x3, x1, #96                /* s */
    mov     x4, x6                     /* recid = v - 27 in {0, 1} */
    mov     x5, #0                     /* precompile 0x01 allows high-s per Yellow Paper */
    bl      SYM(mako_secp_ecrecover_raw)
    cbz     x0, .Lecp_ret
    str     xzr, [x19, #0]
    str     wzr, [x19, #8]
    mov     x0, #1
.Lecp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lecp_fail:
    mov     x0, #0
    ret
FN_END mako_secp_ecrecover_precompile

/* u64 mako_secp_ecdsa_sign(u8 sig65[65], const u8 h[32], const u8 priv[32],
 *                          const u8 k[32]) -> 1 if valid signature produced else 0.
 * Produces EIP-2 low-s normalized signature sig65 = BE(r) || BE(s) || v (v in {27, 28}). */
FN_BEGIN mako_secp_ecdsa_sign
    stp     x29, x30, [sp, #-416]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* z=#48, priv=#80, k=#112, r=#144, s=#176, neg_s=#208, R_jac=#240, R_aff=#336 */
    mov     x19, x0                    /* sig65 */
    mov     x20, x2                    /* priv_be */
    mov     x21, x3                    /* k_be */

    add     x0, sp, #48
    bl      SYM(mako_u256_from_be)     /* z */
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_u256_from_be)     /* priv */
    add     x0, sp, #112
    mov     x1, x21
    bl      SYM(mako_u256_from_be)     /* k */

    /* Validate 1 <= priv < n and 1 <= k < n. */
    add     x0, sp, #80
    bl      SYM(mako_secp_fn_is_valid_scalar)
    cbz     x0, .Lsign_fail
    add     x0, sp, #112
    bl      SYM(mako_secp_fn_is_valid_scalar)
    cbz     x0, .Lsign_fail

    /* R = k * G -> affine (Rx, Ry), r = Rx mod n */
    add     x0, sp, #240
    add     x1, sp, #112
    bl      SYM(mako_secp_scalar_mul_g)
    add     x0, sp, #336
    add     x1, sp, #240
    bl      SYM(mako_secp_jac_to_affine)
    cbz     x0, .Lsign_fail
    add     x0, sp, #144
    add     x1, sp, #336
    mov     x2, #0
    bl      SYM(mako_secp_fn_reduce_once)
    add     x0, sp, #144
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lsign_fail

    /* s = k^-1 * (z_mod_n + r * priv) mod n */
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, #0
    bl      SYM(mako_secp_fn_reduce_once)
    add     x0, sp, #176
    add     x1, sp, #144
    add     x2, sp, #80
    bl      SYM(mako_secp_fn_mul)
    add     x0, sp, #176
    add     x1, sp, #48
    add     x2, sp, #176
    bl      SYM(mako_secp_fn_add)
    add     x0, sp, #208
    add     x1, sp, #112
    bl      SYM(mako_secp_fn_inv)
    add     x0, sp, #176
    add     x1, sp, #176
    add     x2, sp, #208
    bl      SYM(mako_secp_fn_mul)
    add     x0, sp, #176
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lsign_fail

    /* EIP-2 low-s normalization (constant-time) and recovery id v in {27, 28}. */
    add     x0, sp, #176
    bl      SYM(mako_secp_fn_is_high)
    mov     x22, x0                    /* high in {0, 1} */
    add     x0, sp, #208
    add     x1, sp, #176
    bl      SYM(mako_secp_fn_neg)
    add     x0, sp, #176
    add     x1, sp, #208
    mov     x2, x22
    bl      SYM(mako_secp_fp_cmov)

    ldr     x3, [sp, #368]             /* Ry limb 0 */
    and     x3, x3, #1
    eor     x3, x3, x22                /* recid = (Ry & 1) ^ high */
    add     w3, w3, #27                /* v in {27, 28} */
    strb    w3, [x19, #64]
    mov     x0, x19
    add     x1, sp, #144
    bl      SYM(mako_u256_to_be)
    add     x0, x19, #32
    add     x1, sp, #176
    bl      SYM(mako_u256_to_be)
    mov     x0, #1
    b       .Lsign_done
.Lsign_fail:
    mov     x0, #0
.Lsign_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #416
    ret
FN_END mako_secp_ecdsa_sign
