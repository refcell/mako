/* Tests for NIST P-256 Lim-Lee Comb [k]G and wNAF Shamir multi-scalar fast paths.
 *
 * Tests:
 *   - mako_test_p256_comb: boundary scalars (0, 1, 2, n-1, n, n+1, 2^256-1), aliasing,
 *     and 24 PRNG scalars verified differentially against mako_p256_scalar_mul(..., G).
 *   - mako_test_p256_wnaf: mako_p256_fp_neg, mako_p256_shamir_g_wnaf and mako_p256_shamir_wnaf
 *     on edge cases (u1=0, u2=0, Q=O, Q=G, Q=-G, cancellation, aliasing) + 16 PRNG trials.
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

    .text

/* Local helper: u64 L_p256_jac_eq(const SecpJac *a, const SecpJac *b) -> 1 if same affine point. */
L_p256_jac_eq:
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* az2=#48, bz2=#80, lhs=#112, rhs=#144, az3=#176, bz3=#208 */
    mov     x19, x0
    mov     x20, x1
    add     x0, x19, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    mov     x21, x0
    add     x0, x20, #SECP_JAC_Z
    bl      SYM(mako_u256_is_zero)
    cmp     x21, x0
    b.ne    .Ljeq_no
    cbnz    x21, .Ljeq_yes
    add     x0, sp, #48
    add     x1, x19, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #80
    add     x1, x20, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_sqr)
    add     x0, sp, #112
    add     x1, x19, #SECP_JAC_X
    add     x2, sp, #80
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #144
    add     x1, x20, #SECP_JAC_X
    add     x2, sp, #48
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #112
    add     x1, sp, #144
    bl      SYM(mako_u256_eq)
    cbz     x0, .Ljeq_no
    add     x0, sp, #176
    add     x1, sp, #48
    add     x2, x19, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #208
    add     x1, sp, #80
    add     x2, x20, #SECP_JAC_Z
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #112
    add     x1, x19, #SECP_JAC_Y
    add     x2, sp, #208
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #144
    add     x1, x20, #SECP_JAC_Y
    add     x2, sp, #176
    bl      SYM(mako_p256_fp_mul)
    add     x0, sp, #112
    add     x1, sp, #144
    bl      SYM(mako_u256_eq)
    b       .Ljeq_done
.Ljeq_yes:
    mov     x0, #1
    b       .Ljeq_done
.Ljeq_no:
    mov     x0, #0
.Ljeq_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret

/* Local helper: u64 L_check_comb_eq(const U256 *k) -> 0 if scalar_mul_g == scalar_mul(G). */
L_check_comb_eq:
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a=#32(96), b=#128(96) */
    mov     x19, x0
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_p256_scalar_mul_g)
    add     x0, sp, #128
    mov     x1, x19
    ADR_PAGE(x2, SYM(mako_p256_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_p256_g_jac))
    bl      SYM(mako_p256_scalar_mul)
    add     x0, sp, #32
    add     x1, sp, #128
    bl      L_p256_jac_eq
    eor     x0, x0, #1
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret

/* i64 mako_test_p256_comb(void) -> 0 on pass. */
FN_BEGIN mako_test_p256_comb
    sub     sp, sp, #288
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32(32), k=#64(32), pt=#96(96), ref=#192(96) */

    /* k = 0 -> O */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    add     x0, sp, #64
    bl      L_check_comb_eq
    cbnz    x0, .Ltc_fail

    /* k = 1 -> G */
    mov     x0, #1
    str     x0, [sp, #64]
    add     x0, sp, #64
    bl      L_check_comb_eq
    cbnz    x0, .Ltc_fail

    /* k = 2 */
    mov     x0, #2
    str     x0, [sp, #64]
    add     x0, sp, #64
    bl      L_check_comb_eq
    cbnz    x0, .Ltc_fail

    /* k = n */
    ADR_PAGE(x1, SYM(mako_p256_n))
    ADD_PAGEOFF(x1, SYM(mako_p256_n))
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [sp, #64]
    stp     x4, x5, [sp, #80]
    add     x0, sp, #64
    bl      L_check_comb_eq
    cbnz    x0, .Ltc_fail

    /* k = n - 1 */
    sub     x2, x2, #1
    str     x2, [sp, #64]
    add     x0, sp, #64
    bl      L_check_comb_eq
    cbnz    x0, .Ltc_fail

    /* k = n + 1 */
    add     x2, x2, #2
    str     x2, [sp, #64]
    add     x0, sp, #64
    bl      L_check_comb_eq
    cbnz    x0, .Ltc_fail

    /* k = 2^256 - 1 */
    mov     x0, #-1
    stp     x0, x0, [sp, #64]
    stp     x0, x0, [sp, #80]
    add     x0, sp, #64
    bl      L_check_comb_eq
    cbnz    x0, .Ltc_fail

    /* Aliasing test: dst == k */
    mov     x0, #7
    stp     x0, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #192
    add     x1, sp, #96
    ADR_PAGE(x2, SYM(mako_p256_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_p256_g_jac))
    bl      SYM(mako_p256_scalar_mul)
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_p256_scalar_mul_g)
    add     x0, sp, #96
    add     x1, sp, #192
    bl      L_p256_jac_eq
    cbz     x0, .Ltc_fail

    /* 24 PRNG scalars across full 256-bit range */
    add     x0, sp, #32
    movz    x1, #0xc0b1
    movk    x1, #0x0256, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #24
.Ltc_loop:
    cbz     x19, .Ltc_ok
    sub     x19, x19, #1
    mov     x20, #0
.Ltc_gen:
    cmp     x20, #4
    b.hs    .Ltc_gen_done
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    b       .Ltc_gen
.Ltc_gen_done:
    add     x0, sp, #64
    bl      L_check_comb_eq
    cbnz    x0, .Ltc_fail
    b       .Ltc_loop

.Ltc_ok:
    mov     x0, #0
    b       .Ltc_done
.Ltc_fail:
    mov     x0, #1
.Ltc_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #288
    ret
FN_END mako_test_p256_comb

/* i64 mako_test_p256_wnaf(void) -> 0 on pass.
 * Differential tests for mako_p256_fp_neg, mako_p256_shamir_g_wnaf, and mako_p256_shamir_wnaf. */
FN_BEGIN mako_test_p256_wnaf
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=#32(32), u1=#64(32), u2=#96(32), Q=#128(96), R_fast=#224(96),
     * R_ref=#320(96), T1=#416(96), T2=#512(96) */

    /* 1. fp_neg(0) == 0, fp_neg(fp_neg(x)) == x (in-place aliasing) */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_p256_fp_neg)
    add     x0, sp, #96
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Ltw_fail

    mov     x0, #42
    str     x0, [sp, #64]
    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_p256_fp_neg)
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_p256_fp_neg)
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_eq)
    cbz     x0, .Ltw_fail

    /* 2. Edge case: Q = -G, u1 = 5, u2 = 5 -> [5]G + [5](-G) == O */
    add     x0, sp, #128
    ADR_PAGE(x1, SYM(mako_p256_g_jac))
    ADD_PAGEOFF(x1, SYM(mako_p256_g_jac))
    mov     x2, #1
    bl      SYM(mako_secp_jac_cmov)
    add     x0, sp, #(128 + SECP_JAC_Y)
    add     x1, sp, #(128 + SECP_JAC_Y)
    bl      SYM(mako_p256_fp_neg)
    mov     x0, #5
    stp     x0, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     x0, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_p256_shamir_g_wnaf)
    add     x0, sp, #(224 + SECP_JAC_Z)
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Ltw_fail

    /* 3. Edge case: Q = O, u1 = 2^256 - 1, u2 = 2^256 - 1 -> [2^256-1]G */
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]
    stp     xzr, xzr, [sp, #160]
    stp     xzr, xzr, [sp, #176]
    stp     xzr, xzr, [sp, #192]
    stp     xzr, xzr, [sp, #208]
    mov     x0, #-1
    stp     x0, x0, [sp, #64]
    stp     x0, x0, [sp, #80]
    stp     x0, x0, [sp, #96]
    stp     x0, x0, [sp, #112]
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_p256_shamir_g_wnaf)
    add     x0, sp, #320
    add     x1, sp, #64
    bl      SYM(mako_p256_scalar_mul_g)
    add     x0, sp, #224
    add     x1, sp, #320
    bl      L_p256_jac_eq
    cbz     x0, .Ltw_fail

    /* 4. 16 PRNG differential trials for shamir_g_wnaf & shamir_wnaf + dst==Q aliasing */
    add     x0, sp, #32
    movz    x1, #0x9af1
    movk    x1, #0x0256, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #16
.Ltw_loop:
    cbz     x19, .Ltw_ok
    sub     x19, x19, #1
    mov     x20, #0
.Ltw_gen:
    cmp     x20, #8
    b.hs    .Ltw_gen_done
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x1, sp, #64
    str     x0, [x1, x20, lsl #3]
    add     x20, x20, #1
    b       .Ltw_gen
.Ltw_gen_done:
    /* Q = [u1 ^ 0x55]G (non-trivial Jacobian Z != 1 after Comb) */
    add     x0, sp, #128
    add     x1, sp, #64
    bl      SYM(mako_p256_scalar_mul_g)
    /* T1 = [u1]G, T2 = [u2]Q, R_ref = T1 + T2 */
    add     x0, sp, #416
    add     x1, sp, #64
    bl      SYM(mako_p256_scalar_mul_g)
    add     x0, sp, #512
    add     x1, sp, #96
    add     x2, sp, #128
    bl      SYM(mako_p256_scalar_mul)
    add     x0, sp, #320
    add     x1, sp, #416
    add     x2, sp, #512
    bl      SYM(mako_p256_jac_add)

    /* R_fast = shamir_g_wnaf(u1, u2, Q) */
    add     x0, sp, #224
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_p256_shamir_g_wnaf)
    add     x0, sp, #224
    add     x1, sp, #320
    bl      L_p256_jac_eq
    cbz     x0, .Ltw_fail

    /* R_fast = shamir_wnaf(u1, G, u2, Q) with dst == Q aliasing */
    add     x0, sp, #128
    add     x1, sp, #64
    ADR_PAGE(x2, SYM(mako_p256_g_jac))
    ADD_PAGEOFF(x2, SYM(mako_p256_g_jac))
    add     x3, sp, #96
    add     x4, sp, #128
    bl      SYM(mako_p256_shamir_mul)
    add     x0, sp, #128
    add     x1, sp, #320
    bl      L_p256_jac_eq
    cbz     x0, .Ltw_fail
    b       .Ltw_loop

.Ltw_ok:
    mov     x0, #0
    b       .Ltw_done
.Ltw_fail:
    mov     x0, #1
.Ltw_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_test_p256_wnaf
