/* Pure AArch64 BN254 G2 twist, Optimal Ate Pairing, and EIP-197 precompile 0x08.
 *
 * Twist curve E'(F_p2): y^2 = x^3 + b', where b' = 3 / (9 + i).
 * G2Aff = 128B (x: Fp2 at #0, y: Fp2 at #64, Montgomery F_p).
 * EIP-197 G2 wire order (128B BE): x_im(32) || x_re(32) || y_im(32) || y_re(32).
 *
 * Register ABI (AAPCS64):
 *   void mako_bn254_g2_frob_p(G2Aff *dst, const G2Aff *Q)
 *   void mako_bn254_g2_slope_dbl(Fp2 *lam, const G2Aff *T)
 *   void mako_bn254_g2_slope_add(Fp2 *lam, const G2Aff *T, const G2Aff *Q)
 *   void mako_bn254_g2_step_with_slope(G2Aff *T, const G2Aff *Q, const Fp2 *lam)
 *   void mako_bn254_g2_line_eval(Fp12 *line, const G2Aff *T, const Fp2 *lam, const SecpAffine *Pm)
 *   void mako_bn254_g2_line_step(G2Aff *T, Fp12 *f, const G2Aff *Q, const SecpAffine *Pm, u64 dbl)
 *   u64  mako_bn254_g2_add_aff(G2Aff *dst, const G2Aff *p, u64 pi, const G2Aff *q, u64 qi)
 *   u64  mako_bn254_g2_in_subgroup(const G2Aff *Q) -> 1 if r*Q == O else 0
 *   u64  mako_bn254_g2_from_be(G2Aff *out, u64 *is_inf, const u8 in128[128]) -> 1 if valid else 0
 *   void mako_bn254_miller_loop(Fp12 *out, const SecpAffine *P_m, const G2Aff *Q)
 *   void mako_bn254_final_exp_easy(Fp12 *dst, const Fp12 *f)
 *   void mako_bn254_fe_hard_powers(Fp12 *out4, const Fp12 *m)
 *   void mako_bn254_final_exp_hard(Fp12 *dst, const Fp12 *m)
 *   void mako_bn254_final_exp(Fp12 *dst, const Fp12 *f)
 *   i64  mako_bn254_ecpairing_precompile(u8 out32[32], const u8 *in, u64 in_len)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* Twist parameter b' = 3 / (9 + i) in Montgomery F_p2 (64B). */
.globl SYM(mako_bn254_b_twist_m)
SYM(mako_bn254_b_twist_m):
    .quad 0x3bf938e377b802a8, 0x020b1b273633535d, 0x26b7edf049755260, 0x2514c6324384a86d
    .quad 0x38e7ecccd1dcff67, 0x65f0b37d93ce0d3e, 0xd749d0dd22ac00aa, 0x0141b9ce4a688d4d

/* Group order r = 21888242871839275222246405745257275088548364400416034343698204186575808495617 */
.globl SYM(mako_bn254_r)
SYM(mako_bn254_r):
    .quad 0x43e1f593f0000001, 0x2833e84879b97091
    .quad 0xb85045b68181585d, 0x30644e72e131a029

/* void mako_bn254_g2_frob_p(G2Aff *dst, const G2Aff *Q).
 * Untwisted Frobenius pi_p on G2: (conj(x)*g12, conj(y)*g13). Alias-safe. */
FN_BEGIN mako_bn254_g2_frob_p
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    bl      SYM(mako_bn254_fp2_conj)
    mov     x0, x19
    mov     x1, x19
    ADR_PAGE(x2, SYM(mako_bn254_frob_g12))
    ADD_PAGEOFF(x2, SYM(mako_bn254_frob_g12))
    bl      SYM(mako_bn254_fp2_mul)

    add     x0, x19, #64
    add     x1, x20, #64
    bl      SYM(mako_bn254_fp2_conj)
    add     x0, x19, #64
    add     x1, x19, #64
    ADR_PAGE(x2, SYM(mako_bn254_frob_g13))
    ADD_PAGEOFF(x2, SYM(mako_bn254_frob_g13))
    bl      SYM(mako_bn254_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_g2_frob_p

/* void mako_bn254_g2_slope_dbl(Fp2 *lam, const G2Aff *T). Computes 3*Tx^2 / (2*Ty). */
FN_BEGIN mako_bn254_g2_slope_dbl
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* num=#32(64), den=#96(64) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp2_add)    /* 2*Tx^2 */
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp2_add)    /* 3*Tx^2 */

    add     x0, sp, #96
    add     x1, x20, #64
    add     x2, x20, #64
    bl      SYM(mako_bn254_fp2_add)    /* 2*Ty */
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_bn254_fp2_inv)

    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #96
    bl      SYM(mako_bn254_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_bn254_g2_slope_dbl

/* void mako_bn254_g2_slope_add(Fp2 *lam, const G2Aff *T, const G2Aff *Q). (Qy-Ty)/(Qx-Tx). */
FN_BEGIN mako_bn254_g2_slope_add
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* num=#48(64), den=#112(64) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    add     x1, x21, #64
    add     x2, x20, #64
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #112
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bn254_fp2_inv)

    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_mul)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_bn254_g2_slope_add

/* void mako_bn254_g2_step_with_slope(G2Aff *T, const G2Aff *Q, const Fp2 *lam).
 * Updates T = (x3, y3) where x3 = lam^2 - Tx - Qx, y3 = lam*(Tx - x3) - Ty. Alias-safe. */
FN_BEGIN mako_bn254_g2_step_with_slope
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* x3=#48(64), tmp=#112(64) */
    mov     x19, x0                    /* T */
    mov     x20, x1                    /* Q */
    mov     x21, x2                    /* lam */

    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x19
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_sub)    /* x3 */

    add     x0, sp, #112
    mov     x1, x19
    add     x2, sp, #48
    bl      SYM(mako_bn254_fp2_sub)    /* Tx - x3 */
    add     x0, sp, #112
    mov     x1, x21
    add     x2, sp, #112
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, x19, #64
    add     x1, sp, #112
    add     x2, x19, #64
    bl      SYM(mako_bn254_fp2_sub)    /* T.y = y3 */

    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)/* T.x = x3 */

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_bn254_g2_step_with_slope

/* void mako_bn254_g2_line_eval(Fp12 *line, const G2Aff *T, const Fp2 *lam, const SecpAffine *Pm).
 * Evaluates sparse D-type twist line at P_m: c0=(Py,0,0), c1=(-lam*Px, lam*Tx - Ty, 0). */
FN_BEGIN mako_bn254_g2_line_eval
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                    /* line (384B) */
    mov     x20, x1                    /* T */
    mov     x21, x2                    /* lam */
    mov     x22, x3                    /* P_m (Px at #0, Py at #32) */

    mov     x1, #384
    bl      SYM(mako_sha256_zero_bytes)

    /* line.c0.c0.c0 = Py */
    mov     x0, x19
    add     x1, x22, #32
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    /* line.c1.c0 = -lam * Px (scalar F_p mul on both F_p2 components) */
    add     x0, x19, #192
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #192
    add     x1, x19, #192
    bl      SYM(mako_bn254_fp_neg)
    add     x0, x19, #224
    add     x1, x21, #32
    mov     x2, x22
    bl      SYM(mako_bn254_fp_mul)
    add     x0, x19, #224
    add     x1, x19, #224
    bl      SYM(mako_bn254_fp_neg)

    /* line.c1.c1 = lam * Tx - Ty */
    add     x0, x19, #256
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, x19, #256
    add     x1, x19, #256
    add     x2, x20, #64
    bl      SYM(mako_bn254_fp2_sub)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bn254_g2_line_eval

/* void mako_bn254_g2_line_step(G2Aff *T, Fp12 *f, const G2Aff *Q, const SecpAffine *Pm, u64 dbl).
 * Computes tangent (dbl!=0) or chord (dbl==0) line at P_m, updates T, and sets f *= line. */
FN_BEGIN mako_bn254_g2_line_step
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* lam=#64(64), line=#128(384) */
    mov     x19, x0                    /* T */
    mov     x20, x1                    /* f */
    mov     x21, x2                    /* Q */
    mov     x22, x3                    /* P_m */
    mov     x23, x4                    /* dbl */

    cbz     x23, .Lgls_add
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_bn254_g2_slope_dbl)
    b       .Lgls_eval
.Lgls_add:
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, x21
    bl      SYM(mako_bn254_g2_slope_add)
.Lgls_eval:
    add     x0, sp, #128
    mov     x1, x19
    add     x2, sp, #64
    mov     x3, x22
    bl      SYM(mako_bn254_g2_line_eval)

    mov     x0, x19
    cmp     x23, #0
    csel    x1, x19, x21, ne
    add     x2, sp, #64
    bl      SYM(mako_bn254_g2_step_with_slope)

    mov     x0, x20
    mov     x1, x20
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp12_mul_by_034)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_bn254_g2_line_step

/* u64 mako_bn254_g2_add_aff(G2Aff *dst, const G2Aff *p, u64 pi, const G2Aff *q, u64 qi) -> inf.
 * Complete affine addition on E'(F_p2) handling infinity, doubling, and negation. Alias-safe. */
FN_BEGIN mako_bn254_g2_add_aff
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* lam=#48(64), tmp=#112(128) */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* p */
    mov     x21, x3                    /* q */

    cbnz    x2, .Lg2a_ret_q
    cbnz    x4, .Lg2a_ret_p

    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_bn254_fp2_eq)
    cbz     x0, .Lg2a_chord

    /* p.x == q.x: if p.y == q.y and p.y != 0 -> double; else infinity. */
    add     x0, x20, #64
    add     x1, x21, #64
    bl      SYM(mako_bn254_fp2_eq)
    cbz     x0, .Lg2a_inf
    add     x0, x20, #64
    bl      SYM(mako_bn254_fp2_is_zero)
    cbnz    x0, .Lg2a_inf
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_bn254_g2_slope_dbl)
    b       .Lg2a_step

.Lg2a_chord:
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_g2_slope_add)
.Lg2a_step:
    add     x0, sp, #112
    mov     x1, x20
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #112
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_bn254_g2_step_with_slope)
    mov     x0, x19
    add     x1, sp, #112
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, #0
    b       .Lg2a_done

.Lg2a_ret_q:
    cbnz    x4, .Lg2a_inf
    mov     x0, x19
    mov     x1, x21
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, #0
    b       .Lg2a_done
.Lg2a_ret_p:
    mov     x0, x19
    mov     x1, x20
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, #0
    b       .Lg2a_done
.Lg2a_inf:
    mov     x0, #1
.Lg2a_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_bn254_g2_add_aff

/* u64 mako_bn254_g2_in_subgroup_aff(const G2Aff *Q) -> 1 iff r * Q == O (affine reference). */
FN_BEGIN mako_bn254_g2_in_subgroup_aff
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc[128] at [sp, #64] */
    mov     x19, x0                    /* Q */
    ADR_PAGE(x20, SYM(mako_bn254_r))
    ADD_PAGEOFF(x20, SYM(mako_bn254_r))
    mov     x21, #254                  /* bit counter (r is 254 bits) */
    mov     x22, #1                    /* acc_inf = 1 */

.Lg2sg_loop:
    cbz     x21, .Lg2sg_done
    sub     x21, x21, #1
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x22
    add     x3, sp, #64
    mov     x4, x22
    bl      SYM(mako_bn254_g2_add_aff)
    mov     x22, x0
    lsr     x3, x21, #6
    ldr     x4, [x20, x3, lsl #3]
    and     x5, x21, #63
    lsr     x4, x4, x5
    tbz     x4, #0, .Lg2sg_loop
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x22
    mov     x3, x19
    mov     x4, #0
    bl      SYM(mako_bn254_g2_add_aff)
    mov     x22, x0
    b       .Lg2sg_loop

.Lg2sg_done:
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_g2_in_subgroup_aff

/* u64 mako_bn254_g2_in_subgroup(const G2Aff *Q) -> 1 iff Q in G2 (fast Frobenius check). */
FN_BEGIN mako_bn254_g2_in_subgroup
    b       SYM(mako_bn254_g2_in_subgroup_fast)
FN_END mako_bn254_g2_in_subgroup

/* u64 mako_bn254_g2_from_be(G2Aff *out, u64 *is_inf, const u8 in128[128]) -> 1 if valid G2.
 * EIP-197 decoding: [x_im, x_re, y_im, y_re], all < p, curve eq y^2 = x^3 + b', subgroup r*Q=O. */
FN_BEGIN mako_bn254_g2_from_be
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* raw[4x32] at #48 (x_re=#48, x_im=#80, y_re=#112, y_im=#144), lhs=#176(64), rhs=#240(64) */
    mov     x19, x0                    /* out (G2Aff) */
    mov     x20, x1                    /* is_inf */
    mov     x21, x2                    /* in128 */

    /* EIP-197 wire order: x_im at #0, x_re at #32, y_im at #64, y_re at #96. */
    add     x0, sp, #80
    mov     x1, x21
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #48
    add     x1, x21, #32
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #144
    add     x1, x21, #64
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #112
    add     x1, x21, #96
    bl      SYM(mako_u256_from_be)

    /* Validate all 4 F_p coordinates < p. */
    mov     x22, #0
.Lg2fb_chk:
    cmp     x22, #4
    b.hs    .Lg2fb_inf_chk
    add     x0, sp, #48
    add     x0, x0, x22, lsl #5
    bl      SYM(mako_bn254_fp_is_canonical)
    cbz     x0, .Lg2fb_err
    add     x22, x22, #1
    b       .Lg2fb_chk

.Lg2fb_inf_chk:
    add     x0, sp, #48
    bl      SYM(mako_bn254_fp2_is_zero)
    mov     x22, x0
    add     x0, sp, #112
    bl      SYM(mako_bn254_fp2_is_zero)
    and     x0, x0, x22
    cbz     x0, .Lg2fb_finite
    mov     x3, #1
    str     x3, [x20]
    mov     x0, #1
    b       .Lg2fb_done

.Lg2fb_finite:
    str     xzr, [x20]
    mov     x22, #0
.Lg2fb_mont:
    cmp     x22, #4
    b.hs    .Lg2fb_curve
    add     x0, x19, x22, lsl #5
    add     x1, sp, #48
    add     x1, x1, x22, lsl #5
    bl      SYM(mako_bn254_fp_to_mont)
    add     x22, x22, #1
    b       .Lg2fb_mont

.Lg2fb_curve:
    add     x0, sp, #176
    add     x1, x19, #64
    bl      SYM(mako_bn254_fp2_sqr)    /* y^2 */
    add     x0, sp, #240
    mov     x1, x19
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #240
    add     x1, sp, #240
    mov     x2, x19
    bl      SYM(mako_bn254_fp2_mul)    /* x^3 */
    add     x0, sp, #240
    add     x1, sp, #240
    ADR_PAGE(x2, SYM(mako_bn254_b_twist_m))
    ADD_PAGEOFF(x2, SYM(mako_bn254_b_twist_m))
    bl      SYM(mako_bn254_fp2_add)    /* x^3 + b' */
    add     x0, sp, #176
    add     x1, sp, #240
    bl      SYM(mako_bn254_fp2_eq)
    cbz     x0, .Lg2fb_err

    /* EIP-197 mandatory G2 subgroup check: r * Q == O. */
    mov     x0, x19
    bl      SYM(mako_bn254_g2_in_subgroup)
    b       .Lg2fb_done

.Lg2fb_err:
    mov     x0, #0
.Lg2fb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_bn254_g2_from_be

/* void mako_bn254_miller_loop_aff(Fp12 *out, const SecpAffine *P_m, const G2Aff *Q).
 * Reference affine Optimal Ate Miller loop for 6u + 2 + two Frobenius line steps. */
FN_BEGIN mako_bn254_miller_loop_aff
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* T=#64(128), Q1=#192(128), Q2=#320(128) */
    mov     x19, x0                    /* out (Fp12) */
    mov     x20, x1                    /* P_m (64B Montgomery affine) */
    mov     x21, x2                    /* Q (128B G2Aff) */

    /* out = 1_Fp12 = (R1, 0, ..., 0); T = Q. */
    mov     x1, #384
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x1, SYM(mako_bn254_r1))
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)

    /* Low 64 bits of 6u + 2 = 0x9d797039be763ba8 (bit 64 was leading 1). */
    movz    x22, #0x3ba8
    movk    x22, #0xbe76, lsl #16
    movk    x22, #0x7039, lsl #32
    movk    x22, #0x9d79, lsl #48
    mov     x23, #64
.Lml_loop:
    cbz     x23, .Lml_frob
    sub     x23, x23, #1
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_bn254_fp12_sqr)
    add     x0, sp, #64
    mov     x1, x19
    add     x2, sp, #64
    mov     x3, x20
    mov     x4, #1
    bl      SYM(mako_bn254_g2_line_step)
    lsr     x3, x22, x23
    tbz     x3, #0, .Lml_loop
    add     x0, sp, #64
    mov     x1, x19
    mov     x2, x21
    mov     x3, x20
    mov     x4, #0
    bl      SYM(mako_bn254_g2_line_step)
    b       .Lml_loop

.Lml_frob:
    /* Q1 = pi_p(Q), Q2 = -pi_p(Q1). */
    add     x0, sp, #192
    mov     x1, x21
    bl      SYM(mako_bn254_g2_frob_p)
    add     x0, sp, #320
    add     x1, sp, #192
    bl      SYM(mako_bn254_g2_frob_p)
    add     x0, sp, #(320 + 64)
    add     x1, sp, #(320 + 64)
    bl      SYM(mako_bn254_fp2_neg)

    add     x0, sp, #64
    mov     x1, x19
    add     x2, sp, #192
    mov     x3, x20
    mov     x4, #0
    bl      SYM(mako_bn254_g2_line_step)
    add     x0, sp, #64
    mov     x1, x19
    add     x2, sp, #320
    mov     x3, x20
    mov     x4, #0
    bl      SYM(mako_bn254_g2_line_step)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_bn254_miller_loop_aff

/* void mako_bn254_miller_loop(Fp12 *out, const SecpAffine *P_m, const G2Aff *Q).
 * Dispatches to inversion-free homogeneous projective NAF(6u+2) Miller loop. */
FN_BEGIN mako_bn254_miller_loop
    b       SYM(mako_bn254_miller_loop_proj)
FN_END mako_bn254_miller_loop

/* void mako_bn254_final_exp_easy(Fp12 *dst, const Fp12 *f).
 * Computes f^((p^6 - 1)*(p^2 + 1)) in F_p12. Alias-safe. */
FN_BEGIN mako_bn254_final_exp_easy
    sub     sp, sp, #800
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* f1=#32(384), f2=#416(384) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bn254_fp12_conj)
    add     x0, sp, #416
    mov     x1, x20
    bl      SYM(mako_bn254_fp12_inv)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #416
    bl      SYM(mako_bn254_fp12_mul)   /* f1 = f^(p^6 - 1) */

    add     x0, sp, #416
    add     x1, sp, #32
    bl      SYM(mako_bn254_fp12_frob_p2)       /* f2 = f1^(p^2) */

    mov     x0, x19
    add     x1, sp, #416
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp12_mul)   /* dst = f1^(p^2 + 1) */

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #800
    ret
FN_END mako_bn254_final_exp_easy

/* void mako_bn254_fe_hard_powers(Fp12 out4[4], const Fp12 *m).
 * Computes Fuentes-Castaneda powers (m^l0, m^l1, m^l2, m^l3) into out4[0..3] (1536B). */
FN_BEGIN mako_bn254_fe_hard_powers
    sub     sp, sp, #2336
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* B=#32, C=#416, D=#800, E=#1184, F=#1568, G=#1952 (6 * 384 = 2304B) */
    mov     x19, x0                    /* out4[4] */
    mov     x20, x1                    /* m */

    /* A = m^(2u) -> out4[0] scratch; B = A^2 (#32); C = A*B (#416) */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bn254_fp12_pow_u_cyc)
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_bn254_fp12_cyclotomic_sqr)   /* A */
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bn254_fp12_cyclotomic_sqr)   /* B */
    add     x0, sp, #416
    mov     x1, x19
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp12_mul)   /* C */

    /* D = C^u (#800); E = D^2 (#1184); F = E^u (#1568) */
    add     x0, sp, #800
    add     x1, sp, #416
    bl      SYM(mako_bn254_fp12_pow_u_cyc)
    add     x0, sp, #1184
    add     x1, sp, #800
    bl      SYM(mako_bn254_fp12_cyclotomic_sqr)
    add     x0, sp, #1568
    add     x1, sp, #1184
    bl      SYM(mako_bn254_fp12_pow_u_cyc)

    /* G = F*D (#1952); H = G*B -> out4[1] (m^l1) */
    add     x0, sp, #1952
    add     x1, sp, #1568
    add     x2, sp, #800
    bl      SYM(mako_bn254_fp12_mul)
    add     x0, x19, #384
    add     x1, sp, #1952
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp12_mul)   /* out4[1] = H = m^l1 */

    /* out4[2] = G*C = m^l2 */
    add     x0, x19, #768
    add     x1, sp, #1952
    add     x2, sp, #416
    bl      SYM(mako_bn254_fp12_mul)

    /* out4[3] = H * conj(m) = m^l3 */
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bn254_fp12_conj)
    add     x0, x19, #1152
    add     x1, x19, #384
    add     x2, sp, #32
    bl      SYM(mako_bn254_fp12_mul)

    /* out4[0] = F * E * C * m = m^l0 */
    mov     x0, x19
    add     x1, sp, #1568
    add     x2, sp, #1184
    bl      SYM(mako_bn254_fp12_mul)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #416
    bl      SYM(mako_bn254_fp12_mul)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_bn254_fp12_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2336
    ret
FN_END mako_bn254_fe_hard_powers

/* void mako_bn254_final_exp_hard(Fp12 *dst, const Fp12 *m).
 * Combines Fuentes-Castaneda powers with Frobenius maps: l0 * l1^p * l2^(p^2) * l3^(p^3). */
FN_BEGIN mako_bn254_final_exp_hard
    sub     sp, sp, #1568
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* out4[4] at #32: l0=#32, l1=#416, l2=#800, l3=#1184 (1536B) */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_bn254_fe_hard_powers)

    /* l1 = l1^p */
    add     x0, sp, #416
    add     x1, sp, #416
    bl      SYM(mako_bn254_fp12_frob_p)
    /* l2 = l2^(p^2) */
    add     x0, sp, #800
    add     x1, sp, #800
    bl      SYM(mako_bn254_fp12_frob_p2)
    /* l3 = l3^(p^3) */
    add     x0, sp, #1184
    add     x1, sp, #1184
    bl      SYM(mako_bn254_fp12_frob_p3)

    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #416
    bl      SYM(mako_bn254_fp12_mul)
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #800
    bl      SYM(mako_bn254_fp12_mul)
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #1184
    bl      SYM(mako_bn254_fp12_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1568
    ret
FN_END mako_bn254_final_exp_hard

/* void mako_bn254_final_exp(Fp12 *dst, const Fp12 *f). Alias-safe. */
FN_BEGIN mako_bn254_final_exp
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_bn254_final_exp_easy)
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_bn254_final_exp_hard)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_final_exp

/* u64 mako_bn254_rem192(u64 len) -> len % 192. */
FN_BEGIN mako_bn254_rem192
    mov     x1, #192
    udiv    x2, x0, x1
    msub    x0, x2, x1, x0
    ret
FN_END mako_bn254_rem192

/* i64 mako_bn254_ecpairing_precompile(u8 out32[32], const u8 *in, u64 in_len).
 * EIP-197 precompile 0x08: in_len must be multiple of 192B; outputs 32B BE 1 (ok) or 0. */
FN_BEGIN mako_bn254_ecpairing_precompile
    sub     sp, sp, #1088
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* acc=#64(384), tmp=#448(384), P=#832(96), Q=#928(128), q_inf=#1056(8) */
    mov     x19, x0                    /* out32 */
    mov     x20, x1                    /* in */
    mov     x21, x2                    /* in_len */

    mov     x0, x21
    bl      SYM(mako_bn254_rem192)
    cbnz    x0, .Lecp_err

    /* Initialize acc = 1_Fp12. */
    add     x0, sp, #64
    mov     x1, #384
    bl      SYM(mako_sha256_zero_bytes)
    add     x0, sp, #64
    ADR_PAGE(x1, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x1, SYM(mako_bn254_r1))
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    mov     x22, #0                    /* byte offset */
.Lecp_loop:
    cmp     x22, x21
    b.hs    .Lecp_fin
    sub     x3, x21, x22
    cmp     x3, #192
    b.lo    .Lecp_err

    /* Validate P_i (64B) and Q_i (128B) unconditionally per EIP-197. */
    add     x0, sp, #832
    add     x1, x20, x22
    bl      SYM(mako_bn254_g1_from_be)
    cbz     x0, .Lecp_err
    add     x0, sp, #928
    add     x1, sp, #1056
    add     x2, x20, x22
    add     x2, x2, #64
    bl      SYM(mako_bn254_g2_from_be)
    cbz     x0, .Lecp_err

    /* Skip Miller loop if either P_i or Q_i is point at infinity. */
    add     x0, sp, #(832 + SECP_JAC_Z)
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lecp_next
    ldr     x0, [sp, #1056]
    cbnz    x0, .Lecp_next

    add     x0, sp, #448
    add     x1, sp, #832
    add     x2, sp, #928
    bl      SYM(mako_bn254_miller_loop)
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #448
    bl      SYM(mako_bn254_fp12_mul)

.Lecp_next:
    add     x22, x22, #192
    b       .Lecp_loop

.Lecp_fin:
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bn254_final_exp)
    add     x0, sp, #64
    bl      SYM(mako_bn254_fp12_is_one)
    mov     x1, x0
    mov     x2, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1088
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
    strb    w1, [x2, #31]
    mov     x0, #MAKO_OK
    ret

.Lecp_err:
    mov     x0, #MAKO_ERR_CRYPTO
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1088
    ret
FN_END mako_bn254_ecpairing_precompile
