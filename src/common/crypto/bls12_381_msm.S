/*
 * BLS12-381 Fast Bowe G1 Subgroup Check & EIP-2537 Signed-Digit Pippenger MSM (0x0c / 0x0e).
 *
 * Pure AArch64 assembly, zero heap allocation, bounded stack frames for arbitrary k >= 1:
 *   - mako_bls_g1_in_subgroup_fast: Bowe/Scott GLV endomorphism check [x^2]P + sigma(P) == O
 *     using [|x|]([|x|]P) (126D + 11A vs 256D + 256A: ~7x faster G1 subgroup validation).
 *   - mako_bls_msm_recode4: exact signed 4-bit window recoding (digits in [-8, +7], top carry
 *     in {0, 1}), halving bucket count from 15 to 8.
 *   - mako_bls_g1_madd / mako_bls_g2_madd: non-CT mixed Jacobian+affine addition (madd-2007-bl,
 *     7M + 4S vs 14M + 9S complete CT add; 0M when bucket is empty).
 *   - mako_bls_g1_add_var / mako_bls_g2_add_var: non-CT complete Jacobian addition (11M + 5S;
 *     0M when either operand is infinity).
 *   - mako_bls_g1msm_pippenger / mako_bls_g2msm_pippenger: chunked c=4 signed Pippenger MSM
 *     (M=128 G1 / M=64 G2 per chunk, small k<4 direct madd fast path, full EIP-2537 validation).
 */

#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 4
/* Montgomery cube root of unity beta1 in F_p: sigma(P) = (beta1*x, y) = [-x^2]P. */
.Lbls_g1_beta1:
    .quad 0x30f1361b798a64e8, 0xf3b8ddab7ece5a2a, 0x16a8ca3ac61577f7
    .quad 0xc26a2ff874fd029b, 0x3636b76660701c6e, 0x051ba4ab241b6160

.text

/* ============================================================================
 * 1. Fast Bowe/Scott BLS12-381 G1 subgroup check: [x^2]P + sigma(P) == O
 * ============================================================================ */

/* void mako_bls_g1_mul_x_abs(BlsG1Jac *dst, const BlsG1Jac *p).
 * Computes [|x|]p where |x| = 0xd201000000010000 (63 doublings + 5 additions). Alias-safe. */
FN_BEGIN mako_bls_g1_mul_x_abs
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#48(144), base=#192(144) */
    mov     x19, x0
    add     x0, sp, #192
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #48
    add     x1, sp, #192
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)

    movz    x20, #0x0000
    movk    x20, #0x0001, lsl #16
    movk    x20, #0xd201, lsl #48      /* |x| = 0xd201000000010000 */
    mov     x21, #63                   /* bit 63 already loaded in acc */
.Lg1x_loop:
    cbz     x21, .Lg1x_done
    sub     x21, x21, #1
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_bls_g1_double)
    lsr     x3, x20, x21
    tbz     x3, #0, .Lg1x_loop
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #192
    bl      SYM(mako_bls_g1_add_var)
    b       .Lg1x_loop
.Lg1x_done:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #336
    ret
FN_END mako_bls_g1_mul_x_abs

/* u64 mako_bls_g1_in_subgroup_fast(const BlsG1Jac *p) -> 1 iff p in G1[r].
 * Exact Bowe criterion: (x^2 + sigma)(P) == O since (x^2+sigma)(x^2+sigma^2) = r. */
FN_BEGIN mako_bls_g1_in_subgroup_fast
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t=#32(144), sig=#176(144) */
    mov     x19, x0

    /* sig = (beta1 * p.X, p.Y, p.Z) */
    add     x0, sp, #176
    mov     x1, x19
    ADR_PAGE(x2, .Lbls_g1_beta1)
    ADD_PAGEOFF(x2, .Lbls_g1_beta1)
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #224
    add     x1, x19, #48
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)

    /* t = [x^2]p = [|x|]([|x|]p) */
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bls_g1_mul_x_abs)
    add     x0, sp, #32
    add     x1, sp, #32
    bl      SYM(mako_bls_g1_mul_x_abs)

    /* Check [x^2]p + sigma(p) == O (Z == 0). */
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #176
    bl      SYM(mako_bls_g1_add_var)
    add     x0, sp, #128               /* t.Z */
    bl      SYM(mako_bls_fp_is_zero)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_bls_g1_in_subgroup_fast

/* ============================================================================
 * 2. Exact signed 4-bit window scalar recoder (0-frame leaf)
 * ============================================================================ */

/* u64 mako_bls_msm_recode4(u8 out64[64], const u64 s[4]) -> top_carry in {0, 1}.
 * Encodes each 4-bit window w=0..63 as byte = (mag << 1) | neg where mag in 0..8,
 * neg in {0, 1}, byte == 0 iff digit == 0, and sum_{w=0..63} d_w*16^w + carry*2^256 == s. */
FN_BEGIN mako_bls_msm_recode4
    mov     x2, #0                     /* carry in {0, 1} */
    mov     x3, #0                     /* w in 0..63 */
.Lrc4_loop:
    cmp     x3, #64
    b.hs    .Lrc4_done
    lsr     x4, x3, #4                 /* limb index 0..3 */
    ldr     x5, [x1, x4, lsl #3]
    and     x6, x3, #15
    lsl     x6, x6, #2                 /* bit shift 0..60 */
    lsr     x5, x5, x6
    and     x5, x5, #15
    add     x5, x5, x2                 /* val in 0..16 */
    cmp     x5, #8
    b.lo    .Lrc4_pos
    mov     x7, #16
    sub     x7, x7, x5                 /* mag = 16 - val in 0..8 */
    mov     x2, #1                     /* carry = 1 */
    cbz     x7, .Lrc4_zero             /* val == 16 => digit 0, carry 1 */
    lsl     x7, x7, #1
    orr     x7, x7, #1                 /* (mag << 1) | 1 */
    b       .Lrc4_store
.Lrc4_zero:
    mov     x7, #0
    b       .Lrc4_store
.Lrc4_pos:
    lsl     x7, x5, #1                 /* (mag << 1) | 0 */
    mov     x2, #0
.Lrc4_store:
    strb    w7, [x0, x3]
    add     x3, x3, #1
    b       .Lrc4_loop
.Lrc4_done:
    mov     x0, x2
    ret
FN_END mako_bls_msm_recode4

/* ============================================================================
 * 3. BLS12-381 G1 variable-time complete add, mixed madd-2007-bl, & Pippenger
 * ============================================================================ */

/* void mako_bls_g1_add_var(BlsG1Jac *dst, const BlsG1Jac *p, const BlsG1Jac *q).
 * Variable-time complete Jacobian G1 addition (0M on O, 11M+5S general). Alias-safe. */
FN_BEGIN mako_bls_g1_add_var
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* vars=#48(288): U1=#48, S1=#96, H=#144, R=#192, Z1=#240, Z2=#288 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, x21, #96               /* q.Z */
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1av_ret_p

    add     x0, x20, #96               /* p.Z */
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1av_ret_q

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_g1_add_prep)
    add     x0, sp, #144               /* H */
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1av_h_zero

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_bls_g1_add_core)
    b       .Lg1av_done

.Lg1av_h_zero:
    add     x0, sp, #192               /* R */
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1av_dbl
    mov     x0, x19
    mov     x1, #144
    bl      SYM(mako_bytes_zero)
    b       .Lg1av_done
.Lg1av_dbl:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_g1_double)
    b       .Lg1av_done
.Lg1av_ret_p:
    cmp     x19, x20
    b.eq    .Lg1av_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)
    b       .Lg1av_done
.Lg1av_ret_q:
    cmp     x19, x21
    b.eq    .Lg1av_done
    mov     x0, x19
    mov     x1, x21
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)
.Lg1av_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #336
    ret
FN_END mako_bls_g1_add_var

/* void mako_bls_g1_madd_core(BlsG1Jac *dst, const BlsG1Jac *p, const u64 vars[18]).
 * vars = {Z1Z1(#0), H(#48), r(#96)} with H != 0. Reads all of p before writing dst (alias-safe). */
FN_BEGIN mako_bls_g1_madd_core
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* HH=#48, I=#96, J=#144, V=#192, T0=#240, T1=#288 (each 48B) */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* p */
    mov     x21, x2                    /* vars */

    add     x0, sp, #48                /* HH = H^2 */
    add     x1, x21, #48
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #96                /* I = 4*HH */
    add     x1, sp, #48
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #96
    add     x1, sp, #96
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #144               /* J = H * I */
    add     x1, x21, #48
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #192               /* V = p.X * I */
    mov     x1, x20
    add     x2, sp, #96
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #240               /* T0 = 2 * p.Y * J */
    add     x1, x20, #48
    add     x2, sp, #144
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #240
    add     x1, sp, #240
    add     x2, sp, #240
    bl      SYM(mako_bls_fp_add)
    add     x0, sp, #288               /* T1 = p.Z + H */
    add     x1, x20, #96
    add     x2, x21, #48
    bl      SYM(mako_bls_fp_add)

    /* All reads of p finished; now write dst.Z, dst.X, dst.Y. */
    add     x0, x19, #96               /* dst.Z = (p.Z + H)^2 - Z1Z1 - HH */
    add     x1, sp, #288
    bl      SYM(mako_bls_fp_sqr)
    add     x0, x19, #96
    add     x1, x19, #96
    mov     x2, x21
    bl      SYM(mako_bls_fp_sub)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_sub)

    mov     x0, x19                    /* dst.X = r^2 - J - 2*V */
    add     x1, x21, #96
    bl      SYM(mako_bls_fp_sqr)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #144
    bl      SYM(mako_bls_fp_sub)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #192
    bl      SYM(mako_bls_fp_sub)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #192
    bl      SYM(mako_bls_fp_sub)

    add     x0, sp, #288               /* T1 = V - dst.X */
    add     x1, sp, #192
    mov     x2, x19
    bl      SYM(mako_bls_fp_sub)
    add     x0, x19, #48               /* dst.Y = r*(V - dst.X) - 2*p.Y*J */
    add     x1, x21, #96
    add     x2, sp, #288
    bl      SYM(mako_bls_fp_mul)
    add     x0, x19, #48
    add     x1, x19, #48
    add     x2, sp, #240
    bl      SYM(mako_bls_fp_sub)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #336
    ret
FN_END mako_bls_g1_madd_core

/* void mako_bls_g1_madd(BlsG1Jac *dst, const BlsG1Jac *p, const BlsG1Aff *q).
 * Variable-time mixed Jacobian + finite affine addition (madd-2007-bl, 7M+4S). Alias-safe. */
FN_BEGIN mako_bls_g1_madd
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* vars=#48(144): Z1Z1=#48, H=#96, r=#144; tmp0=#192(48), tmp1=#240(48) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, x20, #96               /* p.Z == 0 => copy (q.x, q.y, R1) */
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1ma_pinf

    add     x0, sp, #48                /* Z1Z1 = p.Z^2 */
    add     x1, x20, #96
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #192               /* U2 = q.x * Z1Z1 */
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #240               /* T = q.y * p.Z */
    add     x1, x21, #48
    add     x2, x20, #96
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #240               /* S2 = q.y * p.Z * Z1Z1 */
    add     x1, sp, #240
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_mul)
    add     x0, sp, #96                /* H = U2 - p.X */
    add     x1, sp, #192
    mov     x2, x20
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #144               /* r = 2 * (S2 - p.Y) */
    add     x1, sp, #240
    add     x2, x20, #48
    bl      SYM(mako_bls_fp_sub)
    add     x0, sp, #144
    add     x1, sp, #144
    add     x2, sp, #144
    bl      SYM(mako_bls_fp_add)

    add     x0, sp, #96                /* H == 0? */
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1ma_h_zero

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_bls_g1_madd_core)
    b       .Lg1ma_done

.Lg1ma_h_zero:
    add     x0, sp, #144               /* r == 0 => double(p), else O */
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1ma_dbl
    mov     x0, x19
    mov     x1, #144
    bl      SYM(mako_bytes_zero)
    b       .Lg1ma_done
.Lg1ma_dbl:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_g1_double)
    b       .Lg1ma_done
.Lg1ma_pinf:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #96
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
.Lg1ma_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_bls_g1_madd

/* void mako_bls_g1_scalar_mul_var(BlsG1Jac *dst, const BlsG1Jac *p_norm, const u64 s[4]).
 * Fast variable-time scalar mul for p_norm from from_pad128 (Z==0 or Z==R1). Alias-safe. */
FN_BEGIN mako_bls_g1_scalar_mul_var
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* acc=#64(144), sc=#208(32) */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* p_norm (first 96B = affine if Z != 0) */
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [sp, #208]
    stp     x5, x6, [sp, #224]

    add     x0, sp, #64
    mov     x1, #144
    bl      SYM(mako_bytes_zero)
    add     x0, x20, #96
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1sv_done

    mov     x21, #256
    mov     x22, #0                    /* seen non-zero bit flag */
.Lg1sv_loop:
    cbz     x21, .Lg1sv_done
    sub     x21, x21, #1
    cbz     x22, .Lg1sv_chk
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bls_g1_double)
.Lg1sv_chk:
    lsr     x3, x21, #6
    add     x4, sp, #208
    ldr     x5, [x4, x3, lsl #3]
    and     x6, x21, #63
    lsr     x5, x5, x6
    tbz     x5, #0, .Lg1sv_loop
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_bls_g1_madd)
    mov     x22, #1
    b       .Lg1sv_loop
.Lg1sv_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #144
    bl      SYM(mako_sha256_copy_bytes)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_bls_g1_scalar_mul_var

/* u64 mako_bls_g1_msm_load_chunk(BlsG1Aff *pts, u8 *digs, u64 top_mask[2],
 *                                const u8 *in, u64 n) -> 1 if all valid else 0.
 * Precondition: 1 <= n <= 128. Validates every point (curve + subgroup) even if scalar == 0. */
FN_BEGIN mako_bls_g1_msm_load_chunk
    stp     x29, x30, [sp, #-272]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* tmp_jac=#80(144), sc=#224(32) */
    mov     x19, x0                    /* pts (n * 96B) */
    mov     x20, x1                    /* digs (n * 64B) */
    mov     x21, x2                    /* top_mask[2] */
    mov     x22, x3                    /* in (n * 160B) */
    mov     x26, x4                    /* n (<= 128) */
    mov     x23, #0                    /* j */
    mov     x24, #0                    /* top_lo */
    mov     x25, #0                    /* top_hi */
.Lg1lc_loop:
    cmp     x23, x26
    b.hs    .Lg1lc_ok
    mov     x3, #160
    mul     x3, x23, x3
    add     x1, x22, x3                /* in + j*160 */
    add     x0, sp, #80
    mov     x2, #1                     /* subgroup check required */
    bl      SYM(mako_bls_g1_from_pad128)
    cbz     x0, .Lg1lc_err

    add     x0, sp, #176               /* tmp_jac.Z */
    bl      SYM(mako_bls_fp_is_zero)
    cbnz    x0, .Lg1lc_inf

    /* Finite point: store affine (96B) and recode 256-bit scalar. */
    add     x3, x23, x23, lsl #1
    add     x0, x19, x3, lsl #5        /* pts + j*96 */
    add     x1, sp, #80
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)

    mov     x3, #160
    mul     x3, x23, x3
    add     x1, x22, x3
    add     x1, x1, #128
    add     x0, sp, #224
    bl      SYM(mako_u256_from_be)

    add     x0, x20, x23, lsl #6       /* digs + j*64 */
    add     x1, sp, #224
    bl      SYM(mako_bls_msm_recode4)
    cbz     x0, .Lg1lc_next
    mov     x4, #1
    lsl     x4, x4, x23
    tst     x23, #64
    orr     x5, x24, x4
    csel    x24, x24, x5, ne
    orr     x6, x25, x4
    csel    x25, x6, x25, ne
    b       .Lg1lc_next

.Lg1lc_inf:
    add     x0, x20, x23, lsl #6
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
.Lg1lc_next:
    add     x23, x23, #1
    b       .Lg1lc_loop

.Lg1lc_ok:
    stp     x24, x25, [x21, #0]
    mov     x0, #1
    b       .Lg1lc_done
.Lg1lc_err:
    mov     x0, #0
.Lg1lc_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #272
    ret
FN_END mako_bls_g1_msm_load_chunk

/* void mako_bls_g1_msm_scatter(BlsG1Jac buckets[8], const BlsG1Aff *pts,
 *                              const u8 *digs, u64 n, u64 w).
 * Clears buckets[0..7] and adds +/-pts[j] into buckets[|d|-1] for window w in 0..63. */
FN_BEGIN mako_bls_g1_msm_scatter
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* neg_q=#80(96) */
    mov     x19, x0                    /* buckets (8*144 = 1152B) */
    mov     x20, x1                    /* pts (n*96B) */
    mov     x21, x2                    /* digs (n*64B) */
    mov     x22, x3                    /* n */
    mov     x23, x4                    /* w in 0..63 */

    mov     x0, x19
    mov     x1, #1152
    bl      SYM(mako_bytes_zero)

    mov     x24, #0                    /* j */
.Lg1sc_loop:
    cmp     x24, x22
    b.hs    .Lg1sc_done
    add     x3, x21, x24, lsl #6
    ldrb    w25, [x3, x23]
    cbz     w25, .Lg1sc_next
    lsr     x4, x25, #1
    sub     x4, x4, #1                 /* b = mag - 1 in 0..7 */
    cmp     x4, #8
    b.hs    .Lg1sc_next                /* defensive bound */
    add     x5, x4, x4, lsl #3
    add     x26, x19, x5, lsl #4       /* &buckets[b] (b * 144) */

    add     x6, x24, x24, lsl #1
    add     x2, x20, x6, lsl #5        /* &pts[j] (j * 96) */
    tbz     w25, #0, .Lg1sc_madd

    /* Negative digit: neg_q = (pts[j].x, -pts[j].y) */
    mov     x25, x2
    add     x0, sp, #80
    mov     x1, x25
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #128
    add     x1, x25, #48
    bl      SYM(mako_bls_fp_neg)
    add     x2, sp, #80
.Lg1sc_madd:
    mov     x0, x26
    mov     x1, x26
    bl      SYM(mako_bls_g1_madd)
.Lg1sc_next:
    add     x24, x24, #1
    b       .Lg1sc_loop
.Lg1sc_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_bls_g1_msm_scatter

/* void mako_bls_g1_msm_reduce(BlsG1Jac *acc, const BlsG1Jac buckets[8]).
 * Computes acc += sum_{b=0..7} (b+1) * buckets[b] via running-sum triangle reduction. */
FN_BEGIN mako_bls_g1_msm_reduce
    stp     x29, x30, [sp, #-336]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* run=#48(144), win=#192(144) */
    mov     x19, x0                    /* acc */
    mov     x20, x1                    /* buckets[8] */

    add     x0, sp, #48
    mov     x1, #288
    bl      SYM(mako_bytes_zero)

    mov     x21, #8
.Lg1rd_loop:
    cbz     x21, .Lg1rd_done
    sub     x21, x21, #1
    add     x3, x21, x21, lsl #3
    add     x2, x20, x3, lsl #4        /* &buckets[b] */
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_bls_g1_add_var)
    add     x0, sp, #192
    add     x1, sp, #192
    add     x2, sp, #48
    bl      SYM(mako_bls_g1_add_var)
    b       .Lg1rd_loop
.Lg1rd_done:
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #192
    bl      SYM(mako_bls_g1_add_var)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #336
    ret
FN_END mako_bls_g1_msm_reduce

/* u64 mako_bls_g1_msm_chunk(BlsG1Jac *total, const u8 *in, u64 n) -> 1 if ok else 0.
 * Signed c=4 Pippenger chunk for 1 <= n <= 128 pairs. Adds chunk MSM into *total. */
FN_BEGIN mako_bls_g1_msm_chunk
    sub     sp, sp, #6, lsl #12        /* 24576B frame */
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* top_mask=#96(16), acc=#112(144), buckets=#256(1152), pts=#4096(12288), digs=#16384(8192) */
    mov     x19, x0                    /* total */
    mov     x20, x1                    /* in */
    mov     x21, x2                    /* n (1..128) */

    add     x0, sp, #1, lsl #12        /* pts */
    add     x1, sp, #4, lsl #12        /* digs */
    add     x2, sp, #96                /* top_mask */
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_bls_g1_msm_load_chunk)
    cbz     x0, .Lg1ck_err

    add     x0, sp, #112               /* acc = O */
    mov     x1, #144
    bl      SYM(mako_bytes_zero)

    /* Top carry window w = 64 (digits in {0, 1}). */
    ldp     x23, x24, [sp, #96]        /* top_lo, top_hi */
    mov     x22, #0
.Lg1ck_top:
    cmp     x22, x21
    b.hs    .Lg1ck_wins
    tst     x22, #64
    csel    x3, x24, x23, ne
    lsr     x3, x3, x22
    tbz     x3, #0, .Lg1ck_top_next
    add     x0, sp, #112
    add     x1, sp, #112
    add     x4, x22, x22, lsl #1
    add     x5, sp, #1, lsl #12
    add     x2, x5, x4, lsl #5
    bl      SYM(mako_bls_g1_madd)
.Lg1ck_top_next:
    add     x22, x22, #1
    b       .Lg1ck_top

.Lg1ck_wins:
    mov     x22, #64
.Lg1ck_wloop:
    cbz     x22, .Lg1ck_fin
    sub     x22, x22, #1
    /* 4 doublings: acc *= 16 */
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bls_g1_double)
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bls_g1_double)
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bls_g1_double)
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bls_g1_double)

    add     x0, sp, #256               /* buckets */
    add     x1, sp, #1, lsl #12        /* pts */
    add     x2, sp, #4, lsl #12        /* digs */
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_bls_g1_msm_scatter)
    add     x0, sp, #112
    add     x1, sp, #256
    bl      SYM(mako_bls_g1_msm_reduce)
    b       .Lg1ck_wloop

.Lg1ck_fin:
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #112
    bl      SYM(mako_bls_g1_add_var)
    mov     x0, #1
    b       .Lg1ck_done
.Lg1ck_err:
    mov     x0, #0
.Lg1ck_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #6, lsl #12
    ret
FN_END mako_bls_g1_msm_chunk

/* i64 mako_bls_g1msm_pippenger(u8 out128[128], const u8 *in, u64 in_len).
 * EIP-2537 0x0c BLS12_G1MSM: k >= 1 pairs of 160B -> 128B. */
FN_BEGIN mako_bls_g1msm_pippenger
    cbz     x2, .Lg1mp_bad
    stp     x29, x30, [sp, #-384]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* acc=#64(144), pt=#208(144), sc=#352(32) */
    mov     x19, x0                    /* out128 */
    mov     x20, x1                    /* in */
    mov     x21, x2                    /* in_len */

    mov     x0, x21
    bl      SYM(mako_bls_rem160)
    cbnz    x0, .Lg1mp_err

    add     x0, sp, #64
    mov     x1, #144
    bl      SYM(mako_bytes_zero)

    mov     x22, #0                    /* byte offset */
.Lg1mp_loop:
    cmp     x22, x21
    b.hs    .Lg1mp_ok
    sub     x3, x21, x22               /* rem bytes */
    cmp     x3, #160
    b.lo    .Lg1mp_err
    cmp     x3, #640                   /* < 4 pairs: direct madd scalar_mul_var */
    b.lo    .Lg1mp_small

    mov     x4, #160
    udiv    x2, x3, x4                 /* pairs remaining >= 4 */
    cmp     x2, #128
    mov     x5, #128
    csel    x2, x5, x2, hi             /* n = min(rem_pairs, 128) */
    mul     x23, x2, x4                /* chunk bytes = n * 160 */
    add     x0, sp, #64
    add     x1, x20, x22
    bl      SYM(mako_bls_g1_msm_chunk)
    cbz     x0, .Lg1mp_err
    add     x22, x22, x23
    b       .Lg1mp_loop

.Lg1mp_small:
    add     x0, sp, #208
    add     x1, x20, x22
    mov     x2, #1
    bl      SYM(mako_bls_g1_from_pad128)
    cbz     x0, .Lg1mp_err
    add     x0, sp, #352
    add     x1, x20, x22
    add     x1, x1, #128
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #208
    add     x1, sp, #208
    add     x2, sp, #352
    bl      SYM(mako_bls_g1_scalar_mul_var)
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #208
    bl      SYM(mako_bls_g1_add_var)
    add     x22, x22, #160
    b       .Lg1mp_loop

.Lg1mp_ok:
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_bls_g1_to_pad128)
    mov     x0, #MAKO_OK
    b       .Lg1mp_ret
.Lg1mp_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lg1mp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #384
    ret
.Lg1mp_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_bls_g1msm_pippenger

/* ============================================================================
 * 4. BLS12-381 G2 variable-time complete add, mixed madd-2007-bl, & Pippenger
 * ============================================================================ */

/* void mako_bls_g2_add_var(BlsG2Jac *dst, const BlsG2Jac *p, const BlsG2Jac *q).
 * Variable-time complete Jacobian G2 addition (0M on O, 11M+5S general). Alias-safe. */
FN_BEGIN mako_bls_g2_add_var
    sub     sp, sp, #624
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* vars=#48(576): U1=#48, S1=#144, H=#240, R=#336, Z1=#432, Z2=#528 */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, x21, #192              /* q.Z */
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2av_ret_p

    add     x0, x20, #192              /* p.Z */
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2av_ret_q

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_g2_add_prep)
    add     x0, sp, #240               /* H */
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2av_h_zero

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_bls_g2_add_core)
    b       .Lg2av_done

.Lg2av_h_zero:
    add     x0, sp, #336               /* R */
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2av_dbl
    mov     x0, x19
    mov     x1, #288
    bl      SYM(mako_bytes_zero)
    b       .Lg2av_done
.Lg2av_dbl:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_g2_double)
    b       .Lg2av_done
.Lg2av_ret_p:
    cmp     x19, x20
    b.eq    .Lg2av_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    b       .Lg2av_done
.Lg2av_ret_q:
    cmp     x19, x21
    b.eq    .Lg2av_done
    mov     x0, x19
    mov     x1, x21
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
.Lg2av_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #624
    ret
FN_END mako_bls_g2_add_var

/* void mako_bls_g2_madd_core(BlsG2Jac *dst, const BlsG2Jac *p, const u64 vars[36]).
 * vars = {Z1Z1(#0), H(#96), r(#192)} with H != 0. Alias-safe dst == p. */
FN_BEGIN mako_bls_g2_madd_core
    sub     sp, sp, #624
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* HH=#48, I=#144, J=#240, V=#336, T0=#432, T1=#528 (each 96B) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48                /* HH = H^2 */
    add     x1, x21, #96
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #144               /* I = 4*HH */
    add     x1, sp, #48
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #144
    add     x1, sp, #144
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #240               /* J = H * I */
    add     x1, x21, #96
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #336               /* V = p.X * I */
    mov     x1, x20
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #432               /* T0 = 2 * p.Y * J */
    add     x1, x20, #96
    add     x2, sp, #240
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #432
    add     x1, sp, #432
    add     x2, sp, #432
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #528               /* T1 = p.Z + H */
    add     x1, x20, #192
    add     x2, x21, #96
    bl      SYM(mako_bls_fp2_add)

    /* All reads of p finished; now write dst.Z, dst.X, dst.Y. */
    add     x0, x19, #192              /* dst.Z = (p.Z + H)^2 - Z1Z1 - HH */
    add     x1, sp, #528
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, x19, #192
    add     x1, x19, #192
    mov     x2, x21
    bl      SYM(mako_bls_fp2_sub)
    add     x0, x19, #192
    add     x1, x19, #192
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_sub)

    mov     x0, x19                    /* dst.X = r^2 - J - 2*V */
    add     x1, x21, #192
    bl      SYM(mako_bls_fp2_sqr)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #240
    bl      SYM(mako_bls_fp2_sub)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #336
    bl      SYM(mako_bls_fp2_sub)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #336
    bl      SYM(mako_bls_fp2_sub)

    add     x0, sp, #528               /* T1 = V - dst.X */
    add     x1, sp, #336
    mov     x2, x19
    bl      SYM(mako_bls_fp2_sub)
    add     x0, x19, #96               /* dst.Y = r*(V - dst.X) - 2*p.Y*J */
    add     x1, x21, #192
    add     x2, sp, #528
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, sp, #432
    bl      SYM(mako_bls_fp2_sub)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #624
    ret
FN_END mako_bls_g2_madd_core

/* void mako_bls_g2_madd(BlsG2Jac *dst, const BlsG2Jac *p, const BlsG2Aff *q).
 * Variable-time mixed Jacobian + finite affine G2 addition (madd-2007-bl, 7M+4S). Alias-safe. */
FN_BEGIN mako_bls_g2_madd
    sub     sp, sp, #528
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* vars=#48(288): Z1Z1=#48, H=#144, r=#240; tmp0=#336(96), tmp1=#432(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, x20, #192              /* p.Z == 0 => copy (q.x, q.y, (R1, 0)) */
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2ma_pinf

    add     x0, sp, #48                /* Z1Z1 = p.Z^2 */
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #336               /* U2 = q.x * Z1Z1 */
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #432               /* T = q.y * p.Z */
    add     x1, x21, #96
    add     x2, x20, #192
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #432               /* S2 = q.y * p.Z * Z1Z1 */
    add     x1, sp, #432
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #144               /* H = U2 - p.X */
    add     x1, sp, #336
    mov     x2, x20
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #240               /* r = 2 * (S2 - p.Y) */
    add     x1, sp, #432
    add     x2, x20, #96
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #240
    add     x1, sp, #240
    add     x2, sp, #240
    bl      SYM(mako_bls_fp2_add)

    add     x0, sp, #144               /* H == 0? */
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2ma_h_zero

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_bls_g2_madd_core)
    b       .Lg2ma_done

.Lg2ma_h_zero:
    add     x0, sp, #240               /* r == 0 => double(p), else O */
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2ma_dbl
    mov     x0, x19
    mov     x1, #288
    bl      SYM(mako_bytes_zero)
    b       .Lg2ma_done
.Lg2ma_dbl:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_g2_double)
    b       .Lg2ma_done
.Lg2ma_pinf:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #192
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #240
    mov     x1, #48
    bl      SYM(mako_bytes_zero)
.Lg2ma_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #528
    ret
FN_END mako_bls_g2_madd

/* void mako_bls_g2_scalar_mul_var(BlsG2Jac *dst, const BlsG2Jac *p_norm, const u64 s[4]).
 * Fast variable-time G2 scalar mul for p_norm from from_pad256 (Z==0 or Z==(R1,0)). Alias-safe. */
FN_BEGIN mako_bls_g2_scalar_mul_var
    stp     x29, x30, [sp, #-384]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* acc=#64(288), sc=#352(32) */
    mov     x19, x0
    mov     x20, x1
    ldp     x3, x4, [x2, #0]
    ldp     x5, x6, [x2, #16]
    stp     x3, x4, [sp, #352]
    stp     x5, x6, [sp, #368]

    add     x0, sp, #64
    mov     x1, #288
    bl      SYM(mako_bytes_zero)
    add     x0, x20, #192
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2sv_done

    mov     x21, #256
    mov     x22, #0
.Lg2sv_loop:
    cbz     x21, .Lg2sv_done
    sub     x21, x21, #1
    cbz     x22, .Lg2sv_chk
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_double)
.Lg2sv_chk:
    lsr     x3, x21, #6
    add     x4, sp, #352
    ldr     x5, [x4, x3, lsl #3]
    and     x6, x21, #63
    lsr     x5, x5, x6
    tbz     x5, #0, .Lg2sv_loop
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_bls_g2_madd)
    mov     x22, #1
    b       .Lg2sv_loop
.Lg2sv_done:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #384
    ret
FN_END mako_bls_g2_scalar_mul_var

/* u64 mako_bls_g2_msm_load_chunk(BlsG2Aff *pts, u8 *digs, u64 *top_mask,
 *                                const u8 *in, u64 n) -> 1 if all valid else 0.
 * Precondition: 1 <= n <= 64. Validates every point (curve + subgroup) even if scalar == 0. */
FN_BEGIN mako_bls_g2_msm_load_chunk
    stp     x29, x30, [sp, #-400]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* tmp_jac=#80(288), sc=#368(32) */
    mov     x19, x0                    /* pts (n * 192B) */
    mov     x20, x1                    /* digs (n * 64B) */
    mov     x21, x2                    /* top_mask (u64*) */
    mov     x22, x3                    /* in (n * 288B) */
    mov     x26, x4                    /* n (<= 64) */
    mov     x23, #0                    /* j */
    mov     x24, #0                    /* top_bits */
.Lg2lc_loop:
    cmp     x23, x26
    b.hs    .Lg2lc_ok
    mov     x3, #288
    mul     x3, x23, x3
    add     x1, x22, x3                /* in + j*288 */
    add     x0, sp, #80
    mov     x2, #1                     /* subgroup check required */
    bl      SYM(mako_bls_g2_from_pad256)
    cbz     x0, .Lg2lc_err

    add     x0, sp, #272               /* tmp_jac.Z */
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lg2lc_inf

    add     x3, x23, x23, lsl #1
    add     x0, x19, x3, lsl #6        /* pts + j*192 */
    add     x1, sp, #80
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)

    mov     x3, #288
    mul     x3, x23, x3
    add     x1, x22, x3
    add     x1, x1, #256
    add     x0, sp, #368
    bl      SYM(mako_u256_from_be)

    add     x0, x20, x23, lsl #6       /* digs + j*64 */
    add     x1, sp, #368
    bl      SYM(mako_bls_msm_recode4)
    cbz     x0, .Lg2lc_next
    mov     x4, #1
    lsl     x4, x4, x23
    orr     x24, x24, x4
    b       .Lg2lc_next

.Lg2lc_inf:
    add     x0, x20, x23, lsl #6
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
.Lg2lc_next:
    add     x23, x23, #1
    b       .Lg2lc_loop

.Lg2lc_ok:
    str     x24, [x21, #0]
    mov     x0, #1
    b       .Lg2lc_done
.Lg2lc_err:
    mov     x0, #0
.Lg2lc_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #400
    ret
FN_END mako_bls_g2_msm_load_chunk

/* void mako_bls_g2_msm_scatter(BlsG2Jac buckets[8], const BlsG2Aff *pts,
 *                              const u8 *digs, u64 n, u64 w).
 * Clears buckets[0..7] and adds +/-pts[j] into buckets[|d|-1] for window w in 0..63. */
FN_BEGIN mako_bls_g2_msm_scatter
    stp     x29, x30, [sp, #-272]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* neg_q=#80(192) */
    mov     x19, x0                    /* buckets (8*288 = 2304B) */
    mov     x20, x1                    /* pts (n*192B) */
    mov     x21, x2                    /* digs (n*64B) */
    mov     x22, x3                    /* n */
    mov     x23, x4                    /* w in 0..63 */

    mov     x0, x19
    mov     x1, #2304
    bl      SYM(mako_bytes_zero)

    mov     x24, #0                    /* j */
.Lg2sc_loop:
    cmp     x24, x22
    b.hs    .Lg2sc_done
    add     x3, x21, x24, lsl #6
    ldrb    w25, [x3, x23]
    cbz     w25, .Lg2sc_next
    lsr     x4, x25, #1
    sub     x4, x4, #1
    cmp     x4, #8
    b.hs    .Lg2sc_next
    add     x5, x4, x4, lsl #3
    add     x26, x19, x5, lsl #5       /* &buckets[b] (b * 288) */

    add     x6, x24, x24, lsl #1
    add     x2, x20, x6, lsl #6        /* &pts[j] (j * 192) */
    tbz     w25, #0, .Lg2sc_madd

    /* Negative digit: neg_q = (pts[j].x, -pts[j].y) */
    mov     x25, x2
    add     x0, sp, #80
    mov     x1, x25
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #176
    add     x1, x25, #96
    bl      SYM(mako_bls_fp2_neg)
    add     x2, sp, #80
.Lg2sc_madd:
    mov     x0, x26
    mov     x1, x26
    bl      SYM(mako_bls_g2_madd)
.Lg2sc_next:
    add     x24, x24, #1
    b       .Lg2sc_loop
.Lg2sc_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #272
    ret
FN_END mako_bls_g2_msm_scatter

/* void mako_bls_g2_msm_reduce(BlsG2Jac *acc, const BlsG2Jac buckets[8]).
 * Computes acc += sum_{b=0..7} (b+1) * buckets[b] via running-sum triangle reduction. */
FN_BEGIN mako_bls_g2_msm_reduce
    sub     sp, sp, #624
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* run=#48(288), win=#336(288) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #48
    mov     x1, #576
    bl      SYM(mako_bytes_zero)

    mov     x21, #8
.Lg2rd_loop:
    cbz     x21, .Lg2rd_done
    sub     x21, x21, #1
    add     x3, x21, x21, lsl #3
    add     x2, x20, x3, lsl #5        /* &buckets[b] (b * 288) */
    add     x0, sp, #48
    add     x1, sp, #48
    bl      SYM(mako_bls_g2_add_var)
    add     x0, sp, #336
    add     x1, sp, #336
    add     x2, sp, #48
    bl      SYM(mako_bls_g2_add_var)
    b       .Lg2rd_loop
.Lg2rd_done:
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #336
    bl      SYM(mako_bls_g2_add_var)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #624
    ret
FN_END mako_bls_g2_msm_reduce

/* u64 mako_bls_g2_msm_chunk(BlsG2Jac *total, const u8 *in, u64 n) -> 1 if ok else 0.
 * Signed c=4 Pippenger chunk for 1 <= n <= 64 pairs. Adds chunk MSM into *total. */
FN_BEGIN mako_bls_g2_msm_chunk
    sub     sp, sp, #5, lsl #12        /* 20480B frame */
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* top_mask=#96(8), acc=#112(288), buckets=#400(2304), pts=#4096(12288), digs=#16384(4096) */
    mov     x19, x0                    /* total */
    mov     x20, x1                    /* in */
    mov     x21, x2                    /* n (1..64) */

    add     x0, sp, #1, lsl #12        /* pts */
    add     x1, sp, #4, lsl #12        /* digs */
    add     x2, sp, #96                /* top_mask */
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_bls_g2_msm_load_chunk)
    cbz     x0, .Lg2ck_err

    add     x0, sp, #112               /* acc = O */
    mov     x1, #288
    bl      SYM(mako_bytes_zero)

    /* Top carry window w = 64 (digits in {0, 1}). */
    ldr     x23, [sp, #96]             /* top_bits */
    mov     x22, #0
.Lg2ck_top:
    cmp     x22, x21
    b.hs    .Lg2ck_wins
    lsr     x3, x23, x22
    tbz     x3, #0, .Lg2ck_top_next
    add     x0, sp, #112
    add     x1, sp, #112
    add     x4, x22, x22, lsl #1
    add     x5, sp, #1, lsl #12
    add     x2, x5, x4, lsl #6         /* pts + j*192 */
    bl      SYM(mako_bls_g2_madd)
.Lg2ck_top_next:
    add     x22, x22, #1
    b       .Lg2ck_top

.Lg2ck_wins:
    mov     x22, #64
.Lg2ck_wloop:
    cbz     x22, .Lg2ck_fin
    sub     x22, x22, #1
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bls_g2_double)
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bls_g2_double)
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bls_g2_double)
    add     x0, sp, #112
    add     x1, sp, #112
    bl      SYM(mako_bls_g2_double)

    add     x0, sp, #400               /* buckets */
    add     x1, sp, #1, lsl #12        /* pts */
    add     x2, sp, #4, lsl #12        /* digs */
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_bls_g2_msm_scatter)
    add     x0, sp, #112
    add     x1, sp, #400
    bl      SYM(mako_bls_g2_msm_reduce)
    b       .Lg2ck_wloop

.Lg2ck_fin:
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #112
    bl      SYM(mako_bls_g2_add_var)
    mov     x0, #1
    b       .Lg2ck_done
.Lg2ck_err:
    mov     x0, #0
.Lg2ck_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #5, lsl #12
    ret
FN_END mako_bls_g2_msm_chunk

/* i64 mako_bls_g2msm_pippenger(u8 out256[256], const u8 *in, u64 in_len).
 * EIP-2537 0x0e BLS12_G2MSM: k >= 1 pairs of 288B -> 256B. */
FN_BEGIN mako_bls_g2msm_pippenger
    cbz     x2, .Lg2mp_bad
    sub     sp, sp, #672
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* acc=#64(288), pt=#352(288), sc=#640(32) */
    mov     x19, x0                    /* out256 */
    mov     x20, x1                    /* in */
    mov     x21, x2                    /* in_len */

    mov     x0, x21
    bl      SYM(mako_bls_rem288)
    cbnz    x0, .Lg2mp_err

    add     x0, sp, #64
    mov     x1, #288
    bl      SYM(mako_bytes_zero)

    mov     x22, #0
.Lg2mp_loop:
    cmp     x22, x21
    b.hs    .Lg2mp_ok
    sub     x3, x21, x22
    cmp     x3, #288
    b.lo    .Lg2mp_err
    cmp     x3, #1152                  /* < 4 pairs: direct madd scalar_mul_var */
    b.lo    .Lg2mp_small

    mov     x4, #288
    udiv    x2, x3, x4                 /* pairs remaining >= 4 */
    cmp     x2, #64
    mov     x5, #64
    csel    x2, x5, x2, hi             /* n = min(rem_pairs, 64) */
    mul     x23, x2, x4                /* chunk bytes = n * 288 */
    add     x0, sp, #64
    add     x1, x20, x22
    bl      SYM(mako_bls_g2_msm_chunk)
    cbz     x0, .Lg2mp_err
    add     x22, x22, x23
    b       .Lg2mp_loop

.Lg2mp_small:
    add     x0, sp, #352
    add     x1, x20, x22
    mov     x2, #1
    bl      SYM(mako_bls_g2_from_pad256)
    cbz     x0, .Lg2mp_err
    add     x0, sp, #640
    add     x1, x20, x22
    add     x1, x1, #256
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #352
    add     x1, sp, #352
    add     x2, sp, #640
    bl      SYM(mako_bls_g2_scalar_mul_var)
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #352
    bl      SYM(mako_bls_g2_add_var)
    add     x22, x22, #288
    b       .Lg2mp_loop

.Lg2mp_ok:
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_to_pad256)
    mov     x0, #MAKO_OK
    b       .Lg2mp_ret
.Lg2mp_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lg2mp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #672
    ret
.Lg2mp_bad:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_bls_g2msm_pippenger
