/* Pure AArch64 BN254 fast G2 Frobenius subgroup check & inversion-free projective Miller loop.
 *
 * 1. Compact sparse Fp12 multiplication with full Fp2 d0 (13 Fp2 muls = 39 Fp muls):
 *    void mako_bn254_fp12_mul_by_034_fp2(Fp12 *dst, const Fp12 *a, const Fp2 line[3])
 * 2. Costello-Lange-Naehrig homogeneous projective D-type Miller loop (ZERO inversions,
 *    NAF 6u + 2 = 2^65 + 0x2002004200804028 - 0x82889008420a0480: 65 dbl + 21 add + 2 frob):
 *    void mako_bn254_g2_proj_dbl_line(G2Proj *T, Fp2 line[3], const SecpAffine *P_neg)
 *    void mako_bn254_g2_proj_add_line(G2Proj *T, Fp2 line[3], const G2Aff *Q, const SecpAffine *Pn)
 *    void mako_bn254_miller_loop_proj(Fp12 *out, const SecpAffine *P_m, const G2Aff *Q)
 * 3. El Housni-Guillevic-Scott Frobenius G2 subgroup check in Jacobian coords (ZERO inversions):
 *    [u + 1]Q + psi([u]Q) + psi^2([u]Q) == psi^3([2u]Q), exact kernel E'[r] since gcd(N/r, h2)=1.
 *    u64  mako_bn254_g2_in_subgroup_fast(const G2Aff *Q) -> 1 iff Q in G2 = E'[r] else 0
 *
 * Types:
 *   G2Aff   = 128B (x: Fp2 @0, y: Fp2 @64)
 *   G2Proj  = 192B (X: Fp2 @0, Y: Fp2 @64, Z: Fp2 @128; affine (X/Z, Y/Z))
 *   G2Jac   = 192B (X: Fp2 @0, Y: Fp2 @64, Z: Fp2 @128; affine (X/Z^2, Y/Z^3), O iff Z==0)
 *   Line034 = 192B (d0: Fp2 @0, d3: Fp2 @64, d4: Fp2 @128)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
/* 3 * b' = 9 / (9 + i) in Montgomery F_p2 (64B). */
.globl SYM(mako_bn254_3b_twist_m)
SYM(mako_bn254_3b_twist_m):
    .quad 0x3baa927cb62e0d6a, 0xd71e7c52d1b664fd, 0x03873e63d95d4664, 0x0e75b5b1082ab8f4
    .quad 0xaab7c6667596fe35, 0x31d21a78bb6a27ba, 0x85dd7297680401ff, 0x03c52d6adf39a7e9

/* void mako_bn254_fp2_mul3(Fp2 *dst, const Fp2 *a). Computes 3*a in F_p2. Alias-safe. */
FN_BEGIN mako_bn254_fp2_mul3
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* t=#32(64) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_add)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_add)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bn254_fp2_mul3

/* void mako_bn254_fp2_mul4(Fp2 *dst, const Fp2 *a). Computes 4*a in F_p2. Alias-safe. */
FN_BEGIN mako_bn254_fp2_mul4
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0

    mov     x2, x1
    bl      SYM(mako_bn254_fp2_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_bn254_fp2_add)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_fp2_mul4

/* void mako_bn254_fp12_mul_by_034_fp2(Fp12 *dst, const Fp12 *a, const Fp2 line[3]).
 * Multiplies a = a0 + a1*w by sparse L = (d0, 0, 0) + (d3, d4, 0)*w. Alias-safe (dst == a). */
FN_BEGIN mako_bn254_fp12_mul_by_034_fp2
    sub     sp, sp, #896
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* t0=#64(192), t1=#256(192), s=#448(192), d03=#640(64), t2=#704(192) */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* a */
    mov     x21, x2                    /* line (d0@0, d3@64, d4@128) */

    /* t0 = a0 * d0 (3x Fp2 mul). */
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #128
    add     x1, x20, #64
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #192
    add     x1, x20, #128
    mov     x2, x21
    bl      SYM(mako_bn254_fp2_mul)

    /* t1 = a1 * (d3, d4) (5x Fp2 mul). */
    add     x0, sp, #256
    add     x1, x20, #192
    add     x2, x21, #64
    add     x3, x21, #128
    bl      SYM(mako_bn254_fp6_mul_by_01)

    /* s = a0 + a1; d03 = d0 + d3; t2 = s * (d03, d4) (5x Fp2 mul). */
    add     x0, sp, #448
    mov     x1, x20
    add     x2, x20, #192
    bl      SYM(mako_bn254_fp6_add)
    add     x0, sp, #640
    mov     x1, x21
    add     x2, x21, #64
    bl      SYM(mako_bn254_fp2_add)
    add     x0, sp, #704
    add     x1, sp, #448
    add     x2, sp, #640
    add     x3, x21, #128
    bl      SYM(mako_bn254_fp6_mul_by_01)

    /* dst.c1 = t2 - t0 - t1. */
    add     x0, x19, #192
    add     x1, sp, #704
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp6_sub)
    add     x0, x19, #192
    add     x1, x19, #192
    add     x2, sp, #256
    bl      SYM(mako_bn254_fp6_sub)

    /* dst.c0 = t0 + v * t1. */
    mov     x0, x19
    add     x1, sp, #256
    bl      SYM(mako_bn254_fp6_mul_v)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x19
    bl      SYM(mako_bn254_fp6_add)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #896
    ret
FN_END mako_bn254_fp12_mul_by_034_fp2

/* void mako_bn254_g2_dbl_line_eval(Fp2 line[3], const Fp2 *Tx, const Fp2 *J,
 *                                  const Fp2 *B, const Fp2 *D, const SecpAffine *P_neg).
 * Writes tangent line coefficients: d0 = J * Py, d3 = (3*Tx^2) * (-Px), d4 = B - D. */
FN_BEGIN mako_bn254_g2_dbl_line_eval
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* t=#64(64) */
    mov     x19, x0                    /* line */
    mov     x20, x1                    /* Tx */
    mov     x21, x2                    /* J */
    mov     x22, x3                    /* B */
    mov     x23, x4                    /* D */
    mov     x24, x5                    /* P_neg = (-Px, Py) */

    mov     x0, x19
    mov     x1, x21
    add     x2, x24, #32
    bl      SYM(mako_bn254_fp2_mul_fp) /* d0 = J * Py */

    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp2_mul3)
    add     x0, x19, #64
    add     x1, sp, #64
    mov     x2, x24
    bl      SYM(mako_bn254_fp2_mul_fp) /* d3 = (3 * Tx^2) * (-Px) */

    add     x0, x19, #128
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_bn254_fp2_sub)    /* d4 = B - D */

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bn254_g2_dbl_line_eval

/* void mako_bn254_g2_proj_dbl_xyz(G2Proj *T, const Fp2 *B, const Fp2 *D,
 *                                 const Fp2 *E, const Fp2 *J, const Fp2 *X3).
 * Finalizes CLN doubling: T.X = X3, T.Y = (B + E)^2 - 12*D^2, T.Z = 4*B*J. */
FN_BEGIN mako_bn254_g2_proj_dbl_xyz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* t1=#64(64), t2=#128(64) */
    mov     x19, x0                    /* T */
    mov     x20, x1                    /* B */
    mov     x21, x2                    /* D */
    mov     x22, x3                    /* E */
    mov     x23, x4                    /* J */
    mov     x24, x5                    /* X3 */

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_add)
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp2_sqr)    /* (B + E)^2 */

    add     x0, sp, #128
    mov     x1, x21
    bl      SYM(mako_bn254_fp2_sqr)    /* D^2 */
    add     x0, sp, #128
    add     x1, sp, #128
    bl      SYM(mako_bn254_fp2_mul4)   /* 4 * D^2 */
    add     x0, sp, #128
    add     x1, sp, #128
    bl      SYM(mako_bn254_fp2_mul3)   /* 12 * D^2 */

    add     x0, x19, #64
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_sub)    /* T.Y = (B + E)^2 - 12*D^2 */

    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_bn254_fp2_mul4)   /* 4 * B */
    add     x0, x19, #128
    add     x1, sp, #64
    mov     x2, x23
    bl      SYM(mako_bn254_fp2_mul)    /* T.Z = 4 * B * J */

    mov     x0, x19
    mov     x1, x24
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)/* T.X = X3 */

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_g2_proj_dbl_xyz

/* void mako_bn254_g2_proj_dbl_line(G2Proj *T, Fp2 line[3], const SecpAffine *P_neg).
 * CLN homogeneous projective doubling T = 2*T + D-type tangent line evaluation (0 inversions). */
FN_BEGIN mako_bn254_g2_proj_dbl_line
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* A=#64, B=#128, C=#192, D=#256, E=#320, t1=#384, t2=#448, J=#512, X3=#576 */
    mov     x19, x0                    /* T */
    mov     x20, x1                    /* line */
    mov     x21, x2                    /* P_neg */

    add     x0, sp, #64
    mov     x1, x19
    add     x2, x19, #64
    bl      SYM(mako_bn254_fp2_mul)    /* A = X * Y */
    add     x0, sp, #128
    add     x1, x19, #64
    bl      SYM(mako_bn254_fp2_sqr)    /* B = Y^2 */
    add     x0, sp, #192
    add     x1, x19, #128
    bl      SYM(mako_bn254_fp2_sqr)    /* C = Z^2 */
    add     x0, sp, #256
    ADR_PAGE(x1, SYM(mako_bn254_3b_twist_m))
    ADD_PAGEOFF(x1, SYM(mako_bn254_3b_twist_m))
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_mul)    /* D = 3*b' * C */
    add     x0, sp, #320
    add     x1, sp, #256
    bl      SYM(mako_bn254_fp2_mul3)   /* E = 3 * D */

    /* X3 = 2*A*(B - E) -> #576 */
    add     x0, sp, #384
    add     x1, sp, #128
    add     x2, sp, #320
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #448
    add     x1, sp, #64
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_add)
    add     x0, sp, #576
    add     x1, sp, #448
    add     x2, sp, #384
    bl      SYM(mako_bn254_fp2_mul)

    /* J = (Y + Z)^2 - B - C = 2*Y*Z -> #512 */
    add     x0, sp, #384
    add     x1, x19, #64
    add     x2, x19, #128
    bl      SYM(mako_bn254_fp2_add)
    add     x0, sp, #384
    add     x1, sp, #384
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #384
    add     x1, sp, #384
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #512
    add     x1, sp, #384
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_sub)

    /* Evaluate tangent line before updating T. */
    mov     x0, x20
    mov     x1, x19
    add     x2, sp, #512
    add     x3, sp, #128
    add     x4, sp, #256
    mov     x5, x21
    bl      SYM(mako_bn254_g2_dbl_line_eval)

    /* Update T = (X3, (B+E)^2 - 12*D^2, 4*B*J). */
    mov     x0, x19
    add     x1, sp, #128
    add     x2, sp, #256
    add     x3, sp, #320
    add     x4, sp, #512
    add     x5, sp, #576
    bl      SYM(mako_bn254_g2_proj_dbl_xyz)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_bn254_g2_proj_dbl_line

/* void mako_bn254_g2_add_line_eval(Fp2 line[3], const Fp2 *theta, const Fp2 *lam,
 *                                  const G2Aff *Q, const SecpAffine *P_neg).
 * Writes chord line: d0 = lam * Py, d3 = theta * (-Px), d4 = theta * Qx - lam * Qy. */
FN_BEGIN mako_bn254_g2_add_line_eval
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* t0=#64(64), t1=#128(64) */
    mov     x19, x0                    /* line */
    mov     x20, x1                    /* theta */
    mov     x21, x2                    /* lam */
    mov     x22, x3                    /* Q */
    mov     x23, x4                    /* P_neg */

    mov     x0, x19
    mov     x1, x21
    add     x2, x23, #32
    bl      SYM(mako_bn254_fp2_mul_fp) /* d0 = lam * Py */

    add     x0, x19, #64
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_bn254_fp2_mul_fp) /* d3 = theta * (-Px) */

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_mul)    /* theta * Qx */
    add     x0, sp, #128
    mov     x1, x21
    add     x2, x22, #64
    bl      SYM(mako_bn254_fp2_mul)    /* lam * Qy */
    add     x0, x19, #128
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_sub)    /* d4 = theta*Qx - lam*Qy */

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_g2_add_line_eval

/* void mako_bn254_g2_proj_add_xyz(G2Proj *T, const Fp2 *theta, const Fp2 *lam,
 *                                 const Fp2 *D, const Fp2 *E, const Fp2 *F).
 * Finalizes CLN mixed add: T.X = lam*F, T.Y = theta*(E - F) - T.Y*D, T.Z = T.Z*D. */
FN_BEGIN mako_bn254_g2_proj_add_xyz
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* t0=#64(64), t1=#128(64) */
    mov     x19, x0                    /* T */
    mov     x20, x1                    /* theta */
    mov     x21, x2                    /* lam */
    mov     x22, x3                    /* D */
    mov     x23, x4                    /* E */
    mov     x24, x5                    /* F */

    mov     x0, x19
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_bn254_fp2_mul)    /* T.X = lam * F */

    add     x0, sp, #64
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_bn254_fp2_sub)    /* E - F */
    add     x0, sp, #64
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_mul)    /* theta * (E - F) */
    add     x0, sp, #128
    add     x1, x19, #64
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_mul)    /* T.Y * D */
    add     x0, x19, #64
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_sub)    /* T.Y = theta*(E - F) - T.Y*D */

    add     x0, x19, #128
    add     x1, x19, #128
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_mul)    /* T.Z = T.Z * D */

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_g2_proj_add_xyz

/* void mako_bn254_g2_proj_add_line(G2Proj *T, Fp2 line[3], const G2Aff *Q,
 *                                  const SecpAffine *P_neg).
 * CLN homogeneous projective mixed addition T = T + Q + chord line eval (0 inversions). */
FN_BEGIN mako_bn254_g2_proj_add_line
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* theta=#64, lam=#128, C=#192, D=#256, E=#320, F=#384, t0=#448 */
    mov     x19, x0                    /* T */
    mov     x20, x1                    /* line */
    mov     x21, x2                    /* Q */
    mov     x22, x3                    /* P_neg */

    add     x0, sp, #448
    add     x1, x21, #64
    add     x2, x19, #128
    bl      SYM(mako_bn254_fp2_mul)    /* Qy * Z */
    add     x0, sp, #64
    add     x1, x19, #64
    add     x2, sp, #448
    bl      SYM(mako_bn254_fp2_sub)    /* theta = Y - Qy*Z */

    add     x0, sp, #448
    mov     x1, x21
    add     x2, x19, #128
    bl      SYM(mako_bn254_fp2_mul)    /* Qx * Z */
    add     x0, sp, #128
    mov     x1, x19
    add     x2, sp, #448
    bl      SYM(mako_bn254_fp2_sub)    /* lam = X - Qx*Z */

    add     x0, sp, #192
    add     x1, sp, #128
    bl      SYM(mako_bn254_fp2_sqr)    /* C = lam^2 */
    add     x0, sp, #256
    add     x1, sp, #192
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_mul)    /* D = C * lam */
    add     x0, sp, #320
    mov     x1, x19
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_mul)    /* E = X * C */

    add     x0, sp, #448
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp2_sqr)    /* theta^2 */
    add     x0, sp, #448
    add     x1, sp, #448
    add     x2, x19, #128
    bl      SYM(mako_bn254_fp2_mul)    /* theta^2 * Z */
    add     x0, sp, #448
    add     x1, sp, #448
    add     x2, sp, #320
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #448
    add     x1, sp, #448
    add     x2, sp, #320
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #384
    add     x1, sp, #448
    add     x2, sp, #256
    bl      SYM(mako_bn254_fp2_add)    /* F = theta^2*Z - 2*E + D */

    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #128
    add     x3, sp, #256
    add     x4, sp, #320
    add     x5, sp, #384
    bl      SYM(mako_bn254_g2_proj_add_xyz)

    mov     x0, x20
    add     x1, sp, #64
    add     x2, sp, #128
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_bn254_g2_add_line_eval)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_bn254_g2_proj_add_line

/* void mako_bn254_miller_frob_steps(Fp12 *f, G2Proj *T, const G2Aff *Q,
 *                                   const SecpAffine *P_neg).
 * Computes Q1 = pi_p(Q), Q2 = -pi_p(Q1) and applies the 2 final BN254 Frobenius line additions. */
FN_BEGIN mako_bn254_miller_frob_steps
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Q1=#64(128), Q2=#192(128), line=#320(192) */
    mov     x19, x0                    /* f */
    mov     x20, x1                    /* T */
    mov     x21, x2                    /* Q */
    mov     x22, x3                    /* P_neg */

    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_bn254_g2_frob_p)
    add     x0, sp, #192
    add     x1, sp, #64
    bl      SYM(mako_bn254_g2_frob_p)
    add     x0, sp, #(192 + 64)
    add     x1, sp, #(192 + 64)
    bl      SYM(mako_bn254_fp2_neg)

    mov     x0, x20
    add     x1, sp, #320
    add     x2, sp, #64
    mov     x3, x22
    bl      SYM(mako_bn254_g2_proj_add_line)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #320
    bl      SYM(mako_bn254_fp12_mul_by_034_fp2)

    mov     x0, x20
    add     x1, sp, #320
    add     x2, sp, #192
    mov     x3, x22
    bl      SYM(mako_bn254_g2_proj_add_line)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #320
    bl      SYM(mako_bn254_fp12_mul_by_034_fp2)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_bn254_miller_frob_steps

/* void mako_bn254_miller_proj_init(Fp12 *out, G2Proj *T, G2Aff *Q_neg,
 *                                  SecpAffine *P_neg, const SecpAffine *P_m, const G2Aff *Q).
 * Initializes P_neg, Q_neg, T = (Q, 1), and executes NAF bit-64 doubling directly into out. */
FN_BEGIN mako_bn254_miller_proj_init
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* line=#64(192) */
    mov     x19, x0                    /* out */
    mov     x20, x1                    /* T */
    mov     x21, x2                    /* Q_neg */
    mov     x22, x3                    /* P_neg */
    mov     x23, x4                    /* P_m */
    mov     x24, x5                    /* Q */

    /* P_neg = (-Px, Py) */
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_bn254_fp_neg)
    add     x0, x22, #32
    add     x1, x23, #32
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    /* Q_neg = (Qx, -Qy) */
    mov     x0, x21
    mov     x1, x24
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x21, #64
    add     x1, x24, #64
    bl      SYM(mako_bn254_fp2_neg)

    /* T = (Qx, Qy, 1_Fp2) */
    mov     x0, x20
    mov     x1, x24
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x20, #128
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    add     x0, x20, #128
    ADR_PAGE(x1, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x1, SYM(mako_bn254_r1))
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    /* Bit 64 of NAF(6u+2) is 0 and f == 1: single dbl_line directly initializes out. */
    mov     x0, x20
    add     x1, sp, #64
    mov     x2, x22
    bl      SYM(mako_bn254_g2_proj_dbl_line)
    mov     x0, x19
    mov     x1, #384
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #192
    add     x1, sp, #128
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_bn254_miller_proj_init

/* void mako_bn254_miller_loop_proj(Fp12 *out, const SecpAffine *P_m, const G2Aff *Q).
 * Optimal Ate Miller loop in homogeneous projective coordinates with NAF(6u+2) (0 inversions). */
FN_BEGIN mako_bn254_miller_loop_proj
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* T=#64(192), line=#256(192), Q_neg=#448(128), P_neg=#576(64) */
    mov     x19, x0                    /* out */
    mov     x20, x1                    /* P_m */
    mov     x21, x2                    /* Q */

    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #448
    add     x3, sp, #576
    mov     x4, x20
    mov     x5, x21
    bl      SYM(mako_bn254_miller_proj_init)

    /* Low 64 bits of NAF(6u+2): pos=0x2002004200804028, neg=0x82889008420a0480. */
    movz    x22, #0x4028
    movk    x22, #0x0080, lsl #16
    movk    x22, #0x0042, lsl #32
    movk    x22, #0x2002, lsl #48
    movz    x23, #0x0480
    movk    x23, #0x420a, lsl #16
    movk    x23, #0x9008, lsl #32
    movk    x23, #0x8288, lsl #48
    mov     x24, #64

.Lmlp_loop:
    cbz     x24, .Lmlp_frob
    sub     x24, x24, #1
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_bn254_fp12_sqr)
    add     x0, sp, #64
    add     x1, sp, #256
    add     x2, sp, #576
    bl      SYM(mako_bn254_g2_proj_dbl_line)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #256
    bl      SYM(mako_bn254_fp12_mul_by_034_fp2)

    lsr     x3, x22, x24
    lsr     x4, x23, x24
    orr     x5, x3, x4
    tbz     x5, #0, .Lmlp_loop
    add     x6, sp, #448
    tst     x3, #1
    csel    x2, x21, x6, ne
    add     x0, sp, #64
    add     x1, sp, #256
    add     x3, sp, #576
    bl      SYM(mako_bn254_g2_proj_add_line)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #256
    bl      SYM(mako_bn254_fp12_mul_by_034_fp2)
    b       .Lmlp_loop

.Lmlp_frob:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x21
    add     x3, sp, #576
    bl      SYM(mako_bn254_miller_frob_steps)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_bn254_miller_loop_proj

/* void mako_bn254_g2_jac_dbl(G2Jac *dst, const G2Jac *P).
 * Complete branchless dbl-2009-l (a=0, 2M+5S) on E'(F_p2) in Jacobian coords. Alias-safe. */
FN_BEGIN mako_bn254_g2_jac_dbl
    sub     sp, sp, #448
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* A=#64, B=#128, C=#192, D=#256, E=#320, t=#384 */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* P */

    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_bn254_fp2_sqr)    /* A = X^2 */
    add     x0, sp, #128
    add     x1, x20, #64
    bl      SYM(mako_bn254_fp2_sqr)    /* B = Y^2 */
    add     x0, sp, #192
    add     x1, sp, #128
    bl      SYM(mako_bn254_fp2_sqr)    /* C = B^2 */

    /* D = 2 * ((X + B)^2 - A - C) */
    add     x0, sp, #384
    mov     x1, x20
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_add)
    add     x0, sp, #384
    add     x1, sp, #384
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #384
    add     x1, sp, #384
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #384
    add     x1, sp, #384
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #256
    add     x1, sp, #384
    add     x2, sp, #384
    bl      SYM(mako_bn254_fp2_add)

    /* E = 3*A; X3 = E^2 - 2*D -> #384 */
    add     x0, sp, #320
    add     x1, sp, #64
    bl      SYM(mako_bn254_fp2_mul3)
    add     x0, sp, #384
    add     x1, sp, #320
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #384
    add     x1, sp, #384
    add     x2, sp, #256
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #384
    add     x1, sp, #384
    add     x2, sp, #256
    bl      SYM(mako_bn254_fp2_sub)

    /* dst.Z = 2*Y*Z (reads P.Y, P.Z before dst writes). */
    add     x0, sp, #64
    add     x1, x20, #64
    add     x2, x20, #64
    bl      SYM(mako_bn254_fp2_add)
    add     x0, x19, #128
    add     x1, sp, #64
    add     x2, x20, #128
    bl      SYM(mako_bn254_fp2_mul)

    /* dst.X = X3; dst.Y = E*(D - X3) - 8*C */
    mov     x0, x19
    add     x1, sp, #384
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #64
    add     x1, sp, #256
    add     x2, sp, #384
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #64
    add     x1, sp, #320
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #192
    add     x1, sp, #192
    bl      SYM(mako_bn254_fp2_mul4)   /* 4 * C */
    add     x0, sp, #192
    add     x1, sp, #192
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_add)    /* 8 * C */
    add     x0, x19, #64
    add     x1, sp, #64
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_sub)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #448
    ret
FN_END mako_bn254_g2_jac_dbl

/* void mako_bn254_g2_jac_add_core(G2Jac *dst, const Fp2 *U1, const Fp2 *S1,
 *                                 const Fp2 *H, const Fp2 *R, const Fp2 *Z12).
 * Non-degenerate Jacobian addition core. Alias-safe (dst may overlap U1/S1/Z12). */
FN_BEGIN mako_bn254_g2_jac_add_core
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* HH=#64, HHH=#128, V=#192, X3=#256 */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* U1 */
    mov     x21, x2                    /* S1 */
    mov     x22, x3                    /* H */
    mov     x23, x4                    /* R */
    mov     x24, x5                    /* Z12 */

    add     x0, sp, #64
    mov     x1, x22
    bl      SYM(mako_bn254_fp2_sqr)    /* HH = H^2 */
    add     x0, sp, #128
    mov     x1, x22
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_mul)    /* HHH = H * HH */
    add     x0, sp, #192
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_mul)    /* V = U1 * HH */

    /* X3 = R^2 - HHH - 2*V -> #256 */
    add     x0, sp, #256
    mov     x1, x23
    bl      SYM(mako_bn254_fp2_sqr)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_sub)

    /* Y3 = R*(V - X3) - S1*HHH -> #192 (reuses V, HH) */
    add     x0, sp, #192
    add     x1, sp, #192
    add     x2, sp, #256
    bl      SYM(mako_bn254_fp2_sub)
    add     x0, sp, #192
    mov     x1, x23
    add     x2, sp, #192
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #64
    mov     x1, x21
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_mul)
    add     x0, sp, #192
    add     x1, sp, #192
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_sub)

    /* Write dst.Z = Z12*H, dst.X = X3, dst.Y = Y3 (U1, S1 already consumed). */
    add     x0, x19, #128
    mov     x1, x24
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_mul)
    mov     x0, x19
    add     x1, sp, #256
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #64
    add     x1, sp, #192
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_bn254_g2_jac_add_core

/* void mako_bn254_g2_jac_scale(Fp2 *U, Fp2 *S, const G2Aff *P_xy, const Fp2 *Z_other).
 * Computes U = P_xy.X * Z_other^2 and S = P_xy.Y * Z_other^3. */
FN_BEGIN mako_bn254_g2_jac_scale
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* z2=#64(64) */
    mov     x19, x0                    /* U */
    mov     x20, x1                    /* S */
    mov     x21, x2                    /* P_xy (X@0, Y@64) */
    mov     x22, x3                    /* Z_other */

    add     x0, sp, #64
    mov     x1, x22
    bl      SYM(mako_bn254_fp2_sqr)    /* z2 = Z_other^2 */
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_mul)    /* U = X * z2 */
    mov     x0, x20
    add     x1, x21, #64
    mov     x2, x22
    bl      SYM(mako_bn254_fp2_mul)    /* Y * Z_other */
    mov     x0, x20
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_mul)    /* S = Y * Z_other^3 */

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_bn254_g2_jac_scale

/* void mako_bn254_g2_jac_madd(G2Jac *dst, const G2Jac *P, const G2Aff *Q).
 * Complete mixed Jacobian + Affine addition on E'(F_p2). Alias-safe (dst == P). */
FN_BEGIN mako_bn254_g2_jac_madd
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* H=#64, R=#128 */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* P */
    mov     x21, x2                    /* Q */

    add     x0, x20, #128
    bl      SYM(mako_bn254_fp2_is_zero)
    cbnz    x0, .Lg2jm_ret_q

    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, x21
    add     x3, x20, #128
    bl      SYM(mako_bn254_g2_jac_scale)

    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, x20
    bl      SYM(mako_bn254_fp2_sub)    /* H = U2 - X1 */
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, x20, #64
    bl      SYM(mako_bn254_fp2_sub)    /* R = S2 - Y1 */

    add     x0, sp, #64
    bl      SYM(mako_bn254_fp2_is_zero)
    cbnz    x0, .Lg2jm_h_zero

    mov     x0, x19
    mov     x1, x20
    add     x2, x20, #64
    add     x3, sp, #64
    add     x4, sp, #128
    add     x5, x20, #128
    bl      SYM(mako_bn254_g2_jac_add_core)
    b       .Lg2jm_done

.Lg2jm_h_zero:
    add     x0, sp, #128
    bl      SYM(mako_bn254_fp2_is_zero)
    cbz     x0, .Lg2jm_inf
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bn254_g2_jac_dbl)
    b       .Lg2jm_done

.Lg2jm_inf:
    add     x0, x19, #128
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    b       .Lg2jm_done

.Lg2jm_ret_q:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #128
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    add     x0, x19, #128
    ADR_PAGE(x1, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x1, SYM(mako_bn254_r1))
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

.Lg2jm_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_g2_jac_madd

/* void mako_bn254_g2_jac_add(G2Jac *dst, const G2Jac *P, const G2Jac *Q).
 * Complete Jacobian + Jacobian addition on E'(F_p2). Alias-safe. */
FN_BEGIN mako_bn254_g2_jac_add
    stp     x29, x30, [sp, #-384]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* U1=#64, S1=#128, H=#192, R=#256, Z12=#320 */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* P */
    mov     x21, x2                    /* Q */

    add     x0, x20, #128
    bl      SYM(mako_bn254_fp2_is_zero)
    cbnz    x0, .Lg2ja_ret_q
    add     x0, x21, #128
    bl      SYM(mako_bn254_fp2_is_zero)
    cbnz    x0, .Lg2ja_ret_p

    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, x20
    add     x3, x21, #128
    bl      SYM(mako_bn254_g2_jac_scale)

    add     x0, sp, #192
    add     x1, sp, #256
    mov     x2, x21
    add     x3, x20, #128
    bl      SYM(mako_bn254_g2_jac_scale)

    add     x0, sp, #192
    add     x1, sp, #192
    add     x2, sp, #64
    bl      SYM(mako_bn254_fp2_sub)    /* H = U2 - U1 */
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #128
    bl      SYM(mako_bn254_fp2_sub)    /* R = S2 - S1 */

    add     x0, sp, #192
    bl      SYM(mako_bn254_fp2_is_zero)
    cbnz    x0, .Lg2ja_h_zero

    add     x0, sp, #320
    add     x1, x20, #128
    add     x2, x21, #128
    bl      SYM(mako_bn254_fp2_mul)    /* Z12 = Z1 * Z2 */
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #128
    add     x3, sp, #192
    add     x4, sp, #256
    add     x5, sp, #320
    bl      SYM(mako_bn254_g2_jac_add_core)
    b       .Lg2ja_done

.Lg2ja_h_zero:
    add     x0, sp, #256
    bl      SYM(mako_bn254_fp2_is_zero)
    cbz     x0, .Lg2ja_inf
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bn254_g2_jac_dbl)
    b       .Lg2ja_done

.Lg2ja_inf:
    add     x0, x19, #128
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    b       .Lg2ja_done

.Lg2ja_ret_q:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)
    b       .Lg2ja_done

.Lg2ja_ret_p:
    mov     x0, x19
    mov     x1, x20
    mov     x2, #192
    bl      SYM(mako_sha256_copy_bytes)

.Lg2ja_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #384
    ret
FN_END mako_bn254_g2_jac_add

/* void mako_bn254_g2_jac_frob_p(G2Jac *dst, const G2Jac *P).
 * Untwisted Frobenius in Jacobian coords: (conj(X)*g12, conj(Y)*g13, conj(Z)). Alias-safe. */
FN_BEGIN mako_bn254_g2_jac_frob_p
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

    add     x0, x19, #128
    add     x1, x20, #128
    bl      SYM(mako_bn254_fp2_conj)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bn254_g2_jac_frob_p

/* u64 mako_bn254_g2_jac_eq(const G2Jac *P, const G2Jac *Q) -> 1 iff P == Q in E'(F_p2). */
FN_BEGIN mako_bn254_g2_jac_eq
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* U1=#64, S1=#128, U2=#192, S2=#256 */
    mov     x19, x0                    /* P */
    mov     x20, x1                    /* Q */

    add     x0, x19, #128
    bl      SYM(mako_bn254_fp2_is_zero)
    mov     x21, x0
    add     x0, x20, #128
    bl      SYM(mako_bn254_fp2_is_zero)
    orr     x2, x21, x0
    cbz     x2, .Lg2je_both_fin
    and     x0, x21, x0
    b       .Lg2je_done

.Lg2je_both_fin:
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, x19
    add     x3, x20, #128
    bl      SYM(mako_bn254_g2_jac_scale)

    add     x0, sp, #192
    add     x1, sp, #256
    mov     x2, x20
    add     x3, x19, #128
    bl      SYM(mako_bn254_g2_jac_scale)

    add     x0, sp, #64
    add     x1, sp, #192
    bl      SYM(mako_bn254_fp2_eq)
    cbz     x0, .Lg2je_done
    add     x0, sp, #128
    add     x1, sp, #256
    bl      SYM(mako_bn254_fp2_eq)

.Lg2je_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_bn254_g2_jac_eq

/* void mako_bn254_g2_scalar_mul_u(G2Jac *dst, const G2Aff *Q).
 * Computes [u]Q in Jacobian coordinates via NAF(u): 62 dbl + 23 mixed add (0 inversions). */
FN_BEGIN mako_bn254_g2_scalar_mul_u
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Q_neg=#64(128) */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* Q */

    /* Q_neg = (Qx, -Qy) */
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #128
    add     x1, x20, #64
    bl      SYM(mako_bn254_fp2_neg)

    /* dst = (Qx, Qy, 1_Fp2) (bit 62 of NAF(u) is +1). */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #128
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #128
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    add     x0, x19, #128
    ADR_PAGE(x1, SYM(mako_bn254_r1))
    ADD_PAGEOFF(x1, SYM(mako_bn254_r1))
    mov     x2, #32
    bl      SYM(mako_sha256_copy_bytes)

    /* NAF(u): pos=0x450a14044a890a01, neg=0x0020815000200010, bits 61..0. */
    movz    x21, #0x0a01
    movk    x21, #0x4a89, lsl #16
    movk    x21, #0x1404, lsl #32
    movk    x21, #0x450a, lsl #48
    movz    x22, #0x0010
    movk    x22, #0x0020, lsl #16
    movk    x22, #0x8150, lsl #32
    movk    x22, #0x0020, lsl #48
    mov     x23, #62

.Lg2mu_loop:
    cbz     x23, .Lg2mu_done
    sub     x23, x23, #1
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_bn254_g2_jac_dbl)

    lsr     x3, x21, x23
    lsr     x4, x22, x23
    orr     x5, x3, x4
    tbz     x5, #0, .Lg2mu_loop
    add     x6, sp, #64
    tst     x3, #1
    csel    x2, x20, x6, ne
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_bn254_g2_jac_madd)
    b       .Lg2mu_loop

.Lg2mu_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bn254_g2_scalar_mul_u

/* u64 mako_bn254_g2_in_subgroup_fast(const G2Aff *Q) -> 1 iff Q in G2 = E'[r] else 0.
 * El Housni-Guillevic-Scott test: [u+1]Q + psi([u]Q) + psi^2([u]Q) == psi^3([2u]Q). */
FN_BEGIN mako_bn254_g2_in_subgroup_fast
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Pu=#64(192), T=#256(192), W=#448(192) */
    mov     x19, x0                    /* Q */

    /* Pu = [u]Q */
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_bn254_g2_scalar_mul_u)

    /* T = Pu + Q */
    add     x0, sp, #256
    add     x1, sp, #64
    mov     x2, x19
    bl      SYM(mako_bn254_g2_jac_madd)

    /* W = psi(Pu); T = T + W */
    add     x0, sp, #448
    add     x1, sp, #64
    bl      SYM(mako_bn254_g2_jac_frob_p)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #448
    bl      SYM(mako_bn254_g2_jac_add)

    /* W = psi^2(Pu); T = T + W */
    add     x0, sp, #448
    add     x1, sp, #448
    bl      SYM(mako_bn254_g2_jac_frob_p)
    add     x0, sp, #256
    add     x1, sp, #256
    add     x2, sp, #448
    bl      SYM(mako_bn254_g2_jac_add)

    /* W = psi^3([2]Pu) */
    add     x0, sp, #448
    add     x1, sp, #64
    bl      SYM(mako_bn254_g2_jac_dbl)
    add     x0, sp, #448
    add     x1, sp, #448
    bl      SYM(mako_bn254_g2_jac_frob_p)
    add     x0, sp, #448
    add     x1, sp, #448
    bl      SYM(mako_bn254_g2_jac_frob_p)
    add     x0, sp, #448
    add     x1, sp, #448
    bl      SYM(mako_bn254_g2_jac_frob_p)

    /* Return 1 iff T == W in E'(F_p2). */
    add     x0, sp, #256
    add     x1, sp, #448
    bl      SYM(mako_bn254_g2_jac_eq)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_bn254_g2_in_subgroup_fast
