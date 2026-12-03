/* Pure AArch64 BLS12-381 G2 twist curve and EIP-2537 precompiles (0x0d, 0x0e).
 *
 * Twist curve E'(F_p2): y^2 = x^3 + 4*(1 + u), prime subgroup order r (255 bits).
 *   BlsG2Aff (192B): x@0(96), y@96(96)             in Montgomery F_p2
 *   BlsG2Jac (288B): X@0(96), Y@96(96), Z@192(96)  (Z == 0 encodes infinity O)
 *
 * Fast subgroup membership test (Scott 2021, proved exact: gcd(r*h2, x^2-tx+p) = r):
 *   Q in G2[r]  <==>  psi(Q) == [x]Q = -[|x|]Q  (|x| = 0xd201000000010000, 64 bits).
 *
 * EIP-2537 wire format:
 *   G2 point = 256B = fp2_pad128(x) || fp2_pad128(y), infinity = 256 zero bytes.
 *   0x0d BLS12_G2ADD: 512B -> 256B (on-curve check only, no subgroup check).
 *   0x0e BLS12_G2MSM: 288*k (k>=1) -> 256B (on-curve + subgroup check on every point).
 */

#include "mako/abi.inc"
#include "mako/errno.inc"

.text

/* Constant-time conditional move of BlsG2Jac (288B). */
FN_BEGIN mako_bls_g2_cmov
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bls_fp2_cmov)
    add     x0, x19, #96
    add     x1, x20, #96
    mov     x2, x21
    bl      SYM(mako_bls_fp2_cmov)
    add     x0, x19, #192
    add     x1, x20, #192
    mov     x2, x21
    bl      SYM(mako_bls_fp2_cmov)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bls_g2_cmov

/* Jacobian G2 doubling (a = 0). Alias-safe. */
FN_BEGIN mako_bls_g2_double
    sub     sp, sp, #704
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* XX=#32(96), YY=#128(96), YYYY=#224(96), S=#320(96), M=#416(96),
     * T0=#512(96), Z3=#608(96). */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #608
    add     x1, x20, #96
    add     x2, x20, #192
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #608
    add     x1, sp, #608
    add     x2, sp, #608
    bl      SYM(mako_bls_fp2_add)

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #128
    add     x1, x20, #96
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #224
    add     x1, sp, #128
    bl      SYM(mako_bls_fp2_sqr)

    /* S = 2*((X + YY)^2 - XX - YYYY) */
    add     x0, sp, #320
    mov     x1, x20
    add     x2, sp, #128
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #320
    add     x1, sp, #320
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #320
    add     x1, sp, #320
    add     x2, sp, #32
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #320
    add     x1, sp, #320
    add     x2, sp, #224
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #320
    add     x1, sp, #320
    add     x2, sp, #320
    bl      SYM(mako_bls_fp2_add)

    /* M = 3*XX; X3 = M^2 - 2*S */
    add     x0, sp, #416
    add     x1, sp, #32
    add     x2, sp, #32
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #416
    add     x1, sp, #416
    add     x2, sp, #32
    bl      SYM(mako_bls_fp2_add)
    add     x0, sp, #512
    add     x1, sp, #416
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #32
    add     x1, sp, #320
    add     x2, sp, #320
    bl      SYM(mako_bls_fp2_add)
    mov     x0, x19
    add     x1, sp, #512
    add     x2, sp, #32
    bl      SYM(mako_bls_fp2_sub)

    /* Y3 = M*(S - X3) - 8*YYYY; Z3 -> dst+192 */
    add     x0, sp, #512
    add     x1, sp, #320
    mov     x2, x19
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #512
    add     x1, sp, #416
    add     x2, sp, #512
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #224
    add     x1, sp, #224
    bl      SYM(mako_bls_fp2_mul8)
    add     x0, x19, #96
    add     x1, sp, #512
    add     x2, sp, #224
    bl      SYM(mako_bls_fp2_sub)

    add     x0, x19, #192
    add     x1, sp, #608
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #704
    ret
FN_END mako_bls_g2_double

/* vars[6 x 96B = 576B]: U1=#0, S1=#96, H=#192, R=#288, Z1=#384, Z2=#480 */
FN_BEGIN mako_bls_g2_add_prep
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* Z1Z1=#48(96), Z2Z2=#144(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, x19, #384
    add     x1, x20, #192
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #480
    add     x1, x21, #192
    mov     x2, #96
    bl      SYM(mako_sha256_copy_bytes)

    add     x0, sp, #48
    add     x1, x19, #384
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #144
    add     x1, x19, #480
    bl      SYM(mako_bls_fp2_sqr)

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #192
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #192
    add     x1, x19, #192
    mov     x2, x19
    bl      SYM(mako_bls_fp2_sub)

    add     x0, x19, #96
    add     x1, x20, #96
    add     x2, x19, #480
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #96
    add     x1, x19, #96
    add     x2, sp, #144
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #288
    add     x1, x21, #96
    add     x2, x19, #384
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #288
    add     x1, x19, #288
    add     x2, sp, #48
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #288
    add     x1, x19, #288
    add     x2, x19, #96
    bl      SYM(mako_bls_fp2_sub)

    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_bls_g2_add_prep

FN_BEGIN mako_bls_g2_add_core
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* H2=#32(96), H3=#128(96), V=#224(96), T0=#320(96), T1=#416(96) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #128
    add     x1, x20, #192
    add     x2, sp, #32
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #224
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #320
    add     x1, x20, #288
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #320
    add     x1, sp, #320
    add     x2, sp, #128
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #416
    add     x1, sp, #224
    add     x2, sp, #224
    bl      SYM(mako_bls_fp2_add)
    mov     x0, x19
    add     x1, sp, #320
    add     x2, sp, #416
    bl      SYM(mako_bls_fp2_sub)

    add     x0, sp, #320
    add     x1, sp, #224
    mov     x2, x19
    bl      SYM(mako_bls_fp2_sub)
    add     x0, sp, #320
    add     x1, x20, #288
    add     x2, sp, #320
    bl      SYM(mako_bls_fp2_mul)
    add     x0, sp, #416
    add     x1, x20, #96
    add     x2, sp, #128
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #96
    add     x1, sp, #320
    add     x2, sp, #416
    bl      SYM(mako_bls_fp2_sub)

    add     x0, sp, #320
    add     x1, x20, #384
    add     x2, x20, #480
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #192
    add     x1, sp, #320
    add     x2, x20, #192
    bl      SYM(mako_bls_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_bls_g2_add_core

/* Complete constant-time Jacobian G2 addition (handles O, P==Q, P==-Q). Alias-safe. */
FN_BEGIN mako_bls_g2_add
    sub     sp, sp, #1216
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vars=#64(576), out=#640(288), dbl=#928(288) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bls_g2_add_prep)
    add     x0, sp, #640
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_add_core)
    add     x0, sp, #928
    mov     x1, x20
    bl      SYM(mako_bls_g2_double)

    add     x0, sp, #448               /* Z1 = vars+384 */
    bl      SYM(mako_bls_fp2_is_zero)
    mov     x22, x0
    add     x0, sp, #544               /* Z2 = vars+480 */
    bl      SYM(mako_bls_fp2_is_zero)
    mov     x23, x0
    add     x0, sp, #256               /* H = vars+192 */
    bl      SYM(mako_bls_fp2_is_zero)
    mov     x24, x0
    add     x0, sp, #352               /* R = vars+288 */
    bl      SYM(mako_bls_fp2_is_zero)

    and     x2, x24, x0                /* H==0 && R==0 => double */
    add     x0, sp, #640
    add     x1, sp, #928
    bl      SYM(mako_bls_g2_cmov)

    add     x0, sp, #640
    mov     x1, x20
    mov     x2, x23                    /* Z2==0 => P1 */
    bl      SYM(mako_bls_g2_cmov)

    add     x0, sp, #640
    mov     x1, x21
    mov     x2, x22                    /* Z1==0 => P2 */
    bl      SYM(mako_bls_g2_cmov)

    mov     x0, x19
    add     x1, sp, #640
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1216
    ret
FN_END mako_bls_g2_add

/* Convert BlsG2Jac -> BlsG2Aff (192B). Returns 0 if infinity, 1 otherwise. */
FN_BEGIN mako_bls_g2_to_affine
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* zi=#32(96), zi2=#128(96), zi3=#224(96) */
    mov     x19, x0
    mov     x20, x1
    add     x0, x20, #192
    bl      SYM(mako_bls_fp2_is_zero)
    cbnz    x0, .Lb2a_inf

    add     x0, sp, #32
    add     x1, x20, #192
    bl      SYM(mako_bls_fp2_inv)
    add     x0, sp, #128
    add     x1, sp, #32
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #224
    add     x1, sp, #128
    add     x2, sp, #32
    bl      SYM(mako_bls_fp2_mul)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #128
    bl      SYM(mako_bls_fp2_mul)
    add     x0, x19, #96
    add     x1, x20, #96
    add     x2, sp, #224
    bl      SYM(mako_bls_fp2_mul)
    mov     x0, #1
    b       .Lb2a_done
.Lb2a_inf:
    mov     x0, #0
.Lb2a_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_bls_g2_to_affine

/* Constant-time 256-bit G2 scalar multiplication. Alias-safe. */
FN_BEGIN mako_bls_g2_scalar_mul
    sub     sp, sp, #928
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(288), base=#352(288), tmp=#640(288) */
    mov     x19, x0
    mov     x20, x2
    add     x0, sp, #352
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #64
    mov     x1, #288
    bl      SYM(mako_bytes_zero)

    mov     x22, #256
.Lb2sm_loop:
    cbz     x22, .Lb2sm_done
    sub     x22, x22, #1
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_double)
    add     x0, sp, #640
    add     x1, sp, #64
    add     x2, sp, #352
    bl      SYM(mako_bls_g2_add)
    lsr     x9, x22, #6
    ldr     x10, [x20, x9, lsl #3]
    and     x11, x22, #63
    lsr     x10, x10, x11
    and     x2, x10, #1
    add     x0, sp, #64
    add     x1, sp, #640
    bl      SYM(mako_bls_g2_cmov)
    b       .Lb2sm_loop
.Lb2sm_done:

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #928
    ret
FN_END mako_bls_g2_scalar_mul

/* Fast G2 scalar mul by |x| = 0xd201000000010000 (63 doublings + 5 adds). Alias-safe. */
FN_BEGIN mako_bls_g2_mul_x_abs
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(288), base=#352(288) */
    mov     x19, x0
    add     x0, sp, #352
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #64
    add     x1, sp, #352
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)

    movz    x21, #0x0001, lsl #16
    movk    x21, #0xd201, lsl #48
    mov     x22, #63
.Lb2mx_loop:
    cbz     x22, .Lb2mx_done
    sub     x22, x22, #1
    add     x0, sp, #64
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_double)
    lsr     x9, x21, x22
    tbz     x9, #0, .Lb2mx_loop
    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #352
    bl      SYM(mako_bls_g2_add)
    b       .Lb2mx_loop
.Lb2mx_done:

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #288
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_bls_g2_mul_x_abs

/* Untwist-Frobenius-twist endomorphism psi(x, y) = (conj(x)*cx, conj(y)*cy) on BlsG2Aff. */
FN_BEGIN mako_bls_g2_psi
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmp=#32(96) */
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_bls_fp2_conj)
    mov     x0, x19
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bls_psi_cx))
    ADD_PAGEOFF(x2, SYM(mako_bls_psi_cx))
    bl      SYM(mako_bls_fp2_mul)

    add     x0, sp, #32
    add     x1, x20, #96
    bl      SYM(mako_bls_fp2_conj)
    add     x0, x19, #96
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bls_psi_cy))
    ADD_PAGEOFF(x2, SYM(mako_bls_psi_cy))
    bl      SYM(mako_bls_fp2_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_g2_psi

/* Fast exact G2 subgroup check (Scott 2021): psi(P) == -[|x|]P. Returns 1 iff in G2[r]. */
FN_BEGIN mako_bls_g2_in_subgroup
    sub     sp, sp, #912
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* aff=#32(192), psi=#224(192), xj=#416(288), xa=#704(192) */
    mov     x19, x0
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bls_g2_to_affine)
    cbz     x0, .Lb2sg_ok

    add     x0, sp, #224
    add     x1, sp, #32
    bl      SYM(mako_bls_g2_psi)

    add     x0, sp, #416
    mov     x1, x19
    bl      SYM(mako_bls_g2_mul_x_abs)
    add     x0, sp, #704
    add     x1, sp, #416
    bl      SYM(mako_bls_g2_to_affine)
    cbz     x0, .Lb2sg_fail

    /* Negate y of [|x|]P since x = -|x| < 0. */
    add     x0, sp, #800
    add     x1, sp, #800
    bl      SYM(mako_bls_fp2_neg)

    add     x0, sp, #224
    add     x1, sp, #704
    bl      SYM(mako_bls_fp2_eq)
    mov     x20, x0
    add     x0, sp, #320
    add     x1, sp, #800
    bl      SYM(mako_bls_fp2_eq)
    and     x0, x0, x20
    b       .Lb2sg_done
.Lb2sg_ok:
    mov     x0, #1
    b       .Lb2sg_done
.Lb2sg_fail:
    mov     x0, #0
.Lb2sg_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #912
    ret
FN_END mako_bls_g2_in_subgroup

/* Compute x^3 + 4*(1 + u) in Montgomery F_p2. */
FN_BEGIN mako_bls_g2_rhs
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bls_fp2_sqr)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_bls_fp2_mul)
    mov     x0, x19
    mov     x1, x19
    ADR_PAGE(x2, SYM(mako_bls_b_twist_m))
    ADD_PAGEOFF(x2, SYM(mako_bls_b_twist_m))
    bl      SYM(mako_bls_fp2_add)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_g2_rhs

/* u64 mako_bls_g2_from_pad256(BlsG2Jac *out, const u8 in256[256], u64 chk_sub) -> 1 if ok. */
FN_BEGIN mako_bls_g2_from_pad256
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* y2=#48(96), rhs=#144(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bls_fp2_from_pad128)
    cbz     x0, .Lb2d_err
    add     x0, x19, #96
    add     x1, x20, #128
    bl      SYM(mako_bls_fp2_from_pad128)
    cbz     x0, .Lb2d_err

    /* All-zero x and y => point at infinity O. */
    mov     x0, x19
    bl      SYM(mako_bls_fp2_is_zero)
    mov     x20, x0
    add     x0, x19, #96
    bl      SYM(mako_bls_fp2_is_zero)
    and     x9, x20, x0
    cbz     x9, .Lb2d_noninf

    add     x0, x19, #192
    mov     x1, #96
    bl      SYM(mako_bytes_zero)
    mov     x0, #1
    b       .Lb2d_done

.Lb2d_noninf:
    add     x0, sp, #48
    add     x1, x19, #96
    bl      SYM(mako_bls_fp2_sqr)
    add     x0, sp, #144
    mov     x1, x19
    bl      SYM(mako_bls_g2_rhs)
    add     x0, sp, #48
    add     x1, sp, #144
    bl      SYM(mako_bls_fp2_eq)
    cbz     x0, .Lb2d_err

    /* Set Z = (R1, 0). */
    add     x0, x19, #192
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, x19, #240
    mov     x1, #48
    bl      SYM(mako_bytes_zero)

    cbz     x21, .Lb2d_ok
    mov     x0, x19
    bl      SYM(mako_bls_g2_in_subgroup)
    b       .Lb2d_done
.Lb2d_ok:
    mov     x0, #1
    b       .Lb2d_done
.Lb2d_err:
    mov     x0, #0
.Lb2d_done:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_bls_g2_from_pad256

/* Encode BlsG2Jac -> 256B EIP-2537 padded wire bytes (infinity -> 256 zero bytes). */
FN_BEGIN mako_bls_g2_to_pad256
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* aff=#32(192) */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_bls_g2_to_affine)
    cbz     x0, .Lb2e_inf

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_bls_fp2_to_pad128)
    add     x0, x19, #128
    add     x1, sp, #128
    bl      SYM(mako_bls_fp2_to_pad128)
    b       .Lb2e_done
.Lb2e_inf:
    mov     x0, x19
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
.Lb2e_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_bls_g2_to_pad256

/* u64 mako_bls_rem288(u64 x) -> x % 288. */
FN_BEGIN mako_bls_rem288
    mov     x1, #288
    udiv    x2, x0, x1
    msub    x0, x2, x1, x0
    ret
FN_END mako_bls_rem288

/* EIP-2537 0x0d BLS12_G2ADD: 512B -> 256B. Returns MAKO_OK or MAKO_ERR_CRYPTO. */
FN_BEGIN mako_bls_g2add_precompile
    sub     sp, sp, #624
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* p1=#48(288), p2=#336(288) */
    cmp     x2, #512
    b.ne    .Lb2add_err
    mov     x19, x0
    mov     x20, x1

    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #0
    bl      SYM(mako_bls_g2_from_pad256)
    cbz     x0, .Lb2add_err

    add     x0, sp, #336
    add     x1, x20, #256
    mov     x2, #0
    bl      SYM(mako_bls_g2_from_pad256)
    cbz     x0, .Lb2add_err

    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #336
    bl      SYM(mako_bls_g2_add)
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_bls_g2_to_pad256)
    mov     x0, #MAKO_OK
    b       .Lb2add_done
.Lb2add_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lb2add_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #624
    ret
FN_END mako_bls_g2add_precompile

/* EIP-2537 0x0e BLS12_G2MSM: 288*k (k>=1) -> 256B. Returns MAKO_OK or MAKO_ERR_CRYPTO. */
FN_BEGIN mako_bls_g2msm_precompile
    sub     sp, sp, #960
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* acc=#64(288), pt=#352(288), prod=#640(288), sc=#928(32) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cbz     x21, .Lb2m_err
    mov     x0, x21
    bl      SYM(mako_bls_rem288)
    cbnz    x0, .Lb2m_err

    add     x0, sp, #64
    mov     x1, #288
    bl      SYM(mako_bytes_zero)
    mov     x22, #0
.Lb2m_loop:
    cmp     x22, x21
    b.hs    .Lb2m_out
    sub     x3, x21, x22
    cmp     x3, #288
    b.lo    .Lb2m_err

    add     x0, sp, #352
    add     x1, x20, x22
    mov     x2, #1
    bl      SYM(mako_bls_g2_from_pad256)
    cbz     x0, .Lb2m_err

    add     x0, sp, #928
    add     x1, x20, x22
    add     x1, x1, #256
    bl      SYM(mako_u256_from_be)

    add     x0, sp, #640
    add     x1, sp, #352
    add     x2, sp, #928
    bl      SYM(mako_bls_g2_scalar_mul)

    add     x0, sp, #64
    add     x1, sp, #64
    add     x2, sp, #640
    bl      SYM(mako_bls_g2_add)

    add     x22, x22, #288
    b       .Lb2m_loop
.Lb2m_out:

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_bls_g2_to_pad256)
    mov     x0, #MAKO_OK
    b       .Lb2m_done
.Lb2m_err:
    mov     x0, #MAKO_ERR_CRYPTO
.Lb2m_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #960
    ret
FN_END mako_bls_g2msm_precompile
