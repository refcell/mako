/* Pure AArch64 register-resident 6-limb (384-bit) SOS Montgomery multiplier & squarer.
 *
 * Specialized accelerator for BLS12-381 F_p (381-bit prime) and arbitrary odd 384-bit moduli:
 *   - All 12 product limbs (x4..x15) and all 6 operand/modulus limbs (x19..x24) stay resident
 *     in registers across the entire multiply/square + 6-round REDC pipeline (zero stack array
 *     traffic, zero modulus reloads).
 *   - mako_mont6_sqr uses symmetric 21-mul squaring (15 off-diagonal + double + 6 diagonal)
 *     followed by 3x mako_mont6_redc2_regs (57 MUL/UMULH total vs 72 for generic CIOS).
 *   - Constant-time branchless 7-limb conditional subtraction via SUBS/SBCS + CSEL. Alias-safe.
 *
 * Public Register ABI (AAPCS64):
 *   void mako_mont6_mul(u64 dst[6], const u64 a[6], const u64 b[6], const u64 m[6], u64 n0inv)
 *   void mako_mont6_sqr(u64 dst[6], const u64 a[6], const u64 m[6], u64 n0inv)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

.text

/* Leaf helper: (x4..x12) = a[0..5] * b[0..2], where a[0..5] in x19..x24 (read-only), x1 = b. */
FN_BEGIN mako_mont6_mul_lo3_regs
    /* Row b0 -> x4..x10 */
    ldr     x16, [x1, #0]
    mul     x4, x19, x16
    mul     x5, x20, x16
    mul     x6, x21, x16
    mul     x7, x22, x16
    mul     x8, x23, x16
    mul     x9, x24, x16
    umulh   x17, x19, x16
    adds    x5, x5, x17
    umulh   x17, x20, x16
    adcs    x6, x6, x17
    umulh   x17, x21, x16
    adcs    x7, x7, x17
    umulh   x17, x22, x16
    adcs    x8, x8, x17
    umulh   x17, x23, x16
    adcs    x9, x9, x17
    umulh   x10, x24, x16
    adc     x10, x10, xzr

    /* Row b1 -> add into x5..x11 */
    ldr     x16, [x1, #8]
    mul     x17, x19, x16
    adds    x5, x5, x17
    mul     x17, x20, x16
    adcs    x6, x6, x17
    mul     x17, x21, x16
    adcs    x7, x7, x17
    mul     x17, x22, x16
    adcs    x8, x8, x17
    mul     x17, x23, x16
    adcs    x9, x9, x17
    mul     x17, x24, x16
    adcs    x10, x10, x17
    adc     x11, xzr, xzr
    umulh   x17, x19, x16
    adds    x6, x6, x17
    umulh   x17, x20, x16
    adcs    x7, x7, x17
    umulh   x17, x21, x16
    adcs    x8, x8, x17
    umulh   x17, x22, x16
    adcs    x9, x9, x17
    umulh   x17, x23, x16
    adcs    x10, x10, x17
    umulh   x17, x24, x16
    adc     x11, x11, x17

    /* Row b2 -> add into x6..x12 */
    ldr     x16, [x1, #16]
    mul     x17, x19, x16
    adds    x6, x6, x17
    mul     x17, x20, x16
    adcs    x7, x7, x17
    mul     x17, x21, x16
    adcs    x8, x8, x17
    mul     x17, x22, x16
    adcs    x9, x9, x17
    mul     x17, x23, x16
    adcs    x10, x10, x17
    mul     x17, x24, x16
    adcs    x11, x11, x17
    adc     x12, xzr, xzr
    umulh   x17, x19, x16
    adds    x7, x7, x17
    umulh   x17, x20, x16
    adcs    x8, x8, x17
    umulh   x17, x21, x16
    adcs    x9, x9, x17
    umulh   x17, x22, x16
    adcs    x10, x10, x17
    umulh   x17, x23, x16
    adcs    x11, x11, x17
    umulh   x17, x24, x16
    adc     x12, x12, x17
    ret
FN_END mako_mont6_mul_lo3_regs

/* Leaf helper: (x4..x15) += a[0..5] * b[3..5] * 2^192, a[0..5] in x19..x24, x1 = b. */
FN_BEGIN mako_mont6_mul_hi3_regs
    /* Row b3 -> add into x7..x13 */
    ldr     x16, [x1, #24]
    mul     x17, x19, x16
    adds    x7, x7, x17
    mul     x17, x20, x16
    adcs    x8, x8, x17
    mul     x17, x21, x16
    adcs    x9, x9, x17
    mul     x17, x22, x16
    adcs    x10, x10, x17
    mul     x17, x23, x16
    adcs    x11, x11, x17
    mul     x17, x24, x16
    adcs    x12, x12, x17
    adc     x13, xzr, xzr
    umulh   x17, x19, x16
    adds    x8, x8, x17
    umulh   x17, x20, x16
    adcs    x9, x9, x17
    umulh   x17, x21, x16
    adcs    x10, x10, x17
    umulh   x17, x22, x16
    adcs    x11, x11, x17
    umulh   x17, x23, x16
    adcs    x12, x12, x17
    umulh   x17, x24, x16
    adc     x13, x13, x17

    /* Row b4 -> add into x8..x14 */
    ldr     x16, [x1, #32]
    mul     x17, x19, x16
    adds    x8, x8, x17
    mul     x17, x20, x16
    adcs    x9, x9, x17
    mul     x17, x21, x16
    adcs    x10, x10, x17
    mul     x17, x22, x16
    adcs    x11, x11, x17
    mul     x17, x23, x16
    adcs    x12, x12, x17
    mul     x17, x24, x16
    adcs    x13, x13, x17
    adc     x14, xzr, xzr
    umulh   x17, x19, x16
    adds    x9, x9, x17
    umulh   x17, x20, x16
    adcs    x10, x10, x17
    umulh   x17, x21, x16
    adcs    x11, x11, x17
    umulh   x17, x22, x16
    adcs    x12, x12, x17
    umulh   x17, x23, x16
    adcs    x13, x13, x17
    umulh   x17, x24, x16
    adc     x14, x14, x17

    /* Row b5 -> add into x9..x15 */
    ldr     x16, [x1, #40]
    mul     x17, x19, x16
    adds    x9, x9, x17
    mul     x17, x20, x16
    adcs    x10, x10, x17
    mul     x17, x21, x16
    adcs    x11, x11, x17
    mul     x17, x22, x16
    adcs    x12, x12, x17
    mul     x17, x23, x16
    adcs    x13, x13, x17
    mul     x17, x24, x16
    adcs    x14, x14, x17
    adc     x15, xzr, xzr
    umulh   x17, x19, x16
    adds    x10, x10, x17
    umulh   x17, x20, x16
    adcs    x11, x11, x17
    umulh   x17, x21, x16
    adcs    x12, x12, x17
    umulh   x17, x22, x16
    adcs    x13, x13, x17
    umulh   x17, x23, x16
    adcs    x14, x14, x17
    umulh   x17, x24, x16
    adc     x15, x15, x17
    ret
FN_END mako_mont6_mul_hi3_regs

/* Leaf helper: computes all 15 off-diagonal cross products sum_{0<=i<j<=5} a[i]*a[j]*2^(64*(i+j-1))
 * from a[0..5] in x19..x24 (read-only) into 10 limbs x5..x14. 0-byte stack frame. */
FN_BEGIN mako_mont6_sqr_cross_regs
    /* Row 0: a0 * (a1..a5) -> x5..x10 */
    mul     x5, x19, x20
    mul     x6, x19, x21
    mul     x7, x19, x22
    mul     x8, x19, x23
    mul     x9, x19, x24
    umulh   x16, x19, x20
    adds    x6, x6, x16
    umulh   x16, x19, x21
    adcs    x7, x7, x16
    umulh   x16, x19, x22
    adcs    x8, x8, x16
    umulh   x16, x19, x23
    adcs    x9, x9, x16
    umulh   x10, x19, x24
    adc     x10, x10, xzr

    /* Row 1: a1 * (a2..a5) -> add into x7..x11 */
    mul     x16, x20, x21
    adds    x7, x7, x16
    mul     x16, x20, x22
    adcs    x8, x8, x16
    mul     x16, x20, x23
    adcs    x9, x9, x16
    mul     x16, x20, x24
    adcs    x10, x10, x16
    adc     x11, xzr, xzr
    umulh   x16, x20, x21
    adds    x8, x8, x16
    umulh   x16, x20, x22
    adcs    x9, x9, x16
    umulh   x16, x20, x23
    adcs    x10, x10, x16
    umulh   x16, x20, x24
    adc     x11, x11, x16

    /* Row 2: a2 * (a3..a5) -> add into x9..x12 */
    mul     x16, x21, x22
    adds    x9, x9, x16
    mul     x16, x21, x23
    adcs    x10, x10, x16
    mul     x16, x21, x24
    adcs    x11, x11, x16
    adc     x12, xzr, xzr
    umulh   x16, x21, x22
    adds    x10, x10, x16
    umulh   x16, x21, x23
    adcs    x11, x11, x16
    umulh   x16, x21, x24
    adc     x12, x12, x16

    /* Row 3: a3 * (a4..a5) -> add into x11..x13 */
    mul     x16, x22, x23
    adds    x11, x11, x16
    mul     x16, x22, x24
    adcs    x12, x12, x16
    adc     x13, xzr, xzr
    umulh   x16, x22, x23
    adds    x12, x12, x16
    umulh   x16, x22, x24
    adc     x13, x13, x16

    /* Row 4: a4 * a5 -> add into x13..x14 */
    mul     x16, x23, x24
    umulh   x14, x23, x24
    adds    x13, x13, x16
    adc     x14, x14, xzr
    ret
FN_END mako_mont6_sqr_cross_regs

/* Leaf helper: doubles off-diagonal (x5..x14) -> (x5..x15) and adds diagonal squares a[0..5]^2
 * from x19..x24 (read-only), producing exact 768-bit a^2 in x4..x15. 0-byte stack frame. */
FN_BEGIN mako_mont6_sqr_diag_regs
    adds    x5, x5, x5
    adcs    x6, x6, x6
    adcs    x7, x7, x7
    adcs    x8, x8, x8
    adcs    x9, x9, x9
    adcs    x10, x10, x10
    adcs    x11, x11, x11
    adcs    x12, x12, x12
    adcs    x13, x13, x13
    adcs    x14, x14, x14
    adc     x15, xzr, xzr

    mul     x4, x19, x19
    umulh   x16, x19, x19
    adds    x5, x5, x16
    mul     x16, x20, x20
    adcs    x6, x6, x16
    umulh   x16, x20, x20
    adcs    x7, x7, x16
    mul     x16, x21, x21
    adcs    x8, x8, x16
    umulh   x16, x21, x21
    adcs    x9, x9, x16
    mul     x16, x22, x22
    adcs    x10, x10, x16
    umulh   x16, x22, x22
    adcs    x11, x11, x16
    mul     x16, x23, x23
    adcs    x12, x12, x16
    umulh   x16, x23, x23
    adcs    x13, x13, x16
    mul     x16, x24, x24
    adcs    x14, x14, x16
    umulh   x16, x24, x24
    adc     x15, x15, x16
    ret
FN_END mako_mont6_sqr_diag_regs

/* Leaf helper: performs 2 rounds of 6-limb Montgomery reduction on (x4..x15) with resident
 * m[0..5] in x19..x24 (read-only), n0inv in x2, incoming carry k in x3 (into x10).
 * Shifts (x6..x15) down to (x4..x13), zeroes x14..x15, returns updated carry k in x3. */
FN_BEGIN mako_mont6_redc2_regs
    /* Round A: eliminate x4 */
    mul     x16, x4, x2
    mul     x17, x19, x16
    adds    xzr, x4, x17
    mul     x17, x20, x16
    adcs    x5, x5, x17
    mul     x17, x21, x16
    adcs    x6, x6, x17
    mul     x17, x22, x16
    adcs    x7, x7, x17
    mul     x17, x23, x16
    adcs    x8, x8, x17
    mul     x17, x24, x16
    adcs    x9, x9, x17
    adcs    x10, x10, x3
    adc     x3, xzr, xzr

    umulh   x17, x19, x16
    adds    x5, x5, x17
    umulh   x17, x20, x16
    adcs    x6, x6, x17
    umulh   x17, x21, x16
    adcs    x7, x7, x17
    umulh   x17, x22, x16
    adcs    x8, x8, x17
    umulh   x17, x23, x16
    adcs    x9, x9, x17
    umulh   x17, x24, x16
    adcs    x10, x10, x17
    adc     x3, x3, xzr

    /* Round B: eliminate x5 */
    mul     x16, x5, x2
    mul     x17, x19, x16
    adds    xzr, x5, x17
    mul     x17, x20, x16
    adcs    x6, x6, x17
    mul     x17, x21, x16
    adcs    x7, x7, x17
    mul     x17, x22, x16
    adcs    x8, x8, x17
    mul     x17, x23, x16
    adcs    x9, x9, x17
    mul     x17, x24, x16
    adcs    x10, x10, x17
    adcs    x11, x11, x3
    adc     x3, xzr, xzr

    umulh   x17, x19, x16
    adds    x6, x6, x17
    umulh   x17, x20, x16
    adcs    x7, x7, x17
    umulh   x17, x21, x16
    adcs    x8, x8, x17
    umulh   x17, x22, x16
    adcs    x9, x9, x17
    umulh   x17, x23, x16
    adcs    x10, x10, x17
    umulh   x17, x24, x16
    adcs    x11, x11, x17
    adc     x3, x3, xzr

    /* Shift window right by 2 limbs (0-cycle register renames on ARM64) */
    mov     x4, x6
    mov     x5, x7
    mov     x6, x8
    mov     x7, x9
    mov     x8, x10
    mov     x9, x11
    mov     x10, x12
    mov     x11, x13
    mov     x12, x14
    mov     x13, x15
    mov     x14, xzr
    mov     x15, xzr
    ret
FN_END mako_mont6_redc2_regs

/* void mako_mont6_mul(u64 dst[6], const u64 a[6], const u64 b[6], const u64 m[6], u64 n0inv).
 * Register-resident 6-limb SOS Montgomery product dst = a * b * 2^(-384) mod m. Alias-safe. */
FN_BEGIN mako_mont6_mul
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    mov     x25, x0                        /* dst */
    mov     x26, x3                        /* m */
    mov     x27, x4                        /* n0inv */
    mov     x28, x2                        /* b */

    ldp     x19, x20, [x1, #0]
    ldp     x21, x22, [x1, #16]
    ldp     x23, x24, [x1, #32]
    mov     x1, x28
    bl      SYM(mako_mont6_mul_lo3_regs)
    mov     x1, x28
    bl      SYM(mako_mont6_mul_hi3_regs)

    ldp     x19, x20, [x26, #0]
    ldp     x21, x22, [x26, #16]
    ldp     x23, x24, [x26, #32]
    mov     x2, x27
    mov     x3, xzr
    bl      SYM(mako_mont6_redc2_regs)
    mov     x2, x27
    bl      SYM(mako_mont6_redc2_regs)
    mov     x2, x27
    bl      SYM(mako_mont6_redc2_regs)

    /* Branchless 7-limb conditional subtraction: if (x4..x9, x3) >= m then T - m else T. */
    subs    x10, x4, x19
    sbcs    x11, x5, x20
    sbcs    x12, x6, x21
    sbcs    x13, x7, x22
    sbcs    x14, x8, x23
    sbcs    x15, x9, x24
    sbcs    xzr, x3, xzr                   /* C=1 (hs) iff T >= m */
    csel    x4, x10, x4, hs
    csel    x5, x11, x5, hs
    csel    x6, x12, x6, hs
    csel    x7, x13, x7, hs
    csel    x8, x14, x8, hs
    csel    x9, x15, x9, hs

    stp     x4, x5, [x25, #0]
    stp     x6, x7, [x25, #16]
    stp     x8, x9, [x25, #32]

    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_mont6_mul

/* void mako_mont6_sqr(u64 dst[6], const u64 a[6], const u64 m[6], u64 n0inv).
 * Register-resident symmetric 21-mul 6-limb Montgomery square dst = a^2 * 2^(-384) mod m. */
FN_BEGIN mako_mont6_sqr
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    mov     x25, x0                        /* dst */
    mov     x26, x2                        /* m */
    mov     x27, x3                        /* n0inv */

    ldp     x19, x20, [x1, #0]
    ldp     x21, x22, [x1, #16]
    ldp     x23, x24, [x1, #32]
    bl      SYM(mako_mont6_sqr_cross_regs)
    bl      SYM(mako_mont6_sqr_diag_regs)

    ldp     x19, x20, [x26, #0]
    ldp     x21, x22, [x26, #16]
    ldp     x23, x24, [x26, #32]
    mov     x2, x27
    mov     x3, xzr
    bl      SYM(mako_mont6_redc2_regs)
    mov     x2, x27
    bl      SYM(mako_mont6_redc2_regs)
    mov     x2, x27
    bl      SYM(mako_mont6_redc2_regs)

    /* Branchless 7-limb conditional subtraction: if (x4..x9, x3) >= m then T - m else T. */
    subs    x10, x4, x19
    sbcs    x11, x5, x20
    sbcs    x12, x6, x21
    sbcs    x13, x7, x22
    sbcs    x14, x8, x23
    sbcs    x15, x9, x24
    sbcs    xzr, x3, xzr                   /* C=1 (hs) iff T >= m */
    csel    x4, x10, x4, hs
    csel    x5, x11, x5, hs
    csel    x6, x12, x6, hs
    csel    x7, x13, x7, hs
    csel    x8, x14, x8, hs
    csel    x9, x15, x9, hs

    stp     x4, x5, [x25, #0]
    stp     x6, x7, [x25, #16]
    stp     x8, x9, [x25, #32]

    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_mont6_sqr
