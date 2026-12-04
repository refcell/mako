/* Pure AArch64 0-frame register-resident 4-limb (256-bit) SOS Montgomery multiplier & squarer.
 *
 * Specialized drop-in accelerator for BN254 F_p and NIST P-256 F_p / F_n:
 *   - 0-byte stack frame, zero callee-saved spills, zero intermediate stack traffic across the
 *     entire mul/sqr -> redc_lo -> redc_hi pipeline.
 *   - mako_mont4_mul: 16 MUL/UMULH 512-bit product in x4..x11 -> mako_mont4_redc_lo.
 *   - mako_mont4_sqr: symmetric 10 MUL/UMULH (6 cross + double + 4 diag) -> mako_mont4_redc_lo.
 *   - mako_mont4_redc_hi: REDC rounds 2 & 3 + constant-time branchless 5-limb SUBS/SBCS + CSEL.
 *
 * Public Register ABI (AAPCS64):
 *   void mako_mont4_mul(U256 *dst, const U256 *a, const U256 *b, const U256 *m, u64 n0inv)
 *   void mako_mont4_sqr(U256 *dst, const U256 *a, const U256 *m, u64 n0inv)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

.text

/* void mako_mont4_mul(U256 *dst, const U256 *a, const U256 *b, const U256 *m, u64 n0inv).
 * 0-byte stack frame, alias-safe (dst may equal a, b, and/or m).
 * Computes exact 512-bit a*b in x4..x11, then tail-jumps to mako_mont4_redc_lo. */
FN_BEGIN mako_mont4_mul
    ldp     x12, x13, [x1, #0]             /* a0, a1 */
    ldp     x14, x15, [x1, #16]            /* a2, a3 */
    mov     x1, x4                         /* x1 = n0inv */

    /* Row b0 -> x4..x8 */
    ldr     x16, [x2, #0]
    mul     x4, x12, x16
    mul     x5, x13, x16
    mul     x6, x14, x16
    mul     x7, x15, x16
    umulh   x17, x12, x16
    adds    x5, x5, x17
    umulh   x17, x13, x16
    adcs    x6, x6, x17
    umulh   x17, x14, x16
    adcs    x7, x7, x17
    umulh   x8, x15, x16
    adc     x8, x8, xzr

    /* Row b1 -> add into x5..x9 */
    ldr     x16, [x2, #8]
    mul     x17, x12, x16
    adds    x5, x5, x17
    mul     x17, x13, x16
    adcs    x6, x6, x17
    mul     x17, x14, x16
    adcs    x7, x7, x17
    mul     x17, x15, x16
    adcs    x8, x8, x17
    adc     x9, xzr, xzr
    umulh   x17, x12, x16
    adds    x6, x6, x17
    umulh   x17, x13, x16
    adcs    x7, x7, x17
    umulh   x17, x14, x16
    adcs    x8, x8, x17
    umulh   x17, x15, x16
    adc     x9, x9, x17

    /* Row b2 -> add into x6..x10 */
    ldr     x16, [x2, #16]
    mul     x17, x12, x16
    adds    x6, x6, x17
    mul     x17, x13, x16
    adcs    x7, x7, x17
    mul     x17, x14, x16
    adcs    x8, x8, x17
    mul     x17, x15, x16
    adcs    x9, x9, x17
    adc     x10, xzr, xzr
    umulh   x17, x12, x16
    adds    x7, x7, x17
    umulh   x17, x13, x16
    adcs    x8, x8, x17
    umulh   x17, x14, x16
    adcs    x9, x9, x17
    umulh   x17, x15, x16
    adc     x10, x10, x17

    /* Row b3 -> add into x7..x11 */
    ldr     x16, [x2, #24]
    mul     x17, x12, x16
    adds    x7, x7, x17
    mul     x17, x13, x16
    adcs    x8, x8, x17
    mul     x17, x14, x16
    adcs    x9, x9, x17
    mul     x17, x15, x16
    adcs    x10, x10, x17
    adc     x11, xzr, xzr
    umulh   x17, x12, x16
    adds    x8, x8, x17
    umulh   x17, x13, x16
    adcs    x9, x9, x17
    umulh   x17, x14, x16
    adcs    x10, x10, x17
    umulh   x17, x15, x16
    adc     x11, x11, x17

    mov     x2, x1                         /* x2 = n0inv */
    mov     x1, x3                         /* x1 = m */
    b       SYM(mako_mont4_redc_lo)
FN_END mako_mont4_mul

/* void mako_mont4_sqr(U256 *dst, const U256 *a, const U256 *m, u64 n0inv).
 * 0-byte stack frame, alias-safe (dst may equal a and/or m).
 * Symmetric 10-mul 512-bit square a^2 in x4..x11, then tail-jumps to mako_mont4_redc_lo. */
FN_BEGIN mako_mont4_sqr
    ldp     x12, x13, [x1, #0]             /* a0, a1 */
    ldp     x14, x15, [x1, #16]            /* a2, a3 */
    mov     x1, x2                         /* x1 = m */
    mov     x2, x3                         /* x2 = n0inv */

    /* Off-diagonal row 0: a0 * (a1, a2, a3) -> x5..x8 */
    mul     x5, x12, x13
    mul     x6, x12, x14
    mul     x7, x12, x15
    umulh   x3, x12, x13
    umulh   x4, x12, x14
    umulh   x8, x12, x15
    adds    x6, x6, x3
    adcs    x7, x7, x4
    adc     x8, x8, xzr

    /* Off-diagonal row 1: a1 * (a2, a3) -> add into x7..x9 */
    mul     x3, x13, x14
    mul     x4, x13, x15
    umulh   x16, x13, x14
    umulh   x9, x13, x15
    adds    x7, x7, x3
    adcs    x8, x8, x4
    adc     x9, x9, xzr
    adds    x8, x8, x16
    adc     x9, x9, xzr

    /* Off-diagonal row 2: a2 * a3 -> add into x9..x10 */
    mul     x3, x14, x15
    umulh   x10, x14, x15
    adds    x9, x9, x3
    adc     x10, x10, xzr

    /* Double off-diagonal sum (x5..x10) -> (x5..x11) */
    adds    x5, x5, x5
    adcs    x6, x6, x6
    adcs    x7, x7, x7
    adcs    x8, x8, x8
    adcs    x9, x9, x9
    adcs    x10, x10, x10
    adc     x11, xzr, xzr

    /* Add 4 diagonal squares a0^2..a3^2 -> exact 512-bit a^2 in x4..x11 */
    mul     x4, x12, x12
    umulh   x3, x12, x12
    mul     x16, x13, x13
    umulh   x17, x13, x13
    adds    x5, x5, x3
    adcs    x6, x6, x16
    adcs    x7, x7, x17
    mul     x3, x14, x14
    umulh   x16, x14, x14
    mul     x17, x15, x15
    umulh   x12, x15, x15
    adcs    x8, x8, x3
    adcs    x9, x9, x16
    adcs    x10, x10, x17
    adc     x11, x11, x12

    b       SYM(mako_mont4_redc_lo)
FN_END mako_mont4_sqr

/* void mako_mont4_redc_hi(dst=x0, n0inv=x2, k1=x3, t2..t7=x6..x11, m0..m3=x12..x15).
 * 0-byte stack frame leaf: completes REDC rounds 2 & 3, runs constant-time branchless
 * 5-limb conditional subtraction (if T >= m then T - m else T), and writes dst[0..3]. */
FN_BEGIN mako_mont4_redc_hi
    /* Round 2: mu2 = t2 * n0inv; (t2..t6, k2) += mu2 * m[0..3] + k1*2^256; shift right 64 */
    mul     x16, x6, x2
    mul     x17, x12, x16
    adds    xzr, x6, x17
    mul     x17, x13, x16
    adcs    x7, x7, x17
    mul     x17, x14, x16
    adcs    x8, x8, x17
    mul     x17, x15, x16
    adcs    x9, x9, x17
    adcs    x10, x10, x3
    adc     x3, xzr, xzr

    umulh   x17, x12, x16
    adds    x7, x7, x17
    umulh   x17, x13, x16
    adcs    x8, x8, x17
    umulh   x17, x14, x16
    adcs    x9, x9, x17
    umulh   x17, x15, x16
    adcs    x10, x10, x17
    adc     x3, x3, xzr                    /* k2 in {0, 1, 2}, pending carry into t7=x11 */

    /* Round 3: mu3 = t3 * n0inv; (t3..t7, k3) += mu3 * m[0..3] + k2*2^256; shift right 64 */
    mul     x16, x7, x2
    mul     x17, x12, x16
    adds    xzr, x7, x17
    mul     x17, x13, x16
    adcs    x8, x8, x17
    mul     x17, x14, x16
    adcs    x9, x9, x17
    mul     x17, x15, x16
    adcs    x10, x10, x17
    adcs    x11, x11, x3
    adc     x3, xzr, xzr

    umulh   x17, x12, x16
    adds    x8, x8, x17
    umulh   x17, x13, x16
    adcs    x9, x9, x17
    umulh   x17, x14, x16
    adcs    x10, x10, x17
    umulh   x17, x15, x16
    adcs    x11, x11, x17
    adc     x3, x3, xzr                    /* T = (x8, x9, x10, x11, x3) < 2*m */

    /* Branchless 5-limb conditional subtraction: if T >= m then T - m else T. */
    subs    x4, x8, x12
    sbcs    x5, x9, x13
    sbcs    x6, x10, x14
    sbcs    x7, x11, x15
    sbcs    xzr, x3, xzr                   /* C=1 (hs) iff T >= m */
    csel    x8, x4, x8, hs
    csel    x9, x5, x9, hs
    csel    x10, x6, x10, hs
    csel    x11, x7, x11, hs

    stp     x8, x9, [x0, #0]
    stp     x10, x11, [x0, #16]
    ret
FN_END mako_mont4_redc_hi
