/* Pure AArch64 0-frame register-resident 4-limb Montgomery reduction (Rounds 0 & 1).
 *
 * Lives in a separate translation unit from mont4.S so cross-object tail-jumps
 * (mont4_{mul,sqr} -> mont4_redc_lo -> mont4_redc_hi) emit external relocations
 * for compositional Z3 verification while keeping a 0-byte stack frame.
 *
 * Register ABI (internal leaf tail-call):
 *   In:  x0 = dst (U256 *), x1 = m (const U256 *), x2 = n0inv, x4..x11 = t[0..7] (512-bit prod).
 *   Out: tail-calls mako_mont4_redc_hi(dst=x0, n0inv=x2, k1=x3, t[2..7]=x6..x11, m[0..3]=x12..x15).
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

.text

/* void mako_mont4_redc_lo(dst=x0, m=x1, n0inv=x2, t0..t7=x4..x11).
 * 0-byte stack frame, loads m[0..3] once into x12..x15, eliminates t0 and t1,
 * tracks pending carry k1 in x3 (k1 <= 2), and tail-jumps to mako_mont4_redc_hi. */
FN_BEGIN mako_mont4_redc_lo
    ldp     x12, x13, [x1, #0]             /* m0, m1 */
    ldp     x14, x15, [x1, #16]            /* m2, m3 */

    /* Round 0: mu0 = t0 * n0inv; (t0..t4, k0) += mu0 * m[0..3]; shift right 64 */
    mul     x16, x4, x2
    mul     x17, x12, x16
    adds    xzr, x4, x17
    mul     x17, x13, x16
    adcs    x5, x5, x17
    mul     x17, x14, x16
    adcs    x6, x6, x17
    mul     x17, x15, x16
    adcs    x7, x7, x17
    adcs    x8, x8, xzr
    adc     x3, xzr, xzr

    umulh   x17, x12, x16
    adds    x5, x5, x17
    umulh   x17, x13, x16
    adcs    x6, x6, x17
    umulh   x17, x14, x16
    adcs    x7, x7, x17
    umulh   x17, x15, x16
    adcs    x8, x8, x17
    adc     x3, x3, xzr                    /* k0 in {0, 1, 2}, pending carry into t5=x9 */

    /* Round 1: mu1 = t1 * n0inv; (t1..t5, k1) += mu1 * m[0..3] + k0*2^256; shift right 64 */
    mul     x16, x5, x2
    mul     x17, x12, x16
    adds    xzr, x5, x17
    mul     x17, x13, x16
    adcs    x6, x6, x17
    mul     x17, x14, x16
    adcs    x7, x7, x17
    mul     x17, x15, x16
    adcs    x8, x8, x17
    adcs    x9, x9, x3                     /* folds k0 (<=2) + carry_lo into t5 */
    adc     x3, xzr, xzr

    umulh   x17, x12, x16
    adds    x6, x6, x17
    umulh   x17, x13, x16
    adcs    x7, x7, x17
    umulh   x17, x14, x16
    adcs    x8, x8, x17
    umulh   x17, x15, x16
    adcs    x9, x9, x17
    adc     x3, x3, xzr                    /* k1 in {0, 1, 2}, pending carry into t6=x10 */

    b       SYM(mako_mont4_redc_hi)
FN_END mako_mont4_redc_lo
