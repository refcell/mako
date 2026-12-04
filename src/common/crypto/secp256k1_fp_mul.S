/* Pure AArch64 register-resident secp256k1 F_p multiplication and symmetric squaring.
 *
 * Computes the exact 512-bit product in caller-saved x2..x9 with zero stack frame, zero
 * callee-saved register spills, and zero intermediate memory stores, then tail-jumps to
 * mako_secp_fp_reduce_regs (in secp256k1_fp.S) for canonical reduction mod p = 2^256 - 2^32 - 977.
 *
 *   void mako_secp_fp_mul(U256 *dst, const U256 *a, const U256 *b)  (16 mul+umulh, alias-safe)
 *   void mako_secp_fp_sqr(U256 *dst, const U256 *a)                 (10 mul+umulh, alias-safe)
 */
#include "mako/abi.inc"

.text

/* void mako_secp_fp_mul(U256 *dst, const U256 *a, const U256 *b)
 * Register-resident 4x4 schoolbook multiplication into x2..x9 -> tail-call reduce_regs.
 */
FN_BEGIN mako_secp_fp_mul
    ldp     x10, x11, [x1, #0]
    ldp     x12, x13, [x1, #16]
    mov     x1, x2
    /* Row 0: a[0..3] * b0 -> (x2..x6) */
    ldr     x14, [x1, #0]
    mul     x2,  x10, x14
    umulh   x15, x10, x14
    mul     x3,  x11, x14
    umulh   x16, x11, x14
    mul     x4,  x12, x14
    umulh   x17, x12, x14
    mul     x5,  x13, x14
    umulh   x6,  x13, x14
    adds    x3,  x3,  x15
    adcs    x4,  x4,  x16
    adcs    x5,  x5,  x17
    adc     x6,  x6,  xzr
    /* Row 1: += a[0..3] * b1 * 2^64 -> (x2..x7) */
    ldr     x14, [x1, #8]
    mul     x15, x10, x14
    mul     x16, x11, x14
    mul     x17, x12, x14
    mul     x7,  x13, x14
    adds    x3,  x3,  x15
    adcs    x4,  x4,  x16
    adcs    x5,  x5,  x17
    adcs    x6,  x6,  x7
    adc     x7,  xzr, xzr
    umulh   x15, x10, x14
    umulh   x16, x11, x14
    umulh   x17, x12, x14
    umulh   x8,  x13, x14
    adds    x4,  x4,  x15
    adcs    x5,  x5,  x16
    adcs    x6,  x6,  x17
    adc     x7,  x7,  x8
    /* Row 2: += a[0..3] * b2 * 2^128 -> (x2..x8) */
    ldr     x14, [x1, #16]
    mul     x15, x10, x14
    mul     x16, x11, x14
    mul     x17, x12, x14
    mul     x8,  x13, x14
    adds    x4,  x4,  x15
    adcs    x5,  x5,  x16
    adcs    x6,  x6,  x17
    adcs    x7,  x7,  x8
    adc     x8,  xzr, xzr
    umulh   x15, x10, x14
    umulh   x16, x11, x14
    umulh   x17, x12, x14
    umulh   x9,  x13, x14
    adds    x5,  x5,  x15
    adcs    x6,  x6,  x16
    adcs    x7,  x7,  x17
    adc     x8,  x8,  x9
    /* Row 3: += a[0..3] * b3 * 2^192 -> (x2..x9) */
    ldr     x14, [x1, #24]
    mul     x15, x10, x14
    mul     x16, x11, x14
    mul     x17, x12, x14
    mul     x9,  x13, x14
    adds    x5,  x5,  x15
    adcs    x6,  x6,  x16
    adcs    x7,  x7,  x17
    adcs    x8,  x8,  x9
    adc     x9,  xzr, xzr
    umulh   x15, x10, x14
    umulh   x16, x11, x14
    umulh   x17, x12, x14
    umulh   x14, x13, x14
    adds    x6,  x6,  x15
    adcs    x7,  x7,  x16
    adcs    x8,  x8,  x17
    adc     x9,  x9,  x14
    b       SYM(mako_secp_fp_reduce_regs)
FN_END mako_secp_fp_mul

/* void mako_secp_fp_sqr(U256 *dst, const U256 *a)
 * Register-resident symmetric 10-mul squaring into x2..x9 -> tail-call reduce_regs.
 */
FN_BEGIN mako_secp_fp_sqr
    ldp     x10, x11, [x1, #0]
    ldp     x12, x13, [x1, #16]
    /* Off-diagonal cross products: a0*(a1, a2, a3) -> (x3..x6) */
    mul     x3,  x10, x11
    umulh   x14, x10, x11
    mul     x4,  x10, x12
    umulh   x15, x10, x12
    mul     x5,  x10, x13
    umulh   x6,  x10, x13
    adds    x4,  x4,  x14
    adcs    x5,  x5,  x15
    adc     x6,  x6,  xzr
    /* += a1*(a2, a3)*2^128 -> (x3..x7) */
    mul     x14, x11, x12
    umulh   x15, x11, x12
    mul     x16, x11, x13
    umulh   x7,  x11, x13
    adds    x16, x16, x15
    adc     x7,  x7,  xzr
    adds    x5,  x5,  x14
    adcs    x6,  x6,  x16
    adc     x7,  x7,  xzr
    /* += a2*a3*2^256 -> (x3..x8) */
    mul     x14, x12, x13
    umulh   x8,  x12, x13
    adds    x7,  x7,  x14
    adc     x8,  x8,  xzr
    /* Double cross sum into (x3..x9) */
    adds    x3,  x3,  x3
    adcs    x4,  x4,  x4
    adcs    x5,  x5,  x5
    adcs    x6,  x6,  x6
    adcs    x7,  x7,  x7
    adcs    x8,  x8,  x8
    adc     x9,  xzr, xzr
    /* Add diagonal squares a0^2, a1^2, a2^2, a3^2 into (x2..x9) */
    mul     x2,  x10, x10
    umulh   x14, x10, x10
    mul     x15, x11, x11
    umulh   x16, x11, x11
    mul     x17, x12, x12
    umulh   x1,  x12, x12
    mul     x10, x13, x13
    umulh   x11, x13, x13
    adds    x3,  x3,  x14
    adcs    x4,  x4,  x15
    adcs    x5,  x5,  x16
    adcs    x6,  x6,  x17
    adcs    x7,  x7,  x1
    adcs    x8,  x8,  x10
    adc     x9,  x9,  x11
    b       SYM(mako_secp_fp_reduce_regs)
FN_END mako_secp_fp_sqr
