/* Pure AArch64 register-resident 4-limb (256-bit) CIOS Montgomery multiplier.
 *
 * Specialized drop-in replacement for 4-limb calls to generic mako_mont_mul:
 *   - Unrolled 4-limb CIOS step (mako_mont4_step): 49 instructions, 0-byte stack frame,
 *     zero callee-saved spills, 4-wide parallel MUL/UMULH + two linear ADDS/ADCS chains.
 *   - Unrolled 4-step multiplier (mako_mont4_mul): 112-byte stack frame, branchless
 *     constant-time 5-limb conditional subtraction via SUBS/SBCS + CSEL. Alias-safe.
 *
 * Register ABI (AAPCS64):
 *   void mako_mont4_step(u64 t[5], u64 ai, const U256 *b, const U256 *m, u64 n0inv)
 *   void mako_mont4_mul(U256 *dst, const U256 *a, const U256 *b, const U256 *m, u64 n0inv)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

.text

/* void mako_mont4_step(u64 t[5], u64 ai, const U256 *b, const U256 *m, u64 n0inv).
 * Pure leaf (0-byte stack frame, x0..x17 only):
 *   1. (t[0..4], t5) += ai * b[0..3]
 *   2. mu = (t[0] * n0inv) mod 2^64
 *   3. (t[0..4], t5) += mu * m[0..3]; t_out[0..4] = (t[1..4], t5) (exact >> 64 shift).
 * Uses two-chain (lo + hi<<64) accumulation so every carry chain is strictly linear. */
FN_BEGIN mako_mont4_step
    ldp     x5, x6, [x0, #0]               /* t0, t1 */
    ldp     x7, x8, [x0, #16]              /* t2, t3 */
    ldr     x9, [x0, #32]                  /* t4 */

    /* Phase 1: (x5..x9, x10) += x1 * b[0..3] */
    ldp     x11, x12, [x2, #0]
    ldp     x13, x14, [x2, #16]
    mul     x15, x11, x1
    mul     x16, x12, x1
    mul     x17, x13, x1
    mul     x10, x14, x1
    adds    x5, x5, x15
    adcs    x6, x6, x16
    adcs    x7, x7, x17
    adcs    x8, x8, x10
    adcs    x9, x9, xzr
    adc     x10, xzr, xzr

    umulh   x11, x11, x1
    umulh   x12, x12, x1
    umulh   x13, x13, x1
    umulh   x14, x14, x1
    adds    x6, x6, x11
    adcs    x7, x7, x12
    adcs    x8, x8, x13
    adcs    x9, x9, x14
    adc     x10, x10, xzr

    /* Phase 2: mu = x5 * n0inv; (x5..x9, x10) += mu * m[0..3]; shift right 64 bits */
    mul     x1, x5, x4
    ldp     x11, x12, [x3, #0]
    ldp     x13, x14, [x3, #16]
    mul     x15, x11, x1
    mul     x16, x12, x1
    mul     x17, x13, x1
    mul     x3, x14, x1
    adds    xzr, x5, x15
    adcs    x6, x6, x16
    adcs    x7, x7, x17
    adcs    x8, x8, x3
    adcs    x9, x9, xzr
    adc     x10, x10, xzr

    umulh   x11, x11, x1
    umulh   x12, x12, x1
    umulh   x13, x13, x1
    umulh   x14, x14, x1
    adds    x6, x6, x11
    adcs    x7, x7, x12
    adcs    x8, x8, x13
    adcs    x9, x9, x14
    adc     x10, x10, xzr

    stp     x6, x7, [x0, #0]
    stp     x8, x9, [x0, #16]
    str     x10, [x0, #32]
    ret
FN_END mako_mont4_step

/* void mako_mont4_mul(U256 *dst, const U256 *a, const U256 *b, const U256 *m, u64 n0inv).
 * Exact 4-limb CIOS Montgomery product dst = a * b * 2^(-256) mod m.
 * Constant-time, alias-safe (dst may equal a, b, or both). */
FN_BEGIN mako_mont4_mul
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* t[5] (40B) at [sp, #64..#103] */
    mov     x19, x0                        /* dst */
    mov     x20, x1                        /* a */
    mov     x21, x2                        /* b */
    mov     x22, x3                        /* m */
    mov     x23, x4                        /* n0inv */

    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    str     xzr, [sp, #96]

    add     x0, sp, #64
    ldr     x1, [x20, #0]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont4_step)

    add     x0, sp, #64
    ldr     x1, [x20, #8]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont4_step)

    add     x0, sp, #64
    ldr     x1, [x20, #16]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont4_step)

    add     x0, sp, #64
    ldr     x1, [x20, #24]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont4_step)

    /* Branchless 5-limb conditional subtraction: if T >= m then T - m else T. */
    ldp     x5, x6, [sp, #64]
    ldp     x7, x8, [sp, #80]
    ldr     x9, [sp, #96]
    ldp     x10, x11, [x22, #0]
    ldp     x12, x13, [x22, #16]
    subs    x10, x5, x10
    sbcs    x11, x6, x11
    sbcs    x12, x7, x12
    sbcs    x13, x8, x13
    sbcs    x14, x9, xzr                   /* C=1 (hs) iff T >= m */
    csel    x5, x10, x5, hs
    csel    x6, x11, x6, hs
    csel    x7, x12, x7, hs
    csel    x8, x13, x8, hs

    stp     x5, x6, [x19, #0]
    stp     x7, x8, [x19, #16]

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_mont4_mul
