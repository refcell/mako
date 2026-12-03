/* Pure AArch64 register-resident 6-limb (384-bit) CIOS Montgomery multiplier.
 *
 * Specialized drop-in replacement for 6-limb calls to generic mako_mont_mul (BLS12-381 F_p):
 *   - Unrolled 6-limb CIOS step (mako_mont6_step): 0-byte stack frame, zero callee-saved spills,
 *     two-chain (lo + hi<<64) parallel MUL/UMULH + strictly linear ADDS/ADCS carry chains.
 *   - Unrolled 6-step multiplier (mako_mont6_mul): 128-byte stack frame, branchless
 *     constant-time 7-limb conditional subtraction via SUBS/SBCS + CSEL. Alias-safe.
 *
 * Register ABI (AAPCS64):
 *   void mako_mont6_step(u64 t[7], u64 ai, const u64 b[6], const u64 m[6], u64 n0inv)
 *   void mako_mont6_mul(u64 dst[6], const u64 a[6], const u64 b[6], const u64 m[6], u64 n0inv)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

.text

/* void mako_mont6_step(u64 t[7], u64 ai, const u64 b[6], const u64 m[6], u64 n0inv).
 * Pure leaf (0-byte stack frame, x0..x16 only):
 *   1. (t[0..6], t7) += ai * b[0..5]
 *   2. mu = (t[0] * n0inv) mod 2^64
 *   3. (t[0..6], t7) += mu * m[0..5]; t_out[0..6] = (t[1..6], t7) (exact >> 64 shift). */
FN_BEGIN mako_mont6_step
    ldp     x5, x6, [x0, #0]
    ldp     x7, x8, [x0, #16]
    ldp     x9, x10, [x0, #32]
    ldr     x11, [x0, #48]

    /* Phase 1a (lo): (x5..x11, x12) += (ai * b[0..5])_lo */
    ldp     x13, x14, [x2, #0]
    mul     x15, x13, x1
    mul     x16, x14, x1
    adds    x5, x5, x15
    adcs    x6, x6, x16
    ldp     x13, x14, [x2, #16]
    mul     x15, x13, x1
    mul     x16, x14, x1
    adcs    x7, x7, x15
    adcs    x8, x8, x16
    ldp     x13, x14, [x2, #32]
    mul     x15, x13, x1
    mul     x16, x14, x1
    adcs    x9, x9, x15
    adcs    x10, x10, x16
    adcs    x11, x11, xzr
    adc     x12, xzr, xzr

    /* Phase 1b (hi): (x6..x12) += (ai * b[0..5])_hi */
    ldp     x13, x14, [x2, #0]
    umulh   x15, x13, x1
    umulh   x16, x14, x1
    adds    x6, x6, x15
    adcs    x7, x7, x16
    ldp     x13, x14, [x2, #16]
    umulh   x15, x13, x1
    umulh   x16, x14, x1
    adcs    x8, x8, x15
    adcs    x9, x9, x16
    ldp     x13, x14, [x2, #32]
    umulh   x15, x13, x1
    umulh   x16, x14, x1
    adcs    x10, x10, x15
    adcs    x11, x11, x16
    adc     x12, x12, xzr

    /* Phase 2a (lo): mu = x5 * n0inv; (x5..x11, x12) += (mu * m[0..5])_lo */
    mul     x1, x5, x4
    ldp     x13, x14, [x3, #0]
    mul     x15, x13, x1
    mul     x16, x14, x1
    adds    xzr, x5, x15
    adcs    x6, x6, x16
    ldp     x13, x14, [x3, #16]
    mul     x15, x13, x1
    mul     x16, x14, x1
    adcs    x7, x7, x15
    adcs    x8, x8, x16
    ldp     x13, x14, [x3, #32]
    mul     x15, x13, x1
    mul     x16, x14, x1
    adcs    x9, x9, x15
    adcs    x10, x10, x16
    adcs    x11, x11, xzr
    adc     x12, x12, xzr

    /* Phase 2b (hi): (x6..x12) += (mu * m[0..5])_hi; store shifted (x6..x12) */
    ldp     x13, x14, [x3, #0]
    umulh   x15, x13, x1
    umulh   x16, x14, x1
    adds    x6, x6, x15
    adcs    x7, x7, x16
    ldp     x13, x14, [x3, #16]
    umulh   x15, x13, x1
    umulh   x16, x14, x1
    adcs    x8, x8, x15
    adcs    x9, x9, x16
    ldp     x13, x14, [x3, #32]
    umulh   x15, x13, x1
    umulh   x16, x14, x1
    adcs    x10, x10, x15
    adcs    x11, x11, x16
    adc     x12, x12, xzr

    stp     x6, x7, [x0, #0]
    stp     x8, x9, [x0, #16]
    stp     x10, x11, [x0, #32]
    str     x12, [x0, #48]
    ret
FN_END mako_mont6_step

/* void mako_mont6_mul(u64 dst[6], const u64 a[6], const u64 b[6], const u64 m[6], u64 n0inv).
 * Exact 6-limb CIOS Montgomery product dst = a * b * 2^(-384) mod m.
 * Constant-time, alias-safe (dst may equal a, b, or both). */
FN_BEGIN mako_mont6_mul
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* t[7] (56B) at [sp, #64..#119] */
    mov     x19, x0                        /* dst */
    mov     x20, x1                        /* a */
    mov     x21, x2                        /* b */
    mov     x22, x3                        /* m */
    mov     x23, x4                        /* n0inv */

    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    str     xzr, [sp, #112]

    add     x0, sp, #64
    ldr     x1, [x20, #0]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont6_step)

    add     x0, sp, #64
    ldr     x1, [x20, #8]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont6_step)

    add     x0, sp, #64
    ldr     x1, [x20, #16]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont6_step)

    add     x0, sp, #64
    ldr     x1, [x20, #24]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont6_step)

    add     x0, sp, #64
    ldr     x1, [x20, #32]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont6_step)

    add     x0, sp, #64
    ldr     x1, [x20, #40]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_mont6_step)

    /* Branchless 7-limb conditional subtraction: if T >= m then T - m else T. */
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    ldr     x6, [sp, #112]
    ldp     x7, x8, [x22, #0]
    ldp     x9, x10, [x22, #16]
    ldp     x11, x12, [x22, #32]
    subs    x7, x0, x7
    sbcs    x8, x1, x8
    sbcs    x9, x2, x9
    sbcs    x10, x3, x10
    sbcs    x11, x4, x11
    sbcs    x12, x5, x12
    sbcs    x13, x6, xzr                   /* C=1 (hs) iff T >= m */
    csel    x0, x7, x0, hs
    csel    x1, x8, x1, hs
    csel    x2, x9, x2, hs
    csel    x3, x10, x3, hs
    csel    x4, x11, x4, hs
    csel    x5, x12, x5, hs

    stp     x0, x1, [x19, #0]
    stp     x2, x3, [x19, #16]
    stp     x4, x5, [x19, #32]

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_mont6_mul
