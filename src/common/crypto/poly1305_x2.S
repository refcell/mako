/* Pure AArch64 2-block parallel Poly1305 (r^2 split) fast path.
 *
 * Processes 32 bytes (2 blocks) per iteration using:
 *   h' = ((h + m_A + 2^128) * r^2 + (m_B + 2^128) * r) mod (2^130 - 5)
 * The m_B * r product has zero data dependency on h, cutting the serial multiply-reduce
 * critical path in half while keeping h, r, and r^2 resident in registers across all pairs.
 *
 *   void mako_poly1305_r2(u64 q3[3], u64 r0, u64 r1)
 *   (u64, u64, u64) mako_poly1305_step2_regs(h0, h1, h2, blk32, r0, r1, q0, q1, q2)
 *   void mako_poly1305_blocks_x2(Poly1305Ctx *ctx, const u8 *data, u64 n_pairs)
 */
#include "mako/abi.inc"

.text

/* void mako_poly1305_r2(u64 q3[3], u64 r0, u64 r1)
 * Computes q = r^2 mod (2^130 - 5) for clamped r = r0 + r1*2^64 (r0, r1 < 2^60, r1 % 4 == 0).
 * Guarantees q2 <= 3. Zero stack frame. */
FN_BEGIN mako_poly1305_r2
    add     x3,  x2,  x2, lsr #2        /* s1 = (r1 / 4) * 5 */
    mul     x4,  x1,  x1                /* d0 = r0*r0 + r1*s1 */
    umulh   x5,  x1,  x1
    mul     x6,  x2,  x3
    umulh   x7,  x2,  x3
    adds    x4,  x4,  x6
    adc     x5,  x5,  x7
    mul     x6,  x1,  x2                /* d1 = 2*r0*r1 + d0_hi */
    umulh   x7,  x1,  x2
    adds    x6,  x6,  x6
    adc     x7,  x7,  x7
    adds    x6,  x6,  x5
    adc     x7,  x7,  xzr
    and     x8,  x7,  #3                /* 1st fold mod 2^130 - 5 */
    lsr     x7,  x7,  #2
    add     x7,  x7,  x7, lsl #2
    adds    x4,  x4,  x7
    adcs    x6,  x6,  xzr
    adc     x8,  x8,  xzr               /* q2 <= 4 */
    lsr     x9,  x8,  #2                /* 2nd fold guarantees q2 <= 3 */
    and     x8,  x8,  #3
    add     x9,  x9,  x9, lsl #2
    adds    x4,  x4,  x9
    adcs    x6,  x6,  xzr
    adc     x8,  x8,  xzr
    stp     x4,  x6,  [x0, #0]
    str     x8,  [x0, #16]
    ret
FN_END mako_poly1305_r2

/* (x0, x1, x2) = mako_poly1305_step2_regs(x0=h0, x1=h1, x2=h2, x3=blk32,
 *                                         x4=r0, x5=r1, x6=q0, x7=q1, x8=q2)
 * Computes 5-limb S = (h + m_A + 2^128)*q + (m_B + 2^128)*r in x0..x4, then tail-jumps
 * to mako_poly1305_fold_x2 (in chacha20.S) to fold mod 2^130 - 5 with h2 <= 4.
 * Zero stack frame; zero callee-saved register spills. */
FN_BEGIN mako_poly1305_step2_regs
    ldp     x9,  x10, [x3, #0]          /* m_A */
    ldp     x16, x17, [x3, #16]         /* m_B */
    mov     x11, #1
    adds    x0,  x0,  x9                /* A = h + m_A + 2^128 */
    adcs    x1,  x1,  x10
    adc     x2,  x2,  x11
    /* B * r (independent of h) -> (x11..x14) */
    mul     x11, x16, x4
    umulh   x12, x16, x4
    mul     x13, x17, x5
    umulh   x14, x17, x5
    mul     x3,  x16, x5
    umulh   x9,  x16, x5
    mul     x10, x17, x4
    umulh   x15, x17, x4
    adds    x12, x12, x3
    adcs    x13, x13, x9
    adc     x14, x14, xzr
    adds    x12, x12, x10
    adcs    x13, x13, x15
    adc     x14, x14, xzr
    adds    x13, x13, x4                /* + 2^128 * r */
    adc     x14, x14, x5
    /* += A * q (main 4 products) -> (x11..x15) */
    mul     x3,  x0,  x6
    umulh   x4,  x0,  x6
    mul     x5,  x1,  x7
    umulh   x9,  x1,  x7
    adds    x11, x11, x3
    adcs    x12, x12, x4
    adcs    x13, x13, x5
    adcs    x14, x14, x9
    adc     x15, xzr, xzr
    mul     x3,  x0,  x7
    umulh   x4,  x0,  x7
    mul     x5,  x1,  x6
    umulh   x9,  x1,  x6
    adds    x3,  x3,  x5
    adcs    x4,  x4,  x9
    adc     x10, xzr, xzr
    adds    x12, x12, x3
    adcs    x13, x13, x4
    adcs    x14, x14, x10
    adc     x15, x15, xzr
    /* += A * q (top 5 products reduced as parallel tree before accumulating) */
    mul     x3,  x0,  x8
    umulh   x4,  x0,  x8
    mul     x5,  x2,  x6
    umulh   x9,  x2,  x6
    mul     x10, x1,  x8
    umulh   x16, x1,  x8
    mul     x17, x2,  x7
    umulh   x0,  x2,  x7
    adds    x3,  x3,  x5                /* (x3, x4, x9) = a0*q2 + a2*q0 */
    adcs    x4,  x4,  x9
    adc     x9,  xzr, xzr
    adds    x10, x10, x17               /* (x10, x16) = a1*q2 + a2*q1 (< 9*2^64) */
    adc     x16, x16, x0
    adds    x4,  x4,  x10               /* combine into 3-limb (x3, x4, x9) */
    adc     x9,  x9,  x16
    madd    x9,  x2,  x8,  x9           /* + a2*q2 at limb 4 */
    adds    x13, x13, x3
    adcs    x14, x14, x4
    adc     x15, x15, x9
    /* Move 5-limb sum into x0..x4 and tail-call fold_x2 */
    mov     x0,  x11
    mov     x1,  x12
    mov     x2,  x13
    mov     x3,  x14
    mov     x4,  x15
    b       SYM(mako_poly1305_fold_x2)
FN_END mako_poly1305_step2_regs

/* void mako_poly1305_blocks_x2(Poly1305Ctx *ctx, const u8 *data, u64 n_pairs)
 * Processes n_pairs >= 1 pairs of 16-byte blocks (32*n_pairs bytes) with h, r, r^2
 * resident in callee-saved registers x19..x26. Wipes stack q3 before return.
 * Stack (144B): +16..+95 x19..x28, +96 ctx(8), +112 q3(24). */
FN_BEGIN mako_poly1305_blocks_x2
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    str     d8,  [sp, #96]
    fmov    d8,  x0
    mov     x27, x1
    mov     x28, x2
    ldp     x19, x20, [x0, #0]
    ldr     x21, [x0, #16]
    ldp     x22, x23, [x0, #24]
    add     x0,  sp,  #112
    mov     x1,  x22
    mov     x2,  x23
    bl      SYM(mako_poly1305_r2)
    ldp     x24, x25, [sp, #112]
    ldr     x26, [sp, #128]
.Lp13_x2_loop:
    mov     x0,  x19
    mov     x1,  x20
    mov     x2,  x21
    mov     x3,  x27
    mov     x4,  x22
    mov     x5,  x23
    mov     x6,  x24
    mov     x7,  x25
    mov     x8,  x26
    bl      SYM(mako_poly1305_step2_regs)
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x27, x27, #32
    subs    x28, x28, #1
    b.ne    .Lp13_x2_loop
    fmov    x0,  d8
    mov     x1,  x19
    mov     x2,  x20
    mov     x3,  x21
    ldr     d8,  [sp, #96]
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    stp     x1,  x2,  [x0, #0]
    str     x3,  [x0, #16]
    stp     xzr, xzr, [sp, #112]
    str     xzr, [sp, #128]
    add     sp,  sp,  #144
    ret
FN_END mako_poly1305_blocks_x2
