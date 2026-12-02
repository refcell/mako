/* 256-bit and 256x256->512 multiplication in pure AArch64 assembly (MUL/UMULH). */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* (u64 lo, u64 hi) mako_u64_mul128(u64 a, u64 b) -> x0=lo, x1=hi. */
FN_BEGIN mako_u64_mul128
    mul     x2, x0, x1
    umulh   x1, x0, x1
    mov     x0, x2
    ret
FN_END mako_u64_mul128

/* void mako_u256_mul_u64(u64 dst[5], const U256 *a, u64 m).
 * Computes exact 320-bit product dst[0..4] = a * m. Alias-safe for dst == a. */
FN_BEGIN mako_u256_mul_u64
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    ldr     x0, [x20, #U256_W0]
    mov     x1, x21
    bl      SYM(mako_u64_mul128)
    str     x0, [sp, #80]
    mov     x22, x1

    ldr     x0, [x20, #U256_W1]
    mov     x1, x21
    bl      SYM(mako_u64_mul128)
    mov     x23, x0
    mov     x24, x1

    ldr     x0, [x20, #U256_W2]
    mov     x1, x21
    bl      SYM(mako_u64_mul128)
    mov     x25, x0
    mov     x26, x1

    ldr     x0, [x20, #U256_W3]
    mov     x1, x21
    bl      SYM(mako_u64_mul128)

    ldr     x6, [sp, #80]
    adds    x2, x22, x23
    adcs    x3, x24, x25
    adcs    x4, x26, x0
    adc     x5, x1, xzr
    str     x6, [x19, #0]
    stp     x2, x3, [x19, #8]
    stp     x4, x5, [x19, #24]

    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_u256_mul_u64

/* void mako_u512_add_u320(U512 *acc, const u64 row[5], u64 limb_shift).
 * Adds (row << (64 * limb_shift)) mod 2^512 into acc. Precond: limb_shift <= 3. */
FN_BEGIN mako_u512_add_u320
    cmp     x2, #3
    b.hi    .Ladd320_trap
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldr     x7, [x1, #32]
    cbz     x2, .Ladd320_k0
    cmp     x2, #1
    b.eq    .Ladd320_k1
    cmp     x2, #2
    b.eq    .Ladd320_k2

    ldr     x8, [x0, #24]
    ldp     x9, x10, [x0, #32]
    ldp     x11, x12, [x0, #48]
    adds    x8, x8, x3
    adcs    x9, x9, x4
    adcs    x10, x10, x5
    adcs    x11, x11, x6
    adc     x12, x12, x7
    str     x8, [x0, #24]
    stp     x9, x10, [x0, #32]
    stp     x11, x12, [x0, #48]
    ret

.Ladd320_k2:
    ldp     x8, x9, [x0, #16]
    ldp     x10, x11, [x0, #32]
    ldp     x12, x13, [x0, #48]
    adds    x8, x8, x3
    adcs    x9, x9, x4
    adcs    x10, x10, x5
    adcs    x11, x11, x6
    adcs    x12, x12, x7
    adc     x13, x13, xzr
    stp     x8, x9, [x0, #16]
    stp     x10, x11, [x0, #32]
    stp     x12, x13, [x0, #48]
    ret

.Ladd320_k1:
    ldr     x8, [x0, #8]
    ldp     x9, x10, [x0, #16]
    ldp     x11, x12, [x0, #32]
    ldp     x13, x14, [x0, #48]
    adds    x8, x8, x3
    adcs    x9, x9, x4
    adcs    x10, x10, x5
    adcs    x11, x11, x6
    adcs    x12, x12, x7
    adcs    x13, x13, xzr
    adc     x14, x14, xzr
    str     x8, [x0, #8]
    stp     x9, x10, [x0, #16]
    stp     x11, x12, [x0, #32]
    stp     x13, x14, [x0, #48]
    ret

.Ladd320_k0:
    ldp     x8, x9, [x0, #0]
    ldp     x10, x11, [x0, #16]
    ldp     x12, x13, [x0, #32]
    ldp     x14, x15, [x0, #48]
    adds    x8, x8, x3
    adcs    x9, x9, x4
    adcs    x10, x10, x5
    adcs    x11, x11, x6
    adcs    x12, x12, x7
    adcs    x13, x13, xzr
    adcs    x14, x14, xzr
    adc     x15, x15, xzr
    stp     x8, x9, [x0, #0]
    stp     x10, x11, [x0, #16]
    stp     x12, x13, [x0, #32]
    stp     x14, x15, [x0, #48]
    ret

.Ladd320_trap:
    MAKO_TRAP
FN_END mako_u512_add_u320

/* void mako_u256_mul_wide(U512 *dst, const U256 *a, const U256 *b).
 * Computes exact 512-bit product dst = a * b. Alias-safe. */
FN_BEGIN mako_u256_mul_wide
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    /* acc[8] at [sp,#48..#111], row[5] at [sp,#112..#151] */

    add     x0, sp, #48
    mov     x1, x20
    ldr     x2, [x21, #U256_W0]
    bl      SYM(mako_u256_mul_u64)
    str     xzr, [sp, #88]
    stp     xzr, xzr, [sp, #96]

    add     x0, sp, #112
    mov     x1, x20
    ldr     x2, [x21, #U256_W1]
    bl      SYM(mako_u256_mul_u64)
    add     x0, sp, #48
    add     x1, sp, #112
    mov     x2, #1
    bl      SYM(mako_u512_add_u320)

    add     x0, sp, #112
    mov     x1, x20
    ldr     x2, [x21, #U256_W2]
    bl      SYM(mako_u256_mul_u64)
    add     x0, sp, #48
    add     x1, sp, #112
    mov     x2, #2
    bl      SYM(mako_u512_add_u320)

    add     x0, sp, #112
    mov     x1, x20
    ldr     x2, [x21, #U256_W3]
    bl      SYM(mako_u256_mul_u64)
    add     x0, sp, #48
    add     x1, sp, #112
    mov     x2, #3
    bl      SYM(mako_u512_add_u320)

    ldp     x2, x3, [sp, #48]
    ldp     x4, x5, [sp, #64]
    stp     x2, x3, [x19, #0]
    stp     x4, x5, [x19, #16]
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    stp     x2, x3, [x19, #32]
    stp     x4, x5, [x19, #48]

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_u256_mul_wide

/* void mako_u256_mul(U256 *dst, const U256 *a, const U256 *b).
 * Computes dst = (a * b) mod 2^256. Alias-safe for dst == a, dst == b. */
FN_BEGIN mako_u256_mul
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_u256_mul_wide)
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    stp     x2, x3, [x19, #U256_W0]
    stp     x4, x5, [x19, #U256_W2]
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_u256_mul
