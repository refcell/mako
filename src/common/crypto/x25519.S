/* Pure AArch64 Curve25519 prime field F_p (p = 2^255 - 19) and RFC 7748 X25519.
 *
 * Constant-time 4-limb (64-bit) little-endian canonical arithmetic in [0, p-1]:
 *   - 2^256 == 38 (mod p), 2^255 == 19 (mod p), single-pass exact reduce512.
 *   - Branchless cswap/cmov/add/sub/neg/from_bytes/mul_a24.
 *   - Bernstein addition chain for a^(2^250 - 1), a^(p - 2) (inv), and a^((p - 5) / 8)
 *     (shared with Ed25519 square-root decoding).
 *   - RFC 7748 sec. 5 constant-time Montgomery ladder with scalar clamping and stack zeroization.
 */
#include "mako/abi.inc"

.text

/* =========================================================================
 * 1. Canonicality, zero test, constant-time cswap / cmov, byte codec
 * ========================================================================= */

/* u64 mako_fe25519_is_canonical(const U256 *a)
 * Returns 1 iff a < 2^255 - 19, else 0. Branchless, 0-byte stack frame. */
FN_BEGIN mako_fe25519_is_canonical
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    mov     x6, #-19
    mov     x7, #-1
    mov     x8, #0x7fffffffffffffff
    subs    xzr, x2, x6
    sbcs    xzr, x3, x7
    sbcs    xzr, x4, x7
    sbcs    xzr, x5, x8
    cset    x0, lo
    ret
FN_END mako_fe25519_is_canonical

/* u64 mako_fe25519_is_zero(const U256 *a)
 * Returns 1 iff a == 0, else 0. Branchless, 0-byte stack frame. */
FN_BEGIN mako_fe25519_is_zero
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    orr     x2, x2, x3
    orr     x4, x4, x5
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_fe25519_is_zero

/* void mako_fe25519_cswap(U256 *a, U256 *b, u64 swap)
 * Constant-time conditional swap of a and b when swap != 0. Alias-safe. */
FN_BEGIN mako_fe25519_cswap
    cmp     x2, #0
    csetm   x2, ne
    ldp     x3, x4, [x0, #0]
    ldp     x5, x6, [x0, #16]
    ldp     x7, x8, [x1, #0]
    ldp     x9, x10, [x1, #16]
    eor     x11, x3, x7
    eor     x12, x4, x8
    eor     x13, x5, x9
    eor     x14, x6, x10
    and     x11, x11, x2
    and     x12, x12, x2
    and     x13, x13, x2
    and     x14, x14, x2
    eor     x3, x3, x11
    eor     x4, x4, x12
    eor     x5, x5, x13
    eor     x6, x6, x14
    eor     x7, x7, x11
    eor     x8, x8, x12
    eor     x9, x9, x13
    eor     x10, x10, x14
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    stp     x7, x8, [x1, #0]
    stp     x9, x10, [x1, #16]
    ret
FN_END mako_fe25519_cswap

/* void mako_fe25519_cmov(U256 *dst, const U256 *src, u64 cond)
 * Constant-time conditional copy: if cond != 0, dst = src; else unchanged. Alias-safe. */
FN_BEGIN mako_fe25519_cmov
    cmp     x2, #0
    ldp     x3, x4, [x0, #0]
    ldp     x5, x6, [x0, #16]
    ldp     x7, x8, [x1, #0]
    ldp     x9, x10, [x1, #16]
    csel    x3, x7, x3, ne
    csel    x4, x8, x4, ne
    csel    x5, x9, x5, ne
    csel    x6, x10, x6, ne
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    ret
FN_END mako_fe25519_cmov

/* void mako_fe25519_from_bytes(U256 *dst, const u8 in[32])
 * RFC 7748 sec. 5 u-coordinate decode: clear bit 255, canonicalize mod (2^255 - 19). Alias-safe. */
FN_BEGIN mako_fe25519_from_bytes
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    and     x5, x5, #0x7fffffffffffffff
    mov     x6, #-19
    mov     x7, #-1
    mov     x8, #0x7fffffffffffffff
    subs    x9, x2, x6
    sbcs    x10, x3, x7
    sbcs    x11, x4, x7
    sbcs    x12, x5, x8
    csel    x2, x9, x2, hs
    csel    x3, x10, x3, hs
    csel    x4, x11, x4, hs
    csel    x5, x12, x5, hs
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_fe25519_from_bytes

/* void mako_fe25519_to_bytes(u8 out[32], const U256 *src)
 * Canonical 32-byte little-endian store. Alias-safe. */
FN_BEGIN mako_fe25519_to_bytes
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_fe25519_to_bytes

/* =========================================================================
 * 2. Field addition, subtraction, negation, 512-bit reduction, mul_a24
 * ========================================================================= */

/* void mako_fe25519_add(U256 *dst, const U256 *a, const U256 *b)
 * dst = (a + b) mod p for canonical a, b < p (a + b < 2p < 2^256, no carry out). Alias-safe. */
FN_BEGIN mako_fe25519_add
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2, #0]
    ldp     x9, x10, [x2, #16]
    adds    x3, x3, x7
    adcs    x4, x4, x8
    adcs    x5, x5, x9
    adc     x6, x6, x10
    mov     x11, #-19
    mov     x12, #-1
    mov     x13, #0x7fffffffffffffff
    subs    x7, x3, x11
    sbcs    x8, x4, x12
    sbcs    x9, x5, x12
    sbcs    x10, x6, x13
    csel    x3, x7, x3, hs
    csel    x4, x8, x4, hs
    csel    x5, x9, x5, hs
    csel    x6, x10, x6, hs
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    ret
FN_END mako_fe25519_add

/* void mako_fe25519_sub(U256 *dst, const U256 *a, const U256 *b)
 * dst = (a - b) mod p for canonical a, b < p. Branchless, alias-safe. */
FN_BEGIN mako_fe25519_sub
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2, #0]
    ldp     x9, x10, [x2, #16]
    subs    x3, x3, x7
    sbcs    x4, x4, x8
    sbcs    x5, x5, x9
    sbcs    x6, x6, x10
    csetm   x14, lo
    mov     x11, #-19
    mov     x13, #0x7fffffffffffffff
    and     x11, x11, x14
    and     x13, x13, x14
    adds    x3, x3, x11
    adcs    x4, x4, x14
    adcs    x5, x5, x14
    adc     x6, x6, x13
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    ret
FN_END mako_fe25519_sub

/* void mako_fe25519_neg(U256 *dst, const U256 *a)
 * dst = (-a) mod p for canonical a < p. Branchless, alias-safe. */
FN_BEGIN mako_fe25519_neg
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    orr     x6, x2, x3
    orr     x7, x4, x5
    orr     x6, x6, x7
    mov     x8, #-19
    mov     x9, #-1
    mov     x10, #0x7fffffffffffffff
    subs    x2, x8, x2
    sbcs    x3, x9, x3
    sbcs    x4, x9, x4
    sbc     x5, x10, x5
    cmp     x6, #0
    csel    x2, xzr, x2, eq
    csel    x3, xzr, x3, eq
    csel    x4, xzr, x4, eq
    csel    x5, xzr, x5, eq
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_fe25519_neg

/* void mako_fe25519_reduce512(U256 *dst, const u64 prod[8])
 * Exact reduction of arbitrary 512-bit prod into canonical [0, p-1].
 * Uses 2^256 == 38 (mod p) and 2^255 == 19 (mod p) in a single branchless pass. Alias-safe. */
FN_BEGIN mako_fe25519_reduce512
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    mov     x16, #38
    mul     x10, x6, x16
    umulh   x6, x6, x16
    mul     x11, x7, x16
    umulh   x7, x7, x16
    mul     x12, x8, x16
    umulh   x8, x8, x16
    mul     x13, x9, x16
    umulh   x9, x9, x16
    /* Chain 1: lo[0..3] + p_lo[0..3], carry into x9 (p3_hi <= 37 -> x9 <= 38) */
    adds    x2, x2, x10
    adcs    x3, x3, x11
    adcs    x4, x4, x12
    adcs    x5, x5, x13
    adc     x9, x9, xzr
    /* Chain 2: add p_hi[0..2] shifted by 64 bits, carry into x9 (total x9 <= 38) */
    adds    x3, x3, x6
    adcs    x4, x4, x7
    adcs    x5, x5, x8
    adc     x9, x9, xzr
    /* Fold bit 255 + x9: fold = (x9 << 1) | (x5 >> 63) <= 77; 19 * fold <= 1463 */
    lsr     x10, x5, #63
    orr     x10, x10, x9, lsl #1
    and     x5, x5, #0x7fffffffffffffff
    add     x11, x10, x10, lsl #1
    add     x11, x11, x10, lsl #4
    adds    x2, x2, x11
    adcs    x3, x3, xzr
    adcs    x4, x4, xzr
    adc     x5, x5, xzr
    /* Single conditional subtraction of p (since u <= 2^255 + 1462 < 2p) */
    mov     x12, #-19
    mov     x13, #-1
    mov     x14, #0x7fffffffffffffff
    subs    x6, x2, x12
    sbcs    x7, x3, x13
    sbcs    x8, x4, x13
    sbcs    x9, x5, x14
    csel    x2, x6, x2, hs
    csel    x3, x7, x3, hs
    csel    x4, x8, x4, hs
    csel    x5, x9, x5, hs
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_fe25519_reduce512

/* void mako_fe25519_reduce_regs(U256 *dst, <unused x1>, u64 r0..r7 in x2..x9)
 * Register-resident canonical reduction of 512-bit value in x2..x9 mod p = 2^255 - 19.
 * Zero stack frame; tail-called directly from mako_fe25519_mul and mako_fe25519_sqr. */
FN_BEGIN mako_fe25519_reduce_regs
    mov     x16, #38
    mul     x10, x6, x16
    umulh   x6, x6, x16
    mul     x11, x7, x16
    umulh   x7, x7, x16
    mul     x12, x8, x16
    umulh   x8, x8, x16
    mul     x13, x9, x16
    umulh   x9, x9, x16
    adds    x2, x2, x10
    adcs    x3, x3, x11
    adcs    x4, x4, x12
    adcs    x5, x5, x13
    adc     x9, x9, xzr
    adds    x3, x3, x6
    adcs    x4, x4, x7
    adcs    x5, x5, x8
    adc     x9, x9, xzr
    lsr     x10, x5, #63
    orr     x10, x10, x9, lsl #1
    and     x5, x5, #0x7fffffffffffffff
    add     x11, x10, x10, lsl #1
    add     x11, x11, x10, lsl #4
    adds    x2, x2, x11
    adcs    x3, x3, xzr
    adcs    x4, x4, xzr
    adc     x5, x5, xzr
    mov     x12, #-19
    mov     x13, #-1
    mov     x14, #0x7fffffffffffffff
    subs    x6, x2, x12
    sbcs    x7, x3, x13
    sbcs    x8, x4, x13
    sbcs    x9, x5, x14
    csel    x2, x6, x2, hs
    csel    x3, x7, x3, hs
    csel    x4, x8, x4, hs
    csel    x5, x9, x5, hs
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_fe25519_reduce_regs

/* void mako_fe25519_mul_a24(U256 *dst, const U256 *a)
 * dst = (a * 121665) mod p for canonical a < p (RFC 7748 a24 = (486662 - 2) / 4 = 0x1db41). */
FN_BEGIN mako_fe25519_mul_a24
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    mov     x16, #0xdb41
    movk    x16, #0x1, lsl #16
    mul     x6, x2, x16
    umulh   x2, x2, x16
    mul     x7, x3, x16
    umulh   x3, x3, x16
    mul     x8, x4, x16
    umulh   x4, x4, x16
    mul     x9, x5, x16
    umulh   x5, x5, x16
    adds    x7, x7, x2
    adcs    x8, x8, x3
    adcs    x9, x9, x4
    adc     x5, x5, xzr
    /* fold = (x5 << 1) | (x9 >> 63) < 121665; 19 * fold < 2^22 */
    lsr     x10, x9, #63
    orr     x10, x10, x5, lsl #1
    and     x9, x9, #0x7fffffffffffffff
    add     x11, x10, x10, lsl #1
    add     x11, x11, x10, lsl #4
    adds    x6, x6, x11
    adcs    x7, x7, xzr
    adcs    x8, x8, xzr
    adc     x9, x9, xzr
    mov     x12, #-19
    mov     x13, #-1
    mov     x14, #0x7fffffffffffffff
    subs    x2, x6, x12
    sbcs    x3, x7, x13
    sbcs    x4, x8, x13
    sbcs    x5, x9, x14
    csel    x6, x2, x6, hs
    csel    x7, x3, x7, hs
    csel    x8, x4, x8, hs
    csel    x9, x5, x9, hs
    stp     x6, x7, [x0, #0]
    stp     x8, x9, [x0, #16]
    ret
FN_END mako_fe25519_mul_a24

/* =========================================================================
 * 3. Multiplication, squaring, inversion, and (p-5)/8 exponentiation
 * ========================================================================= */

/* mako_fe25519_mul and mako_fe25519_sqr live in src/common/crypto/x25519_mul.S */

/* void mako_fe25519_sqrn(U256 *dst, const U256 *a, u64 n)
 * Computes dst = a^(2^n) mod p for n >= 1. Alias-safe. */
FN_BEGIN mako_fe25519_sqrn
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    bl      SYM(mako_fe25519_sqr)
    sub     x20, x20, #1
.Lfe25519_sqrn_loop:
    cbz     x20, .Lfe25519_sqrn_done
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_fe25519_sqr)
    sub     x20, x20, #1
    b       .Lfe25519_sqrn_loop
.Lfe25519_sqrn_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_fe25519_sqrn

/* void mako_fe25519_pow_250_1(U256 *dst, const U256 *a)
 * Computes dst = a^(2^250 - 1) mod p via Bernstein's addition chain (249 sqr + 9 mul).
 * Alias-safe for dst == a. Shared by fe25519_inv and fe25519_pow_22523.
 * Stack (224B): [0..31] regs, [32] z2, [64] z9, [96] z5_0, [128] z10_0, [160] z50_0, [192] t. */
FN_BEGIN mako_fe25519_pow_250_1
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* z2 = a^2 */
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_fe25519_sqr)
    /* z9 = (z2^4) * a */
    add     x0, sp, #192
    add     x1, sp, #32
    mov     x2, #2
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #64
    add     x1, sp, #192
    mov     x2, x20
    bl      SYM(mako_fe25519_mul)
    /* t = (z9 * z2)^2; z5_0 = t * z9 = a^(2^5 - 1) */
    add     x0, sp, #192
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #192
    add     x1, sp, #192
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #96
    add     x1, sp, #192
    add     x2, sp, #64
    bl      SYM(mako_fe25519_mul)
    /* z10_0 = (z5_0^(2^5)) * z5_0 */
    add     x0, sp, #192
    add     x1, sp, #96
    mov     x2, #5
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #128
    add     x1, sp, #192
    add     x2, sp, #96
    bl      SYM(mako_fe25519_mul)
    /* z20_0 (in z9) = (z10_0^(2^10)) * z10_0 */
    add     x0, sp, #192
    add     x1, sp, #128
    mov     x2, #10
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #64
    add     x1, sp, #192
    add     x2, sp, #128
    bl      SYM(mako_fe25519_mul)
    /* z40_0 (in z9) = (z20_0^(2^20)) * z20_0 */
    add     x0, sp, #192
    add     x1, sp, #64
    mov     x2, #20
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #64
    add     x1, sp, #192
    add     x2, sp, #64
    bl      SYM(mako_fe25519_mul)
    /* z50_0 = (z40_0^(2^10)) * z10_0 */
    add     x0, sp, #192
    add     x1, sp, #64
    mov     x2, #10
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #160
    add     x1, sp, #192
    add     x2, sp, #128
    bl      SYM(mako_fe25519_mul)
    /* z100_0 (in z9) = (z50_0^(2^50)) * z50_0 */
    add     x0, sp, #192
    add     x1, sp, #160
    mov     x2, #50
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #64
    add     x1, sp, #192
    add     x2, sp, #160
    bl      SYM(mako_fe25519_mul)
    /* z200_0 (in z9) = (z100_0^(2^100)) * z100_0 */
    add     x0, sp, #192
    add     x1, sp, #64
    mov     x2, #100
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #64
    add     x1, sp, #192
    add     x2, sp, #64
    bl      SYM(mako_fe25519_mul)
    /* dst = z250_0 = (z200_0^(2^50)) * z50_0 */
    add     x0, sp, #192
    add     x1, sp, #64
    mov     x2, #50
    bl      SYM(mako_fe25519_sqrn)
    mov     x0, x19
    add     x1, sp, #192
    add     x2, sp, #160
    bl      SYM(mako_fe25519_mul)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_fe25519_pow_250_1

/* void mako_fe25519_inv(U256 *dst, const U256 *a)
 * Computes dst = a^(p - 2) = a^(2^255 - 21) mod p (returns 0 for a == 0). Alias-safe.
 * Stack (128B): [0..31] regs, [32] z2, [64] z11, [96] p250. */
FN_BEGIN mako_fe25519_inv
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* z2 = a^2; z9 (in p250) = (z2^4) * a; z11 = z9 * z2 */
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #96
    add     x1, sp, #32
    mov     x2, #2
    bl      SYM(mako_fe25519_sqrn)
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, x20
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #64
    add     x1, sp, #96
    add     x2, sp, #32
    bl      SYM(mako_fe25519_mul)
    /* p250 = a^(2^250 - 1); dst = (p250^(2^5)) * z11 */
    add     x0, sp, #96
    mov     x1, x20
    bl      SYM(mako_fe25519_pow_250_1)
    add     x0, sp, #96
    add     x1, sp, #96
    mov     x2, #5
    bl      SYM(mako_fe25519_sqrn)
    mov     x0, x19
    add     x1, sp, #96
    add     x2, sp, #64
    bl      SYM(mako_fe25519_mul)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_fe25519_inv

/* void mako_fe25519_pow_22523(U256 *dst, const U256 *a)
 * Computes dst = a^((p - 5) / 8) = a^(2^252 - 3) mod p. Alias-safe.
 * Stack (96B): [0..31] regs, [32] a_copy, [64] p250. */
FN_BEGIN mako_fe25519_pow_22523
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    /* Copy a so dst == a is safe */
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_fe25519_pow_250_1)
    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, #2
    bl      SYM(mako_fe25519_sqrn)
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #32
    bl      SYM(mako_fe25519_mul)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_fe25519_pow_22523

/* =========================================================================
 * 4. RFC 7748 X25519 constant-time Montgomery ladder
 * ========================================================================= */

/* void mako_x25519_ladder_step(U256 st[4], const U256 *x1)
 * One RFC 7748 Montgomery differential double-and-add step on:
 *   st[0]=x2 (+0), st[1]=z2 (+32), st[2]=x3 (+64), st[3]=z3 (+96).
 * Stack (352B): [0..31] regs, [32] A, [64] AA, [96] B, [128] BB, [160] E,
 *               [192] C, [224] D, [256] DA, [288] CB, [320] T. */
FN_BEGIN mako_x25519_ladder_step
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* A = x2 + z2; AA = A^2; B = x2 - z2; BB = B^2; E = AA - BB */
    add     x0, sp, #32
    mov     x1, x19
    add     x2, x19, #32
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #96
    mov     x1, x19
    add     x2, x19, #32
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #128
    add     x1, sp, #96
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #160
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_fe25519_sub)
    /* C = x3 + z3; D = x3 - z3; DA = D * A; CB = C * B */
    add     x0, sp, #192
    add     x1, x19, #64
    add     x2, x19, #96
    bl      SYM(mako_fe25519_add)
    add     x0, sp, #224
    add     x1, x19, #64
    add     x2, x19, #96
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #256
    add     x1, sp, #224
    add     x2, sp, #32
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #288
    add     x1, sp, #192
    add     x2, sp, #96
    bl      SYM(mako_fe25519_mul)
    /* x3 = (DA + CB)^2; z3 = x1 * (DA - CB)^2 */
    add     x0, sp, #320
    add     x1, sp, #256
    add     x2, sp, #288
    bl      SYM(mako_fe25519_add)
    add     x0, x19, #64
    add     x1, sp, #320
    bl      SYM(mako_fe25519_sqr)
    add     x0, sp, #320
    add     x1, sp, #256
    add     x2, sp, #288
    bl      SYM(mako_fe25519_sub)
    add     x0, sp, #320
    add     x1, sp, #320
    bl      SYM(mako_fe25519_sqr)
    add     x0, x19, #96
    mov     x1, x20
    add     x2, sp, #320
    bl      SYM(mako_fe25519_mul)
    /* x2 = AA * BB; z2 = E * (AA + a24 * E) */
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #128
    bl      SYM(mako_fe25519_mul)
    add     x0, sp, #320
    add     x1, sp, #160
    bl      SYM(mako_fe25519_mul_a24)
    add     x0, sp, #320
    add     x1, sp, #64
    add     x2, sp, #320
    bl      SYM(mako_fe25519_add)
    add     x0, x19, #32
    add     x1, sp, #160
    add     x2, sp, #320
    bl      SYM(mako_fe25519_mul)
    /* Zeroize intermediate field elements on stack */
    add     x0, sp, #32
    mov     x1, #320
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_x25519_ladder_step

/* void mako_x25519(u8 out[32], const u8 scalar[32], const u8 u_in[32])
 * RFC 7748 sec. 5 constant-time X25519 scalar multiplication. Alias-safe.
 * Zeroizes clamped scalar and all ladder coordinates on stack before returning.
 * Stack (240B): [0..47] regs (x29,x30,x19..x22), [48] k[32], [80] x1[32],
 *               [112] st[128] (x2, z2, x3, z3). */
FN_BEGIN mako_x25519
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    /* Copy and clamp scalar k: k[0] &= 248, k[31] = (k[31] & 127) | 64 */
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    and     x3, x3, #~7
    and     x6, x6, #0x7fffffffffffffff
    orr     x6, x6, #0x4000000000000000
    stp     x3, x4, [sp, #48]
    stp     x5, x6, [sp, #64]
    /* Decode u_in -> x1[32] at [sp, #80] */
    add     x0, sp, #80
    mov     x1, x2
    bl      SYM(mako_fe25519_from_bytes)
    /* Init st: x2 = 1, z2 = 0, x3 = x1, z3 = 1 */
    add     x0, sp, #112
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    mov     x3, #1
    str     x3, [sp, #112]
    str     x3, [sp, #208]
    ldp     x4, x5, [sp, #80]
    ldp     x6, x7, [sp, #96]
    stp     x4, x5, [sp, #176]
    stp     x6, x7, [sp, #192]
    /* Constant-time Montgomery ladder: t = 254 down to 0 */
    mov     x20, #254
    mov     x21, #0
.Lx25519_loop:
    lsr     x3, x20, #3
    add     x4, sp, #48
    ldrb    w5, [x4, x3]
    and     x6, x20, #7
    lsr     x5, x5, x6
    and     x22, x5, #1
    eor     x21, x21, x22
    add     x0, sp, #112
    add     x1, sp, #176
    mov     x2, x21
    bl      SYM(mako_fe25519_cswap)
    add     x0, sp, #144
    add     x1, sp, #208
    mov     x2, x21
    bl      SYM(mako_fe25519_cswap)
    mov     x21, x22
    add     x0, sp, #112
    add     x1, sp, #80
    bl      SYM(mako_x25519_ladder_step)
    cbz     x20, .Lx25519_done
    sub     x20, x20, #1
    b       .Lx25519_loop
.Lx25519_done:
    /* Final conditional swap */
    add     x0, sp, #112
    add     x1, sp, #176
    mov     x2, x21
    bl      SYM(mako_fe25519_cswap)
    add     x0, sp, #144
    add     x1, sp, #208
    mov     x2, x21
    bl      SYM(mako_fe25519_cswap)
    /* out = to_bytes(x2 * inv(z2)) */
    add     x0, sp, #144
    add     x1, sp, #144
    bl      SYM(mako_fe25519_inv)
    add     x0, sp, #112
    add     x1, sp, #112
    add     x2, sp, #144
    bl      SYM(mako_fe25519_mul)
    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_fe25519_to_bytes)
    /* Zeroize k[32], x1[32], st[128] (192 bytes) */
    add     x0, sp, #48
    mov     x1, #192
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_x25519

/* void mako_x25519_base(u8 out[32], const u8 scalar[32])
 * X25519 public key derivation: out = X25519(scalar, 9). Alias-safe. */
FN_BEGIN mako_x25519_base
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    mov     x3, #9
    stp     x3, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x2, sp, #16
    bl      SYM(mako_x25519)
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_x25519_base
