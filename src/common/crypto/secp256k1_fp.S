/* Pure AArch64 constant-time secp256k1 prime field F_p (p = 2^256 - 2^32 - 977).
 *
 * Canonical elements satisfy 0 <= a < p in 4 x u64 little-endian limbs (U256, 32B).
 * All operations are branchless/constant-time with respect to field values.
 *
 * Register ABI (AAPCS64):
 *   u64  mako_secp_fp_is_canonical(const U256 *a) -> 1 if a < p else 0
 *   void mako_secp_fp_cmov(U256 *dst, const U256 *src, u64 cond)
 *   void mako_secp_fp_add(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_secp_fp_sub(U256 *dst, const U256 *a, const U256 *b)
 *   void mako_secp_fp_neg(U256 *dst, const U256 *a)
 *   void mako_secp_fp_reduce512(U256 *dst, const U512 *prod)
 *   void mako_secp_fp_reduce_regs(U256 *dst, <unused x1>, u64 r0..r7 in x2..x9)
 *   void mako_secp_fp_mul(U256 *dst, const U256 *a, const U256 *b)  (in secp256k1_fp_mul.S)
 *   void mako_secp_fp_sqr(U256 *dst, const U256 *a)                 (in secp256k1_fp_mul.S)
 *   void mako_secp_fp_sqrn(U256 *dst, const U256 *a, u64 n)
 *   void mako_secp_fp_sqrn_mul(U256 *dst, const U256 *a, u64 n, const U256 *b)
 *   void mako_secp_fp_pow_223(U256 *x223, U256 *x22, U256 *x2, const U256 *a)
 *   void mako_secp_fp_inv(U256 *dst, const U256 *a)
 *   u64  mako_secp_fp_sqrt(U256 *dst, const U256 *a) -> 1 if QR else 0
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

/* u64 mako_secp_fp_is_canonical(const U256 *a) -> 1 if a < p else 0 (constant-time).
 * Since p = 2^256 - C (C = 0x1000003d1), a < p iff a + C < 2^256 (carry == 0). */
FN_BEGIN mako_secp_fp_is_canonical
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    movz    x5, #0x03d1
    movk    x5, #0x0001, lsl #32
    adds    xzr, x1, x5
    adcs    xzr, x2, xzr
    adcs    xzr, x3, xzr
    adcs    xzr, x4, xzr
    cset    x0, cc
    ret
FN_END mako_secp_fp_is_canonical

/* void mako_secp_fp_cmov(U256 *dst, const U256 *src, u64 cond). Constant-time select. */
FN_BEGIN mako_secp_fp_cmov
    ldp     x3, x4, [x0, #U256_W0]
    ldp     x5, x6, [x0, #U256_W2]
    ldp     x7, x8, [x1, #U256_W0]
    ldp     x9, x10, [x1, #U256_W2]
    cmp     x2, #0
    csel    x3, x7, x3, ne
    csel    x4, x8, x4, ne
    csel    x5, x9, x5, ne
    csel    x6, x10, x6, ne
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_secp_fp_cmov

/* void mako_secp_fp_add(U256 *dst, const U256 *a, const U256 *b).
 * Computes (a + b) mod p for canonical a, b < p. Constant-time and alias-safe. */
FN_BEGIN mako_secp_fp_add
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    ldp     x7, x8, [x2, #U256_W0]
    ldp     x9, x10, [x2, #U256_W2]
    adds    x3, x3, x7
    adcs    x4, x4, x8
    adcs    x5, x5, x9
    adcs    x6, x6, x10
    adc     x11, xzr, xzr              /* carry c1 in {0, 1} */

    movz    x12, #0x03d1
    movk    x12, #0x0001, lsl #32      /* C = 2^32 + 977 */
    adds    x7, x3, x12
    adcs    x8, x4, xzr
    adcs    x9, x5, xzr
    adcs    x10, x6, xzr
    adc     x13, xzr, xzr              /* carry c2: (s + C) >= 2^256 */
    orr     x11, x11, x13
    cmp     x11, #0
    csel    x3, x7, x3, ne
    csel    x4, x8, x4, ne
    csel    x5, x9, x5, ne
    csel    x6, x10, x6, ne
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_secp_fp_add

/* void mako_secp_fp_sub(U256 *dst, const U256 *a, const U256 *b).
 * Computes (a - b) mod p for canonical a, b < p. Constant-time and alias-safe. */
FN_BEGIN mako_secp_fp_sub
    ldp     x3, x4, [x1, #U256_W0]
    ldp     x5, x6, [x1, #U256_W2]
    ldp     x7, x8, [x2, #U256_W0]
    ldp     x9, x10, [x2, #U256_W2]
    subs    x3, x3, x7
    sbcs    x4, x4, x8
    sbcs    x5, x5, x9
    sbcs    x6, x6, x10
    /* Borrow iff cc (C == 0). Adding p = 2^256 - C mod 2^256 subtracts C. */
    movz    x11, #0x03d1
    movk    x11, #0x0001, lsl #32
    csel    x11, x11, xzr, cc
    subs    x3, x3, x11
    sbcs    x4, x4, xzr
    sbcs    x5, x5, xzr
    sbc     x6, x6, xzr
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    ret
FN_END mako_secp_fp_sub

/* void mako_secp_fp_neg(U256 *dst, const U256 *a).
 * Computes (-a) mod p for canonical a < p. Constant-time and alias-safe. */
FN_BEGIN mako_secp_fp_neg
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    orr     x6, x2, x3
    orr     x7, x4, x5
    orr     x6, x6, x7                 /* zero iff a == 0 */
    movz    x8, #0x03d1
    movk    x8, #0x0001, lsl #32
    sub     x8, xzr, x8                /* p_0 = 0xfffffffefffffc2f */
    mvn     x9, xzr                    /* p_1 = p_2 = p_3 = 0xffffffffffffffff */
    subs    x2, x8, x2
    sbcs    x3, x9, x3
    sbcs    x4, x9, x4
    sbc     x5, x9, x5
    cmp     x6, #0
    csel    x2, xzr, x2, eq
    csel    x3, xzr, x3, eq
    csel    x4, xzr, x4, eq
    csel    x5, xzr, x5, eq
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_secp_fp_neg

/* void mako_secp_fp_reduce512(U256 *dst, const U512 *prod).
 * Constant-time 0-frame exact reduction of any 512-bit integer prod mod p = 2^256 - C.
 * Uses 2^256 == C = 2^32 + 977 (mod p) in registers with zero stack spills. Alias-safe. */
FN_BEGIN mako_secp_fp_reduce512
    ldp     x2,  x3,  [x1, #0]
    ldp     x4,  x5,  [x1, #16]
    ldp     x6,  x7,  [x1, #32]
    ldp     x8,  x9,  [x1, #48]
    movz    x16, #0x03d1
    movk    x16, #0x0001, lsl #32      /* C = 2^32 + 977 */
    mul     x10, x6,  x16
    umulh   x6,  x6,  x16
    mul     x11, x7,  x16
    umulh   x7,  x7,  x16
    mul     x12, x8,  x16
    umulh   x8,  x8,  x16
    mul     x13, x9,  x16
    umulh   x9,  x9,  x16
    /* Chain 1: L[0..3] + p_lo[0..3], carry into x9 */
    adds    x2,  x2,  x10
    adcs    x3,  x3,  x11
    adcs    x4,  x4,  x12
    adcs    x5,  x5,  x13
    adc     x9,  x9,  xzr
    /* Chain 2: add p_hi[0..2] shifted by 64 bits, carry into x9 (total x9 <= C) */
    adds    x3,  x3,  x6
    adcs    x4,  x4,  x7
    adcs    x5,  x5,  x8
    adc     x9,  x9,  xzr
    /* Pass 2: fold x9 * C (< 2^65, hi <= 1) into (x2..x5), carry c2 in {0, 1} */
    mul     x10, x9,  x16
    umulh   x11, x9,  x16
    adds    x2,  x2,  x10
    adcs    x3,  x3,  x11
    adcs    x4,  x4,  xzr
    adcs    x5,  x5,  xzr
    adc     x12, xzr, xzr
    /* Pass 3: branchless conditional subtraction of p (add C mod 2^256 if >= p) */
    adds    x6,  x2,  x16
    adcs    x7,  x3,  xzr
    adcs    x8,  x4,  xzr
    adcs    x9,  x5,  xzr
    adc     x13, xzr, xzr
    orr     x12, x12, x13
    cmp     x12, #0
    csel    x2,  x6,  x2,  ne
    csel    x3,  x7,  x3,  ne
    csel    x4,  x8,  x4,  ne
    csel    x5,  x9,  x5,  ne
    stp     x2,  x3,  [x0, #U256_W0]
    stp     x4,  x5,  [x0, #U256_W2]
    ret
FN_END mako_secp_fp_reduce512

/* void mako_secp_fp_reduce_regs(U256 *dst, <unused x1>, u64 r0..r7 in x2..x9).
 * Register-resident canonical reduction of 512-bit value in x2..x9 mod p = 2^256 - 2^32 - 977.
 * Zero stack frame; tail-called directly from mako_secp_fp_mul and mako_secp_fp_sqr. */
FN_BEGIN mako_secp_fp_reduce_regs
    movz    x16, #0x03d1
    movk    x16, #0x0001, lsl #32      /* C = 2^32 + 977 */
    mul     x10, x6,  x16
    umulh   x6,  x6,  x16
    mul     x11, x7,  x16
    umulh   x7,  x7,  x16
    mul     x12, x8,  x16
    umulh   x8,  x8,  x16
    mul     x13, x9,  x16
    umulh   x9,  x9,  x16
    adds    x2,  x2,  x10
    adcs    x3,  x3,  x11
    adcs    x4,  x4,  x12
    adcs    x5,  x5,  x13
    adc     x9,  x9,  xzr
    adds    x3,  x3,  x6
    adcs    x4,  x4,  x7
    adcs    x5,  x5,  x8
    adc     x9,  x9,  xzr
    mul     x10, x9,  x16
    umulh   x11, x9,  x16
    adds    x2,  x2,  x10
    adcs    x3,  x3,  x11
    adcs    x4,  x4,  xzr
    adcs    x5,  x5,  xzr
    adc     x12, xzr, xzr
    adds    x6,  x2,  x16
    adcs    x7,  x3,  xzr
    adcs    x8,  x4,  xzr
    adcs    x9,  x5,  xzr
    adc     x13, xzr, xzr
    orr     x12, x12, x13
    cmp     x12, #0
    csel    x2,  x6,  x2,  ne
    csel    x3,  x7,  x3,  ne
    csel    x4,  x8,  x4,  ne
    csel    x5,  x9,  x5,  ne
    stp     x2,  x3,  [x0, #U256_W0]
    stp     x4,  x5,  [x0, #U256_W2]
    ret
FN_END mako_secp_fp_reduce_regs

/* void mako_secp_fp_sqrn(U256 *dst, const U256 *a, u64 n).
 * Computes dst = a^(2^n) mod p for n >= 1. Alias-safe for dst == a. */
FN_BEGIN mako_secp_fp_sqrn
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    bl      SYM(mako_secp_fp_sqr)
    sub     x20, x20, #1
.Lfp_sqrn_loop:
    cbz     x20, .Lfp_sqrn_done
    mov     x0, x19
    mov     x1, x19
    bl      SYM(mako_secp_fp_sqr)
    sub     x20, x20, #1
    b       .Lfp_sqrn_loop
.Lfp_sqrn_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_secp_fp_sqrn

/* void mako_secp_fp_sqrn_mul(U256 *dst, const U256 *a, u64 n, const U256 *b).
 * Computes dst = a^(2^n) * b mod p (n >= 1). Alias-safe for all pointer combinations. */
FN_BEGIN mako_secp_fp_sqrn_mul
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* tmp at [sp,#32] */
    mov     x19, x0
    mov     x20, x3
    add     x0, sp, #32
    bl      SYM(mako_secp_fp_sqrn)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_secp_fp_mul)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_secp_fp_sqrn_mul

/* void mako_secp_fp_pow_223(U256 *x223, U256 *x22, U256 *x2, const U256 *a).
 * Shared addition-chain prefix: x2 = a^(2^2-1), x22 = a^(2^22-1), x223 = a^(2^223-1). */
FN_BEGIN mako_secp_fp_pow_223
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* x3=#48, t0=#80, x11=#112, x44=#144, x88=#176 */
    mov     x19, x0                    /* out x223 */
    mov     x20, x1                    /* out x22 */
    mov     x21, x2                    /* out x2 */
    mov     x22, x3                    /* a */

    /* x2 = a^(2^1) * a, x3 = x2^(2^1) * a */
    mov     x0, x21
    mov     x1, x22
    mov     x2, #1
    mov     x3, x22
    bl      SYM(mako_secp_fp_sqrn_mul)

    add     x0, sp, #48
    mov     x1, x21
    mov     x2, #1
    mov     x3, x22
    bl      SYM(mako_secp_fp_sqrn_mul)

    /* x6 = x3^(2^3) * x3, x9 = x6^(2^3) * x3 */
    add     x0, sp, #80
    add     x1, sp, #48
    mov     x2, #3
    add     x3, sp, #48
    bl      SYM(mako_secp_fp_sqrn_mul)

    add     x0, sp, #80
    add     x1, sp, #80
    mov     x2, #3
    add     x3, sp, #48
    bl      SYM(mako_secp_fp_sqrn_mul)

    /* x11 = x9^(2^2) * x2, x22 = x11^(2^11) * x11 */
    add     x0, sp, #112
    add     x1, sp, #80
    mov     x2, #2
    mov     x3, x21
    bl      SYM(mako_secp_fp_sqrn_mul)

    mov     x0, x20
    add     x1, sp, #112
    mov     x2, #11
    add     x3, sp, #112
    bl      SYM(mako_secp_fp_sqrn_mul)

    /* x44 = x22^(2^22) * x22, x88 = x44^(2^44) * x44 */
    add     x0, sp, #144
    mov     x1, x20
    mov     x2, #22
    mov     x3, x20
    bl      SYM(mako_secp_fp_sqrn_mul)

    add     x0, sp, #176
    add     x1, sp, #144
    mov     x2, #44
    add     x3, sp, #144
    bl      SYM(mako_secp_fp_sqrn_mul)

    /* x176 = x88^(2^88) * x88, x220 = x176^(2^44) * x44, x223 = x220^(2^3) * x3 */
    add     x0, sp, #80
    add     x1, sp, #176
    mov     x2, #88
    add     x3, sp, #176
    bl      SYM(mako_secp_fp_sqrn_mul)

    add     x0, sp, #80
    add     x1, sp, #80
    mov     x2, #44
    add     x3, sp, #144
    bl      SYM(mako_secp_fp_sqrn_mul)

    mov     x0, x19
    add     x1, sp, #80
    mov     x2, #3
    add     x3, sp, #48
    bl      SYM(mako_secp_fp_sqrn_mul)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_secp_fp_pow_223

/* void mako_secp_fp_inv(U256 *dst, const U256 *a).
 * Constant-time Fermat inversion a^(p-2) mod p (maps 0 -> 0). Alias-safe. */
FN_BEGIN mako_secp_fp_inv
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a_copy=#32, x223=#64, x22=#96, x2=#128 */
    mov     x19, x0
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]

    add     x0, sp, #64
    add     x1, sp, #96
    add     x2, sp, #128
    add     x3, sp, #32
    bl      SYM(mako_secp_fp_pow_223)

    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, #23
    add     x3, sp, #96
    bl      SYM(mako_secp_fp_sqrn_mul)

    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, #5
    add     x3, sp, #32
    bl      SYM(mako_secp_fp_sqrn_mul)

    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, #3
    add     x3, sp, #128
    bl      SYM(mako_secp_fp_sqrn_mul)

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #2
    add     x3, sp, #32
    bl      SYM(mako_secp_fp_sqrn_mul)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_secp_fp_inv

/* u64 mako_secp_fp_sqrt(U256 *dst, const U256 *a) -> 1 if a is QR (dst^2 == a) else 0.
 * Constant-time Tonelli/Shanks shortcut for p == 3 (mod 4): dst = a^((p+1)/4) mod p. */
FN_BEGIN mako_secp_fp_sqrt
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a_copy=#32, x223=#64, x22=#96, x2=#128, check=#160 */
    mov     x19, x0
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]

    add     x0, sp, #64
    add     x1, sp, #96
    add     x2, sp, #128
    add     x3, sp, #32
    bl      SYM(mako_secp_fp_pow_223)

    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, #23
    add     x3, sp, #96
    bl      SYM(mako_secp_fp_sqrn_mul)

    add     x0, sp, #64
    add     x1, sp, #64
    mov     x2, #6
    add     x3, sp, #128
    bl      SYM(mako_secp_fp_sqrn_mul)

    mov     x0, x19
    add     x1, sp, #64
    mov     x2, #2
    bl      SYM(mako_secp_fp_sqrn)

    add     x0, sp, #160
    mov     x1, x19
    bl      SYM(mako_secp_fp_sqr)
    add     x0, sp, #160
    add     x1, sp, #32
    bl      SYM(mako_u256_eq)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_secp_fp_sqrt
