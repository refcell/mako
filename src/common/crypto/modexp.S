/* Pure AArch64 arbitrary-precision ModExp (EIP-198 / EIP-2565 / EIP-7883 precompile 0x05).
 *
 * Supports up to 1024-byte (128-limb, 8192-bit) base, exponent, and modulus per EIP-7883,
 * with zero heap allocation (bounded stack workspace) and CIOS Montgomery fast path for
 * odd moduli plus exact binary shift-sub reduction for even moduli.
 *
 * Register ABI (AAPCS64):
 *   void mako_bigint_from_be(u64 *limbs, u64 nlimbs, const u8 *be, u64 be_len)
 *   void mako_bigint_to_be(u8 *be, u64 be_len, const u64 *limbs, u64 nlimbs)
 *   u64  mako_bigint_is_zero(const u64 *a, u64 n) -> 1 if zero else 0
 *   i64  mako_bigint_cmp(const u64 *a, const u64 *b, u64 n) -> -1, 0, 1
 *   u64  mako_bigint_sub(u64 *dst, const u64 *a, const u64 *b, u64 n) -> borrow
 *   u64  mako_bigint_shl1(u64 *dst, const u64 *a, u64 n) -> carry_out
 *   void mako_bigint_shl1_mod(u64 *a, const u64 *m, u64 n)
 *   void mako_bigint_mod_reduce(u64 *rem, const u64 *val, u64 val_n, const u64 *mod, u64 mod_n)
 *   void mako_bigint_mul_add_u64(u64 *dst, const u64 *a, u64 m, u64 n)
 *   void mako_bigint_mul_mod(u64 *dst, const u64 *a, const u64 *b, const u64 *m, u64 n)
 *   u64  mako_mont_nr_step(u64 x, u64 m0) -> x * (2 - m0 * x) mod 2^64
 *   u64  mako_mont_n0inv(u64 m0) -> -m0^(-1) mod 2^64 (odd m0)
 *   void mako_mont_mul_step(u64 *t, u64 ai, const u64 *b, const u64 *m, u64 n, u64 n0inv)
 *   void mako_mont_mul(u64 *dst, const u64 *a, const u64 *b, const u64 *m, u64 n, u64 n0inv)
 *   void mako_modexp_odd(u64 *out, const u64 *base, u64 bn, const u8 *exp, u64 elen,
 *                        const u64 *mod, u64 mn)
 *   void mako_modexp_even(u64 *out, const u64 *base, u64 bn, const u8 *exp, u64 elen,
 *                         const u64 *mod, u64 mn)
 *   void mako_modexp_limbs(u64 *out, const u64 *base, u64 bn, const u8 *exp, u64 elen,
 *                          const u64 *mod, u64 mn)
 *   i64  mako_modexp_read_u64_be(const u8 *in, u64 in_len, u64 off, u64 *out_val)
 *   void mako_modexp_read_slice(u8 *dst, u64 want, const u8 *in, u64 in_len, u64 off)
 *   i64  mako_modexp_precompile(u8 *out, u64 *out_len, const u8 *in, u64 in_len)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

#define MODEXP_MAX_BYTES 1024
#define MODEXP_MAX_LIMBS 128

/* void mako_bigint_from_be(u64 *limbs, u64 nlimbs, const u8 *be, u64 be_len).
 * Zeroes nlimbs (<= 128) limbs, then copies big-endian be[0..be_len-1] reversed into LE bytes.
 * Precond: be_len <= 8 * nlimbs. */
FN_BEGIN mako_bigint_from_be
    mov     x4, #0
.Lbi_fbe_zero:
    cmp     x4, x1
    b.hs    .Lbi_fbe_rev
    str     xzr, [x0, x4, lsl #3]
    add     x4, x4, #1
    b       .Lbi_fbe_zero
.Lbi_fbe_rev:
    mov     x4, #0
.Lbi_fbe_loop:
    cmp     x4, x3
    b.hs    .Lbi_fbe_done
    sub     x5, x3, x4
    sub     x5, x5, #1
    ldrb    w6, [x2, x5]
    strb    w6, [x0, x4]
    add     x4, x4, #1
    b       .Lbi_fbe_loop
.Lbi_fbe_done:
    ret
FN_END mako_bigint_from_be

/* void mako_bigint_to_be(u8 *be, u64 be_len, const u64 *limbs, u64 nlimbs).
 * Serializes lowest be_len bytes of little-endian limbs into big-endian be[0..be_len-1].
 * Precond: be_len <= 8 * nlimbs. */
FN_BEGIN mako_bigint_to_be
    mov     x4, #0
.Lbi_tbe_loop:
    cmp     x4, x1
    b.hs    .Lbi_tbe_done
    sub     x5, x1, x4
    sub     x5, x5, #1
    ldrb    w6, [x2, x4]
    strb    w6, [x0, x5]
    add     x4, x4, #1
    b       .Lbi_tbe_loop
.Lbi_tbe_done:
    ret
FN_END mako_bigint_to_be

/* u64 mako_bigint_is_zero(const u64 *a, u64 n) -> 1 if a[0..n-1] == 0 else 0. */
FN_BEGIN mako_bigint_is_zero
    mov     x2, #0
    mov     x3, #0
.Lbi_iz_loop:
    cmp     x2, x1
    b.hs    .Lbi_iz_done
    ldr     x4, [x0, x2, lsl #3]
    orr     x3, x3, x4
    add     x2, x2, #1
    b       .Lbi_iz_loop
.Lbi_iz_done:
    cmp     x3, #0
    cset    x0, eq
    ret
FN_END mako_bigint_is_zero

/* i64 mako_bigint_cmp(const u64 *a, const u64 *b, u64 n) -> -1 if a<b, 0 if a==b, 1 if a>b. */
FN_BEGIN mako_bigint_cmp
    mov     x3, x2
.Lbi_cmp_loop:
    cbz     x3, .Lbi_cmp_eq
    sub     x3, x3, #1
    ldr     x4, [x0, x3, lsl #3]
    ldr     x5, [x1, x3, lsl #3]
    cmp     x4, x5
    b.ne    .Lbi_cmp_diff
    b       .Lbi_cmp_loop
.Lbi_cmp_eq:
    mov     x0, #0
    ret
.Lbi_cmp_diff:
    mov     x0, #1
    mov     x6, #-1
    csel    x0, x0, x6, hi
    ret
FN_END mako_bigint_cmp

/* u64 mako_bigint_sub(u64 *dst, const u64 *a, const u64 *b, u64 n) -> borrow (0 or 1). */
FN_BEGIN mako_bigint_sub
    mov     x4, #0                     /* idx */
    mov     x5, #0                     /* borrow in {0, 1} */
.Lbi_sub_loop:
    cmp     x4, x3
    b.hs    .Lbi_sub_done
    ldr     x6, [x1, x4, lsl #3]
    ldr     x7, [x2, x4, lsl #3]
    subs    x8, x6, x7
    cset    x9, cc
    subs    x8, x8, x5
    cset    x10, cc
    orr     x5, x9, x10
    str     x8, [x0, x4, lsl #3]
    add     x4, x4, #1
    b       .Lbi_sub_loop
.Lbi_sub_done:
    mov     x0, x5
    ret
FN_END mako_bigint_sub

/* u64 mako_bigint_shl1(u64 *dst, const u64 *a, u64 n, u64 bit0) -> carry_out (0 or 1). */
FN_BEGIN mako_bigint_shl1
    and     x4, x3, #1                 /* carry_in = bit0 & 1 */
    mov     x3, #0                     /* idx */
.Lbi_shl_loop:
    cmp     x3, x2
    b.hs    .Lbi_shl_done
    ldr     x5, [x1, x3, lsl #3]
    lsr     x6, x5, #63                /* next carry */
    lsl     x5, x5, #1
    orr     x5, x5, x4
    str     x5, [x0, x3, lsl #3]
    mov     x4, x6
    add     x3, x3, #1
    b       .Lbi_shl_loop
.Lbi_shl_done:
    mov     x0, x4
    ret
FN_END mako_bigint_shl1

/* void mako_bigint_shl1_mod(u64 *a, const u64 *m, u64 n). Computes a = (2*a) mod m. */
FN_BEGIN mako_bigint_shl1_mod
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    mov     x1, x19
    mov     x3, #0
    bl      SYM(mako_bigint_shl1)
    cbnz    x0, .Lshl1m_sub
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bigint_cmp)
    cmp     x0, #0
    b.lt    .Lshl1m_done
.Lshl1m_sub:
    mov     x0, x19
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_bigint_sub)
.Lshl1m_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bigint_shl1_mod

/* void mako_bigint_mod_reduce(u64 *rem, const u64 *val, u64 vn, const u64 *mod, u64 mn).
 * Exact MSB-to-LSB binary division remainder rem = val mod mod (1 <= mn <= 128, vn <= 256). */
FN_BEGIN mako_bigint_mod_reduce
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                    /* rem */
    mov     x20, x1                    /* val */
    mov     x23, x2                    /* rem_limbs = vn (save before BL!) */
    mov     x21, x3                    /* mod */
    mov     x22, x4                    /* mn */

    /* Zero rem[0..mn-1]. */
    mov     x0, x19
    lsl     x1, x22, #3
    bl      SYM(mako_sha256_zero_bytes)
.Lmr_trim:
    cbz     x23, .Lmr_done
    sub     x5, x23, #1
    ldr     x6, [x20, x5, lsl #3]
    cbnz    x6, .Lmr_bits
    mov     x23, x5
    b       .Lmr_trim
.Lmr_bits:
    lsl     x23, x23, #6               /* total bits remaining = 64 * active_limbs */

.Lmr_loop:
    cbz     x23, .Lmr_done
    sub     x23, x23, #1
    lsr     x5, x23, #6
    ldr     x6, [x20, x5, lsl #3]
    and     x7, x23, #63
    lsr     x3, x6, x7
    and     x3, x3, #1
    mov     x0, x19
    mov     x1, x19
    mov     x2, x22
    bl      SYM(mako_bigint_shl1)
    cbnz    x0, .Lmr_sub
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bigint_cmp)
    cmp     x0, #0
    b.lt    .Lmr_loop
.Lmr_sub:
    mov     x0, x19
    mov     x1, x19
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bigint_sub)
    b       .Lmr_loop

.Lmr_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bigint_mod_reduce

/* void mako_bigint_mul_add_u64(u64 *dst, const u64 *a, u64 m, u64 n).
 * Pure leaf: dst[0..n] += a[0..n-1] * m (dst has n+1 limbs, carry added into dst[n]). */
FN_BEGIN mako_bigint_mul_add_u64
    mov     x4, #0                     /* j */
    mov     x5, #0                     /* carry */
.Lma_loop:
    cmp     x4, x3
    b.hs    .Lma_tail
    ldr     x6, [x1, x4, lsl #3]
    mul     x7, x6, x2
    umulh   x8, x6, x2
    ldr     x9, [x0, x4, lsl #3]
    adds    x9, x9, x7
    adc     x8, x8, xzr
    adds    x9, x9, x5
    adc     x5, x8, xzr
    str     x9, [x0, x4, lsl #3]
    add     x4, x4, #1
    b       .Lma_loop
.Lma_tail:
    ldr     x9, [x0, x3, lsl #3]
    add     x9, x9, x5
    str     x9, [x0, x3, lsl #3]
    ret
FN_END mako_bigint_mul_add_u64

/* void mako_bigint_mul_mod(u64 *dst, const u64 *a, const u64 *b, const u64 *m, u64 n).
 * General modular multiplication dst = (a * b) mod m for any modulus (1 <= n <= 128). */
FN_BEGIN mako_bigint_mul_mod
    sub     sp, sp, #2112
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* prod[256] (2048B) at [sp, #64] */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* a */
    mov     x21, x2                    /* b */
    mov     x22, x3                    /* m */
    mov     x23, x4                    /* n */

    add     x0, sp, #64
    lsl     x1, x23, #4                /* 2 * n * 8 bytes */
    bl      SYM(mako_sha256_zero_bytes)

    mov     x24, #0                    /* i */
.Lbmm_loop:
    cmp     x24, x23
    b.hs    .Lbmm_red
    add     x0, sp, #64
    add     x0, x0, x24, lsl #3
    mov     x1, x21
    ldr     x2, [x20, x24, lsl #3]
    mov     x3, x23
    bl      SYM(mako_bigint_mul_add_u64)
    add     x24, x24, #1
    b       .Lbmm_loop

.Lbmm_red:
    mov     x0, x19
    add     x1, sp, #64
    lsl     x2, x23, #1                /* 2 * n limbs */
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bigint_mod_reduce)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2112
    ret
FN_END mako_bigint_mul_mod

/* u64 mako_mont_nr_step(u64 x, u64 m0) -> x * (2 - m0 * x) mod 2^64. */
FN_BEGIN mako_mont_nr_step
    mul     x2, x0, x1
    mov     x3, #2
    sub     x3, x3, x2
    mul     x0, x0, x3
    ret
FN_END mako_mont_nr_step

/* u64 mako_mont_n0inv(u64 m0) -> -m0^(-1) mod 2^64 for odd m0 (5 Newton-Raphson steps). */
FN_BEGIN mako_mont_n0inv
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                    /* m0 */
    mov     x1, x19
    bl      SYM(mako_mont_nr_step)
    mov     x1, x19
    bl      SYM(mako_mont_nr_step)
    mov     x1, x19
    bl      SYM(mako_mont_nr_step)
    mov     x1, x19
    bl      SYM(mako_mont_nr_step)
    mov     x1, x19
    bl      SYM(mako_mont_nr_step)
    sub     x0, xzr, x0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_mont_n0inv

/* void mako_mont_mul_step(u64 *t, u64 ai, const u64 *b, const u64 *m, u64 n, u64 n0inv).
 * Pure leaf CIOS Montgomery outer step on t[0..n+1] (1 <= n <= 128). */
FN_BEGIN mako_mont_mul_step
    /* Phase 1: t += ai * b (carry into t[n], t[n+1]). */
    mov     x6, #0                     /* j */
    mov     x7, #0                     /* carry */
.Lmms_p1:
    cmp     x6, x4
    b.hs    .Lmms_p1_end
    ldr     x8, [x2, x6, lsl #3]
    mul     x9, x8, x1
    umulh   x10, x8, x1
    ldr     x11, [x0, x6, lsl #3]
    adds    x11, x11, x9
    adc     x10, x10, xzr
    adds    x11, x11, x7
    adc     x7, x10, xzr
    str     x11, [x0, x6, lsl #3]
    add     x6, x6, #1
    b       .Lmms_p1
.Lmms_p1_end:
    ldr     x11, [x0, x4, lsl #3]
    adds    x11, x11, x7
    str     x11, [x0, x4, lsl #3]
    add     x12, x4, #1
    ldr     x13, [x0, x12, lsl #3]
    adc     x13, x13, xzr
    str     x13, [x0, x12, lsl #3]

    /* Phase 2: u = t[0] * n0inv mod 2^64; t = (t + u * m) >> 64. */
    ldr     x11, [x0, #0]
    mul     x14, x11, x5               /* u */
    ldr     x8, [x3, #0]
    mul     x9, x8, x14
    umulh   x10, x8, x14
    adds    xzr, x11, x9
    adc     x7, x10, xzr               /* carry after shifting out t[0] */

    mov     x6, #1                     /* j = 1..n-1 */
.Lmms_p2:
    cmp     x6, x4
    b.hs    .Lmms_p2_end
    ldr     x8, [x3, x6, lsl #3]
    mul     x9, x8, x14
    umulh   x10, x8, x14
    ldr     x11, [x0, x6, lsl #3]
    adds    x11, x11, x9
    adc     x10, x10, xzr
    adds    x11, x11, x7
    adc     x7, x10, xzr
    sub     x12, x6, #1
    str     x11, [x0, x12, lsl #3]
    add     x6, x6, #1
    b       .Lmms_p2
.Lmms_p2_end:
    ldr     x11, [x0, x4, lsl #3]
    adds    x11, x11, x7
    sub     x12, x4, #1
    str     x11, [x0, x12, lsl #3]
    add     x13, x4, #1
    ldr     x15, [x0, x13, lsl #3]
    adc     x15, x15, xzr
    str     x15, [x0, x4, lsl #3]
    str     xzr, [x0, x13, lsl #3]
    ret
FN_END mako_mont_mul_step

/* void mako_mont_mul(u64 *dst, const u64 *a, const u64 *b, const u64 *m, u64 n, u64 n0inv).
 * CIOS Montgomery product dst = a * b * 2^(-64*n) mod m (1 <= n <= 128, odd m). Alias-safe. */
FN_BEGIN mako_mont_mul
    sub     sp, sp, #1120
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* t[130] (1040B) at [sp, #80] */
    mov     x19, x0                    /* dst */
    mov     x20, x1                    /* a */
    mov     x21, x2                    /* b */
    mov     x22, x3                    /* m */
    mov     x23, x4                    /* n */
    mov     x24, x5                    /* n0inv */

    add     x0, sp, #80
    add     x1, x23, #2
    lsl     x1, x1, #3
    bl      SYM(mako_sha256_zero_bytes)

    mov     x25, #0
.Lmm_loop:
    cmp     x25, x23
    b.hs    .Lmm_red
    add     x0, sp, #80
    ldr     x1, [x20, x25, lsl #3]
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_mont_mul_step)
    add     x25, x25, #1
    b       .Lmm_loop

.Lmm_red:
    add     x0, sp, #80
    ldr     x1, [x0, x23, lsl #3]
    cbnz    x1, .Lmm_sub
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_bigint_cmp)
    cmp     x0, #0
    b.lt    .Lmm_copy
.Lmm_sub:
    add     x0, sp, #80
    add     x1, sp, #80
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_bigint_sub)
.Lmm_copy:
    mov     x0, x19
    add     x1, sp, #80
    lsl     x2, x23, #3
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1120
    ret
FN_END mako_mont_mul

/* void mako_mont_r_r2(u64 *r_out, u64 *r2_out, const u64 *mod, u64 mn).
 * Computes R = 2^(64*mn) mod m and R^2 = 2^(128*mn) mod m for m > 1 (1 <= mn <= 128). */
FN_BEGIN mako_mont_r_r2
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                    /* r_out */
    mov     x20, x1                    /* r2_out */
    mov     x21, x2                    /* mod */
    mov     x22, x3                    /* mn */

    mov     x0, x19
    lsl     x1, x22, #3
    bl      SYM(mako_sha256_zero_bytes)
    mov     x3, #1
    str     x3, [x19, #0]
    lsl     x23, x22, #6
.Lmrr_r1:
    cbz     x23, .Lmrr_r2_init
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bigint_shl1_mod)
    sub     x23, x23, #1
    b       .Lmrr_r1
.Lmrr_r2_init:
    mov     x0, x20
    mov     x1, x19
    lsl     x2, x22, #3
    bl      SYM(mako_sha256_copy_bytes)
    lsl     x23, x22, #6
.Lmrr_r2:
    cbz     x23, .Lmrr_done
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_bigint_shl1_mod)
    sub     x23, x23, #1
    b       .Lmrr_r2
.Lmrr_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mont_r_r2

/* void mako_modexp_odd(u64 *out, const u64 *base, u64 bn, const u8 *exp, u64 elen,
 *                      const u64 *mod, u64 mn).
 * Montgomery-accelerated modular exponentiation for odd mod > 1 (1 <= mn <= 128). */
FN_BEGIN mako_modexp_odd
    sub     sp, sp, #3072
    sub     sp, sp, #128
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* acc[1024]=#128, base_m[1024]=#1152, r2[1024]=#2176 (total 3200B) */
    mov     x19, x0                    /* out */
    mov     x20, x3                    /* exp_be */
    mov     x21, x4                    /* elen */
    mov     x22, x5                    /* mod */
    mov     x23, x6                    /* mn */

    add     x0, sp, #1152
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bigint_mod_reduce)

    ldr     x0, [x22, #0]
    bl      SYM(mako_mont_n0inv)
    mov     x24, x0

    add     x0, sp, #128
    add     x1, sp, #2176
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_mont_r_r2)
    /* base_m = mont_mul(base_r, R^2) */
    add     x0, sp, #1152
    add     x1, sp, #1152
    add     x2, sp, #2176
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_mont_mul)

    /* Binary MSB-to-LSB exponentiation across exp_be[0..elen-1]. */
    mov     x25, #0                    /* byte idx */
.Lmeo_byte:
    cmp     x25, x21
    b.hs    .Lmeo_exit_mont
    ldrb    w26, [x20, x25]
    mov     x27, #8
.Lmeo_bit:
    cbz     x27, .Lmeo_byte_next
    sub     x27, x27, #1
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #128
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_mont_mul)
    lsr     x3, x26, x27
    tbz     x3, #0, .Lmeo_bit
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #1152
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_mont_mul)
    b       .Lmeo_bit
.Lmeo_byte_next:
    add     x25, x25, #1
    b       .Lmeo_byte

.Lmeo_exit_mont:
    /* Convert out of Montgomery form: out = mont_mul(acc, 1). */
    add     x0, sp, #2176
    lsl     x1, x23, #3
    bl      SYM(mako_sha256_zero_bytes)
    mov     x3, #1
    str     x3, [sp, #2176]
    mov     x0, x19
    add     x1, sp, #128
    add     x2, sp, #2176
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_mont_mul)

    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #3072
    add     sp, sp, #128
    ret
FN_END mako_modexp_odd

/* void mako_modexp_even(u64 *out, const u64 *base, u64 bn, const u8 *exp, u64 elen,
 *                       const u64 *mod, u64 mn).
 * Exact modular exponentiation for even mod > 1 (1 <= mn <= 128). */
FN_BEGIN mako_modexp_even
    sub     sp, sp, #2048
    sub     sp, sp, #128
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* acc[1024]=#128, base_r[1024]=#1152 (total 2176B) */
    mov     x19, x0
    mov     x20, x3                    /* exp_be */
    mov     x21, x4                    /* elen */
    mov     x22, x5                    /* mod */
    mov     x23, x6                    /* mn */

    add     x0, sp, #1152
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bigint_mod_reduce)

    add     x0, sp, #128
    lsl     x1, x23, #3
    bl      SYM(mako_sha256_zero_bytes)
    mov     x3, #1
    str     x3, [sp, #128]

    mov     x24, #0
.Lmee_byte:
    cmp     x24, x21
    b.hs    .Lmee_done
    ldrb    w25, [x20, x24]
    mov     x26, #8
.Lmee_bit:
    cbz     x26, .Lmee_byte_next
    sub     x26, x26, #1
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #128
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bigint_mul_mod)
    lsr     x3, x25, x26
    tbz     x3, #0, .Lmee_bit
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #1152
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bigint_mul_mod)
    b       .Lmee_bit
.Lmee_byte_next:
    add     x24, x24, #1
    b       .Lmee_byte

.Lmee_done:
    mov     x0, x19
    add     x1, sp, #128
    lsl     x2, x23, #3
    bl      SYM(mako_sha256_copy_bytes)

    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2048
    add     sp, sp, #128
    ret
FN_END mako_modexp_even

/* void mako_modexp_limbs(u64 *out, const u64 *base, u64 bn, const u8 *exp, u64 elen,
 *                        const u64 *mod, u64 mn). Dispatches mod<=1, odd (Mont), or even. */
FN_BEGIN mako_modexp_limbs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                    /* out */
    mov     x20, x1                    /* base */
    mov     x21, x2                    /* bn */
    mov     x22, x3                    /* exp */
    mov     x23, x4                    /* elen */
    mov     x24, x5                    /* mod */
    mov     x25, x6                    /* mn */

    cbz     x25, .Lmel_ret
    /* Check mod == 0 or mod == 1 -> result is 0 per EIP-198. */
    mov     x0, x24
    mov     x1, x25
    bl      SYM(mako_bigint_is_zero)
    cbnz    x0, .Lmel_zero
    ldr     x2, [x24, #0]
    cmp     x2, #1
    b.ne    .Lmel_dispatch
    add     x0, x24, #8
    sub     x1, x25, #1
    bl      SYM(mako_bigint_is_zero)
    cbnz    x0, .Lmel_zero

.Lmel_dispatch:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    ldr     x7, [x24, #0]
    tbz     x7, #0, .Lmel_even
    bl      SYM(mako_modexp_odd)
    b       .Lmel_ret
.Lmel_even:
    bl      SYM(mako_modexp_even)
    b       .Lmel_ret

.Lmel_zero:
    mov     x0, x19
    lsl     x1, x25, #3
    bl      SYM(mako_sha256_zero_bytes)
.Lmel_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_modexp_limbs

/* void mako_modexp_read_slice(u8 *dst, u64 want, const u8 *in, u64 in_len, u64 off).
 * Reads want bytes starting at in[off], zero-padding any bytes past in_len (EIP-198). */
FN_BEGIN mako_modexp_read_slice
    mov     x5, #0
.Lmrs_loop:
    cmp     x5, x1
    b.hs    .Lmrs_done
    mov     w6, #0
    cmp     x4, x3
    b.hs    .Lmrs_store
    sub     x7, x3, x4
    cmp     x5, x7
    b.hs    .Lmrs_store
    add     x8, x4, x5
    ldrb    w6, [x2, x8]
.Lmrs_store:
    strb    w6, [x0, x5]
    add     x5, x5, #1
    b       .Lmrs_loop
.Lmrs_done:
    ret
FN_END mako_modexp_read_slice

/* i64 mako_modexp_read_len(const u8 *in, u64 in_len, u64 off, u64 *out_len).
 * Reads a 32-byte BE length at off (zero-padded past in_len); rejects > MODEXP_MAX_BYTES. */
FN_BEGIN mako_modexp_read_len
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* buf[32] at [sp, #32] */
    mov     x19, x3                    /* out_len */
    mov     x4, x2                     /* off */
    mov     x3, x1                     /* in_len */
    mov     x2, x0                     /* in */
    add     x0, sp, #32
    mov     x1, #32
    bl      SYM(mako_modexp_read_slice)

    ldp     x2, x3, [sp, #32]
    ldr     x4, [sp, #48]
    ldr     x5, [sp, #56]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lmrl_err
    rev     x5, x5
    cmp     x5, #MODEXP_MAX_BYTES
    b.hi    .Lmrl_err
    str     x5, [x19]
    mov     x0, #MAKO_OK
    b       .Lmrl_ret
.Lmrl_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lmrl_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_modexp_read_len

/* u64 mako_modexp_load_operand(u64 *limbs, const u8 *in, u64 in_len, u64 off, u64 want).
 * Reads want (<= 1024) BE bytes at in[off] (zero-padded) into LE limbs, returning ceil(want/8). */
FN_BEGIN mako_modexp_load_operand
    sub     sp, sp, #1088
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* scratch[1024] at [sp, #64] */
    mov     x19, x0                    /* limbs */
    mov     x20, x4                    /* want */
    add     x21, x20, #7
    lsr     x21, x21, #3               /* nlimbs */

    mov     x4, x3                     /* off */
    mov     x3, x2                     /* in_len */
    mov     x2, x1                     /* in */
    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_modexp_read_slice)

    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #64
    mov     x3, x20
    bl      SYM(mako_bigint_from_be)

    mov     x0, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1088
    ret
FN_END mako_modexp_load_operand

/* i64 mako_modexp_precompile(u8 *out, u64 *out_len, const u8 *in, u64 in_len).
 * EIP-198/2565/7883 EVM precompile 0x05 (caps B/E/M <= 1024B). Caller out >= 1024B. */
FN_BEGIN mako_modexp_precompile
    sub     sp, sp, #4096
    sub     sp, sp, #128
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* lens: B=#96, E=#104, M=#112; bufs: base=#128, exp=#1152, mod=#2176, res=#3200 */
    mov     x19, x0                    /* out */
    mov     x20, x1                    /* out_len */
    mov     x21, x2                    /* in */
    mov     x22, x3                    /* in_len */

    mov     x0, x21
    mov     x1, x22
    mov     x2, #0
    add     x3, sp, #96
    bl      SYM(mako_modexp_read_len)
    cbnz    x0, .Lmep_ret
    mov     x0, x21
    mov     x1, x22
    mov     x2, #32
    add     x3, sp, #104
    bl      SYM(mako_modexp_read_len)
    cbnz    x0, .Lmep_ret
    mov     x0, x21
    mov     x1, x22
    mov     x2, #64
    add     x3, sp, #112
    bl      SYM(mako_modexp_read_len)
    cbnz    x0, .Lmep_ret

    ldr     x23, [sp, #96]             /* blen */
    ldr     x24, [sp, #104]            /* elen */
    ldr     x25, [sp, #112]            /* mlen */
    str     x25, [x20]
    cbz     x25, .Lmep_ok

    add     x0, sp, #128
    mov     x1, x21
    mov     x2, x22
    mov     x3, #96
    mov     x4, x23
    bl      SYM(mako_modexp_load_operand)
    mov     x26, x0                    /* bn */

    add     x0, sp, #1152
    mov     x1, x24
    mov     x2, x21
    mov     x3, x22
    add     x4, x23, #96
    bl      SYM(mako_modexp_read_slice)

    add     x0, sp, #2176
    mov     x1, x21
    mov     x2, x22
    add     x3, x23, #96
    add     x3, x3, x24
    mov     x4, x25
    bl      SYM(mako_modexp_load_operand)
    mov     x27, x0                    /* mn >= 1 */

    add     x0, sp, #3200
    add     x1, sp, #128
    mov     x2, x26
    add     x3, sp, #1152
    mov     x4, x24
    add     x5, sp, #2176
    mov     x6, x27
    bl      SYM(mako_modexp_limbs)

    mov     x0, x19
    mov     x1, x25
    add     x2, sp, #3200
    mov     x3, x27
    bl      SYM(mako_bigint_to_be)

.Lmep_ok:
    mov     x0, #MAKO_OK
.Lmep_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #4096
    add     sp, sp, #128
    ret
FN_END mako_modexp_precompile
