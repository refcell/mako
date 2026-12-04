/* Pure AArch64 constant-time BLS12-381 base field F_p (381-bit prime, 6 x u64 limbs = 48B).
 *
 * p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf...ffffb9feffffffffaaab (381-bit)
 * Since p < 2^381, canonical a + b < 2^382 < 2^384 (never carries past 6 limbs).
 * Multiplication uses verified 6-limb CIOS Montgomery (mako_mont_mul, n=6).
 *
 * Register ABI (AAPCS64):
 *   u64  mako_bls_fp_is_zero(const u64 a[6]) -> 1 if zero else 0
 *   u64  mako_bls_fp_eq(const u64 a[6], const u64 b[6]) -> 1 if eq else 0
 *   u64  mako_bls_fp_is_canonical(const u64 a[6]) -> 1 if a < p else 0
 *   void mako_bls_fp_cmov(u64 dst[6], const u64 src[6], u64 cond)
 *   void mako_bls_fp_add(u64 dst[6], const u64 a[6], const u64 b[6])
 *   void mako_bls_fp_sub(u64 dst[6], const u64 a[6], const u64 b[6])
 *   void mako_bls_fp_neg(u64 dst[6], const u64 a[6])
 *   void mako_bls_fp_mul(u64 dst[6], const u64 a[6], const u64 b[6])
 *   void mako_bls_fp_sqr(u64 dst[6], const u64 a[6])
 *   void mako_bls_fp_to_mont(u64 dst[6], const u64 a[6])
 *   void mako_bls_fp_from_mont(u64 dst[6], const u64 a[6])
 *   void mako_bls_fp_mul8(u64 dst[6], const u64 a[6])
 *   void mako_bls_fp_pow_bits(u64 dst[6], const u64 a[6], const u64 *exp, u64 nbits)
 *   void mako_bls_fp_inv(u64 dst[6], const u64 a[6])
 *   u64  mako_bls_fp_sqrt(u64 dst[6], const u64 a[6]) -> 1 if QR else 0
 *   u64  mako_bls_fp_from_pad64(u64 dst_m[6], const u8 in64[64]) -> 1 if valid (< p, pad==0)
 *   void mako_bls_fp_to_pad64(u8 out64[64], const u64 src_m[6])
 */
#include "mako/abi.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_bls_p)
SYM(mako_bls_p):
    .quad 0xb9feffffffffaaab, 0x1eabfffeb153ffff, 0x6730d2a0f6b0f624
    .quad 0x64774b84f38512bf, 0x4b1ba7b6434bacd7, 0x1a0111ea397fe69a

.p2align 3
.globl SYM(mako_bls_pm2)
SYM(mako_bls_pm2):
    .quad 0xb9feffffffffaaa9, 0x1eabfffeb153ffff, 0x6730d2a0f6b0f624
    .quad 0x64774b84f38512bf, 0x4b1ba7b6434bacd7, 0x1a0111ea397fe69a

.p2align 3
.globl SYM(mako_bls_sqe)
SYM(mako_bls_sqe):
    .quad 0xee7fbfffffffeaab, 0x07aaffffac54ffff, 0xd9cc34a83dac3d89
    .quad 0xd91dd2e13ce144af, 0x92c6e9ed90d2eb35, 0x0680447a8e5ff9a6

.p2align 3
.globl SYM(mako_bls_r1)
SYM(mako_bls_r1):
    .quad 0x760900000002fffd, 0xebf4000bc40c0002, 0x5f48985753c758ba
    .quad 0x77ce585370525745, 0x5c071a97a256ec6d, 0x15f65ec3fa80e493

.p2align 3
.globl SYM(mako_bls_r2)
SYM(mako_bls_r2):
    .quad 0xf4df1f341c341746, 0x0a76e6a609d104f1, 0x8de5476c4c95b6d5
    .quad 0x67eb88a9939d83c0, 0x9a793e85b519952d, 0x11988fe592cae3aa

.p2align 3
.globl SYM(mako_bls_one)
SYM(mako_bls_one):
    .quad 1, 0, 0, 0, 0, 0

.p2align 3
.globl SYM(mako_bls_r_ord)
SYM(mako_bls_r_ord):
    .quad 0xffffffff00000001, 0x53bda402fffe5bfe
    .quad 0x3339d80809a1d805, 0x73eda753299d7d48

/* u64 mako_bls_fp_is_zero(const u64 a[6]) -> 1 if zero else 0 (constant-time). */
FN_BEGIN mako_bls_fp_is_zero
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    ldp     x5, x6, [x0, #32]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x5, x5, x6
    orr     x1, x1, x3
    orr     x1, x1, x5
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_bls_fp_is_zero

/* u64 mako_bls_fp_eq(const u64 a[6], const u64 b[6]) -> 1 if eq else 0 (constant-time). */
FN_BEGIN mako_bls_fp_eq
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    ldp     x2, x3, [x0, #32]
    ldp     x4, x5, [x1, #32]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_bls_fp_eq

/* u64 mako_bls_fp_is_canonical(const u64 a[6]) -> 1 if a < p else 0 (constant-time). */
FN_BEGIN mako_bls_fp_is_canonical
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    mov     x1, x0
    add     x0, sp, #16
    ADR_PAGE(x2, SYM(mako_bls_p))
    ADD_PAGEOFF(x2, SYM(mako_bls_p))
    mov     x3, #6
    bl      SYM(mako_bigint_sub)       /* borrow == 1 iff a < p */
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bls_fp_is_canonical

/* void mako_bls_fp_cmov(u64 dst[6], const u64 src[6], u64 cond). Constant-time. */
FN_BEGIN mako_bls_fp_cmov
    cmp     x2, #0
    ldp     x3, x4, [x0, #0]
    ldp     x5, x6, [x1, #0]
    csel    x3, x5, x3, ne
    csel    x4, x6, x4, ne
    stp     x3, x4, [x0, #0]
    ldp     x3, x4, [x0, #16]
    ldp     x5, x6, [x1, #16]
    csel    x3, x5, x3, ne
    csel    x4, x6, x4, ne
    stp     x3, x4, [x0, #16]
    ldp     x3, x4, [x0, #32]
    ldp     x5, x6, [x1, #32]
    csel    x3, x5, x3, ne
    csel    x4, x6, x4, ne
    stp     x3, x4, [x0, #32]
    ret
FN_END mako_bls_fp_cmov

/* void mako_bls_fp_add(u64 dst[6], const u64 a[6], const u64 b[6]). Constant-time, alias-safe. */
FN_BEGIN mako_bls_fp_add
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x2, #0]
    adds    x3, x3, x5
    adcs    x4, x4, x6
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2, #16]
    adcs    x5, x5, x7
    adcs    x6, x6, x8
    ldp     x7, x8, [x1, #32]
    ldp     x9, x10, [x2, #32]
    adcs    x7, x7, x9
    adc     x8, x8, x10

    /* Compute s - p; if no borrow (cs), select s - p, else s. */
    ADR_PAGE(x11, SYM(mako_bls_p))
    ADD_PAGEOFF(x11, SYM(mako_bls_p))
    ldp     x9, x10, [x11, #0]
    subs    x9, x3, x9
    sbcs    x10, x4, x10
    ldp     x12, x13, [x11, #16]
    sbcs    x12, x5, x12
    sbcs    x13, x6, x13
    ldp     x14, x15, [x11, #32]
    sbcs    x14, x7, x14
    sbcs    x15, x8, x15
    csel    x3, x9, x3, cs
    csel    x4, x10, x4, cs
    csel    x5, x12, x5, cs
    csel    x6, x13, x6, cs
    csel    x7, x14, x7, cs
    csel    x8, x15, x8, cs
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    stp     x7, x8, [x0, #32]
    ret
FN_END mako_bls_fp_add

/* void mako_bls_fp_sub(u64 dst[6], const u64 a[6], const u64 b[6]). Constant-time, alias-safe. */
FN_BEGIN mako_bls_fp_sub
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x2, #0]
    subs    x3, x3, x5
    sbcs    x4, x4, x6
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2, #16]
    sbcs    x5, x5, x7
    sbcs    x6, x6, x8
    ldp     x7, x8, [x1, #32]
    ldp     x9, x10, [x2, #32]
    sbcs    x7, x7, x9
    sbcs    x8, x8, x10
    cset    x16, cc                    /* borrow == 1 iff a < b */

    ADR_PAGE(x11, SYM(mako_bls_p))
    ADD_PAGEOFF(x11, SYM(mako_bls_p))
    ldp     x9, x10, [x11, #0]
    adds    x9, x3, x9
    adcs    x10, x4, x10
    ldp     x12, x13, [x11, #16]
    adcs    x12, x5, x12
    adcs    x13, x6, x13
    ldp     x14, x15, [x11, #32]
    adcs    x14, x7, x14
    adc     x15, x8, x15
    cmp     x16, #0
    csel    x3, x9, x3, ne
    csel    x4, x10, x4, ne
    csel    x5, x12, x5, ne
    csel    x6, x13, x6, ne
    csel    x7, x14, x7, ne
    csel    x8, x15, x8, ne
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    stp     x7, x8, [x0, #32]
    ret
FN_END mako_bls_fp_sub

/* void mako_bls_fp_neg(u64 dst[6], const u64 a[6]). Constant-time, alias-safe. */
FN_BEGIN mako_bls_fp_neg
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    orr     x8, x2, x3
    orr     x9, x4, x5
    orr     x10, x6, x7
    orr     x8, x8, x9
    orr     x8, x8, x10

    ADR_PAGE(x11, SYM(mako_bls_p))
    ADD_PAGEOFF(x11, SYM(mako_bls_p))
    ldp     x9, x10, [x11, #0]
    subs    x2, x9, x2
    sbcs    x3, x10, x3
    ldp     x9, x10, [x11, #16]
    sbcs    x4, x9, x4
    sbcs    x5, x10, x5
    ldp     x9, x10, [x11, #32]
    sbcs    x6, x9, x6
    sbc     x7, x10, x7
    cmp     x8, #0
    csel    x2, xzr, x2, eq
    csel    x3, xzr, x3, eq
    csel    x4, xzr, x4, eq
    csel    x5, xzr, x5, eq
    csel    x6, xzr, x6, eq
    csel    x7, xzr, x7, eq
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    ret
FN_END mako_bls_fp_neg

/* void mako_bls_fp_mul(u64 dst[6], const u64 a[6], const u64 b[6]). 0-frame tail-call. */
FN_BEGIN mako_bls_fp_mul
    ADR_PAGE(x3, SYM(mako_bls_p))
    ADD_PAGEOFF(x3, SYM(mako_bls_p))
    movz    x4, #0xfffd
    movk    x4, #0xfffc, lsl #16
    movk    x4, #0xfffc, lsl #32
    movk    x4, #0x89f3, lsl #48       /* BLS_N0INV = 0x89f3fffcfffcfffd */
    b       SYM(mako_mont6_mul)
FN_END mako_bls_fp_mul

/* void mako_bls_fp_sqr(u64 dst[6], const u64 a[6]). 0-frame symmetric Montgomery squaring. */
FN_BEGIN mako_bls_fp_sqr
    ADR_PAGE(x2, SYM(mako_bls_p))
    ADD_PAGEOFF(x2, SYM(mako_bls_p))
    movz    x3, #0xfffd
    movk    x3, #0xfffc, lsl #16
    movk    x3, #0xfffc, lsl #32
    movk    x3, #0x89f3, lsl #48       /* BLS_N0INV = 0x89f3fffcfffcfffd */
    b       SYM(mako_mont6_sqr)
FN_END mako_bls_fp_sqr

FN_BEGIN mako_bls_fp_to_mont
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, SYM(mako_bls_r2))
    ADD_PAGEOFF(x2, SYM(mako_bls_r2))
    bl      SYM(mako_bls_fp_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bls_fp_to_mont

FN_BEGIN mako_bls_fp_from_mont
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, SYM(mako_bls_one))
    ADD_PAGEOFF(x2, SYM(mako_bls_one))
    bl      SYM(mako_bls_fp_mul)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bls_fp_from_mont

FN_BEGIN mako_bls_fp_mul8
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x2, x1
    bl      SYM(mako_bls_fp_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_bls_fp_add)
    mov     x0, x19
    mov     x1, x19
    mov     x2, x19
    bl      SYM(mako_bls_fp_add)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bls_fp_mul8

/* void mako_bls_fp_pow_bits(u64 dst[6], const u64 a[6], const u64 exp[6], u64 nbits).
 * Constant-time Montgomery exponentiation (nbits <= 384). Alias-safe. */
FN_BEGIN mako_bls_fp_pow_bits
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* base=#48(48), res=#96(48), tmp=#144(48) */
    mov     x19, x0                    /* dst */
    mov     x20, x2                    /* exp[6] */
    mov     x21, x3                    /* nbits <= 384 */

    add     x0, sp, #48
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #96
    ADR_PAGE(x1, SYM(mako_bls_r1))
    ADD_PAGEOFF(x1, SYM(mako_bls_r1))
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

.Lbls_pow_loop:
    cbz     x21, .Lbls_pow_done
    sub     x21, x21, #1
    add     x0, sp, #96
    add     x1, sp, #96
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #144
    add     x1, sp, #96
    add     x2, sp, #48
    bl      SYM(mako_bls_fp_mul)
    lsr     x3, x21, #6
    ldr     x4, [x20, x3, lsl #3]
    and     x5, x21, #63
    lsr     x4, x4, x5
    and     x2, x4, #1
    add     x0, sp, #96
    add     x1, sp, #144
    bl      SYM(mako_bls_fp_cmov)
    b       .Lbls_pow_loop

.Lbls_pow_done:
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_bls_fp_pow_bits

/* void mako_bls_fp_inv(u64 dst[6], const u64 a[6]). Constant-time Fermat a^(p-2) mod p. */
FN_BEGIN mako_bls_fp_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x2, SYM(mako_bls_pm2))
    ADD_PAGEOFF(x2, SYM(mako_bls_pm2))
    mov     x3, #381
    bl      SYM(mako_bls_fp_pow_bits)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bls_fp_inv

/* u64 mako_bls_fp_sqrt(u64 dst[6], const u64 a[6]) -> 1 if QR (dst^2 == a) else 0. */
FN_BEGIN mako_bls_fp_sqrt
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a_copy=#32(48), check=#80(48) */
    mov     x19, x0
    add     x0, sp, #32
    mov     x2, #48
    bl      SYM(mako_sha256_copy_bytes)

    mov     x0, x19
    add     x1, sp, #32
    ADR_PAGE(x2, SYM(mako_bls_sqe))
    ADD_PAGEOFF(x2, SYM(mako_bls_sqe))
    mov     x3, #379
    bl      SYM(mako_bls_fp_pow_bits)

    add     x0, sp, #80
    mov     x1, x19
    bl      SYM(mako_bls_fp_sqr)
    add     x0, sp, #80
    add     x1, sp, #32
    bl      SYM(mako_bls_fp_eq)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bls_fp_sqrt

/* u64 mako_bls_fp_from_pad64(u64 dst_m[6], const u8 in64[64]) -> 1 if valid EIP-2537 Fp.
 * Validates top 16 bytes == 0 and bottom 48 BE bytes < p; converts to Montgomery form. */
FN_BEGIN mako_bls_fp_from_pad64
    ldp     x2, x3, [x1, #0]
    orr     x2, x2, x3
    cbnz    x2, .Lbfp_bad

    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* raw=#32(48) */
    mov     x19, x0
    add     x0, sp, #32
    mov     x2, x1
    add     x2, x2, #16
    mov     x1, #6
    mov     x3, #48
    bl      SYM(mako_bigint_from_be)

    add     x0, sp, #32
    bl      SYM(mako_bls_fp_is_canonical)
    cbz     x0, .Lbfp_err
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_bls_fp_to_mont)
    mov     x0, #1
    b       .Lbfp_done
.Lbfp_err:
    mov     x0, #0
.Lbfp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbfp_bad:
    mov     x0, #0
    ret
FN_END mako_bls_fp_from_pad64

/* void mako_bls_fp_to_pad64(u8 out64[64], const u64 src_m[6]).
 * Converts Montgomery Fp to 64-byte EIP-2537 padded big-endian (16 zero bytes || 48B BE). */
FN_BEGIN mako_bls_fp_to_pad64
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* std=#32(48) */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_bls_fp_from_mont)
    stp     xzr, xzr, [x19, #0]
    add     x0, x19, #16
    mov     x1, #48
    add     x2, sp, #32
    mov     x3, #6
    bl      SYM(mako_bigint_to_be)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bls_fp_to_pad64
