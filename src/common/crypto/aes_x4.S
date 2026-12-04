/* Pure AArch64 4-block parallel hardware AES-128/256-CTR, 4-block aggregated Karatsuba
 * GHASH (H..H^4), and single-pass stitched AES-128-GCM using ARMv8 Crypto extensions
 * (AESE/AESMC + PMULL/PMULL2).
 *
 * Zero lookup tables, 0-byte stack frames on hot inner kernels (only caller-saved NEON
 * v0..v7 and v16..v31 touched), alias-safe (out == in), and automatic stack zeroization.
 *
 * Register ABI (AAPCS64):
 *   void mako_aes_4rounds_x4(q0..q3 states, x3 rk64)       [internal: advances x3 += 64]
 *   void mako_aes128_encrypt_4blocks(u8 out64[64], const u8 rk[176], const u8 in64[64])
 *   void mako_aes256_encrypt_4blocks(u8 out64[64], const u8 rk[240], const u8 in64[64])
 *   void mako_aes128_ctr_xor_4blocks(u8 out64[64], const u8 in64[64],
 *                                    const u8 rk[176], u8 ctr16[16])
 *   void mako_aes256_ctr_xor_4blocks(u8 out64[64], const u8 in64[64],
 *                                    const u8 rk[240], u8 ctr16[16])
 *   void mako_aes128_gcm_gctr_4blocks(u8 out64[64], const u8 in64[64],
 *                                     const u8 rk[176], const u8 iv12[12], u32 ctr)
 *   void mako_ghash_precompute_hpow(u8 hpow96[96], const u8 h16[16])
 *   void mako_ghash_4blocks_regs(u8 y16[16], const u8 hpow96[96]) [v0..v3 = C0..C3]
 *   void mako_ghash_4blocks(u8 y16[16], const u8 hpow96[96], const u8 in64[64])
 *   void mako_ghash_update_padded_x4(u8 y16[16], const u8 h16[16], const u8 hpow96[96],
 *                                    const u8 *data, u64 len)
 *   void mako_aes128_gcm_seal_4blocks(u8 ct64[64], const u8 pt64[64], const u8 rk[176],
 *                                     const u8 iv12[12], u32 ctr, u8 y16[16],
 *                                     const u8 hpow96[96])
 *   void mako_aes128_gcm_seal_stitched(u8 *ct, u8 tag16[16], const u8 rk[176],
 *                                      const u8 iv12[12], const u8 *aad, u64 alen,
 *                                      const u8 *pt, u64 plen)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.arch_extension aes

.text

/* Internal 0-frame 4-round 4-block AES kernel:
 * Updates v0..v3 across 4 full AESE+AESMC rounds using round keys at [x3, #0..#63].
 * Preserves x0..x2, x4..x7, x19..x30, sp, v8..v15; returns x3 = x3 + 64. */
FN_BEGIN mako_aes_4rounds_x4
    ldp     q4, q5, [x3, #0]
    aese    v0.16b, v4.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v4.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v4.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v4.16b
    aesmc   v3.16b, v3.16b
    aese    v0.16b, v5.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v5.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v5.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v5.16b
    aesmc   v3.16b, v3.16b
    ldp     q4, q5, [x3, #32]
    aese    v0.16b, v4.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v4.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v4.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v4.16b
    aesmc   v3.16b, v3.16b
    aese    v0.16b, v5.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v5.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v5.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v5.16b
    aesmc   v3.16b, v3.16b
    add     x3, x3, #64
    ret
FN_END mako_aes_4rounds_x4

/* void mako_aes128_encrypt_4blocks(u8 out64[64], const u8 rk[176], const u8 in64[64]). */
FN_BEGIN mako_aes128_encrypt_4blocks
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldp     q0, q1, [x2, #0]
    ldp     q2, q3, [x2, #32]
    mov     x3, x1
    bl      SYM(mako_aes_4rounds_x4)
    bl      SYM(mako_aes_4rounds_x4)
    ldp     q4, q5, [x3, #0]
    ldr     q6, [x3, #32]
    aese    v0.16b, v4.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v4.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v4.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v4.16b
    aesmc   v3.16b, v3.16b
    aese    v0.16b, v5.16b
    aese    v1.16b, v5.16b
    aese    v2.16b, v5.16b
    aese    v3.16b, v5.16b
    eor     v0.16b, v0.16b, v6.16b
    eor     v1.16b, v1.16b, v6.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v6.16b
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_aes128_encrypt_4blocks

/* void mako_aes256_encrypt_4blocks(u8 out64[64], const u8 rk[240], const u8 in64[64]). */
FN_BEGIN mako_aes256_encrypt_4blocks
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldp     q0, q1, [x2, #0]
    ldp     q2, q3, [x2, #32]
    mov     x3, x1
    bl      SYM(mako_aes_4rounds_x4)
    bl      SYM(mako_aes_4rounds_x4)
    bl      SYM(mako_aes_4rounds_x4)
    ldp     q4, q5, [x3, #0]
    ldr     q6, [x3, #32]
    aese    v0.16b, v4.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v4.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v4.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v4.16b
    aesmc   v3.16b, v3.16b
    aese    v0.16b, v5.16b
    aese    v1.16b, v5.16b
    aese    v2.16b, v5.16b
    aese    v3.16b, v5.16b
    eor     v0.16b, v0.16b, v6.16b
    eor     v1.16b, v1.16b, v6.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v6.16b
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_aes256_encrypt_4blocks

/* void mako_aes128_ctr_xor_4blocks(u8 out64[64], const u8 in64[64],
 *                                  const u8 rk[176], u8 ctr16[16]).
 * Alias-safe (loads all 4 input blocks before storing); advances ctr16 += 4 mod 2^128. */
FN_BEGIN mako_aes128_ctr_xor_4blocks
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldp     x4, x5, [x3, #0]
    ins     v0.d[0], x4
    ins     v0.d[1], x5
    rev     x4, x4
    rev     x5, x5
    adds    x5, x5, #1
    adc     x4, x4, xzr
    rev     x6, x4
    rev     x7, x5
    ins     v1.d[0], x6
    ins     v1.d[1], x7
    adds    x5, x5, #1
    adc     x4, x4, xzr
    rev     x6, x4
    rev     x7, x5
    ins     v2.d[0], x6
    ins     v2.d[1], x7
    adds    x5, x5, #1
    adc     x4, x4, xzr
    rev     x6, x4
    rev     x7, x5
    ins     v3.d[0], x6
    ins     v3.d[1], x7
    adds    x5, x5, #1
    adc     x4, x4, xzr
    rev     x6, x4
    rev     x7, x5
    stp     x6, x7, [x3, #0]

    mov     x3, x2
    bl      SYM(mako_aes_4rounds_x4)
    bl      SYM(mako_aes_4rounds_x4)
    ldp     q4, q5, [x3, #0]
    ldr     q6, [x3, #32]
    aese    v0.16b, v4.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v4.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v4.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v4.16b
    aesmc   v3.16b, v3.16b
    aese    v0.16b, v5.16b
    aese    v1.16b, v5.16b
    aese    v2.16b, v5.16b
    aese    v3.16b, v5.16b
    eor     v0.16b, v0.16b, v6.16b
    eor     v1.16b, v1.16b, v6.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v6.16b

    ldp     q4, q5, [x1, #0]
    ldp     q6, q7, [x1, #32]
    eor     v0.16b, v0.16b, v4.16b
    eor     v1.16b, v1.16b, v5.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v7.16b
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_aes128_ctr_xor_4blocks

/* void mako_aes256_ctr_xor_4blocks(u8 out64[64], const u8 in64[64],
 *                                  const u8 rk[240], u8 ctr16[16]).
 * Alias-safe (RLPx 256-bit CTR fast path); advances ctr16 += 4 mod 2^128. */
FN_BEGIN mako_aes256_ctr_xor_4blocks
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldp     x4, x5, [x3, #0]
    ins     v0.d[0], x4
    ins     v0.d[1], x5
    rev     x4, x4
    rev     x5, x5
    adds    x5, x5, #1
    adc     x4, x4, xzr
    rev     x6, x4
    rev     x7, x5
    ins     v1.d[0], x6
    ins     v1.d[1], x7
    adds    x5, x5, #1
    adc     x4, x4, xzr
    rev     x6, x4
    rev     x7, x5
    ins     v2.d[0], x6
    ins     v2.d[1], x7
    adds    x5, x5, #1
    adc     x4, x4, xzr
    rev     x6, x4
    rev     x7, x5
    ins     v3.d[0], x6
    ins     v3.d[1], x7
    adds    x5, x5, #1
    adc     x4, x4, xzr
    rev     x6, x4
    rev     x7, x5
    stp     x6, x7, [x3, #0]

    mov     x3, x2
    bl      SYM(mako_aes_4rounds_x4)
    bl      SYM(mako_aes_4rounds_x4)
    bl      SYM(mako_aes_4rounds_x4)
    ldp     q4, q5, [x3, #0]
    ldr     q6, [x3, #32]
    aese    v0.16b, v4.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v4.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v4.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v4.16b
    aesmc   v3.16b, v3.16b
    aese    v0.16b, v5.16b
    aese    v1.16b, v5.16b
    aese    v2.16b, v5.16b
    aese    v3.16b, v5.16b
    eor     v0.16b, v0.16b, v6.16b
    eor     v1.16b, v1.16b, v6.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v6.16b

    ldp     q4, q5, [x1, #0]
    ldp     q6, q7, [x1, #32]
    eor     v0.16b, v0.16b, v4.16b
    eor     v1.16b, v1.16b, v5.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v7.16b
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_aes256_ctr_xor_4blocks

/* void mako_aes128_gcm_gctr_4blocks(u8 out64[64], const u8 in64[64],
 *                                   const u8 rk[176], const u8 iv12[12], u32 ctr).
 * SP 800-38D inc_32 4-block parallel GCTR. Alias-safe. */
FN_BEGIN mako_aes128_gcm_gctr_4blocks
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x5, [x3, #0]
    ldr     w6, [x3, #8]
    rev     w7, w4
    ins     v0.d[0], x5
    ins     v0.s[2], w6
    ins     v0.s[3], w7
    add     w8, w4, #1
    rev     w8, w8
    ins     v1.d[0], x5
    ins     v1.s[2], w6
    ins     v1.s[3], w8
    add     w9, w4, #2
    rev     w9, w9
    ins     v2.d[0], x5
    ins     v2.s[2], w6
    ins     v2.s[3], w9
    add     w10, w4, #3
    rev     w10, w10
    ins     v3.d[0], x5
    ins     v3.s[2], w6
    ins     v3.s[3], w10

    mov     x3, x2
    bl      SYM(mako_aes_4rounds_x4)
    bl      SYM(mako_aes_4rounds_x4)
    ldp     q4, q5, [x3, #0]
    ldr     q6, [x3, #32]
    aese    v0.16b, v4.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v4.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v4.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v4.16b
    aesmc   v3.16b, v3.16b
    aese    v0.16b, v5.16b
    aese    v1.16b, v5.16b
    aese    v2.16b, v5.16b
    aese    v3.16b, v5.16b
    eor     v0.16b, v0.16b, v6.16b
    eor     v1.16b, v1.16b, v6.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v6.16b

    ldp     q4, q5, [x1, #0]
    ldp     q6, q7, [x1, #32]
    eor     v0.16b, v0.16b, v4.16b
    eor     v1.16b, v1.16b, v5.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v7.16b
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_aes128_gcm_gctr_4blocks

/* void mako_ghash_precompute_hpow(u8 hpow96[96], const u8 h16[16]).
 * Stores [rbit(H^4), rbit(H^3), rbit(H^2), rbit(H^1), BX01, BX23] where
 * BX01 = (B0_lo^B0_hi, B1_lo^B1_hi), BX23 = (B2_lo^B2_hi, B3_lo^B3_hi). */
FN_BEGIN mako_ghash_precompute_hpow
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* acc=#32(16), h2=#48(16), h3=#64(16) */
    mov     x19, x0
    mov     x20, x1

    ldr     q0, [x20, #0]
    str     q0, [sp, #32]
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_ghash_mul)         /* sp+32 = H^2 */
    ldr     q0, [sp, #32]
    str     q0, [sp, #48]               /* h2 = H^2 */

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_ghash_mul)         /* sp+32 = H^3 */
    ldr     q0, [sp, #32]
    str     q0, [sp, #64]               /* h3 = H^3 */

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_ghash_mul)         /* sp+32 = H^4 */

    ldr     q0, [sp, #32]               /* H^4 */
    ldr     q1, [sp, #64]               /* H^3 */
    ldr     q2, [sp, #48]               /* H^2 */
    ldr     q3, [x20, #0]               /* H^1 */
    rbit    v0.16b, v0.16b              /* B0 */
    rbit    v1.16b, v1.16b              /* B1 */
    rbit    v2.16b, v2.16b              /* B2 */
    rbit    v3.16b, v3.16b              /* B3 */
    stp     q0, q1, [x19, #0]
    stp     q2, q3, [x19, #32]

    uzp1    v4.2d, v0.2d, v1.2d
    uzp2    v5.2d, v0.2d, v1.2d
    eor     v4.16b, v4.16b, v5.16b      /* BX01 */
    uzp1    v6.2d, v2.2d, v3.2d
    uzp2    v7.2d, v2.2d, v3.2d
    eor     v6.16b, v6.16b, v7.16b      /* BX23 */
    stp     q4, q6, [x19, #64]

    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ghash_precompute_hpow

/* void mako_ghash_4blocks_regs(u8 y16[16], const u8 hpow96[96]).
 * 0-byte stack frame. Takes 4 blocks C0..C3 live in v0..v3; updates y16 in-place via
 * 4-block aggregated Karatsuba GF(2^128) multiplication with a single reduction. */
FN_BEGIN mako_ghash_4blocks_regs
    ldr     q4, [x0, #0]
    eor     v0.16b, v0.16b, v4.16b      /* Y ^ C0 */
    rbit    v0.16b, v0.16b              /* A0 */
    rbit    v1.16b, v1.16b              /* A1 */
    rbit    v2.16b, v2.16b              /* A2 */
    rbit    v3.16b, v3.16b              /* A3 */

    ldp     q16, q17, [x1, #0]          /* B0=rbit(H^4), B1=rbit(H^3) */
    ldp     q18, q19, [x1, #32]         /* B2=rbit(H^2), B3=rbit(H^1) */
    ldp     q20, q21, [x1, #64]         /* BX01, BX23 */

    uzp1    v22.2d, v0.2d, v1.2d
    uzp2    v23.2d, v0.2d, v1.2d
    eor     v22.16b, v22.16b, v23.16b   /* AX01 */
    uzp1    v24.2d, v2.2d, v3.2d
    uzp2    v25.2d, v2.2d, v3.2d
    eor     v24.16b, v24.16b, v25.16b   /* AX23 */

    pmull   v5.1q, v0.1d, v16.1d        /* lo0 */
    pmull2  v6.1q, v0.2d, v16.2d        /* hi0 */
    pmull   v7.1q, v22.1d, v20.1d       /* mid0 */
    pmull   v26.1q, v1.1d, v17.1d       /* lo1 */
    pmull2  v27.1q, v1.2d, v17.2d       /* hi1 */
    pmull2  v28.1q, v22.2d, v20.2d      /* mid1 */
    pmull   v29.1q, v2.1d, v18.1d       /* lo2 */
    pmull2  v30.1q, v2.2d, v18.2d       /* hi2 */
    pmull   v31.1q, v24.1d, v21.1d      /* mid2 */
    eor     v5.16b, v5.16b, v26.16b
    eor     v6.16b, v6.16b, v27.16b
    eor     v7.16b, v7.16b, v28.16b
    pmull   v26.1q, v3.1d, v19.1d       /* lo3 */
    pmull2  v27.1q, v3.2d, v19.2d       /* hi3 */
    pmull2  v28.1q, v24.2d, v21.2d      /* mid3 */
    eor     v5.16b, v5.16b, v29.16b
    eor     v6.16b, v6.16b, v30.16b
    eor     v7.16b, v7.16b, v31.16b
    eor     v5.16b, v5.16b, v26.16b     /* LO */
    eor     v6.16b, v6.16b, v27.16b     /* HI */
    eor     v7.16b, v7.16b, v28.16b     /* MID */

    eor     v7.16b, v7.16b, v5.16b
    eor     v7.16b, v7.16b, v6.16b      /* P1 = MID ^ LO ^ HI */
    movi    v29.16b, #0
    ext     v30.16b, v29.16b, v7.16b, #8
    ext     v31.16b, v7.16b, v29.16b, #8
    eor     v5.16b, v5.16b, v30.16b     /* L */
    eor     v6.16b, v6.16b, v31.16b     /* H */

    mov     x2, #0x87
    dup     v28.2d, x2
    pmull2  v30.1q, v6.2d, v28.2d       /* r1 = H1 * 0x87 */
    ext     v31.16b, v29.16b, v30.16b, #8
    ext     v30.16b, v30.16b, v29.16b, #8
    eor     v5.16b, v5.16b, v31.16b
    eor     v6.16b, v6.16b, v30.16b
    pmull   v30.1q, v6.1d, v28.1d       /* r0 = H0 * 0x87 */
    eor     v5.16b, v5.16b, v30.16b

    rbit    v5.16b, v5.16b
    str     q5, [x0, #0]
    ret
FN_END mako_ghash_4blocks_regs

/* void mako_ghash_4blocks(u8 y16[16], const u8 hpow96[96], const u8 in64[64]). */
FN_BEGIN mako_ghash_4blocks
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldp     q0, q1, [x2, #0]
    ldp     q2, q3, [x2, #32]
    bl      SYM(mako_ghash_4blocks_regs)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ghash_4blocks

/* void mako_ghash_update_padded_x4(u8 y16[16], const u8 h16[16], const u8 hpow96[96],
 *                                  const u8 *data, u64 len). */
FN_BEGIN mako_ghash_update_padded_x4
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4

.Lgh_x4_loop:
    cmp     x23, #64
    b.lo    .Lgh_x4_tail
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ghash_4blocks)
    add     x22, x22, #64
    sub     x23, x23, #64
    b       .Lgh_x4_loop

.Lgh_x4_tail:
    cbz     x23, .Lgh_x4_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_ghash_update_padded)

.Lgh_x4_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ghash_update_padded_x4

/* void mako_aes128_gcm_seal_4blocks(u8 ct64[64], const u8 pt64[64], const u8 rk[176],
 *                                   const u8 iv12[12], u32 ctr, u8 y16[16],
 *                                   const u8 hpow96[96]).
 * Single-pass stitched 4-block AES-128-GCM seal: encrypts 4 blocks in parallel and
 * feeds ciphertext live from v0..v3 into 4-block Karatsuba GHASH without reloading. */
FN_BEGIN mako_aes128_gcm_seal_4blocks
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x5
    mov     x20, x6

    ldr     x5, [x3, #0]
    ldr     w6, [x3, #8]
    rev     w7, w4
    ins     v0.d[0], x5
    ins     v0.s[2], w6
    ins     v0.s[3], w7
    add     w8, w4, #1
    rev     w8, w8
    ins     v1.d[0], x5
    ins     v1.s[2], w6
    ins     v1.s[3], w8
    add     w9, w4, #2
    rev     w9, w9
    ins     v2.d[0], x5
    ins     v2.s[2], w6
    ins     v2.s[3], w9
    add     w10, w4, #3
    rev     w10, w10
    ins     v3.d[0], x5
    ins     v3.s[2], w6
    ins     v3.s[3], w10

    mov     x3, x2
    bl      SYM(mako_aes_4rounds_x4)
    bl      SYM(mako_aes_4rounds_x4)
    ldp     q4, q5, [x3, #0]
    ldr     q6, [x3, #32]
    aese    v0.16b, v4.16b
    aesmc   v0.16b, v0.16b
    aese    v1.16b, v4.16b
    aesmc   v1.16b, v1.16b
    aese    v2.16b, v4.16b
    aesmc   v2.16b, v2.16b
    aese    v3.16b, v4.16b
    aesmc   v3.16b, v3.16b
    aese    v0.16b, v5.16b
    aese    v1.16b, v5.16b
    aese    v2.16b, v5.16b
    aese    v3.16b, v5.16b
    eor     v0.16b, v0.16b, v6.16b
    eor     v1.16b, v1.16b, v6.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v6.16b

    ldp     q4, q5, [x1, #0]
    ldp     q6, q7, [x1, #32]
    eor     v0.16b, v0.16b, v4.16b
    eor     v1.16b, v1.16b, v5.16b
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v7.16b
    stp     q0, q1, [x0, #0]
    stp     q2, q3, [x0, #32]

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ghash_4blocks_regs)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_aes128_gcm_seal_4blocks

/* void mako_aes128_gcm_finalize_tag(u8 tag16[16], const u8 rk[176], const u8 iv12[12],
 *                                   const u8 h16[16], u8 y16[16], u64 alen, u64 plen).
 * Appends the 16-byte bit-length block to GHASH accumulator y16 and XORs E(K, iv12||1). */
FN_BEGIN mako_aes128_gcm_finalize_tag
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* lens=#64(16), J0=#80(16), E0=#96(16) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x4

    lsl     x5, x5, #3
    lsl     x6, x6, #3
    rev     x5, x5
    rev     x6, x6
    stp     x5, x6, [sp, #64]
    mov     x0, x22
    mov     x1, x3
    add     x2, sp, #64
    mov     x3, #16
    bl      SYM(mako_ghash_update_padded)

    ldr     x4, [x21, #0]
    ldr     w5, [x21, #8]
    mov     w6, #1
    rev     w6, w6
    str     x4, [sp, #80]
    str     w5, [sp, #88]
    str     w6, [sp, #92]
    add     x0, sp, #96
    mov     x1, x20
    add     x2, sp, #80
    bl      SYM(mako_aes128_encrypt_block)

    ldp     x4, x5, [x22, #0]
    ldp     x6, x7, [sp, #96]
    eor     x4, x4, x6
    eor     x5, x5, x7
    stp     x4, x5, [x19, #0]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_aes128_gcm_finalize_tag

/* void mako_aes128_gcm_seal_stitched(u8 *ct, u8 tag16[16], const u8 rk[176],
 *                                    const u8 iv12[12], const u8 *aad, u64 alen,
 *                                    const u8 *pt, u64 plen).
 * Full single-pass stitched AES-128-GCM seal + tag using precomputed rk. Alias-safe. */
FN_BEGIN mako_aes128_gcm_seal_stitched
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* H=#96(16), Y=#112(16), hpow=#128(96) */
    mov     x19, x0                     /* ct_p */
    mov     x20, x1                     /* tag16 */
    mov     x21, x2                     /* rk */
    mov     x22, x3                     /* iv12 */
    mov     x23, x5                     /* alen */
    mov     x24, x6                     /* pt_p */
    mov     x25, x7                     /* rem */
    mov     x26, x7                     /* orig plen */
    mov     w27, #2                     /* ctr = 2 */
    mov     x28, x4                     /* aad */

    stp     xzr, xzr, [sp, #112]        /* zero block & initial Y = 0 */
    add     x0, sp, #96
    mov     x1, x21
    add     x2, sp, #112
    bl      SYM(mako_aes128_encrypt_block)
    add     x0, sp, #128
    add     x1, sp, #96
    bl      SYM(mako_ghash_precompute_hpow)

    add     x0, sp, #112
    add     x1, sp, #96
    add     x2, sp, #128
    mov     x3, x28
    mov     x4, x23
    bl      SYM(mako_ghash_update_padded_x4)

.Lgcm_st_loop:
    cmp     x25, #64
    b.lo    .Lgcm_st_tail
    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    mov     x3, x22
    mov     w4, w27
    add     x5, sp, #112
    add     x6, sp, #128
    bl      SYM(mako_aes128_gcm_seal_4blocks)
    add     x19, x19, #64
    add     x24, x24, #64
    sub     x25, x25, #64
    add     w27, w27, #4
    b       .Lgcm_st_loop

.Lgcm_st_tail:
    cbz     x25, .Lgcm_st_fin
    mov     x0, x19
    mov     x1, x24
    mov     x2, x25
    mov     x3, x21
    mov     x4, x22
    mov     w5, w27
    bl      SYM(mako_aes128_gcm_gctr)
    add     x0, sp, #112
    add     x1, sp, #96
    mov     x2, x19
    mov     x3, x25
    bl      SYM(mako_ghash_update_padded)

.Lgcm_st_fin:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #96
    add     x4, sp, #112
    mov     x5, x23
    mov     x6, x26
    bl      SYM(mako_aes128_gcm_finalize_tag)
    add     x0, sp, #96
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_aes128_gcm_seal_stitched
