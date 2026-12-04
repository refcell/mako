/* Pure AArch64 hardware-accelerated AES-128/256-CTR (RLPx / SP 800-38A) and
 * AES-128-GCM (SP 800-38D) using ARMv8 Crypto extensions (AESE/AESMC + PMULL/PMULL2).
 *
 * Zero lookup tables (S-box computed via silicon AESE), zero cache-timing channels,
 * constant-time 16-byte tag verification, and automatic zeroization of stack round keys.
 *
 * Register ABI (AAPCS64):
 *   u32  mako_aes_subword(u32 w)
 *   void mako_aes128_expand_key(u8 rk[176], const u8 key16[16])
 *   void mako_aes256_expand_key(u8 rk[240], const u8 key32[32])
 *   void mako_aes128_encrypt_block(u8 out16[16], const u8 rk[176], const u8 in16[16])
 *   void mako_aes256_encrypt_block(u8 out16[16], const u8 rk[240], const u8 in16[16])
 *   void mako_aes_inc128_be(u8 ctr16[16])
 *   void mako_aes_ctr_blocks(u8 *out, const u8 *in, u64 len, const u8 *rk,
 *                            u64 is_256, u8 ctr16[16])
 *   void mako_aes128_ctr_xor(u8 *out, const u8 *in, u64 len, const u8 key16[16],
 *                            const u8 iv16[16])
 *   void mako_aes256_ctr_xor(u8 *out, const u8 *in, u64 len, const u8 key32[32],
 *                            const u8 iv16[16])
 *   void mako_ghash_mul(u8 y16[16], const u8 h16[16])
 *   void mako_ghash_update_padded(u8 y16[16], const u8 h16[16], const u8 *data, u64 len)
 *   void mako_aes128_gcm_gctr(u8 *out, const u8 *in, u64 len, const u8 rk[176],
 *                             const u8 iv12[12], u32 ctr0)
 *   void mako_aes128_gcm_tag(u8 tag16[16], const u8 rk[176], const u8 iv12[12],
 *                            const u8 *aad, u64 alen, const u8 *ct, u64 clen)
 *   void mako_aes128_gcm_seal(u8 *ct, u8 tag16[16], const u8 key16[16], const u8 iv12[12],
 *                             const u8 *aad, u64 alen, const u8 *pt, u64 plen)
 *   i64  mako_aes128_gcm_open(u8 *pt, const u8 key16[16], const u8 iv12[12],
 *                             const u8 *aad, u64 alen, const u8 *ct, u64 clen,
 *                             const u8 tag16[16])
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.arch_extension aes

.text

/* u32 mako_aes_subword(u32 w). Table-free silicon S-box on all 4 bytes via AESE. */
FN_BEGIN mako_aes_subword
    dup     v0.4s, w0
    movi    v1.16b, #0
    aese    v0.16b, v1.16b
    fmov    w0, s0
    ret
FN_END mako_aes_subword

/* void mako_aes128_expand_key(u8 rk[176], const u8 key16[16]). 0-byte stack frame. */
FN_BEGIN mako_aes128_expand_key
    ldr     w2, [x1, #0]
    ldr     w3, [x1, #4]
    ldr     w4, [x1, #8]
    ldr     w5, [x1, #12]
    str     w2, [x0, #0]
    str     w3, [x0, #4]
    str     w4, [x0, #8]
    str     w5, [x0, #12]

    movi    v1.16b, #0
    mov     w6, #1                      /* rcon */
    mov     x7, #16                     /* byte offset in rk: 16..160 */

.Laes128_ke_loop:
    cmp     x7, #176
    b.hs    .Laes128_ke_done
    ror     w8, w5, #8                  /* RotWord(w3) */
    dup     v0.4s, w8
    aese    v0.16b, v1.16b              /* SubWord via AESE */
    fmov    w8, s0
    eor     w8, w8, w6                  /* ^ Rcon */

    eor     w2, w2, w8
    eor     w3, w3, w2
    eor     w4, w4, w3
    eor     w5, w5, w4

    add     x9, x0, x7
    str     w2, [x9, #0]
    str     w3, [x9, #4]
    str     w4, [x9, #8]
    str     w5, [x9, #12]

    lsl     w6, w6, #1                  /* rcon = xtime(rcon) */
    tst     w6, #0x100
    mov     w10, #0x11b
    eor     w9, w6, w10
    csel    w6, w9, w6, ne
    add     x7, x7, #16
    b       .Laes128_ke_loop

.Laes128_ke_done:
    ret
FN_END mako_aes128_expand_key

/* void mako_aes256_expand_key(u8 rk[240], const u8 key32[32]). 0-byte stack frame. */
FN_BEGIN mako_aes256_expand_key
    ldr     w2, [x1, #0]
    ldr     w3, [x1, #4]
    ldr     w4, [x1, #8]
    ldr     w5, [x1, #12]
    ldr     w6, [x1, #16]
    ldr     w7, [x1, #20]
    ldr     w8, [x1, #24]
    ldr     w9, [x1, #28]
    str     w2, [x0, #0]
    str     w3, [x0, #4]
    str     w4, [x0, #8]
    str     w5, [x0, #12]
    str     w6, [x0, #16]
    str     w7, [x0, #20]
    str     w8, [x0, #24]
    str     w9, [x0, #28]

    movi    v1.16b, #0
    mov     w10, #1                     /* rcon */
    mov     x11, #32                    /* offset: 32, 64, ..., 224 */

.Laes256_ke_loop:
    cmp     x11, #240
    b.hs    .Laes256_ke_done
    ror     w12, w9, #8
    dup     v0.4s, w12
    aese    v0.16b, v1.16b
    fmov    w12, s0
    eor     w12, w12, w10

    eor     w2, w2, w12
    eor     w3, w3, w2
    eor     w4, w4, w3
    eor     w5, w5, w4
    add     x13, x0, x11
    str     w2, [x13, #0]
    str     w3, [x13, #4]
    str     w4, [x13, #8]
    str     w5, [x13, #12]

    add     x11, x11, #16
    cmp     x11, #240
    b.hs    .Laes256_ke_done

    dup     v0.4s, w5
    aese    v0.16b, v1.16b
    fmov    w12, s0
    eor     w6, w6, w12
    eor     w7, w7, w6
    eor     w8, w8, w7
    eor     w9, w9, w8
    add     x13, x0, x11
    str     w6, [x13, #0]
    str     w7, [x13, #4]
    str     w8, [x13, #8]
    str     w9, [x13, #12]

    lsl     w10, w10, #1
    tst     w10, #0x100
    mov     w14, #0x11b
    eor     w12, w10, w14
    csel    w10, w12, w10, ne
    add     x11, x11, #16
    b       .Laes256_ke_loop

.Laes256_ke_done:
    ret
FN_END mako_aes256_expand_key

/* void mako_aes128_encrypt_block(u8 out16[16], const u8 rk[176], const u8 in16[16]). */
FN_BEGIN mako_aes128_encrypt_block
    ldr     q0, [x2, #0]
    ldp     q1, q2, [x1, #0]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #32]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #64]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #96]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #128]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    ldr     q3, [x1, #160]
    eor     v0.16b, v0.16b, v3.16b
    str     q0, [x0, #0]
    ret
FN_END mako_aes128_encrypt_block

/* void mako_aes256_encrypt_block(u8 out16[16], const u8 rk[240], const u8 in16[16]). */
FN_BEGIN mako_aes256_encrypt_block
    ldr     q0, [x2, #0]
    ldp     q1, q2, [x1, #0]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #32]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #64]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #96]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #128]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #160]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    aesmc   v0.16b, v0.16b
    ldp     q1, q2, [x1, #192]
    aese    v0.16b, v1.16b
    aesmc   v0.16b, v0.16b
    aese    v0.16b, v2.16b
    ldr     q3, [x1, #224]
    eor     v0.16b, v0.16b, v3.16b
    str     q0, [x0, #0]
    ret
FN_END mako_aes256_encrypt_block

/* void mako_aes_inc128_be(u8 ctr16[16]). 128-bit big-endian counter += 1 mod 2^128. */
FN_BEGIN mako_aes_inc128_be
    ldp     x1, x2, [x0, #0]
    rev     x1, x1
    rev     x2, x2
    adds    x2, x2, #1
    adc     x1, x1, xzr
    rev     x1, x1
    rev     x2, x2
    stp     x1, x2, [x0, #0]
    ret
FN_END mako_aes_inc128_be

/* void mako_aes_ctr_blocks(u8 *out, const u8 *in, u64 len, const u8 *rk,
 *                          u64 is_256, u8 ctr16[16]). Stateful RLPx/SP 800-38A CTR. */
FN_BEGIN mako_aes_ctr_blocks
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* ks16=#80(16) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    /* 4-block parallel hardware AES-CTR fast path (64 bytes/iter) */
.Laes_ctr_loop4:
    cmp     x21, #64
    b.lo    .Laes_ctr_loop
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x24
    cbnz    x23, .Laes_ctr4_256
    bl      SYM(mako_aes128_ctr_xor_4blocks)
    b       .Laes_ctr4_next
.Laes_ctr4_256:
    bl      SYM(mako_aes256_ctr_xor_4blocks)
.Laes_ctr4_next:
    add     x19, x19, #64
    add     x20, x20, #64
    sub     x21, x21, #64
    b       .Laes_ctr_loop4


.Laes_ctr_loop:
    cbz     x21, .Laes_ctr_done
    add     x0, sp, #80
    mov     x1, x22
    mov     x2, x24
    cbnz    x23, .Laes_ctr_256
    bl      SYM(mako_aes128_encrypt_block)
    b       .Laes_ctr_xor
.Laes_ctr_256:
    bl      SYM(mako_aes256_encrypt_block)

.Laes_ctr_xor:
    mov     x25, #16
    cmp     x21, x25
    csel    x25, x21, x25, lo

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    mov     x3, x25
    bl      SYM(mako_xor_bytes)

    mov     x0, x24
    bl      SYM(mako_aes_inc128_be)

    add     x19, x19, x25
    add     x20, x20, x25
    sub     x21, x21, x25
    b       .Laes_ctr_loop

.Laes_ctr_done:
    stp     xzr, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_aes_ctr_blocks

/* void mako_aes128_ctr_xor(u8 *out, const u8 *in, u64 len, const u8 key16[16],
 *                          const u8 iv16[16]). Alias-safe. */
FN_BEGIN mako_aes128_ctr_xor
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* ctr=#48(16), rk=#64(176) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    ldp     x5, x6, [x4, #0]
    stp     x5, x6, [sp, #48]

    add     x0, sp, #64
    mov     x1, x3
    bl      SYM(mako_aes128_expand_key)

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #64
    mov     x4, #0
    add     x5, sp, #48
    bl      SYM(mako_aes_ctr_blocks)

    add     x0, sp, #48
    mov     x1, #192
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_aes128_ctr_xor

/* void mako_aes256_ctr_xor(u8 *out, const u8 *in, u64 len, const u8 key32[32],
 *                          const u8 iv16[16]). Alias-safe (RLPx). */
FN_BEGIN mako_aes256_ctr_xor
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* ctr=#48(16), rk=#64(240) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    ldp     x5, x6, [x4, #0]
    stp     x5, x6, [sp, #48]

    add     x0, sp, #64
    mov     x1, x3
    bl      SYM(mako_aes256_expand_key)

    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #64
    mov     x4, #1
    add     x5, sp, #48
    bl      SYM(mako_aes_ctr_blocks)

    add     x0, sp, #48
    mov     x1, #256
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_aes256_ctr_xor

/* void mako_ghash_mul(u8 y16[16], const u8 h16[16]).
 * Constant-time GF(2^128) multiply mod x^128+x^7+x^2+x+1 via RBIT + PMULL/PMULL2. */
FN_BEGIN mako_ghash_mul
    ldr     q0, [x0, #0]
    ldr     q1, [x1, #0]
    rbit    v0.16b, v0.16b
    rbit    v1.16b, v1.16b

    pmull   v2.1q, v0.1d, v1.1d         /* p0 = a0 * b0 */
    pmull2  v3.1q, v0.2d, v1.2d         /* p2 = a1 * b1 */
    ext     v4.16b, v1.16b, v1.16b, #8  /* (b1, b0) */
    pmull   v5.1q, v0.1d, v4.1d         /* a0 * b1 */
    pmull2  v6.1q, v0.2d, v4.2d         /* a1 * b0 */
    eor     v5.16b, v5.16b, v6.16b      /* p1 */

    movi    v7.16b, #0
    ext     v6.16b, v7.16b, v5.16b, #8  /* (0, p1_lo) */
    ext     v5.16b, v5.16b, v7.16b, #8  /* (p1_hi, 0) */
    eor     v2.16b, v2.16b, v6.16b      /* L */
    eor     v3.16b, v3.16b, v5.16b      /* H */

    mov     x2, #0x87
    dup     v4.2d, x2
    pmull2  v5.1q, v3.2d, v4.2d         /* r1 = H1 * 0x87 */
    ext     v6.16b, v7.16b, v5.16b, #8
    ext     v5.16b, v5.16b, v7.16b, #8
    eor     v2.16b, v2.16b, v6.16b
    eor     v3.16b, v3.16b, v5.16b
    pmull   v5.1q, v3.1d, v4.1d         /* r0 = H0 * 0x87 */
    eor     v2.16b, v2.16b, v5.16b

    rbit    v2.16b, v2.16b
    str     q2, [x0, #0]
    ret
FN_END mako_ghash_mul

/* void mako_ghash_update_padded(u8 y16[16], const u8 h16[16], const u8 *data, u64 len). */
FN_BEGIN mako_ghash_update_padded
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* tmp16=#48(16) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

.Lgh_upd_loop:
    cmp     x22, #16
    b.lo    .Lgh_upd_tail
    mov     x0, x19
    mov     x1, x19
    mov     x2, x21
    mov     x3, #16
    bl      SYM(mako_xor_bytes)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ghash_mul)
    add     x21, x21, #16
    sub     x22, x22, #16
    b       .Lgh_upd_loop

.Lgh_upd_tail:
    cbz     x22, .Lgh_upd_done
    stp     xzr, xzr, [sp, #48]
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, x19
    mov     x1, x19
    add     x2, sp, #48
    mov     x3, #16
    bl      SYM(mako_xor_bytes)
    stp     xzr, xzr, [sp, #48]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ghash_mul)

.Lgh_upd_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ghash_update_padded

/* void mako_aes128_gcm_gctr(u8 *out, const u8 *in, u64 len, const u8 rk[176],
 *                           const u8 iv12[12], u32 ctr0). SP 800-38D inc32 GCTR. */
FN_BEGIN mako_aes128_gcm_gctr
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* cb=#64(16), ks=#80(16) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     w23, w5

    ldr     x6, [x4, #0]
    ldr     w7, [x4, #8]
    str     x6, [sp, #64]
    str     w7, [sp, #72]
    /* 4-block parallel hardware GCM GCTR fast path (64 bytes/iter) */
.Lgcm_gctr_loop4:
    cmp     x21, #64
    b.lo    .Lgcm_gctr_loop
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    add     x3, sp, #64
    mov     w4, w23
    bl      SYM(mako_aes128_gcm_gctr_4blocks)
    add     x19, x19, #64
    add     x20, x20, #64
    sub     x21, x21, #64
    add     w23, w23, #4
    b       .Lgcm_gctr_loop4


.Lgcm_gctr_loop:
    cbz     x21, .Lgcm_gctr_done
    rev     w8, w23
    str     w8, [sp, #76]

    add     x0, sp, #80
    mov     x1, x22
    add     x2, sp, #64
    bl      SYM(mako_aes128_encrypt_block)

    mov     x24, #16
    cmp     x21, x24
    csel    x24, x21, x24, lo

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    mov     x3, x24
    bl      SYM(mako_xor_bytes)

    add     x19, x19, x24
    add     x20, x20, x24
    sub     x21, x21, x24
    add     w23, w23, #1
    b       .Lgcm_gctr_loop

.Lgcm_gctr_done:
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_aes128_gcm_gctr

/* void mako_aes128_gcm_tag(u8 tag16[16], const u8 rk[176], const u8 iv12[12],
 *                          const u8 *aad, u64 alen, const u8 *ct, u64 clen). */
FN_BEGIN mako_aes128_gcm_tag
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* H=#80(16), Y=#96(16), hpow=#112(96) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6

    stp     xzr, xzr, [sp, #96]         /* zero block & initial Y = 0 */
    add     x0, sp, #80
    mov     x1, x20
    add     x2, sp, #96
    bl      SYM(mako_aes128_encrypt_block)

    orr     x4, x23, x25
    cmp     x4, #64
    b.lo    .Lgcm_tag_short
    add     x0, sp, #112
    add     x1, sp, #80
    bl      SYM(mako_ghash_precompute_hpow)
    add     x0, sp, #96
    add     x1, sp, #80
    add     x2, sp, #112
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_ghash_update_padded_x4)
    add     x0, sp, #96
    add     x1, sp, #80
    add     x2, sp, #112
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_ghash_update_padded_x4)
    b       .Lgcm_tag_fin
.Lgcm_tag_short:
    add     x0, sp, #96
    add     x1, sp, #80
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_ghash_update_padded)
    add     x0, sp, #96
    add     x1, sp, #80
    mov     x2, x24
    mov     x3, x25
    bl      SYM(mako_ghash_update_padded)
.Lgcm_tag_fin:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #80
    add     x4, sp, #96
    mov     x5, x23
    mov     x6, x25
    bl      SYM(mako_aes128_gcm_finalize_tag)

    add     x0, sp, #80
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_aes128_gcm_tag

/* void mako_aes128_gcm_seal(u8 *ct, u8 tag16[16], const u8 key16[16], const u8 iv12[12],
 *                           const u8 *aad, u64 alen, const u8 *pt, u64 plen). Alias-safe. */
FN_BEGIN mako_aes128_gcm_seal
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* rk=#80(176) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x3
    mov     x22, x4
    mov     x23, x5
    mov     x24, x6
    mov     x25, x7

    add     x0, sp, #80
    mov     x1, x2
    bl      SYM(mako_aes128_expand_key)

    cmp     x25, #64
    b.lo    .Lgcm_seal_short
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x6, x24
    mov     x7, x25
    bl      SYM(mako_aes128_gcm_seal_stitched)
    b       .Lgcm_seal_done
.Lgcm_seal_short:
    mov     x0, x19
    mov     x1, x24
    mov     x2, x25
    add     x3, sp, #80
    mov     x4, x21
    mov     w5, #2
    bl      SYM(mako_aes128_gcm_gctr)

    mov     x0, x20
    add     x1, sp, #80
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x19
    mov     x6, x25
    bl      SYM(mako_aes128_gcm_tag)
.Lgcm_seal_done:

    add     x0, sp, #80
    mov     x1, #176
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_aes128_gcm_seal

/* i64 mako_aes128_gcm_open(u8 *pt, const u8 key16[16], const u8 iv12[12],
 *                          const u8 *aad, u64 alen, const u8 *ct, u64 clen,
 *                          const u8 tag16[16]). Verify-then-decrypt; MAKO_OK or MAKO_ERR_CRYPTO. */
FN_BEGIN mako_aes128_gcm_open
    stp     x29, x30, [sp, #-272]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* rk=#80(176), exp_tag=#256(16) */
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x5
    mov     x24, x6
    mov     x25, x7

    add     x0, sp, #80
    bl      SYM(mako_aes128_expand_key)

    add     x0, sp, #256
    add     x1, sp, #80
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x6, x24
    bl      SYM(mako_aes128_gcm_tag)

    add     x0, sp, #256
    mov     x1, x25
    bl      SYM(mako_ct_eq16)
    cbz     x0, .Lgcm_open_bad

    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    add     x3, sp, #80
    mov     x4, x20
    mov     w5, #2
    bl      SYM(mako_aes128_gcm_gctr)
    mov     x26, #MAKO_OK
    b       .Lgcm_open_wipe

.Lgcm_open_bad:
    mov     x26, #MAKO_ERR_CRYPTO

.Lgcm_open_wipe:
    add     x0, sp, #80
    mov     x1, #192
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x26
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #272
    ret
FN_END mako_aes128_gcm_open
