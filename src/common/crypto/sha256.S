/* Pure AArch64 SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104 / JWT HS256).
 *
 * Register ABI (AAPCS64):
 *   void mako_sha256_schedule_load(u32 w[16], const u8 block[64])
 *   void mako_sha256_schedule_2(u32 w[18])
 *   void mako_sha256_schedule_16(u32 w[32])
 *   void mako_sha256_round1(u32 st[8], u32 k, u32 w)
 *   void mako_sha256_rounds4(u32 st[8], const u32 k[4], const u32 w[4])
 *   void mako_sha256_rounds16(u32 st[8], const u32 k[16], const u32 w[16])
 *   void mako_sha256_compress(u32 state[8], const u8 block[64])
 *   void mako_sha256_compress_blocks(u32 state[8], const u8 *data, u64 nblocks)
 *   void mako_sha256_copy_bytes(u8 *dst, const u8 *src, u64 len)
 *   void mako_sha256_zero_bytes(u8 *dst, u64 len)
 *   void mako_sha256_buf_set80(u8 buf[64], u64 pos)
 *   void mako_sha256_xor_const64(u8 blk[64], u64 mask64)
 *   void mako_sha256_init(Sha256Ctx *ctx)
 *   void mako_sha256_update(Sha256Ctx *ctx, const u8 *data, u64 len)
 *   void mako_sha256_final(Sha256Ctx *ctx, u8 out[32])
 *   void mako_sha256(u8 out[32], const u8 *data, u64 len)
 *   void mako_hmac_sha256(u8 out[32], const u8 *key, u64 klen, const u8 *msg, u64 mlen)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_sha256_iv)
SYM(mako_sha256_iv):
    .word 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    .word 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

.p2align 3
.globl SYM(mako_sha256_k)
SYM(mako_sha256_k):
    .word 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .word 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .word 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .word 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .word 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .word 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .word 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .word 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .word 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .word 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .word 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .word 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .word 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .word 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .word 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .word 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

/* void mako_sha256_schedule_load(u32 w[16], const u8 block[64]).
 * Loads 16 big-endian u32 words from block into w[0..15] (all loads before stores). */
FN_BEGIN mako_sha256_schedule_load
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    rev32   x2, x2
    rev32   x3, x3
    rev32   x4, x4
    rev32   x5, x5
    rev32   x6, x6
    rev32   x7, x7
    rev32   x8, x8
    rev32   x9, x9
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    ret
FN_END mako_sha256_schedule_load

/* void mako_sha256_schedule_2(u32 w[18]).
 * Expands 2 independent FIPS 180-4 schedule words w[16], w[17] from w[0..15]. */
FN_BEGIN mako_sha256_schedule_2
    ldr     w1, [x0, #4]
    ror     w2, w1, #7
    eor     w2, w2, w1, ror #18
    eor     w2, w2, w1, lsr #3         /* s0(w[1]) */
    ldr     w3, [x0, #56]
    ror     w4, w3, #17
    eor     w4, w4, w3, ror #19
    eor     w4, w4, w3, lsr #10        /* s1(w[14]) */
    ldr     w5, [x0, #0]
    ldr     w6, [x0, #36]
    add     w4, w4, w6
    add     w4, w4, w2
    add     w4, w4, w5

    ldr     w1, [x0, #8]
    ror     w2, w1, #7
    eor     w2, w2, w1, ror #18
    eor     w2, w2, w1, lsr #3         /* s0(w[2]) */
    ldr     w3, [x0, #60]
    ror     w7, w3, #17
    eor     w7, w7, w3, ror #19
    eor     w7, w7, w3, lsr #10        /* s1(w[15]) */
    ldr     w5, [x0, #4]
    ldr     w6, [x0, #40]
    add     w7, w7, w6
    add     w7, w7, w2
    add     w7, w7, w5

    stp     w4, w7, [x0, #64]
    ret
FN_END mako_sha256_schedule_2

/* void mako_sha256_schedule_16(u32 w[32]). Expands w[16..31] via 8 x schedule_2. */
FN_BEGIN mako_sha256_schedule_16
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, #8
.Lsha256_s16_loop:
    mov     x0, x19
    bl      SYM(mako_sha256_schedule_2)
    add     x19, x19, #8
    subs    x20, x20, #1
    b.ne    .Lsha256_s16_loop
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sha256_schedule_16

/* void mako_sha256_round1(u32 st[8], u32 k, u32 w).
 * Executes one exact FIPS 180-4 SHA-256 compression round in-place on st[0..7]. */
FN_BEGIN mako_sha256_round1
    ldp     w3, w4, [x0, #0]           /* a, b */
    ldp     w5, w6, [x0, #8]           /* c, d */
    ldp     w7, w8, [x0, #16]          /* e, f */
    ldp     w9, w10, [x0, #24]         /* g, h */

    ror     w12, w7, #6
    eor     w12, w12, w7, ror #11
    eor     w12, w12, w7, ror #25      /* Sigma1(e) */
    add     w11, w10, w12
    and     w13, w7, w8
    bic     w14, w9, w7
    eor     w13, w13, w14              /* Ch(e, f, g) */
    add     w11, w11, w13
    add     w11, w11, w1               /* + k */
    add     w11, w11, w2               /* + w = T1 */

    ror     w12, w3, #2
    eor     w12, w12, w3, ror #13
    eor     w12, w12, w3, ror #22      /* Sigma0(a) */
    and     w13, w3, w4
    and     w14, w3, w5
    eor     w13, w13, w14
    and     w14, w4, w5
    eor     w13, w13, w14              /* Maj(a, b, c) */
    add     w12, w12, w13              /* T2 */

    add     w10, w11, w12              /* new a = T1 + T2 */
    add     w6, w6, w11                /* new e = d + T1 */
    stp     w10, w3, [x0, #0]          /* a', b'=a */
    stp     w4, w5, [x0, #8]           /* c'=b, d'=c */
    stp     w6, w7, [x0, #16]          /* e', f'=e */
    stp     w8, w9, [x0, #24]          /* g'=f, h'=g */
    ret
FN_END mako_sha256_round1

/* void mako_sha256_rounds4(u32 st[8], const u32 k[4], const u32 w[4]). */
FN_BEGIN mako_sha256_rounds4
    ldp     x3, x4, [x1, #0]           /* k[0..3] packed (read before stack writes) */
    ldp     x5, x6, [x2, #0]           /* w[0..3] packed */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x22, x5
    mov     x23, x6

    mov     x0, x19
    mov     w1, w20
    mov     w2, w22
    bl      SYM(mako_sha256_round1)
    mov     x0, x19
    lsr     x1, x20, #32
    lsr     x2, x22, #32
    bl      SYM(mako_sha256_round1)
    mov     x0, x19
    mov     w1, w21
    mov     w2, w23
    bl      SYM(mako_sha256_round1)
    mov     x0, x19
    lsr     x1, x21, #32
    lsr     x2, x23, #32
    bl      SYM(mako_sha256_round1)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_sha256_rounds4

/* void mako_sha256_rounds16(u32 st[8], const u32 k[16], const u32 w[16]). */
FN_BEGIN mako_sha256_rounds16
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #4
.Lsha256_r16_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_rounds4)
    add     x20, x20, #16
    add     x21, x21, #16
    subs    x22, x22, #1
    b.ne    .Lsha256_r16_loop
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sha256_rounds16

/* void mako_sha256_compress_scalar(u32 state[8], const u8 block[64]). */
FN_BEGIN mako_sha256_compress_scalar
    ldp     x2, x3, [x0, #0]           /* preload state[0..7] before stack writes */
    ldp     x4, x5, [x0, #16]
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* work[8] at [sp,#48], orig[8] at [sp,#80], w[64] at [sp,#112] */
    mov     x19, x0
    stp     x2, x3, [sp, #48]
    stp     x4, x5, [sp, #64]
    stp     x2, x3, [sp, #80]
    stp     x4, x5, [sp, #96]

    add     x0, sp, #112
    bl      SYM(mako_sha256_schedule_load)
    add     x0, sp, #112
    bl      SYM(mako_sha256_schedule_16)
    add     x0, sp, #176
    bl      SYM(mako_sha256_schedule_16)
    add     x0, sp, #240
    bl      SYM(mako_sha256_schedule_16)

    ADR_PAGE(x20, SYM(mako_sha256_k))
    ADD_PAGEOFF(x20, SYM(mako_sha256_k))
    add     x21, sp, #112
    mov     x22, #4
.Lsha256_comp_grp:
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_rounds16)
    add     x20, x20, #64
    add     x21, x21, #64
    subs    x22, x22, #1
    b.ne    .Lsha256_comp_grp

    ldp     w2, w3, [sp, #48]
    ldp     w4, w5, [sp, #56]
    ldp     w6, w7, [sp, #64]
    ldp     w8, w9, [sp, #72]
    ldp     w10, w11, [sp, #80]
    ldp     w12, w13, [sp, #88]
    ldp     w14, w15, [sp, #96]
    ldp     w16, w17, [sp, #104]
    add     w2, w2, w10
    add     w3, w3, w11
    add     w4, w4, w12
    add     w5, w5, w13
    add     w6, w6, w14
    add     w7, w7, w15
    add     w8, w8, w16
    add     w9, w9, w17
    mov     x0, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    stp     w2, w3, [x0, #0]
    stp     w4, w5, [x0, #8]
    stp     w6, w7, [x0, #16]
    stp     w8, w9, [x0, #24]
    ret
FN_END mako_sha256_compress_scalar

/* void mako_sha256_compress(u32 state[8], const u8 block[64]).
 * Dispatches to ARMv8 SHA-256 hardware compression when available. */
FN_BEGIN mako_sha256_compress
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
#if defined(__APPLE__) || defined(__ARM_FEATURE_CRYPTO)
    bl      SYM(mako_sha256_compress_hw)
#else
    bl      SYM(mako_sha256_compress_scalar)
#endif
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sha256_compress

/* void mako_sha256_compress_blocks(u32 state[8], const u8 *data, u64 nblocks). */
FN_BEGIN mako_sha256_compress_blocks
    cbz     x2, .Lsha256_cb_empty
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Lsha256_cb_loop:
    cmp     x22, x21
    b.hs    .Lsha256_cb_done
    mov     x0, x19
    add     x1, x20, x22, lsl #6
    bl      SYM(mako_sha256_compress)
    add     x22, x22, #1
    b       .Lsha256_cb_loop
.Lsha256_cb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lsha256_cb_empty:
    ret
FN_END mako_sha256_compress_blocks

/* void mako_sha256_copy_bytes(u8 *dst, const u8 *src, u64 len). */
FN_BEGIN mako_sha256_copy_bytes
    mov     x3, #0
.Lsha256_cp_words:
    sub     x4, x2, x3
    cmp     x4, #8
    b.lo    .Lsha256_cp_tail
    ldr     x4, [x1, x3]
    str     x4, [x0, x3]
    add     x3, x3, #8
    b       .Lsha256_cp_words
.Lsha256_cp_tail:
    cmp     x3, x2
    b.hs    .Lsha256_cp_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lsha256_cp_tail
.Lsha256_cp_done:
    ret
FN_END mako_sha256_copy_bytes

/* void mako_sha256_zero_bytes(u8 *dst, u64 len). */
FN_BEGIN mako_sha256_zero_bytes
    mov     x2, #0
.Lsha256_zb_words:
    sub     x3, x1, x2
    cmp     x3, #8
    b.lo    .Lsha256_zb_tail
    str     xzr, [x0, x2]
    add     x2, x2, #8
    b       .Lsha256_zb_words
.Lsha256_zb_tail:
    cmp     x2, x1
    b.hs    .Lsha256_zb_done
    strb    wzr, [x0, x2]
    add     x2, x2, #1
    b       .Lsha256_zb_tail
.Lsha256_zb_done:
    ret
FN_END mako_sha256_zero_bytes

/* void mako_sha256_buf_set80(u8 buf[64], u64 pos). Writes 0x80 at buf[pos] (pos < 64). */
FN_BEGIN mako_sha256_buf_set80
    mov     w2, #0x80
    strb    w2, [x0, x1]
    ret
FN_END mako_sha256_buf_set80

/* void mako_sha256_xor_const64(u8 blk[64], u64 mask64). */
FN_BEGIN mako_sha256_xor_const64
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    ldp     x6, x7, [x0, #32]
    ldp     x8, x9, [x0, #48]
    eor     x2, x2, x1
    eor     x3, x3, x1
    eor     x4, x4, x1
    eor     x5, x5, x1
    eor     x6, x6, x1
    eor     x7, x7, x1
    eor     x8, x8, x1
    eor     x9, x9, x1
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    ret
FN_END mako_sha256_xor_const64

/* void mako_sha256_init(Sha256Ctx *ctx). Loads FIPS 180-4 IV and clears total_len. */
FN_BEGIN mako_sha256_init
    ADR_PAGE(x1, SYM(mako_sha256_iv))
    ADD_PAGEOFF(x1, SYM(mako_sha256_iv))
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #SHA256_STATE_OFF]
    stp     x4, x5, [x0, #(SHA256_STATE_OFF + 16)]
    str     xzr, [x0, #SHA256_LEN_OFF]
    ret
FN_END mako_sha256_init

/* void mako_sha256_update(Sha256Ctx *ctx, const u8 *data, u64 len). */
FN_BEGIN mako_sha256_update
    cbz     x2, .Lsha256_upd_empty
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x24, [x19, #SHA256_LEN_OFF]
    and     x22, x24, #63
    add     x24, x24, x21

    cbz     x22, .Lsha256_upd_blocks
    mov     x3, #SHA256_BLOCK_SIZE
    sub     x3, x3, x22
    cmp     x21, x3
    csel    x23, x21, x3, lo
    add     x0, x19, #SHA256_BUF_OFF
    add     x0, x0, x22
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_sha256_copy_bytes)
    add     x20, x20, x23
    sub     x21, x21, x23
    add     x22, x22, x23
    cmp     x22, #SHA256_BLOCK_SIZE
    b.lo    .Lsha256_upd_done
    mov     x0, x19
    add     x1, x19, #SHA256_BUF_OFF
    bl      SYM(mako_sha256_compress)

.Lsha256_upd_blocks:
    lsr     x23, x21, #6
    cbz     x23, .Lsha256_upd_tail
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_sha256_compress_blocks)
    lsl     x3, x23, #6
    add     x20, x20, x3
    and     x21, x21, #63

.Lsha256_upd_tail:
    cbz     x21, .Lsha256_upd_done
    add     x0, x19, #SHA256_BUF_OFF
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_copy_bytes)

.Lsha256_upd_done:
    mov     x0, x19
    mov     x1, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x0, #SHA256_LEN_OFF]
.Lsha256_upd_empty:
    ret
FN_END mako_sha256_update

/* void mako_sha256_final(Sha256Ctx *ctx, u8 out[32]). */
FN_BEGIN mako_sha256_final
    ldr     x2, [x0, #SHA256_LEN_OFF]  /* preload total_len before stack writes */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    and     x22, x21, #63

    add     x0, x19, #SHA256_BUF_OFF
    mov     x1, x22
    bl      SYM(mako_sha256_buf_set80)
    add     x22, x22, #1

    cmp     x22, #56
    b.ls    .Lsha256_fin_pad
    add     x0, x19, #SHA256_BUF_OFF
    add     x0, x0, x22
    mov     x1, #SHA256_BLOCK_SIZE
    sub     x1, x1, x22
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x19
    add     x1, x19, #SHA256_BUF_OFF
    bl      SYM(mako_sha256_compress)
    mov     x22, #0

.Lsha256_fin_pad:
    add     x0, x19, #SHA256_BUF_OFF
    add     x0, x0, x22
    mov     x1, #56
    sub     x1, x1, x22
    bl      SYM(mako_sha256_zero_bytes)

    lsl     x3, x21, #3
    rev     x3, x3
    str     x3, [x19, #(SHA256_BUF_OFF + 56)]
    mov     x0, x19
    add     x1, x19, #SHA256_BUF_OFF
    bl      SYM(mako_sha256_compress)

    ldp     x2, x3, [x19, #0]
    ldp     x4, x5, [x19, #16]
    rev32   x2, x2
    rev32   x3, x3
    rev32   x4, x4
    rev32   x5, x5
    mov     x0, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_sha256_final

/* void mako_sha256(u8 out[32], const u8 *data, u64 len). */
FN_BEGIN mako_sha256
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    bl      SYM(mako_sha256_init)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_update)
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_sha256_final)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_sha256

/* void mako_hmac_sha256(u8 out[32], const u8 *key, u64 klen, const u8 *msg, u64 mlen).
 * RFC 2104 HMAC-SHA256 with stack key zeroization (JWT HS256 / Engine API auth). */
FN_BEGIN mako_hmac_sha256
    stp     x29, x30, [sp, #-272]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* k_block[64] at [sp,#64], inner[32] at [sp,#128], ctx[112] at [sp,#160] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4

    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]

    cmp     x21, #SHA256_BLOCK_SIZE
    b.hi    .Lhmac_hash_key
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_copy_bytes)
    b       .Lhmac_ipad
.Lhmac_hash_key:
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256)

.Lhmac_ipad:
    add     x0, sp, #64
    movz    x1, #0x3636
    movk    x1, #0x3636, lsl #16
    movk    x1, #0x3636, lsl #32
    movk    x1, #0x3636, lsl #48
    bl      SYM(mako_sha256_xor_const64)

    add     x0, sp, #160
    bl      SYM(mako_sha256_init)
    add     x0, sp, #160
    add     x1, sp, #64
    mov     x2, #SHA256_BLOCK_SIZE
    bl      SYM(mako_sha256_update)
    add     x0, sp, #160
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_sha256_update)
    add     x0, sp, #160
    add     x1, sp, #128
    bl      SYM(mako_sha256_final)

    add     x0, sp, #64
    movz    x1, #0x6a6a
    movk    x1, #0x6a6a, lsl #16
    movk    x1, #0x6a6a, lsl #32
    movk    x1, #0x6a6a, lsl #48
    bl      SYM(mako_sha256_xor_const64)

    add     x0, sp, #160
    bl      SYM(mako_sha256_init)
    add     x0, sp, #160
    add     x1, sp, #64
    mov     x2, #SHA256_BLOCK_SIZE
    bl      SYM(mako_sha256_update)
    add     x0, sp, #160
    add     x1, sp, #128
    mov     x2, #32
    bl      SYM(mako_sha256_update)
    add     x0, sp, #160
    mov     x1, x19
    bl      SYM(mako_sha256_final)

    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    stp     xzr, xzr, [sp, #128]
    stp     xzr, xzr, [sp, #144]

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #272
    ret
FN_END mako_hmac_sha256
