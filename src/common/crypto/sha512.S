/* Pure AArch64 SHA-512 (FIPS 180-4), HMAC-SHA512 (RFC 2104 / RFC 4231),
 * and PBKDF2-HMAC-SHA512 (RFC 2898 / BIP-39).
 *
 * Register ABI (AAPCS64):
 *   void mako_sha512_schedule_load(u64 w[16], const u8 block[128])
 *   void mako_sha512_schedule_2(u64 w[18])
 *   void mako_sha512_schedule_16(u64 w[32])
 *   void mako_sha512_round1(u64 st[8], u64 k, u64 w)
 *   void mako_sha512_rounds4(u64 st[8], const u64 k[4], const u64 w[4])
 *   void mako_sha512_rounds16(u64 st[8], const u64 k[16], const u64 w[16])
 *   void mako_sha512_compress(u64 state[8], const u8 block[128])
 *   void mako_sha512_compress_blocks(u64 state[8], const u8 *data, u64 nblocks)
 *   void mako_sha512_buf_set80(u8 buf[128], u64 pos)
 *   void mako_sha512_xor_const128(u8 blk[128], u64 mask64)
 *   void mako_sha512_xor64(u8 dst[64], const u8 src[64])
 *   void mako_sha512_init(Sha512Ctx *ctx)
 *   void mako_sha512_update(Sha512Ctx *ctx, const u8 *data, u64 len)
 *   void mako_sha512_final(Sha512Ctx *ctx, u8 out[64])
 *   void mako_sha512(u8 out[64], const u8 *data, u64 len)
 *   void mako_hmac_sha512_init_pads(u64 ipad_st[8], u64 opad_st[8],
 *                                   const u8 *key, u64 klen)
 *   void mako_hmac_sha512(u8 out[64], const u8 *key, u64 klen,
 *                         const u8 *msg, u64 mlen)
 *   void mako_sha512_hmac_compress64(u8 blk[128], const u64 pad_st[8])
 *   void mako_pbkdf2_hmac_sha512_block(u8 out[64], const u8 *pw, u64 pwlen,
 *                                      const u8 *salt, u64 slen,
 *                                      u32 block_idx, u32 iterations)
 *   void mako_pbkdf2_hmac_sha512(u8 *dk, u64 dklen, const u8 *pw, u64 pwlen,
 *                                const u8 *salt, u64 slen, u32 iterations)
 */
#include "mako/abi.inc"

#define SHA512_STATE_OFF   0
#define SHA512_BUF_OFF     64
#define SHA512_LEN_OFF     192
#define SHA512_BLOCK_SIZE  128
#define SHA512_CTX_SIZE    208

SECTION_RODATA
.p2align 3
.globl SYM(mako_sha512_iv)
SYM(mako_sha512_iv):
    .quad 0x6a09e667f3bcc908, 0xbb67ae8584caa73b
    .quad 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1
    .quad 0x510e527fade682d1, 0x9b05688c2b3e6c1f
    .quad 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179

.p2align 3
.globl SYM(mako_sha512_k)
SYM(mako_sha512_k):
    .quad 0x428a2f98d728ae22, 0x7137449123ef65cd
    .quad 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc
    .quad 0x3956c25bf348b538, 0x59f111f1b605d019
    .quad 0x923f82a4af194f9b, 0xab1c5ed5da6d8118
    .quad 0xd807aa98a3030242, 0x12835b0145706fbe
    .quad 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2
    .quad 0x72be5d74f27b896f, 0x80deb1fe3b1696b1
    .quad 0x9bdc06a725c71235, 0xc19bf174cf692694
    .quad 0xe49b69c19ef14ad2, 0xefbe4786384f25e3
    .quad 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65
    .quad 0x2de92c6f592b0275, 0x4a7484aa6ea6e483
    .quad 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5
    .quad 0x983e5152ee66dfab, 0xa831c66d2db43210
    .quad 0xb00327c898fb213f, 0xbf597fc7beef0ee4
    .quad 0xc6e00bf33da88fc2, 0xd5a79147930aa725
    .quad 0x06ca6351e003826f, 0x142929670a0e6e70
    .quad 0x27b70a8546d22ffc, 0x2e1b21385c26c926
    .quad 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df
    .quad 0x650a73548baf63de, 0x766a0abb3c77b2a8
    .quad 0x81c2c92e47edaee6, 0x92722c851482353b
    .quad 0xa2bfe8a14cf10364, 0xa81a664bbc423001
    .quad 0xc24b8b70d0f89791, 0xc76c51a30654be30
    .quad 0xd192e819d6ef5218, 0xd69906245565a910
    .quad 0xf40e35855771202a, 0x106aa07032bbd1b8
    .quad 0x19a4c116b8d2d0c8, 0x1e376c085141ab53
    .quad 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8
    .quad 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb
    .quad 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3
    .quad 0x748f82ee5defb2fc, 0x78a5636f43172f60
    .quad 0x84c87814a1f0ab72, 0x8cc702081a6439ec
    .quad 0x90befffa23631e28, 0xa4506cebde82bde9
    .quad 0xbef9a3f7b2c67915, 0xc67178f2e372532b
    .quad 0xca273eceea26619c, 0xd186b8c721c0c207
    .quad 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178
    .quad 0x06f067aa72176fba, 0x0a637dc5a2c898a6
    .quad 0x113f9804bef90dae, 0x1b710b35131c471b
    .quad 0x28db77f523047d84, 0x32caab7b40c72493
    .quad 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c
    .quad 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a
    .quad 0x5fcb6fab3ad6faec, 0x6c44198c4a475817

/* void mako_sha512_schedule_load(u64 w[16], const u8 block[128]).
 * Loads 16 big-endian u64 words from block into w[0..15]. */
FN_BEGIN mako_sha512_schedule_load
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    rev     x8, x8
    rev     x9, x9
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]

    ldp     x2, x3, [x1, #64]
    ldp     x4, x5, [x1, #80]
    ldp     x6, x7, [x1, #96]
    ldp     x8, x9, [x1, #112]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    rev     x8, x8
    rev     x9, x9
    stp     x2, x3, [x0, #64]
    stp     x4, x5, [x0, #80]
    stp     x6, x7, [x0, #96]
    stp     x8, x9, [x0, #112]
    ret
FN_END mako_sha512_schedule_load

/* void mako_sha512_schedule_2(u64 w[18]).
 * Expands 2 independent FIPS 180-4 SHA-512 schedule words w[16], w[17] from w[0..15]. */
FN_BEGIN mako_sha512_schedule_2
    ldr     x1, [x0, #8]
    ror     x2, x1, #1
    eor     x2, x2, x1, ror #8
    eor     x2, x2, x1, lsr #7         /* s0(w[1]) */
    ldr     x3, [x0, #112]
    ror     x4, x3, #19
    eor     x4, x4, x3, ror #61
    eor     x4, x4, x3, lsr #6         /* s1(w[14]) */
    ldr     x5, [x0, #0]
    ldr     x6, [x0, #72]
    add     x4, x4, x6
    add     x4, x4, x2
    add     x4, x4, x5

    ldr     x1, [x0, #16]
    ror     x2, x1, #1
    eor     x2, x2, x1, ror #8
    eor     x2, x2, x1, lsr #7         /* s0(w[2]) */
    ldr     x3, [x0, #120]
    ror     x7, x3, #19
    eor     x7, x7, x3, ror #61
    eor     x7, x7, x3, lsr #6         /* s1(w[15]) */
    ldr     x5, [x0, #8]
    ldr     x6, [x0, #80]
    add     x7, x7, x6
    add     x7, x7, x2
    add     x7, x7, x5

    stp     x4, x7, [x0, #128]
    ret
FN_END mako_sha512_schedule_2

/* void mako_sha512_schedule_16(u64 w[32]). Expands w[16..31] via 8 x schedule_2. */
FN_BEGIN mako_sha512_schedule_16
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, #8
.Lsha512_s16_loop:
    mov     x0, x19
    bl      SYM(mako_sha512_schedule_2)
    add     x19, x19, #16
    subs    x20, x20, #1
    b.ne    .Lsha512_s16_loop
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sha512_schedule_16

/* void mako_sha512_round1(u64 st[8], u64 k, u64 w).
 * Executes one exact FIPS 180-4 SHA-512 compression round in-place on st[0..7]. */
FN_BEGIN mako_sha512_round1
    ldp     x3, x4, [x0, #0]           /* a, b */
    ldp     x5, x6, [x0, #16]          /* c, d */
    ldp     x7, x8, [x0, #32]          /* e, f */
    ldp     x9, x10, [x0, #48]         /* g, h */

    ror     x12, x7, #14
    eor     x12, x12, x7, ror #18
    eor     x12, x12, x7, ror #41      /* Sigma1(e) */
    add     x11, x10, x12
    and     x13, x7, x8
    bic     x14, x9, x7
    eor     x13, x13, x14              /* Ch(e, f, g) */
    add     x11, x11, x13
    add     x11, x11, x1               /* + k */
    add     x11, x11, x2               /* + w = T1 */

    ror     x12, x3, #28
    eor     x12, x12, x3, ror #34
    eor     x12, x12, x3, ror #39      /* Sigma0(a) */
    and     x13, x3, x4
    and     x14, x3, x5
    eor     x13, x13, x14
    and     x14, x4, x5
    eor     x13, x13, x14              /* Maj(a, b, c) */
    add     x12, x12, x13              /* T2 */

    add     x10, x11, x12              /* new a = T1 + T2 */
    add     x6, x6, x11                /* new e = d + T1 */
    stp     x10, x3, [x0, #0]          /* a', b'=a */
    stp     x4, x5, [x0, #16]          /* c'=b, d'=c */
    stp     x6, x7, [x0, #32]          /* e', f'=e */
    stp     x8, x9, [x0, #48]          /* g'=f, h'=g */
    ret
FN_END mako_sha512_round1

/* void mako_sha512_rounds4(u64 st[8], const u64 k[4], const u64 w[4]). */
FN_BEGIN mako_sha512_rounds4
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    mov     x0, x19
    ldr     x1, [x20, #0]
    ldr     x2, [x21, #0]
    bl      SYM(mako_sha512_round1)
    mov     x0, x19
    ldr     x1, [x20, #8]
    ldr     x2, [x21, #8]
    bl      SYM(mako_sha512_round1)
    mov     x0, x19
    ldr     x1, [x20, #16]
    ldr     x2, [x21, #16]
    bl      SYM(mako_sha512_round1)
    mov     x0, x19
    ldr     x1, [x20, #24]
    ldr     x2, [x21, #24]
    bl      SYM(mako_sha512_round1)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sha512_rounds4

/* void mako_sha512_rounds16(u64 st[8], const u64 k[16], const u64 w[16]). */
FN_BEGIN mako_sha512_rounds16
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #4
.Lsha512_r16_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha512_rounds4)
    add     x20, x20, #32
    add     x21, x21, #32
    subs    x22, x22, #1
    b.ne    .Lsha512_r16_loop
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sha512_rounds16

/* void mako_sha512_compress_scalar(u64 state[8], const u8 block[128]). */
FN_BEGIN mako_sha512_compress_scalar
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    ldp     x6, x7, [x0, #32]
    ldp     x8, x9, [x0, #48]
    sub     sp, sp, #832
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* work[8]=#48(64), orig[8]=#112(64), w[80]=#176(640) */
    mov     x19, x0
    stp     x2, x3, [sp, #48]
    stp     x4, x5, [sp, #64]
    stp     x6, x7, [sp, #80]
    stp     x8, x9, [sp, #96]
    stp     x2, x3, [sp, #112]
    stp     x4, x5, [sp, #128]
    stp     x6, x7, [sp, #144]
    stp     x8, x9, [sp, #160]

    add     x0, sp, #176
    bl      SYM(mako_sha512_schedule_load)
    add     x0, sp, #176
    bl      SYM(mako_sha512_schedule_16)
    add     x0, sp, #304
    bl      SYM(mako_sha512_schedule_16)
    add     x0, sp, #432
    bl      SYM(mako_sha512_schedule_16)
    add     x0, sp, #560
    bl      SYM(mako_sha512_schedule_16)

    ADR_PAGE(x20, SYM(mako_sha512_k))
    ADD_PAGEOFF(x20, SYM(mako_sha512_k))
    add     x21, sp, #176
    mov     x22, #5
.Lsha512_comp_grp:
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha512_rounds16)
    add     x20, x20, #128
    add     x21, x21, #128
    subs    x22, x22, #1
    b.ne    .Lsha512_comp_grp

    ldp     x2, x3, [sp, #48]
    ldp     x4, x5, [sp, #64]
    ldp     x6, x7, [sp, #80]
    ldp     x8, x9, [sp, #96]
    ldp     x10, x11, [sp, #112]
    ldp     x12, x13, [sp, #128]
    ldp     x14, x15, [sp, #144]
    ldp     x16, x17, [sp, #160]
    add     x2, x2, x10
    add     x3, x3, x11
    add     x4, x4, x12
    add     x5, x5, x13
    add     x6, x6, x14
    add     x7, x7, x15
    add     x8, x8, x16
    add     x9, x9, x17
    mov     x0, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #832
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    ret
FN_END mako_sha512_compress_scalar

/* void mako_sha512_compress(u64 state[8], const u8 block[128]).
 * Dispatches to ARMv8.2 SHA-512 hardware compression when available. */
FN_BEGIN mako_sha512_compress
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
#if defined(__APPLE__) || defined(__ARM_FEATURE_SHA512)
    bl      SYM(mako_sha512_compress_hw)
#else
    bl      SYM(mako_sha512_compress_scalar)
#endif
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_sha512_compress

/* void mako_sha512_compress_blocks(u64 state[8], const u8 *data, u64 nblocks). */
FN_BEGIN mako_sha512_compress_blocks
    cbz     x2, .Lsha512_cb_empty
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Lsha512_cb_loop:
    cmp     x22, x21
    b.hs    .Lsha512_cb_done
    mov     x0, x19
    add     x1, x20, x22, lsl #7
    bl      SYM(mako_sha512_compress)
    add     x22, x22, #1
    b       .Lsha512_cb_loop
.Lsha512_cb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lsha512_cb_empty:
    ret
FN_END mako_sha512_compress_blocks

/* void mako_sha512_buf_set80(u8 buf[128], u64 pos). Writes 0x80 at buf[pos] (pos < 128). */
FN_BEGIN mako_sha512_buf_set80
    mov     w2, #0x80
    strb    w2, [x0, x1]
    ret
FN_END mako_sha512_buf_set80

/* void mako_sha512_xor_const128(u8 blk[128], u64 mask64). */
FN_BEGIN mako_sha512_xor_const128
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

    ldp     x2, x3, [x0, #64]
    ldp     x4, x5, [x0, #80]
    ldp     x6, x7, [x0, #96]
    ldp     x8, x9, [x0, #112]
    eor     x2, x2, x1
    eor     x3, x3, x1
    eor     x4, x4, x1
    eor     x5, x5, x1
    eor     x6, x6, x1
    eor     x7, x7, x1
    eor     x8, x8, x1
    eor     x9, x9, x1
    stp     x2, x3, [x0, #64]
    stp     x4, x5, [x0, #80]
    stp     x6, x7, [x0, #96]
    stp     x8, x9, [x0, #112]
    ret
FN_END mako_sha512_xor_const128

/* void mako_sha512_xor64(u8 dst[64], const u8 src[64]). dst[0..63] ^= src[0..63]. */
FN_BEGIN mako_sha512_xor64
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x0, #16]
    ldp     x6, x7, [x0, #32]
    ldp     x8, x9, [x0, #48]
    ldp     x10, x11, [x1, #0]
    ldp     x12, x13, [x1, #16]
    ldp     x14, x15, [x1, #32]
    ldp     x16, x17, [x1, #48]
    eor     x2, x2, x10
    eor     x3, x3, x11
    eor     x4, x4, x12
    eor     x5, x5, x13
    eor     x6, x6, x14
    eor     x7, x7, x15
    eor     x8, x8, x16
    eor     x9, x9, x17
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    ret
FN_END mako_sha512_xor64

/* void mako_sha512_init(Sha512Ctx *ctx). Loads FIPS 180-4 SHA-512 IV and clears total_len. */
FN_BEGIN mako_sha512_init
    ADR_PAGE(x1, SYM(mako_sha512_iv))
    ADD_PAGEOFF(x1, SYM(mako_sha512_iv))
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    stp     x2, x3, [x0, #SHA512_STATE_OFF]
    stp     x4, x5, [x0, #(SHA512_STATE_OFF + 16)]
    stp     x6, x7, [x0, #(SHA512_STATE_OFF + 32)]
    stp     x8, x9, [x0, #(SHA512_STATE_OFF + 48)]
    str     xzr, [x0, #SHA512_LEN_OFF]
    ret
FN_END mako_sha512_init

/* void mako_sha512_update(Sha512Ctx *ctx, const u8 *data, u64 len). */
FN_BEGIN mako_sha512_update
    cbz     x2, .Lsha512_upd_empty
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x24, [x19, #SHA512_LEN_OFF]
    and     x22, x24, #127
    add     x24, x24, x21

    cbz     x22, .Lsha512_upd_blocks
    mov     x3, #SHA512_BLOCK_SIZE
    sub     x3, x3, x22
    cmp     x21, x3
    csel    x23, x21, x3, lo
    add     x0, x19, #SHA512_BUF_OFF
    add     x0, x0, x22
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_sha256_copy_bytes)
    add     x20, x20, x23
    sub     x21, x21, x23
    add     x22, x22, x23
    cmp     x22, #SHA512_BLOCK_SIZE
    b.lo    .Lsha512_upd_done
    mov     x0, x19
    add     x1, x19, #SHA512_BUF_OFF
    bl      SYM(mako_sha512_compress)

.Lsha512_upd_blocks:
    lsr     x23, x21, #7
    cbz     x23, .Lsha512_upd_tail
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_sha512_compress_blocks)
    lsl     x3, x23, #7
    add     x20, x20, x3
    and     x21, x21, #127

.Lsha512_upd_tail:
    cbz     x21, .Lsha512_upd_done
    add     x0, x19, #SHA512_BUF_OFF
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_copy_bytes)

.Lsha512_upd_done:
    mov     x0, x19
    mov     x1, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x0, #SHA512_LEN_OFF]
.Lsha512_upd_empty:
    ret
FN_END mako_sha512_update

/* void mako_sha512_final(Sha512Ctx *ctx, u8 out[64]). */
FN_BEGIN mako_sha512_final
    ldr     x2, [x0, #SHA512_LEN_OFF]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    and     x22, x21, #127

    add     x0, x19, #SHA512_BUF_OFF
    mov     x1, x22
    bl      SYM(mako_sha512_buf_set80)
    add     x22, x22, #1

    cmp     x22, #112
    b.ls    .Lsha512_fin_pad
    add     x0, x19, #SHA512_BUF_OFF
    add     x0, x0, x22
    mov     x1, #SHA512_BLOCK_SIZE
    sub     x1, x1, x22
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x19
    add     x1, x19, #SHA512_BUF_OFF
    bl      SYM(mako_sha512_compress)
    mov     x22, #0

.Lsha512_fin_pad:
    add     x0, x19, #SHA512_BUF_OFF
    add     x0, x0, x22
    mov     x1, #112
    sub     x1, x1, x22
    bl      SYM(mako_sha256_zero_bytes)

    lsr     x3, x21, #61
    rev     x3, x3
    str     x3, [x19, #(SHA512_BUF_OFF + 112)]
    lsl     x3, x21, #3
    rev     x3, x3
    str     x3, [x19, #(SHA512_BUF_OFF + 120)]
    mov     x0, x19
    add     x1, x19, #SHA512_BUF_OFF
    bl      SYM(mako_sha512_compress)

    ldp     x2, x3, [x19, #0]
    ldp     x4, x5, [x19, #16]
    ldp     x6, x7, [x19, #32]
    ldp     x8, x9, [x19, #48]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    rev     x8, x8
    rev     x9, x9
    mov     x0, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    ret
FN_END mako_sha512_final

/* void mako_sha512(u8 out[64], const u8 *data, u64 len). */
FN_BEGIN mako_sha512
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    bl      SYM(mako_sha512_init)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha512_update)
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_sha512_final)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_sha512

/* void mako_hmac_sha512_init_pads(u64 ipad_st[8], u64 opad_st[8], const u8 *key, u64 klen).
 * Precomputes SHA-512 compression state after k_block^ipad and k_block^opad; zeroizes k_block. */
FN_BEGIN mako_hmac_sha512_init_pads
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* k_block[128] at [sp, #64..#191] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    add     x0, sp, #64
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)

    cmp     x22, #SHA512_BLOCK_SIZE
    b.hi    .Lh512_hash_key
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha256_copy_bytes)
    b       .Lh512_pads
.Lh512_hash_key:
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_sha512)

.Lh512_pads:
    ADR_PAGE(x1, SYM(mako_sha512_iv))
    ADD_PAGEOFF(x1, SYM(mako_sha512_iv))
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    stp     x2, x3, [x19, #0]
    stp     x4, x5, [x19, #16]
    stp     x6, x7, [x19, #32]
    stp     x8, x9, [x19, #48]
    stp     x2, x3, [x20, #0]
    stp     x4, x5, [x20, #16]
    stp     x6, x7, [x20, #32]
    stp     x8, x9, [x20, #48]

    add     x0, sp, #64
    movz    x1, #0x3636
    movk    x1, #0x3636, lsl #16
    movk    x1, #0x3636, lsl #32
    movk    x1, #0x3636, lsl #48
    bl      SYM(mako_sha512_xor_const128)
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_sha512_compress)

    add     x0, sp, #64
    movz    x1, #0x6a6a                /* 0x36 ^ 0x5c = 0x6a */
    movk    x1, #0x6a6a, lsl #16
    movk    x1, #0x6a6a, lsl #32
    movk    x1, #0x6a6a, lsl #48
    bl      SYM(mako_sha512_xor_const128)
    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_sha512_compress)

    add     x0, sp, #64
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_hmac_sha512_init_pads

/* void mako_sha512_hmac_compress64(u8 blk[128], const u64 pad_st[8]).
 * Compresses pre-padded 192B block blk[0..127] starting from pad_st, writing big-endian
 * 64-byte digest back into blk[0..63] (preserving pad bytes blk[64..127]). */
FN_BEGIN mako_sha512_hmac_compress64
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    ldp     x8, x9, [x1, #48]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]
    stp     x6, x7, [sp, #64]
    stp     x8, x9, [sp, #80]

    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_sha512_compress)

    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    ldp     x6, x7, [sp, #64]
    ldp     x8, x9, [sp, #80]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    rev     x6, x6
    rev     x7, x7
    rev     x8, x8
    rev     x9, x9
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    stp     x8, x9, [x0, #48]
    ret
FN_END mako_sha512_hmac_compress64

/* void mako_hmac_sha512(u8 out[64], const u8 *key, u64 klen, const u8 *msg, u64 mlen).
 * RFC 2104 / RFC 4231 HMAC-SHA512 with stack key zeroization. */
FN_BEGIN mako_hmac_sha512
    stp     x29, x30, [sp, #-464]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* ipad_st=#64(64), opad_st=#128(64), inner=#192(64), ctx=#256(208) */
    mov     x19, x0
    mov     x22, x3
    mov     x23, x4
    mov     x3, x2
    mov     x2, x1

    add     x0, sp, #64
    add     x1, sp, #128
    bl      SYM(mako_hmac_sha512_init_pads)

    /* Inner hash: start ctx from ipad_st with total_len = 128 */
    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    ldp     x6, x7, [sp, #96]
    ldp     x8, x9, [sp, #112]
    stp     x2, x3, [sp, #256]
    stp     x4, x5, [sp, #272]
    stp     x6, x7, [sp, #288]
    stp     x8, x9, [sp, #304]
    mov     x2, #SHA512_BLOCK_SIZE
    str     x2, [sp, #(256 + SHA512_LEN_OFF)]
    add     x0, sp, #256
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_sha512_update)
    add     x0, sp, #256
    add     x1, sp, #192
    bl      SYM(mako_sha512_final)

    /* Outer hash: start ctx from opad_st with total_len = 128 */
    ldp     x2, x3, [sp, #128]
    ldp     x4, x5, [sp, #144]
    ldp     x6, x7, [sp, #160]
    ldp     x8, x9, [sp, #176]
    stp     x2, x3, [sp, #256]
    stp     x4, x5, [sp, #272]
    stp     x6, x7, [sp, #288]
    stp     x8, x9, [sp, #304]
    mov     x2, #SHA512_BLOCK_SIZE
    str     x2, [sp, #(256 + SHA512_LEN_OFF)]
    add     x0, sp, #256
    add     x1, sp, #192
    mov     x2, #64
    bl      SYM(mako_sha512_update)
    add     x0, sp, #256
    mov     x1, x19
    bl      SYM(mako_sha512_final)

    add     x0, sp, #64
    mov     x1, #400
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #464
    ret
FN_END mako_hmac_sha512

/* void mako_sha512_hmac_pad192(u8 blk[128]).
 * Writes fixed FIPS 180-4 padding for a 192-byte (1536-bit) message into blk[64..127]. */
FN_BEGIN mako_sha512_hmac_pad192
    mov     x1, #0x80
    str     x1, [x0, #64]
    str     xzr, [x0, #72]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    str     xzr, [x0, #112]
    mov     x1, #1536
    rev     x1, x1
    str     x1, [x0, #120]
    ret
FN_END mako_sha512_hmac_pad192

/* void mako_pbkdf2_hmac_sha512_block(u8 out[64], const u8 *pw, u64 pwlen,
 *     const u8 *salt, u64 slen, u32 block_idx, u32 iterations).
 * Computes one 64-byte PBKDF2-HMAC-SHA512 block T_i using pre-hashed HMAC pads. */
FN_BEGIN mako_pbkdf2_hmac_sha512_block
    sub     sp, sp, #624
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* ipad=#64(64), opad=#128(64), blk=#192(128), acc=#320(64), ctx=#384(208), be=#592(4) */
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     w22, w5
    mov     w23, w6

    cbnz    w23, .Lpb_run
    mov     x0, x19
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    b       .Lpb_ret

.Lpb_run:
    mov     x3, x2
    mov     x2, x1
    add     x0, sp, #64
    add     x1, sp, #128
    bl      SYM(mako_hmac_sha512_init_pads)

    /* U_1 inner = SHA512(ipad || salt || BE32(block_idx)) */
    add     x0, sp, #384
    add     x1, sp, #64
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    mov     x0, #SHA512_BLOCK_SIZE
    str     x0, [sp, #(384 + SHA512_LEN_OFF)]
    rev     w0, w22
    str     w0, [sp, #592]
    add     x0, sp, #384
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha512_update)
    add     x0, sp, #384
    add     x1, sp, #592
    mov     x2, #4
    bl      SYM(mako_sha512_update)
    add     x0, sp, #384
    add     x1, sp, #192
    bl      SYM(mako_sha512_final)

    /* U_1 outer -> blk[0..63], acc = U_1 */
    add     x0, sp, #192
    bl      SYM(mako_sha512_hmac_pad192)
    add     x0, sp, #192
    add     x1, sp, #128
    bl      SYM(mako_sha512_hmac_compress64)
    add     x0, sp, #320
    add     x1, sp, #192
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)

    sub     x23, x23, #1
.Lpb_iter:
    cbz     x23, .Lpb_done
    sub     x23, x23, #1
    add     x0, sp, #192
    add     x1, sp, #64
    bl      SYM(mako_sha512_hmac_compress64)
    add     x0, sp, #192
    add     x1, sp, #128
    bl      SYM(mako_sha512_hmac_compress64)
    add     x0, sp, #320
    add     x1, sp, #192
    bl      SYM(mako_sha512_xor64)
    b       .Lpb_iter

.Lpb_done:
    mov     x0, x19
    add     x1, sp, #320
    mov     x2, #64
    bl      SYM(mako_sha256_copy_bytes)
    add     x0, sp, #64
    mov     x1, #532
    bl      SYM(mako_sha256_zero_bytes)
.Lpb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #624
    ret
FN_END mako_pbkdf2_hmac_sha512_block

/* void mako_pbkdf2_hmac_sha512(u8 *dk, u64 dklen, const u8 *pw, u64 pwlen,
 *     const u8 *salt, u64 slen, u32 iterations).
 * RFC 2898 PBKDF2-HMAC-SHA512 supporting arbitrary derived key lengths. */
FN_BEGIN mako_pbkdf2_hmac_sha512
    cbz     x1, .Lpbm_empty
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* tmp[64] at [sp, #96..#159] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     w25, w6
    mov     x26, #1

.Lpbm_loop:
    cbz     x20, .Lpbm_done
    add     x0, sp, #96
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     w5, w26
    mov     w6, w25
    bl      SYM(mako_pbkdf2_hmac_sha512_block)
    mov     x27, #64
    cmp     x20, x27
    csel    x27, x20, x27, lo
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, x27
    bl      SYM(mako_sha256_copy_bytes)
    add     x19, x19, x27
    sub     x20, x20, x27
    add     x26, x26, #1
    b       .Lpbm_loop

.Lpbm_done:
    add     x0, sp, #96
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
.Lpbm_empty:
    ret
FN_END mako_pbkdf2_hmac_sha512
