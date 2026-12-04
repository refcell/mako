/* Pure AArch64 constant-time ChaCha20, Poly1305, and ChaCha20-Poly1305 AEAD (RFC 8439).
 *
 * All operations are constant-time (branchless ARX, 64-bit radix-2^64 Poly1305 mod 2^130-5
 * with single branchless final reduction, constant-time 16-byte tag verification) and zeroize
 * all sensitive stack temporaries before returning.
 *
 * Poly1305Ctx layout (64 bytes, 8-byte aligned):
 *   #0  h0 (u64), #8 h1 (u64), #16 h2 (u64)   [accumulator H = h0 + h1*2^64 + h2*2^128]
 *   #24 r0 (u64), #32 r1 (u64)                [clamped 128-bit r]
 *   #40 s0 (u64), #48 s1 (u64)                [128-bit one-time pad s]
 *   #56 reserved (u64)
 *
 * Register ABI (AAPCS64):
 *   void mako_xor_bytes(u8 *dst, const u8 *a, const u8 *b, u64 n)
 *   u64  mako_ct_eq16(const u8 a[16], const u8 b[16]) -> 1 iff equal
 *   void mako_chacha20_qround(u32 st[16], u64 ia, u64 ib, u64 ic, u64 id)
 *   void mako_chacha20_double_round(u32 st[16])
 *   void mako_chacha20_block(u8 out64[64], const u8 key32[32], u32 ctr, const u8 nonce12[12])
 *   void mako_chacha20_xor(u8 *out, const u8 *in, u64 len, const u8 key32[32],
 *                          u32 ctr, const u8 nonce12[12])
 *   void mako_poly1305_init(Poly1305Ctx *ctx, const u8 key32[32])
 *   void mako_poly1305_block(Poly1305Ctx *ctx, const u8 blk16[16], u64 pad)
 *   void mako_poly1305_update_padded(Poly1305Ctx *ctx, const u8 *data, u64 len, u64 zero_pad)
 *   void mako_poly1305_finish(u8 tag16[16], Poly1305Ctx *ctx)
 *   void mako_poly1305(u8 tag16[16], const u8 key32[32], const u8 *msg, u64 mlen)
 *   void mako_chacha20_poly1305_tag(u8 tag16[16], const u8 otk32[32],
 *                                   const u8 *aad, u64 alen, const u8 *ct, u64 clen)
 *   void mako_chacha20_poly1305_seal(u8 *ct, u8 tag16[16], const u8 key32[32],
 *                                    const u8 nonce12[12], const u8 *aad, u64 alen,
 *                                    const u8 *pt, u64 plen)
 *   i64  mako_chacha20_poly1305_open(u8 *pt, const u8 key32[32], const u8 nonce12[12],
 *                                    const u8 *aad, u64 alen, const u8 *ct, u64 clen,
 *                                    const u8 tag16[16])
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_chacha20_sigma)
SYM(mako_chacha20_sigma):
    .ascii "expand 32-byte k"

.text

/* void mako_xor_bytes(u8 *dst, const u8 *a, const u8 *b, u64 n). Alias-safe. */
FN_BEGIN mako_xor_bytes
    mov     x4, #0
.Lcc_xb_words:
    sub     x5, x3, x4
    cmp     x5, #8
    b.lo    .Lcc_xb_tail
    ldr     x6, [x1, x4]
    ldr     x7, [x2, x4]
    eor     x6, x6, x7
    str     x6, [x0, x4]
    add     x4, x4, #8
    b       .Lcc_xb_words
.Lcc_xb_tail:
    cmp     x4, x3
    b.hs    .Lcc_xb_done
    ldrb    w6, [x1, x4]
    ldrb    w7, [x2, x4]
    eor     w6, w6, w7
    strb    w6, [x0, x4]
    add     x4, x4, #1
    b       .Lcc_xb_tail
.Lcc_xb_done:
    ret
FN_END mako_xor_bytes

/* u64 mako_ct_eq16(const u8 a[16], const u8 b[16]) -> 1 iff equal (constant-time). */
FN_BEGIN mako_ct_eq16
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x2, x2, x3
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_ct_eq16

/* void mako_chacha20_qround(u32 st[16], u64 ia, u64 ib, u64 ic, u64 id). */
FN_BEGIN mako_chacha20_qround
    ldr     w5, [x0, x1, lsl #2]
    ldr     w6, [x0, x2, lsl #2]
    ldr     w7, [x0, x3, lsl #2]
    ldr     w8, [x0, x4, lsl #2]

    add     w5, w5, w6
    eor     w8, w8, w5
    ror     w8, w8, #16

    add     w7, w7, w8
    eor     w6, w6, w7
    ror     w6, w6, #20

    add     w5, w5, w6
    eor     w8, w8, w5
    ror     w8, w8, #24

    add     w7, w7, w8
    eor     w6, w6, w7
    ror     w6, w6, #25

    str     w5, [x0, x1, lsl #2]
    str     w6, [x0, x2, lsl #2]
    str     w7, [x0, x3, lsl #2]
    str     w8, [x0, x4, lsl #2]
    ret
FN_END mako_chacha20_qround

/* void mako_chacha20_double_round(u32 st[16]). 4 column + 4 diagonal quarter-rounds. */
FN_BEGIN mako_chacha20_double_round
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0

    mov     x1, #0
    mov     x2, #4
    mov     x3, #8
    mov     x4, #12
    bl      SYM(mako_chacha20_qround)
    mov     x0, x19
    mov     x1, #1
    mov     x2, #5
    mov     x3, #9
    mov     x4, #13
    bl      SYM(mako_chacha20_qround)
    mov     x0, x19
    mov     x1, #2
    mov     x2, #6
    mov     x3, #10
    mov     x4, #14
    bl      SYM(mako_chacha20_qround)
    mov     x0, x19
    mov     x1, #3
    mov     x2, #7
    mov     x3, #11
    mov     x4, #15
    bl      SYM(mako_chacha20_qround)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #5
    mov     x3, #10
    mov     x4, #15
    bl      SYM(mako_chacha20_qround)
    mov     x0, x19
    mov     x1, #1
    mov     x2, #6
    mov     x3, #11
    mov     x4, #12
    bl      SYM(mako_chacha20_qround)
    mov     x0, x19
    mov     x1, #2
    mov     x2, #7
    mov     x3, #8
    mov     x4, #13
    bl      SYM(mako_chacha20_qround)
    mov     x0, x19
    mov     x1, #3
    mov     x2, #4
    mov     x3, #9
    mov     x4, #14
    bl      SYM(mako_chacha20_qround)

    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_chacha20_double_round

/* void mako_chacha20_block_scalar(u8 out64[64], const u8 key32[32], u32 ctr,
 *                                 const u8 nonce12[12]). Scalar reference path. */
FN_BEGIN mako_chacha20_block_scalar
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* init=#32(64), work=#96(64) */
    mov     x19, x0

    ADR_PAGE(x4, SYM(mako_chacha20_sigma))
    ADD_PAGEOFF(x4, SYM(mako_chacha20_sigma))
    ldp     x5, x6, [x4, #0]
    stp     x5, x6, [sp, #32]
    stp     x5, x6, [sp, #96]

    ldp     x5, x6, [x1, #0]
    ldp     x7, x8, [x1, #16]
    stp     x5, x6, [sp, #48]
    stp     x7, x8, [sp, #64]
    stp     x5, x6, [sp, #112]
    stp     x7, x8, [sp, #128]

    str     w2, [sp, #80]
    str     w2, [sp, #144]
    ldr     w5, [x3, #0]
    ldr     w6, [x3, #4]
    ldr     w7, [x3, #8]
    str     w5, [sp, #84]
    str     w6, [sp, #88]
    str     w7, [sp, #92]
    str     w5, [sp, #148]
    str     w6, [sp, #152]
    str     w7, [sp, #156]

    mov     x20, #10
.Lcc_blk_rounds:
    add     x0, sp, #96
    bl      SYM(mako_chacha20_double_round)
    subs    x20, x20, #1
    b.ne    .Lcc_blk_rounds

    mov     x20, #0
.Lcc_blk_add:
    cmp     x20, #16
    b.hs    .Lcc_blk_zero
    add     x3, sp, #32
    add     x4, sp, #96
    ldr     w5, [x3, x20, lsl #2]
    ldr     w6, [x4, x20, lsl #2]
    add     w5, w5, w6
    str     w5, [x19, x20, lsl #2]
    add     x20, x20, #1
    b       .Lcc_blk_add

.Lcc_blk_zero:
    add     x0, sp, #32
    mov     x1, #128
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_chacha20_block_scalar

/* void mako_chacha20_block(u8 out64[64], const u8 key32[32], u32 ctr,
 *                          const u8 nonce12[12]). Dispatches to 1-block NEON fast path. */
FN_BEGIN mako_chacha20_block
    b       SYM(mako_chacha20_block_neon)
FN_END mako_chacha20_block

/* void mako_chacha20_xor(u8 *out, const u8 *in, u64 len, const u8 key32[32],
 *                        u32 ctr, const u8 nonce12[12]). Alias-safe. */
FN_BEGIN mako_chacha20_xor
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* ks=#80(64) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     w23, w4
    mov     x24, x5

.Lcc_xor_loop4:
    cmp     x21, #256
    b.lo    .Lcc_xor_loop
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     w3, w23
    mov     x4, x24
    bl      SYM(mako_chacha20_x4_xor_256)
    add     x19, x19, #256
    add     x20, x20, #256
    sub     x21, x21, #256
    add     w23, w23, #4
    b       .Lcc_xor_loop4

.Lcc_xor_loop:
    cbz     x21, .Lcc_xor_done
    add     x0, sp, #80
    mov     x1, x22
    mov     w2, w23
    mov     x3, x24
    bl      SYM(mako_chacha20_block)

    mov     x25, #64
    cmp     x21, x25
    csel    x25, x21, x25, lo

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    mov     x3, x25
    bl      SYM(mako_xor_bytes)

    add     x19, x19, x25
    add     x20, x20, x25
    sub     x21, x21, x25
    add     w23, w23, #1
    b       .Lcc_xor_loop

.Lcc_xor_done:
    add     x0, sp, #80
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_chacha20_xor

/* void mako_poly1305_init(Poly1305Ctx *ctx, const u8 key32[32]). */
FN_BEGIN mako_poly1305_init
    stp     xzr, xzr, [x0, #0]
    str     xzr, [x0, #16]

    ldp     x2, x3, [x1, #0]
    movz    x4, #0xffff
    movk    x4, #0x0fff, lsl #16
    movk    x4, #0xfffc, lsl #32
    movk    x4, #0x0fff, lsl #48
    and     x2, x2, x4
    movz    x5, #0xfffc
    movk    x5, #0x0fff, lsl #16
    movk    x5, #0xfffc, lsl #32
    movk    x5, #0x0fff, lsl #48
    and     x3, x3, x5
    stp     x2, x3, [x0, #24]

    ldp     x6, x7, [x1, #16]
    stp     x6, x7, [x0, #40]
    str     xzr, [x0, #56]
    ret
FN_END mako_poly1305_init

/* void mako_poly1305_block(Poly1305Ctx *ctx, const u8 blk16[16], u64 pad).
 * Constant-time 64-bit limb step: h = ((h + blk + pad*2^128) * r) mod (2^130 - 5),
 * preserving h2 <= 4 and h < 2*(2^130 - 5). */
FN_BEGIN mako_poly1305_block
    ldp     x3, x4, [x0, #0]
    ldr     x5, [x0, #16]
    ldp     x6, x7, [x1, #0]
    adds    x3, x3, x6
    adcs    x4, x4, x7
    adc     x5, x5, x2

    ldp     x6, x7, [x0, #24]
    add     x8, x7, x7, lsr #2          /* s1 = (r1 / 4) * 5 */

    mul     x9, x3, x6                  /* d0 = h0*r0 + h1*s1 */
    umulh   x10, x3, x6
    mul     x11, x4, x8
    umulh   x12, x4, x8
    adds    x9, x9, x11
    adc     x10, x10, x12

    mul     x11, x3, x7                 /* d1 = h0*r1 + h1*r0 + h2*s1 + d0_hi */
    umulh   x12, x3, x7
    mul     x13, x4, x6
    umulh   x14, x4, x6
    mul     x15, x5, x8
    mul     x16, x5, x6
    adds    x11, x11, x13
    adc     x12, x12, x14
    adds    x11, x11, x15
    adc     x12, x12, xzr
    adds    x11, x11, x10
    adc     x12, x12, xzr
    add     x12, x12, x16               /* d2 = d1_hi + h2*r0 */

    and     x5, x12, #3
    lsr     x12, x12, #2
    add     x12, x12, x12, lsl #2       /* c = (d2 >> 2) * 5 */
    adds    x3, x9, x12
    adcs    x4, x11, xzr
    adc     x5, x5, xzr

    stp     x3, x4, [x0, #0]
    str     x5, [x0, #16]
    ret
FN_END mako_poly1305_block

/* (x0, x1, x2) = mako_poly1305_fold_x2(u64 p0..p4 in x0..x4)
 * Folds 5-limb 261-bit sum S = p0 + p1*2^64 + p2*2^128 + p3*2^192 + p4*2^256 (p4 <= 31)
 * mod (2^130 - 5), returning (h0, h1, h2) in (x0, x1, x2) with h2 <= 4. Zero stack frame. */
FN_BEGIN mako_poly1305_fold_x2
    and     x5,  x2,  #3                /* h2' = p2 & 3 */
    extr    x6,  x3,  x2,  #2           /* u0 = (p2 >> 2) | (p3 << 62) */
    extr    x7,  x4,  x3,  #2           /* u1 = (p3 >> 2) | (p4 << 62) */
    lsr     x8,  x4,  #2                /* u2 = p4 >> 2 */
    lsl     x9,  x6,  #2                /* v0 = u0 << 2 */
    extr    x10, x7,  x6,  #62          /* v1 = (u0 >> 62) | (u1 << 2) */
    extr    x11, x8,  x7,  #62          /* v2 = (u1 >> 62) | (u2 << 2) */
    adds    x0,  x0,  x6                /* + U */
    adcs    x1,  x1,  x7
    adc     x5,  x5,  x8
    adds    x0,  x0,  x9                /* + 4*U */
    adcs    x1,  x1,  x10
    adc     x5,  x5,  x11
    lsr     x6,  x5,  #2                /* final partial fold: h2 <= 4 */
    and     x2,  x5,  #3
    add     x6,  x6,  x6, lsl #2        /* c = (h2' >> 2) * 5 */
    adds    x0,  x0,  x6
    adcs    x1,  x1,  xzr
    adc     x2,  x2,  xzr
    ret
FN_END mako_poly1305_fold_x2

/* void mako_poly1305_update_padded(Poly1305Ctx *ctx, const u8 *data, u64 len,
 *                                  u64 zero_pad).
 * If zero_pad == 0: RFC 8439 Poly1305 tail (append 0x01, pad=0).
 * If zero_pad != 0: RFC 8439 AEAD tail (zero-pad to 16B, pad=1). */
FN_BEGIN mako_poly1305_update_padded
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* tmp16=#48(16) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    lsr     x2, x21, #5
    cbz     x2, .Lp13_upd_loop
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_poly1305_blocks_x2)
    and     x3, x21, #~31
    add     x20, x20, x3
    and     x21, x21, #31
.Lp13_upd_loop:
    cmp     x21, #16
    b.lo    .Lp13_upd_tail
    mov     x0, x19
    mov     x1, x20
    mov     x2, #1
    bl      SYM(mako_poly1305_block)
    add     x20, x20, #16
    sub     x21, x21, #16
    b       .Lp13_upd_loop

.Lp13_upd_tail:
    cbz     x21, .Lp13_upd_done
    stp     xzr, xzr, [sp, #48]
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_copy_bytes)
    cbnz    x22, .Lp13_upd_zpad
    add     x3, sp, #48
    mov     w4, #1
    strb    w4, [x3, x21]
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #0
    bl      SYM(mako_poly1305_block)
    b       .Lp13_upd_wipe

.Lp13_upd_zpad:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #1
    bl      SYM(mako_poly1305_block)

.Lp13_upd_wipe:
    stp     xzr, xzr, [sp, #48]

.Lp13_upd_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_poly1305_update_padded

/* void mako_poly1305_finish(u8 tag16[16], Poly1305Ctx *ctx).
 * Constant-time final mod (2^130-5), add s mod 2^128, wipe ctx. */
FN_BEGIN mako_poly1305_finish
    ldp     x2, x3, [x1, #0]
    ldr     x4, [x1, #16]

    adds    x5, x2, #5
    adcs    x6, x3, xzr
    adc     x7, x4, xzr
    lsr     x7, x7, #2
    cmp     x7, #0
    csel    x2, x5, x2, ne
    csel    x3, x6, x3, ne

    ldp     x8, x9, [x1, #40]
    adds    x2, x2, x8
    adc     x3, x3, x9
    stp     x2, x3, [x0, #0]

    stp     xzr, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    stp     xzr, xzr, [x1, #32]
    stp     xzr, xzr, [x1, #48]
    ret
FN_END mako_poly1305_finish

/* void mako_poly1305(u8 tag16[16], const u8 key32[32], const u8 *msg, u64 mlen). */
FN_BEGIN mako_poly1305
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* ctx=#48(64) */
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3

    add     x0, sp, #48
    bl      SYM(mako_poly1305_init)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    mov     x3, #0
    bl      SYM(mako_poly1305_update_padded)
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_poly1305_finish)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_poly1305

/* void mako_chacha20_poly1305_tag(u8 tag16[16], const u8 otk32[32],
 *                                 const u8 *aad, u64 alen, const u8 *ct, u64 clen). */
FN_BEGIN mako_chacha20_poly1305_tag
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* ctx=#64(64), lens=#128(16) */
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x5

    add     x0, sp, #64
    bl      SYM(mako_poly1305_init)

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    mov     x3, #1
    bl      SYM(mako_poly1305_update_padded)

    add     x0, sp, #64
    mov     x1, x22
    mov     x2, x23
    mov     x3, #1
    bl      SYM(mako_poly1305_update_padded)

    stp     x21, x23, [sp, #128]
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, #1
    bl      SYM(mako_poly1305_block)

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_poly1305_finish)
    stp     xzr, xzr, [sp, #128]

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_chacha20_poly1305_tag

/* void mako_chacha20_poly1305_seal(u8 *ct, u8 tag16[16], const u8 key32[32],
 *                                  const u8 nonce12[12], const u8 *aad, u64 alen,
 *                                  const u8 *pt, u64 plen). Alias-safe (ct == pt). */
FN_BEGIN mako_chacha20_poly1305_seal
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* otk=#80(64) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x26, x7

    add     x0, sp, #80
    mov     x1, x21
    mov     w2, #0
    mov     x3, x22
    bl      SYM(mako_chacha20_block)

    mov     x0, x19
    mov     x1, x25
    mov     x2, x26
    mov     x3, x21
    mov     w4, #1
    mov     x5, x22
    bl      SYM(mako_chacha20_xor)

    mov     x0, x20
    add     x1, sp, #80
    mov     x2, x23
    mov     x3, x24
    mov     x4, x19
    mov     x5, x26
    bl      SYM(mako_chacha20_poly1305_tag)

    add     x0, sp, #80
    mov     x1, #64
    bl      SYM(mako_sha256_zero_bytes)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_chacha20_poly1305_seal

/* i64 mako_chacha20_poly1305_open(u8 *pt, const u8 key32[32], const u8 nonce12[12],
 *                                 const u8 *aad, u64 alen, const u8 *ct, u64 clen,
 *                                 const u8 tag16[16]).
 * Verify-then-decrypt with constant-time tag comparison. Returns MAKO_OK or MAKO_ERR_CRYPTO. */
FN_BEGIN mako_chacha20_poly1305_open
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* otk=#80(64), exp_tag=#144(16) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x26, x7

    add     x0, sp, #80
    mov     x1, x20
    mov     w2, #0
    mov     x3, x21
    bl      SYM(mako_chacha20_block)

    add     x0, sp, #144
    add     x1, sp, #80
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_chacha20_poly1305_tag)

    add     x0, sp, #144
    mov     x1, x26
    bl      SYM(mako_ct_eq16)
    cbz     x0, .Lcc_open_bad

    mov     x0, x19
    mov     x1, x24
    mov     x2, x25
    mov     x3, x20
    mov     w4, #1
    mov     x5, x21
    bl      SYM(mako_chacha20_xor)
    mov     x26, #MAKO_OK
    b       .Lcc_open_wipe

.Lcc_open_bad:
    mov     x26, #MAKO_ERR_CRYPTO

.Lcc_open_wipe:
    add     x0, sp, #80
    mov     x1, #80
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x26
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_chacha20_poly1305_open
