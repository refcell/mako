/* Pure AArch64 RIPEMD-160 (ISO/IEC 10118-3) and EVM precompile 0x03.
 *
 * Register ABI (AAPCS64):
 *   void mako_ripemd160_step(u32 st[5], u32 xw, u32 k, u32 s, u32 fn_id)
 *   void mako_ripemd160_group4(u32 st[5], const u32 blk[16], u64 rs4, u32 k, u32 fn_id)
 *   void mako_ripemd160_group16(u32 st[5], const u32 blk[16], const u64 rs[4], u32 k, u32 fn_id)
 *   void mako_ripemd160_compress(u32 state[5], const u8 block[64])
 *   void mako_ripemd160_compress_blocks(u32 state[5], const u8 *data, u64 nblocks)
 *   void mako_ripemd160_init(Ripemd160Ctx *ctx)
 *   void mako_ripemd160_update(Ripemd160Ctx *ctx, const u8 *data, u64 len)
 *   void mako_ripemd160_final(Ripemd160Ctx *ctx, u8 out[20])
 *   void mako_ripemd160(u8 out[20], const u8 *data, u64 len)
 *   void mako_ripemd160_precompile(u8 out32[32], const u8 *data, u64 len)
 */
#include "mako/abi.inc"
#include "mako/layout.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_ripemd160_iv)
SYM(mako_ripemd160_iv):
    .word 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0

.p2align 3
.globl SYM(mako_ripemd160_kl)
SYM(mako_ripemd160_kl):
    .word 0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e

.p2align 3
.globl SYM(mako_ripemd160_kr)
SYM(mako_ripemd160_kr):
    .word 0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000

/* Interleaved (r_i, s_i) byte pairs for 80 left rounds (160 bytes = 20 x u64). */
.p2align 3
.globl SYM(mako_ripemd160_rsl)
SYM(mako_ripemd160_rsl):
    .byte  0,11,  1,14,  2,15,  3,12,  4, 5,  5, 8,  6, 7,  7, 9
    .byte  8,11,  9,13, 10,14, 11,15, 12, 6, 13, 7, 14, 9, 15, 8
    .byte  7, 7,  4, 6, 13, 8,  1,13, 10,11,  6, 9, 15, 7,  3,15
    .byte 12, 7,  0,12,  9,15,  5, 9,  2,11, 14, 7, 11,13,  8,12
    .byte  3,11, 10,13, 14, 6,  4, 7,  9,14, 15, 9,  8,13,  1,15
    .byte  2,14,  7, 8,  0,13,  6, 6, 13, 5, 11,12,  5, 7, 12, 5
    .byte  1,11,  9,12, 11,14, 10,15,  0,14,  8,15, 12, 9,  4, 8
    .byte 13, 9,  3,14,  7, 5, 15, 6, 14, 8,  5, 6,  6, 5,  2,12
    .byte  4, 9,  0,15,  5, 5,  9,11,  7, 6, 12, 8,  2,13, 10,12
    .byte 14, 5,  1,12,  3,13,  8,14, 11,11,  6, 8, 15, 5, 13, 6

/* Interleaved (r_i, s_i) byte pairs for 80 right rounds (160 bytes = 20 x u64). */
.p2align 3
.globl SYM(mako_ripemd160_rsr)
SYM(mako_ripemd160_rsr):
    .byte  5, 8, 14, 9,  7, 9,  0,11,  9,13,  2,15, 11,15,  4, 5
    .byte 13, 7,  6, 7, 15, 8,  8,11,  1,14, 10,14,  3,12, 12, 6
    .byte  6, 9, 11,13,  3,15,  7, 7,  0,12, 13, 8,  5, 9, 10,11
    .byte 14, 7, 15, 7,  8,12, 12, 7,  4, 6,  9,15,  1,13,  2,11
    .byte 15, 9,  5, 7,  1,15,  3,11,  7, 8, 14, 6,  6, 6,  9,14
    .byte 11,12,  8,13, 12, 5,  2,14, 10,13,  0,13,  4, 7, 13, 5
    .byte  8,15,  6, 5,  4, 8,  1,11,  3,14, 11,14, 15, 6,  0,14
    .byte  5, 6, 12, 9,  2,12, 13, 9,  9,12,  7, 5, 10,15, 14, 8
    .byte 12, 8, 15, 5, 10,12,  4, 9,  1,12,  5, 5,  8,14,  7, 6
    .byte  6, 8,  2,13, 13, 6, 14, 5,  0,15,  3,13,  9,11, 11,11

/* void mako_ripemd160_step(u32 st[5], u32 xw, u32 k, u32 s, u32 fn_id).
 * Executes one RIPEMD-160 round step with boolean function f_{fn_id} (fn_id in 0..4). */
FN_BEGIN mako_ripemd160_step
    ldp     w5, w6, [x0, #0]           /* a, b */
    ldp     w7, w8, [x0, #8]           /* c, d */
    ldr     w9, [x0, #16]              /* e */

    cbz     w4, .Lrmd_f0
    cmp     w4, #1
    b.eq    .Lrmd_f1
    cmp     w4, #2
    b.eq    .Lrmd_f2
    cmp     w4, #3
    b.eq    .Lrmd_f3
    /* f4(b, c, d) = b ^ (c | ~d) */
    orn     w10, w7, w8
    eor     w10, w6, w10
    b       .Lrmd_f_done
.Lrmd_f0:
    /* f0(b, c, d) = b ^ c ^ d */
    eor     w10, w6, w7
    eor     w10, w10, w8
    b       .Lrmd_f_done
.Lrmd_f1:
    /* f1(b, c, d) = (b & c) | (~b & d) */
    and     w10, w6, w7
    bic     w11, w8, w6
    orr     w10, w10, w11
    b       .Lrmd_f_done
.Lrmd_f2:
    /* f2(b, c, d) = (b | ~c) ^ d */
    orn     w10, w6, w7
    eor     w10, w10, w8
    b       .Lrmd_f_done
.Lrmd_f3:
    /* f3(b, c, d) = (b & d) | (c & ~d) */
    and     w10, w6, w8
    bic     w11, w7, w8
    orr     w10, w10, w11
.Lrmd_f_done:
    add     w5, w5, w10
    add     w5, w5, w1
    add     w5, w5, w2
    sub     w11, wzr, w3               /* 32 - s mod 32 -> rotl32(v, s) */
    rorv    w5, w5, w11
    add     w5, w5, w9                 /* t = rotl32(a + f + xw + k, s) + e */
    ror     w7, w7, #22                /* rotl32(c, 10) */

    /* (a', b', c', d', e') = (e, t, b, rotl32(c, 10), d) */
    stp     w9, w5, [x0, #0]
    stp     w6, w7, [x0, #8]
    str     w8, [x0, #16]
    ret
FN_END mako_ripemd160_step

/* void mako_ripemd160_group4(u32 st[5], const u32 blk[16], u64 rs4, u32 k, u32 fn_id).
 * Executes 4 RIPEMD-160 steps using packed 8-byte (r0,s0..r3,s3) in x2. */
FN_BEGIN mako_ripemd160_group4
    /* Preload all 4 message words from blk before stack writes for zero alias queries. */
    and     x9, x2, #15
    ldr     w5, [x1, x9, lsl #2]
    ubfx    x9, x2, #16, #4
    ldr     w6, [x1, x9, lsl #2]
    ubfx    x9, x2, #32, #4
    ldr     w7, [x1, x9, lsl #2]
    ubfx    x9, x2, #48, #4
    ldr     w8, [x1, x9, lsl #2]

    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                    /* st */
    mov     x20, x2                    /* rs4 */
    mov     w21, w3                    /* k */
    mov     w22, w4                    /* fn_id */
    orr     x23, x5, x6, lsl #32       /* xw0 | (xw1 << 32) */
    orr     x24, x7, x8, lsl #32       /* xw2 | (xw3 << 32) */

    mov     x0, x19
    mov     w1, w23
    mov     w2, w21
    ubfx    x3, x20, #8, #8
    mov     w4, w22
    bl      SYM(mako_ripemd160_step)

    mov     x0, x19
    lsr     x1, x23, #32
    mov     w2, w21
    ubfx    x3, x20, #24, #8
    mov     w4, w22
    bl      SYM(mako_ripemd160_step)

    mov     x0, x19
    mov     w1, w24
    mov     w2, w21
    ubfx    x3, x20, #40, #8
    mov     w4, w22
    bl      SYM(mako_ripemd160_step)

    mov     x0, x19
    lsr     x1, x24, #32
    mov     w2, w21
    ubfx    x3, x20, #56, #8
    mov     w4, w22
    bl      SYM(mako_ripemd160_step)

    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ripemd160_group4

/* void mako_ripemd160_group16(u32 st[5], const u32 blk[16], const u64 rs[4], u32 k, u32 fn). */
FN_BEGIN mako_ripemd160_group16
    ldp     x5, x6, [x2, #0]
    ldp     x7, x8, [x2, #16]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                    /* st */
    mov     x20, x1                    /* blk */
    mov     w21, w3                    /* k */
    mov     w22, w4                    /* fn_id */
    mov     x23, x5
    mov     x24, x6
    mov     x25, x7
    mov     x26, x8

    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     w3, w21
    mov     w4, w22
    bl      SYM(mako_ripemd160_group4)

    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    mov     w3, w21
    mov     w4, w22
    bl      SYM(mako_ripemd160_group4)

    mov     x0, x19
    mov     x1, x20
    mov     x2, x25
    mov     w3, w21
    mov     w4, w22
    bl      SYM(mako_ripemd160_group4)

    mov     x0, x19
    mov     x1, x20
    mov     x2, x26
    mov     w3, w21
    mov     w4, w22
    bl      SYM(mako_ripemd160_group4)

    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ripemd160_group16

/* void mako_ripemd160_compress(u32 state[5], const u8 block[64]). */
FN_BEGIN mako_ripemd160_compress
    /* Preload state[0..4] before stack writes. */
    ldp     w2, w3, [x0, #0]
    ldp     w4, w5, [x0, #8]
    ldr     w6, [x0, #16]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* left[5] at [sp,#64], right[5] at [sp,#88], orig[5] at [sp,#112] */
    mov     x19, x0
    mov     x20, x1
    stp     w2, w3, [sp, #64]
    stp     w4, w5, [sp, #72]
    str     w6, [sp, #80]
    stp     w2, w3, [sp, #88]
    stp     w4, w5, [sp, #96]
    str     w6, [sp, #104]
    stp     w2, w3, [sp, #112]
    stp     w4, w5, [sp, #120]
    str     w6, [sp, #128]

    /* Left line: 5 groups with fn_id = 0, 1, 2, 3, 4. */
    ADR_PAGE(x21, SYM(mako_ripemd160_rsl))
    ADD_PAGEOFF(x21, SYM(mako_ripemd160_rsl))
    ADR_PAGE(x22, SYM(mako_ripemd160_kl))
    ADD_PAGEOFF(x22, SYM(mako_ripemd160_kl))
    mov     x23, #0
.Lrmd_left_grp:
    add     x0, sp, #64
    mov     x1, x20
    add     x2, x21, x23, lsl #5
    ldr     w3, [x22, x23, lsl #2]
    mov     w4, w23
    bl      SYM(mako_ripemd160_group16)
    add     x23, x23, #1
    cmp     x23, #5
    b.lo    .Lrmd_left_grp

    /* Right line: 5 groups with fn_id = 4, 3, 2, 1, 0. */
    ADR_PAGE(x21, SYM(mako_ripemd160_rsr))
    ADD_PAGEOFF(x21, SYM(mako_ripemd160_rsr))
    ADR_PAGE(x22, SYM(mako_ripemd160_kr))
    ADD_PAGEOFF(x22, SYM(mako_ripemd160_kr))
    mov     x23, #0
.Lrmd_right_grp:
    add     x0, sp, #88
    mov     x1, x20
    add     x2, x21, x23, lsl #5
    ldr     w3, [x22, x23, lsl #2]
    mov     w4, #4
    sub     w4, w4, w23
    bl      SYM(mako_ripemd160_group16)
    add     x23, x23, #1
    cmp     x23, #5
    b.lo    .Lrmd_right_grp

    /* Feed-forward combine from stack (left[5], right[5], orig[5]). */
    ldp     w2, w3, [sp, #64]          /* al, bl */
    ldp     w4, w5, [sp, #72]          /* cl, dl */
    ldr     w6, [sp, #80]              /* el */
    ldp     w7, w8, [sp, #88]          /* ar, br */
    ldp     w9, w10, [sp, #96]         /* cr, dr */
    ldr     w11, [sp, #104]            /* er */
    ldp     w12, w13, [sp, #112]       /* h0, h1 */
    ldp     w14, w15, [sp, #120]       /* h2, h3 */
    ldr     w16, [sp, #128]            /* h4 */

    add     w13, w13, w4
    add     w13, w13, w10              /* new h0 = h1 + cl + dr */
    add     w14, w14, w5
    add     w14, w14, w11              /* new h1 = h2 + dl + er */
    add     w15, w15, w6
    add     w15, w15, w7               /* new h2 = h3 + el + ar */
    add     w16, w16, w2
    add     w16, w16, w8               /* new h3 = h4 + al + br */
    add     w12, w12, w3
    add     w12, w12, w9               /* new h4 = h0 + bl + cr */

    mov     x0, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    stp     w13, w14, [x0, #0]
    stp     w15, w16, [x0, #8]
    str     w12, [x0, #16]
    ret
FN_END mako_ripemd160_compress

/* void mako_ripemd160_compress_blocks(u32 state[5], const u8 *data, u64 nblocks). */
FN_BEGIN mako_ripemd160_compress_blocks
    cbz     x2, .Lrmd_cb_empty
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Lrmd_cb_loop:
    cmp     x22, x21
    b.hs    .Lrmd_cb_done
    mov     x0, x19
    add     x1, x20, x22, lsl #6
    bl      SYM(mako_ripemd160_compress)
    add     x22, x22, #1
    b       .Lrmd_cb_loop
.Lrmd_cb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lrmd_cb_empty:
    ret
FN_END mako_ripemd160_compress_blocks

/* void mako_ripemd160_init(Ripemd160Ctx *ctx). */
FN_BEGIN mako_ripemd160_init
    ADR_PAGE(x1, SYM(mako_ripemd160_iv))
    ADD_PAGEOFF(x1, SYM(mako_ripemd160_iv))
    ldp     w2, w3, [x1, #0]
    ldp     w4, w5, [x1, #8]
    ldr     w6, [x1, #16]
    stp     w2, w3, [x0, #RIPEMD160_STATE_OFF]
    stp     w4, w5, [x0, #(RIPEMD160_STATE_OFF + 8)]
    str     w6, [x0, #(RIPEMD160_STATE_OFF + 16)]
    str     xzr, [x0, #RIPEMD160_LEN_OFF]
    ret
FN_END mako_ripemd160_init

/* void mako_ripemd160_update(Ripemd160Ctx *ctx, const u8 *data, u64 len). */
FN_BEGIN mako_ripemd160_update
    cbz     x2, .Lrmd_upd_empty
    ldr     x3, [x0, #RIPEMD160_LEN_OFF]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    and     x22, x3, #63
    add     x24, x3, x21

    cbz     x22, .Lrmd_upd_blocks
    mov     x3, #RIPEMD160_BLOCK_SIZE
    sub     x3, x3, x22
    cmp     x21, x3
    csel    x23, x21, x3, lo
    add     x0, x19, #RIPEMD160_BUF_OFF
    add     x0, x0, x22
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_sha256_copy_bytes)
    add     x20, x20, x23
    sub     x21, x21, x23
    add     x22, x22, x23
    cmp     x22, #RIPEMD160_BLOCK_SIZE
    b.lo    .Lrmd_upd_done
    mov     x0, x19
    add     x1, x19, #RIPEMD160_BUF_OFF
    bl      SYM(mako_ripemd160_compress)

.Lrmd_upd_blocks:
    lsr     x23, x21, #6
    cbz     x23, .Lrmd_upd_tail
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_ripemd160_compress_blocks)
    lsl     x3, x23, #6
    add     x20, x20, x3
    and     x21, x21, #63

.Lrmd_upd_tail:
    cbz     x21, .Lrmd_upd_done
    add     x0, x19, #RIPEMD160_BUF_OFF
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256_copy_bytes)

.Lrmd_upd_done:
    mov     x0, x19
    mov     x1, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x0, #RIPEMD160_LEN_OFF]
.Lrmd_upd_empty:
    ret
FN_END mako_ripemd160_update

/* void mako_ripemd160_final(Ripemd160Ctx *ctx, u8 out[20]). */
FN_BEGIN mako_ripemd160_final
    ldr     x2, [x0, #RIPEMD160_LEN_OFF]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    and     x22, x21, #63

    add     x0, x19, #RIPEMD160_BUF_OFF
    mov     x1, x22
    bl      SYM(mako_sha256_buf_set80)
    add     x22, x22, #1

    cmp     x22, #56
    b.ls    .Lrmd_fin_pad
    add     x0, x19, #RIPEMD160_BUF_OFF
    add     x0, x0, x22
    mov     x1, #RIPEMD160_BLOCK_SIZE
    sub     x1, x1, x22
    bl      SYM(mako_sha256_zero_bytes)
    mov     x0, x19
    add     x1, x19, #RIPEMD160_BUF_OFF
    bl      SYM(mako_ripemd160_compress)
    mov     x22, #0

.Lrmd_fin_pad:
    add     x0, x19, #RIPEMD160_BUF_OFF
    add     x0, x0, x22
    mov     x1, #56
    sub     x1, x1, x22
    bl      SYM(mako_sha256_zero_bytes)

    /* Little-endian 64-bit bit-length trailer at buf[56..63]. */
    lsl     x3, x21, #3
    str     x3, [x19, #(RIPEMD160_BUF_OFF + 56)]
    mov     x0, x19
    add     x1, x19, #RIPEMD160_BUF_OFF
    bl      SYM(mako_ripemd160_compress)

    ldp     w2, w3, [x19, #0]
    ldp     w4, w5, [x19, #8]
    ldr     w6, [x19, #16]
    mov     x0, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     w2, w3, [x0, #0]
    stp     w4, w5, [x0, #8]
    str     w6, [x0, #16]
    ret
FN_END mako_ripemd160_final

/* void mako_ripemd160(u8 out[20], const u8 *data, u64 len). */
FN_BEGIN mako_ripemd160
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    add     x0, sp, #48
    bl      SYM(mako_ripemd160_init)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ripemd160_update)
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_ripemd160_final)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_ripemd160

/* void mako_ripemd160_precompile(u8 out32[32], const u8 *data, u64 len).
 * Ethereum precompile 0x03: 12 leading zero bytes followed by 20-byte RIPEMD-160 digest. */
FN_BEGIN mako_ripemd160_precompile
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    str     xzr, [x0, #0]
    str     wzr, [x0, #8]
    add     x0, x0, #12
    bl      SYM(mako_ripemd160)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ripemd160_precompile
