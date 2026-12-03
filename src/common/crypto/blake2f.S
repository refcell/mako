/* Pure AArch64 BLAKE2b F compression (RFC 7693) and EIP-152 EVM precompile 0x09.
 *
 * Register ABI (AAPCS64):
 *   void mako_blake2f_g4(u64 *pa, u64 *pb, u64 *pc, u64 *pd, u64 x, u64 y)
 *   void mako_blake2f_half_col(u64 v[16], const u64 m[16], u64 sig_lo)
 *   void mako_blake2f_half_diag(u64 v[16], const u64 m[16], u64 sig_hi)
 *   void mako_blake2f_round(u64 v[16], const u64 m[16], const u8 sigma[16])
 *   void mako_blake2f_finalize(u64 dst[8], const u64 orig[8], const u64 v[16])
 *   void mako_blake2f_compress(u64 h[8], const u64 m[16], u64 t0, u64 t1, u64 f, u32 rounds)
 *   i64  mako_blake2f_precompile(u8 out[64], const u8 *in, u64 in_len)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
.p2align 3
.globl SYM(mako_blake2f_iv)
SYM(mako_blake2f_iv):
    .quad 0x6a09e667f3bcc908, 0xbb67ae8584caa73b
    .quad 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1
    .quad 0x510e527fade682d1, 0x9b05688c2b3e6c1f
    .quad 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179

.p2align 3
.globl SYM(mako_blake2f_sigma)
SYM(mako_blake2f_sigma):
    .byte  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15
    .byte 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3
    .byte 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4
    .byte  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8
    .byte  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13
    .byte  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9
    .byte 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11
    .byte 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10
    .byte  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5
    .byte 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0

/* void mako_blake2f_g4(u64 *pa, u64 *pb, u64 *pc, u64 *pd, u64 x, u64 y).
 * Exact RFC 7693 BLAKE2b mixing function G with rotations (32, 24, 16, 63). */
FN_BEGIN mako_blake2f_g4
    ldr     x6, [x0]
    ldr     x7, [x1]
    ldr     x8, [x2]
    ldr     x9, [x3]

    add     x6, x6, x7
    add     x6, x6, x4
    eor     x9, x9, x6
    ror     x9, x9, #32
    add     x8, x8, x9
    eor     x7, x7, x8
    ror     x7, x7, #24

    add     x6, x6, x7
    add     x6, x6, x5
    eor     x9, x9, x6
    ror     x9, x9, #16
    add     x8, x8, x9
    eor     x7, x7, x8
    ror     x7, x7, #63

    str     x6, [x0]
    str     x7, [x1]
    str     x8, [x2]
    str     x9, [x3]
    ret
FN_END mako_blake2f_g4

/* void mako_blake2f_half_col(u64 v[16], const u64 m[16], u64 sig_lo).
 * Column mixing step: 4 parallel G calls using 8 message indices packed in sig_lo. */
FN_BEGIN mako_blake2f_half_col
    and     x12, x2, #15
    ldr     x4, [x1, x12, lsl #3]
    ubfx    x12, x2, #8, #4
    ldr     x5, [x1, x12, lsl #3]
    ubfx    x12, x2, #16, #4
    ldr     x6, [x1, x12, lsl #3]
    ubfx    x12, x2, #24, #4
    ldr     x7, [x1, x12, lsl #3]
    ubfx    x12, x2, #32, #4
    ldr     x8, [x1, x12, lsl #3]
    ubfx    x12, x2, #40, #4
    ldr     x9, [x1, x12, lsl #3]
    ubfx    x12, x2, #48, #4
    ldr     x10, [x1, x12, lsl #3]
    ubfx    x12, x2, #56, #4
    ldr     x11, [x1, x12, lsl #3]

    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x4
    mov     x21, x5
    mov     x22, x6
    mov     x23, x7
    mov     x24, x8
    mov     x25, x9
    mov     x26, x10
    mov     x27, x11

    /* G(v, 0, 4, 8, 12, m[s0], m[s1]) */
    mov     x0, x19
    add     x1, x19, #32
    add     x2, x19, #64
    add     x3, x19, #96
    mov     x4, x20
    mov     x5, x21
    bl      SYM(mako_blake2f_g4)

    /* G(v, 1, 5, 9, 13, m[s2], m[s3]) */
    add     x0, x19, #8
    add     x1, x19, #40
    add     x2, x19, #72
    add     x3, x19, #104
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_blake2f_g4)

    /* G(v, 2, 6, 10, 14, m[s4], m[s5]) */
    add     x0, x19, #16
    add     x1, x19, #48
    add     x2, x19, #80
    add     x3, x19, #112
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_blake2f_g4)

    /* G(v, 3, 7, 11, 15, m[s6], m[s7]) */
    add     x0, x19, #24
    add     x1, x19, #56
    add     x2, x19, #88
    add     x3, x19, #120
    mov     x4, x26
    mov     x5, x27
    bl      SYM(mako_blake2f_g4)

    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_blake2f_half_col

/* void mako_blake2f_half_diag(u64 v[16], const u64 m[16], u64 sig_hi).
 * Diagonal mixing step: 4 parallel G calls using 8 message indices packed in sig_hi. */
FN_BEGIN mako_blake2f_half_diag
    and     x12, x2, #15
    ldr     x4, [x1, x12, lsl #3]
    ubfx    x12, x2, #8, #4
    ldr     x5, [x1, x12, lsl #3]
    ubfx    x12, x2, #16, #4
    ldr     x6, [x1, x12, lsl #3]
    ubfx    x12, x2, #24, #4
    ldr     x7, [x1, x12, lsl #3]
    ubfx    x12, x2, #32, #4
    ldr     x8, [x1, x12, lsl #3]
    ubfx    x12, x2, #40, #4
    ldr     x9, [x1, x12, lsl #3]
    ubfx    x12, x2, #48, #4
    ldr     x10, [x1, x12, lsl #3]
    ubfx    x12, x2, #56, #4
    ldr     x11, [x1, x12, lsl #3]

    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x4
    mov     x21, x5
    mov     x22, x6
    mov     x23, x7
    mov     x24, x8
    mov     x25, x9
    mov     x26, x10
    mov     x27, x11

    /* G(v, 0, 5, 10, 15, m[s8], m[s9]) */
    mov     x0, x19
    add     x1, x19, #40
    add     x2, x19, #80
    add     x3, x19, #120
    mov     x4, x20
    mov     x5, x21
    bl      SYM(mako_blake2f_g4)

    /* G(v, 1, 6, 11, 12, m[s10], m[s11]) */
    add     x0, x19, #8
    add     x1, x19, #48
    add     x2, x19, #88
    add     x3, x19, #96
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_blake2f_g4)

    /* G(v, 2, 7, 8, 13, m[s12], m[s13]) */
    add     x0, x19, #16
    add     x1, x19, #56
    add     x2, x19, #64
    add     x3, x19, #104
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_blake2f_g4)

    /* G(v, 3, 4, 9, 14, m[s14], m[s15]) */
    add     x0, x19, #24
    add     x1, x19, #32
    add     x2, x19, #72
    add     x3, x19, #112
    mov     x4, x26
    mov     x5, x27
    bl      SYM(mako_blake2f_g4)

    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_blake2f_half_diag

/* void mako_blake2f_round(u64 v[16], const u64 m[16], const u8 sigma[16]). */
FN_BEGIN mako_blake2f_round
    ldp     x3, x4, [x2, #0]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4

    mov     x2, x3
    bl      SYM(mako_blake2f_half_col)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_blake2f_half_diag)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_blake2f_round

/* void mako_blake2f_finalize(u64 dst[8], const u64 orig[8], const u64 v[16]).
 * Computes dst[i] = orig[i] ^ v[i] ^ v[i+8] for i in 0..7 (all reads before stores). */
FN_BEGIN mako_blake2f_finalize
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x1, #32]
    ldp     x9, x10, [x1, #48]
    ldp     x11, x12, [x2, #0]
    eor     x3, x3, x11
    eor     x4, x4, x12
    ldp     x11, x12, [x2, #16]
    eor     x5, x5, x11
    eor     x6, x6, x12
    ldp     x11, x12, [x2, #32]
    eor     x7, x7, x11
    eor     x8, x8, x12
    ldp     x11, x12, [x2, #48]
    eor     x9, x9, x11
    eor     x10, x10, x12
    ldp     x11, x12, [x2, #64]
    eor     x3, x3, x11
    eor     x4, x4, x12
    ldp     x11, x12, [x2, #80]
    eor     x5, x5, x11
    eor     x6, x6, x12
    ldp     x11, x12, [x2, #96]
    eor     x7, x7, x11
    eor     x8, x8, x12
    ldp     x11, x12, [x2, #112]
    eor     x9, x9, x11
    eor     x10, x10, x12
    stp     x3, x4, [x0, #0]
    stp     x5, x6, [x0, #16]
    stp     x7, x8, [x0, #32]
    stp     x9, x10, [x0, #48]
    ret
FN_END mako_blake2f_finalize

/* void mako_blake2f_compress(u64 h[8], const u64 m[16], u64 t0, u64 t1, u64 f, u32 rounds).
 * Constant-time f mask (-f = 0 or ~0), arbitrary u32 rounds with SIGMA[r % 10]. */
FN_BEGIN mako_blake2f_compress
    /* Preload h[0..7] before stack writes. */
    ldp     x6, x7, [x0, #0]
    ldp     x8, x9, [x0, #16]
    ldp     x10, x11, [x0, #32]
    ldp     x12, x13, [x0, #48]
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* v[16] at [sp,#64], orig_h[8] at [sp,#192] */
    mov     x19, x0                    /* h */
    mov     x20, x1                    /* m */
    mov     w21, w5                    /* rounds (zero-extended u32) */
    mov     x22, #0                    /* sigma row index in 0..9 */

    stp     x6, x7, [sp, #64]
    stp     x8, x9, [sp, #80]
    stp     x10, x11, [sp, #96]
    stp     x12, x13, [sp, #112]
    stp     x6, x7, [sp, #192]
    stp     x8, x9, [sp, #208]
    stp     x10, x11, [sp, #224]
    stp     x12, x13, [sp, #240]

    /* Initialize v[8..15] = IV[0..7] with t0, t1, and constant-time f mask. */
    ADR_PAGE(x14, SYM(mako_blake2f_iv))
    ADD_PAGEOFF(x14, SYM(mako_blake2f_iv))
    ldp     x6, x7, [x14, #0]
    ldp     x8, x9, [x14, #16]
    ldp     x10, x11, [x14, #32]
    ldp     x12, x13, [x14, #48]
    eor     x10, x10, x2               /* v[12] ^= t0 */
    eor     x11, x11, x3               /* v[13] ^= t1 */
    sub     x15, xzr, x4               /* 0 if f==0, ~0 if f==1 */
    eor     x12, x12, x15              /* v[14] ^= mask */
    stp     x6, x7, [sp, #128]
    stp     x8, x9, [sp, #144]
    stp     x10, x11, [sp, #160]
    stp     x12, x13, [sp, #176]

    ADR_PAGE(x23, SYM(mako_blake2f_sigma))
    ADD_PAGEOFF(x23, SYM(mako_blake2f_sigma))
.Lb2f_loop:
    cbz     x21, .Lb2f_done
    add     x0, sp, #64
    mov     x1, x20
    add     x2, x23, x22, lsl #4
    bl      SYM(mako_blake2f_round)
    add     x22, x22, #1
    cmp     x22, #10
    csel    x22, xzr, x22, eq
    sub     x21, x21, #1
    b       .Lb2f_loop

.Lb2f_done:
    mov     x0, x19
    add     x1, sp, #192
    add     x2, sp, #64
    bl      SYM(mako_blake2f_finalize)

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_blake2f_compress

/* i64 mako_blake2f_precompile(u8 out[64], const u8 *in, u64 in_len).
 * EIP-152 EVM precompile 0x09: requires in_len == 213 and in[212] in {0, 1}. */
FN_BEGIN mako_blake2f_precompile
    cmp     x2, #213
    b.ne    .Lb2f_err
    ldrb    w4, [x1, #212]
    cmp     w4, #1
    b.hi    .Lb2f_err

    /* Load rounds (BE u32), h[0..7] (LE), t0/t1 (LE) before stack writes. */
    ldr     w5, [x1, #0]
    rev     w5, w5
    add     x14, x1, #4
    ldp     x6, x7, [x14, #0]
    ldp     x8, x9, [x14, #16]
    ldp     x10, x11, [x14, #32]
    ldp     x12, x13, [x14, #48]
    ldp     x2, x3, [x14, #192]

    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x6, x7, [x0, #0]
    stp     x8, x9, [x0, #16]
    stp     x10, x11, [x0, #32]
    stp     x12, x13, [x0, #48]
    add     x1, x1, #68                /* m[0..15] */
    bl      SYM(mako_blake2f_compress)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret

.Lb2f_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_blake2f_precompile
