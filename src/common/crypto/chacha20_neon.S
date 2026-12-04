/* 4-block parallel vertical NEON SIMD and 1-block horizontal NEON ChaCha20 (RFC 8439).
 *
 * All kernels use exclusively caller-saved NEON registers (v0..v7, v16..v31), leaving
 * callee-saved d8..d15 completely untouched with zero stack spills on hot round loops.
 *
 * Constant-time (branchless ARX, zero data-dependent branches or memory accesses).
 *
 * Register ABI (AAPCS64):
 *   void mako_chacha20_x1_dround(void)
 *     in/out: v0..v3 = 4x4 state rows, v19 = mako_chacha20_rot8_tbl; clobbers v16
 *   void mako_chacha20_block_neon(u8 out64[64], const u8 key32[32], u32 ctr,
 *                                 const u8 nonce12[12])
 *   void mako_chacha20_x4_col_round(void)
 *     in/out: v0..v7, v16..v23 = 16 vertical 4-lane state words, v28 = rot8_tbl;
 *     clobbers v24..v27
 *   void mako_chacha20_x4_diag_round(void)
 *     in/out: v0..v7, v16..v23 = 16 vertical 4-lane state words, v28 = rot8_tbl;
 *     clobbers v24..v27
 *   void mako_chacha20_x4_store_row(u8 *out_row, const u8 *in_row)
 *     in: v24..v27 = 4 vertical state+init words; transposes 4x4 -> 4 blocks, XORs with
 *     in_row[0, 64, 128, 192], stores to out_row[0, 64, 128, 192]. Clobbers v24..v31.
 *   void mako_chacha20_x4_xor_256(u8 *out, const u8 *in, const u8 key32[32],
 *                                 u32 ctr, const u8 nonce12[12])
 */
#include "mako/abi.inc"

SECTION_RODATA
.p2align 4
.globl SYM(mako_chacha20_rot8_tbl)
SYM(mako_chacha20_rot8_tbl):
    /* Byte-shuffle mask for 32-bit rotl(w, 8) across four little-endian u32 lanes. */
    .byte 3,0,1,2, 7,4,5,6, 11,8,9,10, 15,12,13,14
.globl SYM(mako_chacha20_ctr_inc)
SYM(mako_chacha20_ctr_inc):
    .word 0, 1, 2, 3
.Lccn_sigma:
    .ascii "expand 32-byte k"

.text

/* One horizontal 1-block ChaCha20 double-round on v0..v3 (v19 = rot8_tbl, scratch v16). */
FN_BEGIN mako_chacha20_x1_dround
    /* Column round: (0,4,8,12), (1,5,9,13), (2,6,10,14), (3,7,11,15) */
    add     v0.4s, v0.4s, v1.4s
    eor     v3.16b, v3.16b, v0.16b
    rev32   v3.8h, v3.8h
    add     v2.4s, v2.4s, v3.4s
    eor     v1.16b, v1.16b, v2.16b
    shl     v16.4s, v1.4s, #12
    sri     v16.4s, v1.4s, #20
    add     v0.4s, v0.4s, v16.4s
    eor     v3.16b, v3.16b, v0.16b
    tbl     v3.16b, {v3.16b}, v19.16b
    add     v2.4s, v2.4s, v3.4s
    eor     v16.16b, v16.16b, v2.16b
    shl     v1.4s, v16.4s, #7
    sri     v1.4s, v16.4s, #25

    /* Align diagonals: row1 <<< 1, row2 <<< 2, row3 <<< 3 words */
    ext     v1.16b, v1.16b, v1.16b, #4
    ext     v2.16b, v2.16b, v2.16b, #8
    ext     v3.16b, v3.16b, v3.16b, #12

    /* Diagonal round: (0,5,10,15), (1,6,11,12), (2,7,8,13), (3,4,9,14) */
    add     v0.4s, v0.4s, v1.4s
    eor     v3.16b, v3.16b, v0.16b
    rev32   v3.8h, v3.8h
    add     v2.4s, v2.4s, v3.4s
    eor     v1.16b, v1.16b, v2.16b
    shl     v16.4s, v1.4s, #12
    sri     v16.4s, v1.4s, #20
    add     v0.4s, v0.4s, v16.4s
    eor     v3.16b, v3.16b, v0.16b
    tbl     v3.16b, {v3.16b}, v19.16b
    add     v2.4s, v2.4s, v3.4s
    eor     v16.16b, v16.16b, v2.16b
    shl     v1.4s, v16.4s, #7
    sri     v1.4s, v16.4s, #25

    /* Restore canonical row alignment */
    ext     v1.16b, v1.16b, v1.16b, #12
    ext     v2.16b, v2.16b, v2.16b, #8
    ext     v3.16b, v3.16b, v3.16b, #4
    ret
FN_END mako_chacha20_x1_dround

/* void mako_chacha20_block_neon(u8 out64[64], const u8 key32[32], u32 ctr,
 *                               const u8 nonce12[12]). */
FN_BEGIN mako_chacha20_block_neon
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0

    ADR_PAGE(x4, .Lccn_sigma)
    ADD_PAGEOFF(x4, .Lccn_sigma)
    ldr     q0, [x4]
    ldp     q1, q2, [x1]
    ldr     w5, [x3, #0]
    ldr     w6, [x3, #4]
    ldr     w7, [x3, #8]
    ins     v3.s[0], w2
    ins     v3.s[1], w5
    ins     v3.s[2], w6
    ins     v3.s[3], w7

    mov     v4.16b, v0.16b
    mov     v5.16b, v1.16b
    mov     v6.16b, v2.16b
    mov     v7.16b, v3.16b

    ADR_PAGE(x4, SYM(mako_chacha20_rot8_tbl))
    ADD_PAGEOFF(x4, SYM(mako_chacha20_rot8_tbl))
    ldr     q19, [x4]

    mov     x20, #10
.Lcc1_rounds:
    bl      SYM(mako_chacha20_x1_dround)
    subs    x20, x20, #1
    b.ne    .Lcc1_rounds

    add     v0.4s, v0.4s, v4.4s
    add     v1.4s, v1.4s, v5.4s
    add     v2.4s, v2.4s, v6.4s
    add     v3.4s, v3.4s, v7.4s
    stp     q0, q1, [x19, #0]
    stp     q2, q3, [x19, #32]

    /* Zeroize key copies in caller-saved vector registers. */
    eor     v5.16b, v5.16b, v5.16b
    eor     v6.16b, v6.16b, v6.16b
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_chacha20_block_neon

/* 4-block vertical NEON column round on v0..v7, v16..v23 (v28 = rot8_tbl, scratch v24..v27).
 * Columns: (v0,v4,v16,v20), (v1,v5,v17,v21), (v2,v6,v18,v22), (v3,v7,v19,v23). */
FN_BEGIN mako_chacha20_x4_col_round
    add     v0.4s, v0.4s, v4.4s
    add     v1.4s, v1.4s, v5.4s
    add     v2.4s, v2.4s, v6.4s
    add     v3.4s, v3.4s, v7.4s
    eor     v20.16b, v20.16b, v0.16b
    eor     v21.16b, v21.16b, v1.16b
    eor     v22.16b, v22.16b, v2.16b
    eor     v23.16b, v23.16b, v3.16b
    rev32   v20.8h, v20.8h
    rev32   v21.8h, v21.8h
    rev32   v22.8h, v22.8h
    rev32   v23.8h, v23.8h

    add     v16.4s, v16.4s, v20.4s
    add     v17.4s, v17.4s, v21.4s
    add     v18.4s, v18.4s, v22.4s
    add     v19.4s, v19.4s, v23.4s
    eor     v4.16b, v4.16b, v16.16b
    eor     v5.16b, v5.16b, v17.16b
    eor     v6.16b, v6.16b, v18.16b
    eor     v7.16b, v7.16b, v19.16b
    shl     v24.4s, v4.4s, #12
    shl     v25.4s, v5.4s, #12
    shl     v26.4s, v6.4s, #12
    shl     v27.4s, v7.4s, #12
    sri     v24.4s, v4.4s, #20
    sri     v25.4s, v5.4s, #20
    sri     v26.4s, v6.4s, #20
    sri     v27.4s, v7.4s, #20

    add     v0.4s, v0.4s, v24.4s
    add     v1.4s, v1.4s, v25.4s
    add     v2.4s, v2.4s, v26.4s
    add     v3.4s, v3.4s, v27.4s
    eor     v20.16b, v20.16b, v0.16b
    eor     v21.16b, v21.16b, v1.16b
    eor     v22.16b, v22.16b, v2.16b
    eor     v23.16b, v23.16b, v3.16b
    tbl     v20.16b, {v20.16b}, v28.16b
    tbl     v21.16b, {v21.16b}, v28.16b
    tbl     v22.16b, {v22.16b}, v28.16b
    tbl     v23.16b, {v23.16b}, v28.16b

    add     v16.4s, v16.4s, v20.4s
    add     v17.4s, v17.4s, v21.4s
    add     v18.4s, v18.4s, v22.4s
    add     v19.4s, v19.4s, v23.4s
    eor     v24.16b, v24.16b, v16.16b
    eor     v25.16b, v25.16b, v17.16b
    eor     v26.16b, v26.16b, v18.16b
    eor     v27.16b, v27.16b, v19.16b
    shl     v4.4s, v24.4s, #7
    shl     v5.4s, v25.4s, #7
    shl     v6.4s, v26.4s, #7
    shl     v7.4s, v27.4s, #7
    sri     v4.4s, v24.4s, #25
    sri     v5.4s, v25.4s, #25
    sri     v6.4s, v26.4s, #25
    sri     v7.4s, v27.4s, #25
    ret
FN_END mako_chacha20_x4_col_round

/* 4-block vertical NEON diagonal round on v0..v7, v16..v23 (v28 = rot8_tbl, scratch v24..v27).
 * Diagonals: (v0,v5,v18,v23), (v1,v6,v19,v20), (v2,v7,v16,v21), (v3,v4,v17,v22). */
FN_BEGIN mako_chacha20_x4_diag_round
    add     v0.4s, v0.4s, v5.4s
    add     v1.4s, v1.4s, v6.4s
    add     v2.4s, v2.4s, v7.4s
    add     v3.4s, v3.4s, v4.4s
    eor     v23.16b, v23.16b, v0.16b
    eor     v20.16b, v20.16b, v1.16b
    eor     v21.16b, v21.16b, v2.16b
    eor     v22.16b, v22.16b, v3.16b
    rev32   v23.8h, v23.8h
    rev32   v20.8h, v20.8h
    rev32   v21.8h, v21.8h
    rev32   v22.8h, v22.8h

    add     v18.4s, v18.4s, v23.4s
    add     v19.4s, v19.4s, v20.4s
    add     v16.4s, v16.4s, v21.4s
    add     v17.4s, v17.4s, v22.4s
    eor     v5.16b, v5.16b, v18.16b
    eor     v6.16b, v6.16b, v19.16b
    eor     v7.16b, v7.16b, v16.16b
    eor     v4.16b, v4.16b, v17.16b
    shl     v24.4s, v5.4s, #12
    shl     v25.4s, v6.4s, #12
    shl     v26.4s, v7.4s, #12
    shl     v27.4s, v4.4s, #12
    sri     v24.4s, v5.4s, #20
    sri     v25.4s, v6.4s, #20
    sri     v26.4s, v7.4s, #20
    sri     v27.4s, v4.4s, #20

    add     v0.4s, v0.4s, v24.4s
    add     v1.4s, v1.4s, v25.4s
    add     v2.4s, v2.4s, v26.4s
    add     v3.4s, v3.4s, v27.4s
    eor     v23.16b, v23.16b, v0.16b
    eor     v20.16b, v20.16b, v1.16b
    eor     v21.16b, v21.16b, v2.16b
    eor     v22.16b, v22.16b, v3.16b
    tbl     v23.16b, {v23.16b}, v28.16b
    tbl     v20.16b, {v20.16b}, v28.16b
    tbl     v21.16b, {v21.16b}, v28.16b
    tbl     v22.16b, {v22.16b}, v28.16b

    add     v18.4s, v18.4s, v23.4s
    add     v19.4s, v19.4s, v20.4s
    add     v16.4s, v16.4s, v21.4s
    add     v17.4s, v17.4s, v22.4s
    eor     v24.16b, v24.16b, v18.16b
    eor     v25.16b, v25.16b, v19.16b
    eor     v26.16b, v26.16b, v16.16b
    eor     v27.16b, v27.16b, v17.16b
    shl     v5.4s, v24.4s, #7
    shl     v6.4s, v25.4s, #7
    shl     v7.4s, v26.4s, #7
    shl     v4.4s, v27.4s, #7
    sri     v5.4s, v24.4s, #25
    sri     v6.4s, v25.4s, #25
    sri     v7.4s, v26.4s, #25
    sri     v4.4s, v27.4s, #25
    ret
FN_END mako_chacha20_x4_diag_round

/* Transpose 4 vertical words in v24..v27 into 4 blocks, XOR with in_row[0,64,128,192],
 * and store to out_row[0,64,128,192]. Preserves v0..v23 and all GPRs. */
FN_BEGIN mako_chacha20_x4_store_row
    trn1    v28.4s, v24.4s, v25.4s
    trn2    v29.4s, v24.4s, v25.4s
    trn1    v30.4s, v26.4s, v27.4s
    trn2    v31.4s, v26.4s, v27.4s
    trn1    v24.2d, v28.2d, v30.2d
    trn1    v25.2d, v29.2d, v31.2d
    trn2    v26.2d, v28.2d, v30.2d
    trn2    v27.2d, v29.2d, v31.2d
    ldr     q28, [x1, #0]
    ldr     q29, [x1, #64]
    ldr     q30, [x1, #128]
    ldr     q31, [x1, #192]
    eor     v24.16b, v24.16b, v28.16b
    eor     v25.16b, v25.16b, v29.16b
    eor     v26.16b, v26.16b, v30.16b
    eor     v27.16b, v27.16b, v31.16b
    str     q24, [x0, #0]
    str     q25, [x0, #64]
    str     q26, [x0, #128]
    str     q27, [x0, #192]
    ret
FN_END mako_chacha20_x4_store_row

/* void mako_chacha20_x4_xor_256(u8 *out, const u8 *in, const u8 key32[32],
 *                               u32 ctr, const u8 nonce12[12]).
 * Computes 4 consecutive ChaCha20 blocks (ctr..ctr+3) in parallel via vertical NEON SIMD
 * and XORs 256 bytes from `in` into `out` (safe for out == in or disjoint buffers). */
FN_BEGIN mako_chacha20_x4_xor_256
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     w22, w3
    mov     x23, x4

    ADR_PAGE(x5, .Lccn_sigma)
    ADD_PAGEOFF(x5, .Lccn_sigma)
    ld4r    {v0.4s, v1.4s, v2.4s, v3.4s}, [x5]
    ld4r    {v4.4s, v5.4s, v6.4s, v7.4s}, [x21]
    add     x6, x21, #16
    ld4r    {v16.4s, v17.4s, v18.4s, v19.4s}, [x6]
    ADR_PAGE(x7, SYM(mako_chacha20_rot8_tbl))
    ADD_PAGEOFF(x7, SYM(mako_chacha20_rot8_tbl))
    ldp     q28, q29, [x7]
    dup     v20.4s, w22
    add     v20.4s, v20.4s, v29.4s
    ld3r    {v21.4s, v22.4s, v23.4s}, [x23]

    mov     x24, #10
.Lcc4_rounds:
    bl      SYM(mako_chacha20_x4_col_round)
    bl      SYM(mako_chacha20_x4_diag_round)
    subs    x24, x24, #1
    b.ne    .Lcc4_rounds

    /* Row 0 (sigma) */
    ADR_PAGE(x5, .Lccn_sigma)
    ADD_PAGEOFF(x5, .Lccn_sigma)
    ld4r    {v24.4s, v25.4s, v26.4s, v27.4s}, [x5]
    add     v24.4s, v24.4s, v0.4s
    add     v25.4s, v25.4s, v1.4s
    add     v26.4s, v26.4s, v2.4s
    add     v27.4s, v27.4s, v3.4s
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_chacha20_x4_store_row)

    /* Row 1 (key[0..15]) */
    ld4r    {v24.4s, v25.4s, v26.4s, v27.4s}, [x21]
    add     v24.4s, v24.4s, v4.4s
    add     v25.4s, v25.4s, v5.4s
    add     v26.4s, v26.4s, v6.4s
    add     v27.4s, v27.4s, v7.4s
    add     x0, x19, #16
    add     x1, x20, #16
    bl      SYM(mako_chacha20_x4_store_row)

    /* Row 2 (key[16..31]) */
    add     x6, x21, #16
    ld4r    {v24.4s, v25.4s, v26.4s, v27.4s}, [x6]
    add     v24.4s, v24.4s, v16.4s
    add     v25.4s, v25.4s, v17.4s
    add     v26.4s, v26.4s, v18.4s
    add     v27.4s, v27.4s, v19.4s
    add     x0, x19, #32
    add     x1, x20, #32
    bl      SYM(mako_chacha20_x4_store_row)

    /* Row 3 (ctr..ctr+3, nonce[0..11]) */
    ADR_PAGE(x7, SYM(mako_chacha20_ctr_inc))
    ADD_PAGEOFF(x7, SYM(mako_chacha20_ctr_inc))
    ldr     q29, [x7]
    dup     v24.4s, w22
    add     v24.4s, v24.4s, v29.4s
    ld3r    {v25.4s, v26.4s, v27.4s}, [x23]
    add     v24.4s, v24.4s, v20.4s
    add     v25.4s, v25.4s, v21.4s
    add     v26.4s, v26.4s, v22.4s
    add     v27.4s, v27.4s, v23.4s
    add     x0, x19, #48
    add     x1, x20, #48
    bl      SYM(mako_chacha20_x4_store_row)

    /* Zeroize key-derived state registers */
    eor     v4.16b, v4.16b, v4.16b
    eor     v5.16b, v5.16b, v5.16b
    eor     v6.16b, v6.16b, v6.16b
    eor     v7.16b, v7.16b, v7.16b
    eor     v16.16b, v16.16b, v16.16b
    eor     v17.16b, v17.16b, v17.16b
    eor     v18.16b, v18.16b, v18.16b
    eor     v19.16b, v19.16b, v19.16b

    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_chacha20_x4_xor_256
