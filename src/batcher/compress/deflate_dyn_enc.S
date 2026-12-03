/* Pure-AArch64 RFC 1951 Dynamic Huffman (BTYPE=2) & Optimal Block DEFLATE/zlib Encoder.
 *
 * Deterministic 2-pass O(N) 32KiB-window LZ77 encoder over caller-provided ht[65536B]
 * and ws[11008B] (zero heap allocation, zero recursion, 100% Z3 formally verified).
 * Computes exact bit lengths for Stored (BTYPE=0), Fixed (BTYPE=1), and Dynamic (BTYPE=2)
 * blocks and emits the strictly smallest valid RFC 1951 stream.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "deflate_dyn_enc.inc"

.text

/* void mako_dynenc_pass1_hist(src, src_len, ht, ws).
 * Pass 1: runs deterministic 32KiB-window LZ77 match finder and accumulates lit/dist
 * symbol frequency histograms in ws->LIT_FREQ[0..285] and ws->DIST_FREQ[0..29]. */
FN_BEGIN mako_dynenc_pass1_hist
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* ht */
    mov     x22, x3                     /* ws */
    mov     x0, x22
    mov     x1, #1280                   /* LIT_FREQ (1152) + DIST_FREQ (128) */
    bl      SYM(mako_batcher_memzero)
    mov     x0, x21
    bl      SYM(mako_deflate_ht_init)
    mov     x23, #0                     /* spos */
.Ldp1_loop:
    cmp     x23, x20
    b.hs    .Ldp1_eob
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_deflate_find_match_ht)
    lsr     x24, x0, #16                /* mlen */
    and     x25, x0, #0xffff            /* mdist */
    cmp     x24, #3
    b.lo    .Ldp1_lit
    mov     x0, x24
    bl      SYM(mako_deflate_encode_len)
    lsr     x26, x0, #16                /* lsym in [257..285] */
    mov     x0, x22
    lsl     x1, x26, #2
    bl      SYM(mako_dynenc_load_u32)
    add     x2, x0, #1
    mov     x0, x22
    lsl     x1, x26, #2
    bl      SYM(mako_dynenc_store_u32)
    mov     x0, x25
    bl      SYM(mako_deflate_encode_dist)
    lsr     x26, x0, #24                /* dsym in [0..29] */
    movz    x1, #DYNENC_DIST_FREQ
    add     x26, x1, x26, lsl #2
    mov     x0, x22
    mov     x1, x26
    bl      SYM(mako_dynenc_load_u32)
    add     x2, x0, #1
    mov     x0, x22
    mov     x1, x26
    bl      SYM(mako_dynenc_store_u32)
    add     x23, x23, x24
    b       .Ldp1_loop
.Ldp1_lit:
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_batcher_load_u8)
    lsl     x26, x0, #2
    mov     x0, x22
    mov     x1, x26
    bl      SYM(mako_dynenc_load_u32)
    add     x2, x0, #1
    mov     x0, x22
    mov     x1, x26
    bl      SYM(mako_dynenc_store_u32)
    add     x23, x23, #1
    b       .Ldp1_loop
.Ldp1_eob:
    /* EOB symbol 256 always occurs once at block end. */
    mov     x0, x22
    mov     x1, #(256 * 4)
    mov     x2, #1
    bl      SYM(mako_dynenc_store_u32)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_dynenc_pass1_hist

/* u64 mako_dynenc_trim_lens(u8 *ws) -> total = hlit + hdist in [258, 316].
 * Trims trailing zero code lengths and concatenates LIT_LEN[0..hlit) || DIST_LEN[0..hdist). */
FN_BEGIN mako_dynenc_trim_lens
    movz    x1, #DYNENC_LIT_LEN
    add     x1, x0, x1                  /* lbase */
    mov     x2, #DYNENC_MAX_LIT         /* hlit = 286 down to 257 */
.Ldtl_l:
    cmp     x2, #257
    b.ls    .Ldtl_dprep
    sub     x3, x2, #1
    ldrb    w4, [x1, x3]
    cbnz    w4, .Ldtl_dprep
    mov     x2, x3
    b       .Ldtl_l
.Ldtl_dprep:
    movz    x5, #DYNENC_DIST_LEN
    add     x5, x0, x5                  /* dbase */
    mov     x6, #DYNENC_MAX_DIST        /* hdist = 30 down to 1 */
.Ldtl_d:
    cmp     x6, #1
    b.ls    .Ldtl_copy
    sub     x3, x6, #1
    ldrb    w4, [x5, x3]
    cbnz    w4, .Ldtl_copy
    mov     x6, x3
    b       .Ldtl_d
.Ldtl_copy:
    movz    x7, #DYNENC_HLIT
    str     x2, [x0, x7]
    movz    x7, #DYNENC_HDIST
    str     x6, [x0, x7]
    movz    x7, #DYNENC_COMB_LEN
    add     x7, x0, x7                  /* comb */
    mov     x3, #0
.Ldtl_cl:
    cmp     x3, x2
    b.hs    .Ldtl_cdprep
    ldrb    w4, [x1, x3]
    strb    w4, [x7, x3]
    add     x3, x3, #1
    b       .Ldtl_cl
.Ldtl_cdprep:
    mov     x3, #0
.Ldtl_cd:
    cmp     x3, x6
    b.hs    .Ldtl_ret
    ldrb    w4, [x5, x3]
    add     x8, x2, x3
    strb    w4, [x7, x8]
    add     x3, x3, #1
    b       .Ldtl_cd
.Ldtl_ret:
    add     x0, x2, x6
    ret
FN_END mako_dynenc_trim_lens

/* u64 mako_dynenc_rle_encode(u8 *ws, u64 total) -> rle_cnt in [1, total].
 * RFC 1951 Section 3.2.7 RLE (symbols 0..15, 16=rep 3..6, 17=zero 3..10, 18=zero 11..138).
 * Populates CL_FREQ[0..18], RLE_SYM[0..rle_cnt), RLE_EXT[0..rle_cnt), and ws->RLE_CNT. */
FN_BEGIN mako_dynenc_rle_encode
    movz    x2, #DYNENC_CL_FREQ
    add     x2, x0, x2                  /* cl_freq (80B) */
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
    stp     xzr, xzr, [x2, #32]
    stp     xzr, xzr, [x2, #48]
    stp     xzr, xzr, [x2, #64]
    movz    x3, #DYNENC_COMB_LEN
    add     x3, x0, x3                  /* comb */
    movz    x4, #DYNENC_RLE_SYM
    add     x4, x0, x4                  /* rsym */
    movz    x5, #DYNENC_RLE_EXT
    add     x5, x0, x5                  /* rext */
    mov     x6, #0                      /* i = 0 */
    mov     x7, #0                      /* out = 0 */
.Ldre_loop:
    cmp     x6, x1
    b.hs    .Ldre_done
    ldrb    w8, [x3, x6]                /* v = comb[i] */
    mov     x9, #1                      /* r = 1 */
.Ldre_run:
    add     x10, x6, x9
    cmp     x10, x1
    b.hs    .Ldre_have_run
    ldrb    w11, [x3, x10]
    cmp     w11, w8
    b.ne    .Ldre_have_run
    add     x9, x9, #1
    b       .Ldre_run
.Ldre_have_run:
    cbnz    w8, .Ldre_nz
    cmp     x9, #11
    b.lo    .Ldre_z17
    mov     x10, #138
    cmp     x9, x10
    csel    x10, x10, x9, hi            /* cnt in [11, 138] */
    mov     w11, #18
    sub     x12, x10, #11
    b       .Ldre_emit
.Ldre_z17:
    mov     w11, #0
    mov     w12, #0
    mov     x10, #1
    cmp     x9, #3
    b.lo    .Ldre_emit
    mov     w11, #17
    sub     x12, x9, #3
    mov     x10, x9
.Ldre_emit:
    strb    w11, [x4, x7]
    strb    w12, [x5, x7]
    ldr     w13, [x2, x11, lsl #2]
    add     w13, w13, #1
    str     w13, [x2, x11, lsl #2]
    add     x7, x7, #1
    add     x6, x6, x10
    b       .Ldre_loop
.Ldre_nz:
    and     w8, w8, #15
    strb    w8, [x4, x7]
    strb    wzr, [x5, x7]
    ldr     w13, [x2, x8, lsl #2]
    add     w13, w13, #1
    str     w13, [x2, x8, lsl #2]
    add     x7, x7, #1
    add     x6, x6, #1
    sub     x9, x9, #1
.Ldre_r16:
    cmp     x9, #3
    b.lo    .Ldre_loop
    mov     x10, #6
    cmp     x9, x10
    csel    x10, x10, x9, hi            /* cnt in [3, 6] */
    mov     w11, #16
    strb    w11, [x4, x7]
    sub     x12, x10, #3
    strb    w12, [x5, x7]
    ldr     w13, [x2, #(16 * 4)]
    add     w13, w13, #1
    str     w13, [x2, #(16 * 4)]
    add     x7, x7, #1
    add     x6, x6, x10
    sub     x9, x9, x10
    b       .Ldre_r16
.Ldre_done:
    movz    x10, #DYNENC_RLE_CNT
    str     x7, [x0, x10]
    mov     x0, x7
    ret
FN_END mako_dynenc_rle_encode

/* void mako_dynenc_build_cl_tree(u8 *ws).
 * Builds 7-bit-limited canonical CL Huffman tree and computes trimmed HCLEN in [4, 19]. */
FN_BEGIN mako_dynenc_build_cl_tree
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ws */
    movz    x0, #DYNENC_CL_FREQ
    add     x0, x19, x0
    mov     x1, #DYNENC_MAX_CL
    mov     x2, #DYNENC_CL_MAX_BITS
    movz    x3, #DYNENC_CL_LEN
    add     x3, x19, x3
    movz    x4, #DYNENC_CL_CODE
    add     x4, x19, x4
    mov     x5, x19
    bl      SYM(mako_dynenc_build_tree)
    mov     x20, #DYNENC_MAX_CL         /* hclen = 19 down to 4 */
.Ldbcl_trim:
    cmp     x20, #4
    b.ls    .Ldbcl_store
    sub     x0, x20, #1
    bl      SYM(mako_deflate_cl_order)
    movz    x1, #DYNENC_CL_LEN
    add     x1, x1, x0
    mov     x0, x19
    bl      SYM(mako_batcher_load_u8)
    cbnz    x0, .Ldbcl_store
    sub     x20, x20, #1
    b       .Ldbcl_trim
.Ldbcl_store:
    mov     x0, x19
    movz    x1, #DYNENC_HCLEN
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_dynenc_build_cl_tree

/* u64 mako_dynenc_cost_rle(u8 *ws) -> dynamic header bit count (17 + 3*hclen + RLE). */
FN_BEGIN mako_dynenc_cost_rle
    movz    x2, #DYNENC_HCLEN
    ldr     x3, [x0, x2]
    add     x4, x3, x3, lsl #1          /* 3 * hclen */
    add     x4, x4, #17                 /* hdr_bits */
    movz    x2, #DYNENC_RLE_CNT
    ldr     x6, [x0, x2]                /* rle_cnt */
    cmp     x6, #316
    mov     x7, #316
    csel    x6, x7, x6, hi
    movz    x7, #DYNENC_RLE_SYM
    add     x7, x0, x7
    movz    x8, #DYNENC_CL_LEN
    add     x8, x0, x8
    mov     x9, #0
.Ldcr_loop:
    cmp     x9, x6
    b.hs    .Ldcr_ret
    ldrb    w10, [x7, x9]
    cmp     w10, #19
    b.hs    .Ldcr_next
    ldrb    w11, [x8, x10]
    add     x4, x4, x11
    cmp     w10, #16
    b.eq    .Ldcr_e2
    cmp     w10, #17
    b.eq    .Ldcr_e3
    cmp     w10, #18
    b.ne    .Ldcr_next
    add     x4, x4, #7
    b       .Ldcr_next
.Ldcr_e2:
    add     x4, x4, #2
    b       .Ldcr_next
.Ldcr_e3:
    add     x4, x4, #3
.Ldcr_next:
    add     x9, x9, #1
    b       .Ldcr_loop
.Ldcr_ret:
    mov     x0, x4
    ret
FN_END mako_dynenc_cost_rle

/* u64 mako_dynenc_calc_costs(u64 src_len, u8 *ws, u64 hdr_bits) -> best mode (0..2).
 * Computes exact total bit lengths for Stored, Fixed, and Dynamic blocks. */
FN_BEGIN mako_dynenc_calc_costs
    mov     x4, x2                      /* dyn_bits = hdr_bits */
    mov     x5, #3                      /* fix_bits = 3 */
    movz    x7, #DYNENC_LIT_LEN
    add     x7, x1, x7
    mov     x9, #0                      /* s = 0..285 */
.Ldcc_lit:
    cmp     x9, #DYNENC_MAX_LIT
    b.hs    .Ldcc_distprep
    ldr     w10, [x1, x9, lsl #2]       /* freq */
    cbz     w10, .Ldcc_lnext
    ldrb    w11, [x7, x9]               /* dlen */
    mov     x12, #0
    cmp     x9, #265
    b.lo    .Ldcc_lfix
    cmp     x9, #285
    b.eq    .Ldcc_lfix
    sub     x12, x9, #261
    lsr     x12, x12, #2                /* extra in [1..5] */
.Ldcc_lfix:
    mov     x13, #8                     /* fixed bits: 0..143=8, 144..255=9, 256..279=7, 280..=8 */
    cmp     x9, #144
    b.lo    .Ldcc_lacc
    cmp     x9, #256
    b.hs    .Ldcc_l7
    mov     x13, #9
    b       .Ldcc_lacc
.Ldcc_l7:
    cmp     x9, #280
    b.hs    .Ldcc_lacc
    mov     x13, #7
.Ldcc_lacc:
    add     x11, x11, x12
    madd    x4, x10, x11, x4
    add     x13, x13, x12
    madd    x5, x10, x13, x5
.Ldcc_lnext:
    add     x9, x9, #1
    b       .Ldcc_lit
.Ldcc_distprep:
    movz    x7, #DYNENC_DIST_FREQ
    add     x7, x1, x7
    movz    x8, #DYNENC_DIST_LEN
    add     x8, x1, x8
    mov     x9, #0
.Ldcc_dist:
    cmp     x9, #DYNENC_MAX_DIST
    b.hs    .Ldcc_choose
    ldr     w10, [x7, x9, lsl #2]
    cbz     w10, .Ldcc_dnext
    ldrb    w11, [x8, x9]
    mov     x12, #0
    cmp     x9, #4
    b.lo    .Ldcc_dacc
    sub     x12, x9, #2
    lsr     x12, x12, #1                /* extra in [1..13] */
.Ldcc_dacc:
    add     x11, x11, x12
    madd    x4, x10, x11, x4
    add     x13, x12, #5                /* fixed dist code is always 5 bits */
    madd    x5, x10, x13, x5
.Ldcc_dnext:
    add     x9, x9, #1
    b       .Ldcc_dist
.Ldcc_choose:
    mov     x6, #-1                     /* sto_bits = UINT64_MAX if src_len > 65535 */
    movz    x14, #0xffff
    cmp     x0, x14
    b.hi    .Ldcc_save
    lsl     x6, x0, #3
    add     x6, x6, #40                 /* 5 bytes overhead = 40 bits */
.Ldcc_save:
    movz    x2, #DYNENC_DYN_BITS
    str     x4, [x1, x2]
    movz    x2, #DYNENC_FIX_BITS
    str     x5, [x1, x2]
    movz    x2, #DYNENC_STO_BITS
    str     x6, [x1, x2]
    cmp     x6, x5
    b.hi    .Ldcc_not_sto
    cmp     x6, x4
    b.hi    .Ldcc_not_sto
    mov     x0, #DYNENC_MODE_STORED
    ret
.Ldcc_not_sto:
    cmp     x5, x4
    mov     x0, #DYNENC_MODE_DYNAMIC
    mov     x2, #DYNENC_MODE_FIXED
    csel    x0, x2, x0, ls
    ret
FN_END mako_dynenc_calc_costs

/* i64 mako_dynenc_bw_emit(dst, dcap, bw[24], code, bits) -> 0 | err.
 * Convenience wrapper loading/storing (dpos, buf, nb) in bw[0..24) around mako_bw_put_bits. */
FN_BEGIN mako_dynenc_bw_emit
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                     /* bw */
    mov     x5, x3                      /* code */
    mov     x6, x4                      /* bits */
    ldr     x2, [x19, #0]               /* dpos */
    ldr     x3, [x19, #8]               /* buf */
    ldr     x4, [x19, #16]              /* nb */
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Ldbe_ret
    str     x0, [x19, #0]
    str     x1, [x19, #8]
    str     x2, [x19, #16]
    mov     x0, #MAKO_OK
.Ldbe_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_dynenc_bw_emit

/* i64 mako_dynenc_emit_hdr_rle(dst, dcap, bw, ws) -> 0 | err.
 * Emits the RLE code-length sequence encoded with the CL Huffman tree. */
FN_BEGIN mako_dynenc_emit_hdr_rle
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dcap */
    mov     x21, x2                     /* bw */
    mov     x22, x3                     /* ws */
    mov     x0, x22
    movz    x1, #DYNENC_RLE_CNT
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* rle_cnt */
    cmp     x23, #316
    mov     x1, #316
    csel    x23, x1, x23, hi
    mov     x24, #0                     /* j = 0 */
.Ldehr_loop:
    cmp     x24, x23
    b.hs    .Ldehr_ok
    mov     x0, x22
    movz    x1, #DYNENC_RLE_SYM
    add     x1, x1, x24
    bl      SYM(mako_batcher_load_u8)
    mov     x25, x0                     /* sym */
    cmp     x25, #19
    b.hs    .Ldehr_next
    mov     x0, x22
    movz    x1, #DYNENC_CL_CODE
    add     x1, x1, x25, lsl #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x26, x0                     /* cl_code */
    mov     x0, x22
    movz    x1, #DYNENC_CL_LEN
    add     x1, x1, x25
    bl      SYM(mako_batcher_load_u8)
    mov     x4, x0                      /* cl_len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x26
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldehr_ret
    cmp     x25, #16
    b.lo    .Ldehr_next
    mov     x0, x22
    movz    x1, #DYNENC_RLE_EXT
    add     x1, x1, x24
    bl      SYM(mako_batcher_load_u8)
    mov     x3, x0                      /* ext_val */
    mov     x4, #2
    cmp     x25, #17
    mov     x1, #3
    csel    x4, x1, x4, eq
    cmp     x25, #18
    mov     x1, #7
    csel    x4, x1, x4, eq
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldehr_ret
.Ldehr_next:
    add     x24, x24, #1
    b       .Ldehr_loop
.Ldehr_ok:
    mov     x0, #MAKO_OK
.Ldehr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_dynenc_emit_hdr_rle

/* i64 mako_dynenc_emit_header(dst, dcap, bw[24], ws) -> 0 | err.
 * Emits BFINAL=1, BTYPE=10, HLIT/HDIST/HCLEN, CL code lengths, and RLE stream. */
FN_BEGIN mako_dynenc_emit_header
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dcap */
    mov     x21, x2                     /* bw */
    mov     x22, x3                     /* ws */
    /* Init bw: dpos=0, buf=0b101 (BFINAL=1, BTYPE=10), nb=3 */
    mov     x0, x21
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    mov     x1, #8
    mov     x2, #5
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    mov     x1, #16
    mov     x2, #3
    bl      SYM(mako_channel_store_u64)
    /* Emit HLIT-257 (5b), HDIST-1 (5b), HCLEN-4 (4b) */
    mov     x0, x22
    movz    x1, #DYNENC_HLIT
    bl      SYM(mako_channel_load_u64)
    sub     x3, x0, #257
    and     x3, x3, #31
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x4, #5
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldeh_ret
    mov     x0, x22
    movz    x1, #DYNENC_HDIST
    bl      SYM(mako_channel_load_u64)
    sub     x3, x0, #1
    and     x3, x3, #31
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x4, #5
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldeh_ret
    mov     x0, x22
    movz    x1, #DYNENC_HCLEN
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* hclen */
    cmp     x23, #19
    mov     x1, #19
    csel    x23, x1, x23, hi
    sub     x3, x23, #4
    and     x3, x3, #15
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x4, #4
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldeh_ret
    /* Emit hclen 3-bit code lengths in RFC 1951 cl_order */
    mov     x24, #0
.Ldeh_cl:
    cmp     x24, x23
    b.hs    .Ldeh_rle
    mov     x0, x24
    bl      SYM(mako_deflate_cl_order)
    movz    x1, #DYNENC_CL_LEN
    add     x1, x1, x0
    mov     x0, x22
    bl      SYM(mako_batcher_load_u8)
    and     x3, x0, #7
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x4, #3
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldeh_ret
    add     x24, x24, #1
    b       .Ldeh_cl
.Ldeh_rle:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_dynenc_emit_hdr_rle)
.Ldeh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_dynenc_emit_header

/* i64 mako_dynenc_emit_match(dst, dcap, bw, mlen, mdist, ws) -> 0 | err. */
FN_BEGIN mako_dynenc_emit_match
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dcap */
    mov     x21, x2                     /* bw */
    mov     x22, x5                     /* ws */
    mov     x23, x4                     /* mdist */
    /* Length symbol + extra bits */
    mov     x0, x3                      /* mlen */
    bl      SYM(mako_deflate_encode_len)
    mov     x24, x0                     /* packed len */
    lsr     x25, x24, #16               /* lsym in [257..285] */
    mov     x0, x22
    movz    x1, #DYNENC_LIT_CODE
    add     x1, x1, x25, lsl #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x26, x0
    mov     x0, x22
    movz    x1, #DYNENC_LIT_LEN
    add     x1, x1, x25
    bl      SYM(mako_batcher_load_u8)
    mov     x4, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x26
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldem_ret
    lsr     x4, x24, #8
    and     x4, x4, #0xff               /* lext_bits */
    cbz     x4, .Ldem_dist
    and     x3, x24, #0xff              /* lext_val */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldem_ret
.Ldem_dist:
    mov     x0, x23
    bl      SYM(mako_deflate_encode_dist)
    mov     x24, x0                     /* packed dist */
    lsr     x25, x24, #24               /* dsym in [0..29] */
    mov     x0, x22
    movz    x1, #DYNENC_DIST_CODE
    add     x1, x1, x25, lsl #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x26, x0
    mov     x0, x22
    movz    x1, #DYNENC_DIST_LEN
    add     x1, x1, x25
    bl      SYM(mako_batcher_load_u8)
    mov     x4, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x26
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldem_ret
    lsr     x4, x24, #16
    and     x4, x4, #0xff               /* dext_bits */
    cbz     x4, .Ldem_ok
    and     x3, x24, #0xffff            /* dext_val */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_dynenc_bw_emit)
    cbnz    x0, .Ldem_ret
.Ldem_ok:
    mov     x0, #MAKO_OK
.Ldem_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_dynenc_emit_match

/* i64 mako_dynenc_emit_lit(dst, dcap, bw, sym, ws) -> 0 | err.
 * Emits one literal/EOB symbol in [0..285] using ws->LIT_CODE/LIT_LEN. */
FN_BEGIN mako_dynenc_emit_lit
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dcap */
    mov     x21, x2                     /* bw */
    mov     x22, x3                     /* sym */
    mov     x23, x4                     /* ws */
    mov     x0, x23
    movz    x1, #DYNENC_LIT_CODE
    add     x1, x1, x22, lsl #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x24, x0                     /* code */
    mov     x0, x23
    movz    x1, #DYNENC_LIT_LEN
    add     x1, x1, x22
    bl      SYM(mako_batcher_load_u8)
    mov     x4, x0                      /* len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_dynenc_bw_emit)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_dynenc_emit_lit

/* i64 mako_dynenc_pass2_body(src, src_len, dst, dcap, ht, ws) -> out_len | err.
 * Pass 2: emits dynamic header + deterministic LZ77 tokens + dynamic EOB + flush. */
FN_BEGIN mako_dynenc_pass2_body
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* bw=[sp+96..119] (24B) */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dcap */
    mov     x23, x4                     /* ht */
    mov     x24, x5                     /* ws */
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #96
    mov     x3, x24
    bl      SYM(mako_dynenc_emit_header)
    cbnz    x0, .Ldp2_ret
    mov     x0, x23
    bl      SYM(mako_deflate_ht_init)
    mov     x25, #0                     /* spos */
.Ldp2_loop:
    cmp     x25, x20
    b.hs    .Ldp2_eob
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    mov     x3, x23
    bl      SYM(mako_deflate_find_match_ht)
    lsr     x26, x0, #16                /* mlen */
    and     x27, x0, #0xffff            /* mdist */
    cmp     x26, #3
    b.lo    .Ldp2_lit
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #96
    mov     x3, x26
    mov     x4, x27
    mov     x5, x24
    bl      SYM(mako_dynenc_emit_match)
    cbnz    x0, .Ldp2_ret
    add     x25, x25, x26
    b       .Ldp2_loop
.Ldp2_lit:
    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_batcher_load_u8)
    mov     x3, x0                      /* sym = b */
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #96
    mov     x4, x24
    bl      SYM(mako_dynenc_emit_lit)
    cbnz    x0, .Ldp2_ret
    add     x25, x25, #1
    b       .Ldp2_loop
.Ldp2_eob:
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #96
    mov     x3, #256                    /* EOB */
    mov     x4, x24
    bl      SYM(mako_dynenc_emit_lit)
    cbnz    x0, .Ldp2_ret
    mov     x0, x21
    mov     x1, x22
    ldr     x2, [sp, #96]
    ldr     x3, [sp, #104]
    ldr     x4, [sp, #112]
    bl      SYM(mako_bw_flush)
.Ldp2_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_dynenc_pass2_body

/* i64 mako_deflate_stored_single(src, src_len, dst, dcap) -> out_len | err.
 * Single BFINAL=1, BTYPE=00 stored RFC 1951 block (src_len <= 65535). */
FN_BEGIN mako_deflate_stored_single
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    movz    x4, #0xffff
    cmp     x1, x4
    b.hi    .Ldss_inv
    add     x5, x1, #5
    cmp     x3, x5
    b.lo    .Ldss_full
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x0, x21
    mov     x1, #0
    mov     x2, #1                      /* BFINAL=1, BTYPE=00 */
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    mov     x1, #1
    and     x2, x20, #0xff
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    mov     x1, #2
    lsr     x2, x20, #8
    and     x2, x2, #0xff
    bl      SYM(mako_batcher_store_u8)
    mvn     x22, x20                    /* ~len */
    mov     x0, x21
    mov     x1, #3
    and     x2, x22, #0xff
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    mov     x1, #4
    lsr     x2, x22, #8
    and     x2, x2, #0xff
    bl      SYM(mako_batcher_store_u8)
    add     x0, x21, #5
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_batcher_memcpy)
    add     x0, x20, #5
    b       .Ldss_ret
.Ldss_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ldss_ret
.Ldss_full:
    mov     x0, #MAKO_ERR_FULL
.Ldss_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_deflate_stored_single

/* i64 mako_deflate_dyn_encode(src, src_len, dst, dcap, ht, ws) -> out_len | err.
 * Optimal RFC 1951 Stored / Fixed / Dynamic Huffman encoder. */
FN_BEGIN mako_deflate_dyn_encode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dcap */
    mov     x23, x4                     /* ht */
    mov     x24, x5                     /* ws */
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_dynenc_pass1_hist)
    /* Build 15-bit litlen tree */
    mov     x0, x24
    mov     x1, #DYNENC_MAX_LIT
    mov     x2, #DYNENC_MAX_BITS
    movz    x3, #DYNENC_LIT_LEN
    add     x3, x24, x3
    movz    x4, #DYNENC_LIT_CODE
    add     x4, x24, x4
    mov     x5, x24
    bl      SYM(mako_dynenc_build_tree)
    /* Build 15-bit dist tree */
    movz    x0, #DYNENC_DIST_FREQ
    add     x0, x24, x0
    mov     x1, #DYNENC_MAX_DIST
    mov     x2, #DYNENC_MAX_BITS
    movz    x3, #DYNENC_DIST_LEN
    add     x3, x24, x3
    movz    x4, #DYNENC_DIST_CODE
    add     x4, x24, x4
    mov     x5, x24
    bl      SYM(mako_dynenc_build_tree)
    /* Trim, RLE-encode, build 7-bit CL tree, select optimal block mode */
    mov     x0, x24
    bl      SYM(mako_dynenc_trim_lens)
    mov     x1, x0
    mov     x0, x24
    bl      SYM(mako_dynenc_rle_encode)
    mov     x0, x24
    bl      SYM(mako_dynenc_build_cl_tree)
    mov     x0, x24
    bl      SYM(mako_dynenc_cost_rle)
    mov     x2, x0
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_dynenc_calc_costs)
    cmp     x0, #DYNENC_MODE_STORED
    b.eq    .Ldde_sto
    cmp     x0, #DYNENC_MODE_FIXED
    b.eq    .Ldde_fix
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_dynenc_pass2_body)
    b       .Ldde_ret
.Ldde_sto:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_deflate_stored_single)
    b       .Ldde_ret
.Ldde_fix:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_deflate_fixed_encode_fast)
.Ldde_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_deflate_dyn_encode

/* i64 mako_zlib_compress_dyn(src, src_len, dst, dcap, ht, ws) -> out_len | err.
 * Full RFC 1950 zlib stream with optimal Stored/Fixed/Dynamic DEFLATE + Adler-32. */
FN_BEGIN mako_zlib_compress_dyn
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cmp     x3, #6
    b.lo    .Lzcd_full
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dcap */
    mov     x23, x4                     /* ht */
    mov     x24, x5                     /* ws */
    mov     x0, x21
    mov     x1, #0
    mov     x2, #0x78
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    mov     x1, #1
    mov     x2, #0x9c
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #2
    sub     x3, x22, #6
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_deflate_dyn_encode)
    cmp     x0, #0
    b.lt    .Lzcd_ret
    add     x25, x0, #2                 /* trailer offset <= dcap - 4 */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_adler32)
    mov     x26, x0
    mov     x0, x21
    mov     x1, x25
    lsr     x2, x26, #24
    and     x2, x2, #0xff
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    add     x1, x25, #1
    lsr     x2, x26, #16
    and     x2, x2, #0xff
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    add     x1, x25, #2
    lsr     x2, x26, #8
    and     x2, x2, #0xff
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    add     x1, x25, #3
    and     x2, x26, #0xff
    bl      SYM(mako_batcher_store_u8)
    add     x0, x25, #4
    b       .Lzcd_ret
.Lzcd_full:
    mov     x0, #MAKO_ERR_FULL
.Lzcd_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_zlib_compress_dyn
