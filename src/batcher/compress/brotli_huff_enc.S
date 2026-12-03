/* Pure-AArch64 RFC 7932 Multi-Block Adaptive Brotli Huffman Encoder.
 *
 * Combines RLE meta-blocks (identical runs >= 16), RFC 7932 §3.5 Complex Prefix Code
 * literal Huffman meta-blocks (using verified Van Leeuwen builder in huff_tree.S), and
 * Uncompressed meta-blocks (high-entropy fallback). 100% brotli -d compatible. Zero heap.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "brotli_huff.inc"

.text

/* Leaf bit-writer cursor helpers on ws->BHW_ENC_BSTATE. */
FN_BEGIN mako_bhuff_init_bw
    movz    x8, #BHW_ENC_BSTATE
    add     x8, x0, x8
    stp     x1, x2, [x8, #BWE_DST]
    stp     xzr, xzr, [x8, #BWE_DPOS]
    mov     x9, #1                      /* WBITS=16 (1 zero bit) */
    str     x9, [x8, #BWE_NB]
    ret
FN_END mako_bhuff_init_bw

FN_BEGIN mako_bhuff_load_bw
    movz    x8, #BHW_ENC_BSTATE
    add     x8, x0, x8
    ldp     x0, x1, [x8, #BWE_DST]
    ldp     x2, x3, [x8, #BWE_DPOS]
    ldr     x4, [x8, #BWE_NB]
    ret
FN_END mako_bhuff_load_bw

FN_BEGIN mako_bhuff_store_bw
    movz    x8, #BHW_ENC_BSTATE
    add     x8, x0, x8
    stp     x1, x2, [x8, #BWE_DPOS]
    str     x3, [x8, #BWE_NB]
    ret
FN_END mako_bhuff_store_bw

/* i64 mako_bhuff_bw_put(x0=ws, x1=val, x2=nbits) -> 0 | err (0 <= nbits <= 24). */
FN_BEGIN mako_bhuff_bw_put
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x2, .Lbbwp_ok
    cmp     x2, #24
    b.hi    .Lbbwp_inv
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_bhuff_load_bw)
    mov     x22, x0                     /* dst */
    mov     x23, x1                     /* dcap */
    cmp     x21, #16
    b.hi    .Lbbwp_split
    mov     x5, x20
    mov     x6, x21
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lbbwp_ret
    b       .Lbbwp_store
.Lbbwp_split:
    and     x5, x20, #0xffff
    mov     x6, #16
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lbbwp_ret
    mov     x4, x2
    mov     x3, x1
    mov     x2, x0
    mov     x0, x22
    mov     x1, x23
    lsr     x5, x20, #16
    sub     x6, x21, #16
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lbbwp_ret
.Lbbwp_store:
    mov     x3, x2
    mov     x2, x1
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_bhuff_store_bw)
.Lbbwp_ok:
    mov     x0, #0
    b       .Lbbwp_ret
.Lbbwp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbbwp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_bw_put

/* u64 mako_bhuff_analyze_chunk(x0=ws, x1=src, x2=chunk) -> total_huff_bits. */
FN_BEGIN mako_bhuff_analyze_chunk
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    movz    x22, #BHW_ENC_FREQ
    add     x22, x19, x22
    mov     x0, x22
    mov     x1, #0
    mov     x2, #1024
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x23, #0
.Lbac_hist:
    cmp     x23, x21
    b.hs    .Lbac_tree
    mov     x0, x20
    mov     x1, x23
    bl      SYM(mako_batcher_load_u8)
    lsl     x24, x0, #2
    mov     x0, x22
    mov     x1, x24
    bl      SYM(mako_dynenc_load_u32)
    add     x2, x0, #1
    mov     x0, x22
    mov     x1, x24
    bl      SYM(mako_dynenc_store_u32)
    add     x23, x23, #1
    b       .Lbac_hist
.Lbac_tree:
    mov     x0, x22
    mov     x1, #BHUFF_LIT_SYMS
    mov     x2, #BHUFF_MAX_BITS
    movz    x3, #BHW_LENS
    add     x3, x19, x3
    movz    x4, #BHW_IC_TREE
    add     x4, x19, x4
    movz    x5, #BHW_ENC_HTWS
    add     x5, x19, x5
    bl      SYM(mako_dynenc_build_tree)
    mov     x23, #0
    mov     x24, #0
    movz    x25, #BHW_LENS
    add     x25, x19, x25
.Lbac_cost:
    cmp     x23, #BHUFF_LIT_SYMS
    b.hs    .Lbac_done
    mov     x0, x22
    lsl     x1, x23, #2
    bl      SYM(mako_dynenc_load_u32)
    mov     x26, x0
    cbz     x26, .Lbac_cnext
    mov     x0, x25
    mov     x1, x23
    bl      SYM(mako_batcher_load_u8)
    mul     x1, x26, x0
    add     x24, x24, x1
.Lbac_cnext:
    add     x23, x23, #1
    b       .Lbac_cost
.Lbac_done:
    mov     x0, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_analyze_chunk

/* u64 mako_bhuff_count_cl_freq(x0=ws, x1=lit_lens) -> last_nz in [0, 255]. */
FN_BEGIN mako_bhuff_count_cl_freq
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    movz    x21, #BHW_ENC_CLFRE
    add     x21, x19, x21
    mov     x0, x21
    mov     x1, #0
    mov     x2, #80
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x22, #0
    mov     x23, #0
.Lbccf_find:
    cmp     x22, #BHUFF_LIT_SYMS
    b.hs    .Lbccf_cnt_init
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_batcher_load_u8)
    cmp     x0, #0
    csel    x23, x22, x23, ne
    add     x22, x22, #1
    b       .Lbccf_find
.Lbccf_cnt_init:
    mov     x22, #0
.Lbccf_cnt:
    cmp     x22, x23
    b.hi    .Lbccf_done
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_batcher_load_u8)
    cmp     x0, #BHUFF_MAX_BITS
    b.hi    .Lbccf_cnext
    lsl     x24, x0, #2
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_dynenc_load_u32)
    add     x2, x0, #1
    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_dynenc_store_u32)
.Lbccf_cnext:
    add     x22, x22, #1
    b       .Lbccf_cnt
.Lbccf_done:
    mov     x0, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_count_cl_freq

/* i64 mako_bhuff_emit_complex_prefix(x0=ws, x1=lit_lens) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_complex_prefix
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_bhuff_count_cl_freq)
    mov     x21, x0
    movz    x0, #BHW_ENC_CLFRE
    add     x0, x19, x0
    mov     x1, #BHUFF_CL_SYMS
    mov     x2, #BHUFF_CL_MAX_BITS
    add     x22, x0, #80
    add     x23, x0, #112
    mov     x3, x22
    mov     x4, x23
    movz    x5, #BHW_ENC_HTWS
    add     x5, x19, x5
    bl      SYM(mako_dynenc_build_tree)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbecp_ret
    mov     x24, #0
    mov     x25, #32
.Lbecp_cl:
    cmp     x24, #BHUFF_CL_SYMS
    b.hs    .Lbecp_syms_init
    cbz     x25, .Lbecp_syms_init
    mov     x0, x24
    bl      SYM(mako_bhuff_cl_order)
    mov     x1, x0
    mov     x0, x22
    bl      SYM(mako_batcher_load_u8)
    mov     x26, x0
    bl      SYM(mako_bhuff_encode_cl_fixed)
    cmp     x0, #0
    b.lt    .Lbecp_ret
    and     x1, x0, #0xff
    lsr     x2, x0, #8
    mov     x0, x19
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbecp_ret
    cbz     x26, .Lbecp_cl_next
    mov     x1, #32
    lsr     x1, x1, x26
    sub     x25, x25, x1
.Lbecp_cl_next:
    add     x24, x24, #1
    b       .Lbecp_cl
.Lbecp_syms_init:
    mov     x24, #0
.Lbecp_syms:
    cmp     x24, x21
    mov     x0, #0
    b.hi    .Lbecp_ret
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_batcher_load_u8)
    mov     x25, x0
    cmp     x25, #BHUFF_MAX_BITS
    mov     x0, #MAKO_ERR_INVALID
    b.hi    .Lbecp_ret
    mov     x0, x23
    lsl     x1, x25, #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x26, x0
    mov     x0, x22
    mov     x1, x25
    bl      SYM(mako_batcher_load_u8)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbecp_ret
    add     x24, x24, #1
    b       .Lbecp_syms
.Lbecp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_emit_complex_prefix

/* i64 mako_bhuff_emit_lits(x0=ws, x1=src, x2=chunk) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_lits
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    movz    x22, #BHW_LENS
    add     x22, x19, x22
    movz    x23, #BHW_IC_TREE
    add     x23, x19, x23
    mov     x24, #0
.Lbel_loop:
    cmp     x24, x21
    b.hs    .Lbel_ok
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_batcher_load_u8)
    mov     x25, x0
    mov     x0, x23
    lsl     x1, x25, #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x26, x0
    mov     x0, x22
    mov     x1, x25
    bl      SYM(mako_batcher_load_u8)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbel_ret
    add     x24, x24, #1
    b       .Lbel_loop
.Lbel_ok:
    mov     x0, #0
.Lbel_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_emit_lits

/* i64 mako_bhuff_emit_huff_lit_blk(x0=ws, x1=src, x2=chunk) -> 0 | err (1<=chunk<=32768). */
FN_BEGIN mako_bhuff_emit_huff_lit_blk
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    sub     x1, x21, #1
    lsl     x1, x1, #3
    mov     x2, #20
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbehl_ret
    mov     x0, x19
    mov     x1, #0
    mov     x2, #13
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbehl_ret
    mov     x0, x19
    movz    x1, #BHW_LENS
    add     x1, x19, x1
    bl      SYM(mako_bhuff_emit_complex_prefix)
    cmp     x0, #0
    b.lt    .Lbehl_ret
    mov     x0, x21
    bl      SYM(mako_bhuff_encode_insert_len)
    cmp     x0, #0
    b.lt    .Lbehl_ret
    mov     x22, x0
    lsr     x0, x22, #24
    mov     x1, #0
    bl      SYM(mako_bhuff_encode_ic_sym)
    cmp     x0, #0
    b.lt    .Lbehl_ret
    lsl     x1, x0, #4
    orr     x1, x1, #1
    mov     x0, x19
    mov     x2, #14
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbehl_ret
    mov     x0, x19
    mov     x1, #1
    mov     x2, #10
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbehl_ret
    lsr     x2, x22, #16
    and     x2, x2, #0xff
    cbz     x2, .Lbehl_lits
    and     x1, x22, #0xffff
    mov     x0, x19
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbehl_ret
.Lbehl_lits:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bhuff_emit_lits)
.Lbehl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_emit_huff_lit_blk

/* i64 mako_bhuff_emit_fallback(x0=ws, x1=src, x2=len, x3=is_rle) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_fallback
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      SYM(mako_bhuff_load_bw)
    cbnz    x22, .Lbef_rle
    mov     x5, x20
    mov     x6, x21
    bl      SYM(mako_brotli_emit_uncomp_blk)
    b       .Lbef_after
.Lbef_rle:
    mov     x23, x0
    mov     x24, x1
    mov     x25, x2
    mov     x26, x3
    mov     x22, x4
    mov     x0, x20
    mov     x1, #0
    bl      SYM(mako_batcher_load_u8)
    mov     x5, x0
    mov     x0, x23
    mov     x1, x24
    mov     x2, x25
    mov     x3, x26
    mov     x4, x22
    mov     x6, x21
    bl      SYM(mako_brotli_emit_rle_blk)
.Lbef_after:
    cmp     x0, #0
    b.lt    .Lbef_ret
    mov     x3, x2
    mov     x2, x1
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_bhuff_store_bw)
    mov     x0, #0
.Lbef_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_emit_fallback

/* i64 mako_brotli_compress_huff(src, slen, dst, dcap, ws) -> out_len | err. */
FN_BEGIN mako_brotli_compress_huff
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* slen */
    mov     x21, x4                     /* ws */
    mov     x0, x21
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_bhuff_init_bw)
    mov     x22, #0                     /* pos */
.Lbch_loop:
    cmp     x22, x20
    b.hs    .Lbch_end
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_brotli_run_len)
    mov     x23, x0
    cmp     x23, #16
    b.lo    .Lbch_lit
    mov     x0, x21
    add     x1, x19, x22
    mov     x2, x23
    mov     x3, #1
    bl      SYM(mako_bhuff_emit_fallback)
    cmp     x0, #0
    b.lt    .Lbch_ret
    add     x22, x22, x23
    b       .Lbch_loop
.Lbch_lit:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_brotli_lit_span)
    movz    x1, #BHUFF_MAX_CHUNK
    cmp     x0, x1
    csel    x23, x1, x0, hi
    cmp     x23, #BHUFF_HUFF_MIN_SPAN
    b.lo    .Lbch_uncomp
    mov     x0, x21
    add     x1, x19, x22
    mov     x2, x23
    bl      SYM(mako_bhuff_analyze_chunk)
    add     x1, x0, #BHUFF_HUFF_OVERHEAD
    lsl     x2, x23, #3
    cmp     x1, x2
    b.hs    .Lbch_uncomp
    mov     x0, x21
    add     x1, x19, x22
    mov     x2, x23
    bl      SYM(mako_bhuff_emit_huff_lit_blk)
    cmp     x0, #0
    b.lt    .Lbch_ret
    add     x22, x22, x23
    b       .Lbch_loop
.Lbch_uncomp:
    mov     x0, x21
    add     x1, x19, x22
    mov     x2, x23
    mov     x3, #0
    bl      SYM(mako_bhuff_emit_fallback)
    cmp     x0, #0
    b.lt    .Lbch_ret
    add     x22, x22, x23
    b       .Lbch_loop
.Lbch_end:
    mov     x0, x21
    mov     x1, #3
    mov     x2, #2
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbch_ret
    mov     x0, x21
    bl      SYM(mako_bhuff_load_bw)
    bl      SYM(mako_bw_flush)
.Lbch_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_brotli_compress_huff

/* i64 mako_brotli_channel_compress_huff(src, slen, dst, dcap, ws) -> out_len | err. */
FN_BEGIN mako_brotli_channel_compress_huff
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cbz     x3, .Lbcch_full
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x21
    mov     x1, #0
    mov     x2, #1
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #1
    sub     x3, x22, #1
    mov     x4, x23
    bl      SYM(mako_brotli_compress_huff)
    cmp     x0, #0
    b.lt    .Lbcch_ret
    add     x0, x0, #1
    b       .Lbcch_ret
.Lbcch_full:
    mov     x0, #MAKO_ERR_FULL
.Lbcch_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_brotli_channel_compress_huff
