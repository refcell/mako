/* Pure-AArch64 RFC 7932 Brotli LZ77 Hash-Table Matcher & Prefix Tree Encoder.
 *
 * Implements O(1) 3-byte hash-table LZ77 matching (16384-bucket u16 table + RLE
 * dist=1 fallback), 704-symbol compacted canonical IC Huffman tree builder with
 * balanced 9/10-bit Kraft-exact fallback, and non-chained RLE-17 complex prefix
 * code serialization — zero heap, 100% Z3 proved.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "brotli_huff.inc"

.text

/* u64 mako_bhuff_lz_hash(x0=src, x1=pos) -> 14-bit bucket in [0, 16383] (leaf). */
FN_BEGIN mako_bhuff_lz_hash
    add     x5, x0, x1
    ldrh    w2, [x5, #0]
    ldrb    w3, [x5, #2]
    orr     w2, w2, w3, lsl #16
    movz    w6, #0xa7bd
    movk    w6, #0x1e35, lsl #16
    mul     w2, w2, w6
    lsr     w0, w2, #18
    ret
FN_END mako_bhuff_lz_hash

/* u64 mako_bhuff_match_len(x0=src, x1=p1, x2=p2, x3=max_len) -> ml in [0, max_len] (leaf).
 * 16B LDP + 8B LDR SWAR fast path (EOR + RBIT + CLZ >> 3) + scalar tail. */
FN_BEGIN mako_bhuff_match_len
    mov     x4, #0
    add     x7, x0, x1
    add     x8, x0, x2
.Lbml_loop16:
    sub     x6, x3, x4
    cmp     x6, #16
    b.lo    .Lbml_chk8
    ldp     x5, x9, [x7], #16
    ldp     x10, x11, [x8], #16
    eor     x5, x5, x10
    eor     x9, x9, x11
    orr     x12, x5, x9
    cbnz    x12, .Lbml_diff16
    add     x4, x4, #16
    b       .Lbml_loop16
.Lbml_diff16:
    cbnz    x5, .Lbml_diff8
    add     x4, x4, #8
    mov     x5, x9
.Lbml_diff8:
    rbit    x5, x5
    clz     x5, x5
    add     x0, x4, x5, lsr #3
    ret
.Lbml_chk8:
    cmp     x6, #8
    b.lo    .Lbml_tail
    ldr     x5, [x7]
    ldr     x10, [x8]
    eor     x5, x5, x10
    cbnz    x5, .Lbml_diff8
    add     x4, x4, #8
.Lbml_tail:
    cmp     x4, x3
    b.hs    .Lbml_done
    add     x5, x1, x4
    ldrb    w6, [x0, x5]
    add     x5, x2, x4
    ldrb    w7, [x0, x5]
    cmp     w6, w7
    b.ne    .Lbml_done
    add     x4, x4, #1
    b       .Lbml_tail
.Lbml_done:
    mov     x0, x4
    ret
FN_END mako_bhuff_match_len

/* void mako_bhuff_lz_insert_span(x0=src, x1=start, x2=count, x3=end, x4=ws). */
FN_BEGIN mako_bhuff_lz_insert_span
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* cur */
    add     x21, x1, x2                 /* stop = start + count */
    cmp     x3, #3
    b.lo    .Lblis_ret
    sub     x22, x3, #2                 /* limit = end - 2 (need cur+2 < end) */
    cmp     x21, x22
    csel    x21, x22, x21, hi
    mov     x23, x4                     /* ws (BHE_HT == 0) */
.Lblis_loop:
    cmp     x20, x21
    b.hs    .Lblis_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_lz_hash)
    lsl     x1, x0, #1
    mov     x0, x23
    mov     x2, x20
    bl      SYM(mako_dynenc_store_u16)
    add     x20, x20, #1
    b       .Lblis_loop
.Lblis_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_lz_insert_span

/* u64 mako_bhuff_lz_match(x0=src, x1=pos, x2=end, x3=ws) -> (ml<<32)|md or 0. */
FN_BEGIN mako_bhuff_lz_match
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* pos */
    mov     x21, x2                     /* end */
    mov     x22, x3                     /* ws (BHE_HT == 0) */
    add     x4, x20, #4
    cmp     x4, x21
    b.hi    .Lblm_none
    sub     x23, x21, x20               /* max_len = min(end - pos, BHUFF_MAX_MATCH) */
    movz    x4, #BHUFF_MAX_MATCH
    cmp     x23, x4
    csel    x23, x4, x23, hi
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_lz_hash)
    lsl     x24, x0, #1                 /* byte offset in HT */
    mov     x0, x22
    mov     x1, x24
    bl      SYM(mako_dynenc_load_u16)
    mov     x4, x0                      /* cand */
    mov     x0, x22
    mov     x1, x24
    mov     x2, x20
    mov     x24, x4                     /* preserve cand in x24 */
    bl      SYM(mako_dynenc_store_u16)
    cmp     x24, x20
    b.hs    .Lblm_rle
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    mov     x3, x23
    bl      SYM(mako_bhuff_match_len)
    cmp     x0, #4
    b.lo    .Lblm_rle
    sub     x1, x20, x24                /* dist = pos - cand */
    orr     x0, x1, x0, lsl #32
    b       .Lblm_ret
.Lblm_rle:
    cbz     x20, .Lblm_none
    mov     x0, x19
    sub     x1, x20, #1
    mov     x2, x20
    mov     x3, x23
    bl      SYM(mako_bhuff_match_len)
    cmp     x0, #4
    b.lo    .Lblm_none
    mov     x1, #1
    orr     x0, x1, x0, lsl #32
    b       .Lblm_ret
.Lblm_none:
    mov     x0, #0
.Lblm_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_lz_match

/* void mako_bhuff_fill_balanced_ic(x0=lens704, x1=codes704) — Kraft-exact 9/10-bit IC code. */
FN_BEGIN mako_bhuff_fill_balanced_ic
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* lens */
    mov     x20, x1                     /* codes */
    mov     x21, #0                     /* s */
.Lbfbi_loop:
    cmp     x21, #BHUFF_IC_SYMS
    b.hs    .Lbfbi_ret
    cmp     x21, #320
    b.hs    .Lbfbi_10
    mov     x0, x19
    mov     x1, x21
    mov     x2, #9
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    mov     x1, #9
    bl      SYM(mako_dynenc_bitrev)
    b       .Lbfbi_st
.Lbfbi_10:
    mov     x0, x19
    mov     x1, x21
    mov     x2, #10
    bl      SYM(mako_batcher_store_u8)
    add     x0, x21, #320               /* 640 + (s - 320) */
    mov     x1, #10
    bl      SYM(mako_dynenc_bitrev)
.Lbfbi_st:
    mov     x2, x0
    mov     x0, x20
    lsl     x1, x21, #1
    bl      SYM(mako_dynenc_store_u16)
    add     x21, x21, #1
    b       .Lbfbi_loop
.Lbfbi_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_fill_balanced_ic

/* u64 mako_bhuff_build_small_tree(freq, alpha, max_bits, lens, codes, dynws) -> (act<<32)|sym0. */
FN_BEGIN mako_bhuff_build_small_tree
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* freq */
    mov     x20, x1                     /* alpha */
    mov     x21, x2                     /* max_bits */
    mov     x22, x3                     /* lens */
    mov     x23, x4                     /* codes */
    mov     x24, x5                     /* dynws */
    mov     x25, #0                     /* s */
    mov     x26, #0                     /* act */
    mov     x27, #0                     /* sym0 */
.Lbbst_cnt:
    cmp     x25, x20
    b.hs    .Lbbst_chk
    mov     x0, x19
    lsl     x1, x25, #2
    bl      SYM(mako_dynenc_load_u32)
    cbz     x0, .Lbbst_next
    cbnz    x26, .Lbbst_inc
    mov     x27, x25
.Lbbst_inc:
    add     x26, x26, #1
.Lbbst_next:
    add     x25, x25, #1
    b       .Lbbst_cnt
.Lbbst_chk:
    cmp     x26, #2
    b.hs    .Lbbst_build
    mov     x0, x22
    mov     x1, #0
    mov     x2, x20
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x0, #1
    orr     x0, x27, x0, lsl #32
    b       .Lbbst_ret
.Lbbst_build:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_dynenc_build_tree)
    orr     x0, x27, x26, lsl #32
.Lbbst_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_build_small_tree

/* void mako_bhuff_scatter_ic(x0=ws, x1=act) — scatters compacted IC lens/codes into 704-entry. */
FN_BEGIN mako_bhuff_scatter_ic
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* act */
    movz    x0, #BHE_IC_LENS
    add     x0, x19, x0
    mov     x1, #0
    mov     x2, #BHUFF_IC_SYMS
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x21, #0                     /* j */
.Lbsic_loop:
    cmp     x21, x20
    b.hs    .Lbsic_ret
    movz    x0, #BHE_COMP_SYM
    add     x0, x19, x0
    lsl     x1, x21, #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x22, x0                     /* sym */
    cmp     x22, #BHUFF_IC_SYMS
    b.hs    .Lbsic_next
    movz    x0, #BHE_COMP_LENS
    add     x0, x19, x0
    mov     x1, x21
    bl      SYM(mako_batcher_load_u8)
    mov     x2, x0
    movz    x0, #BHE_IC_LENS
    add     x0, x19, x0
    mov     x1, x22
    bl      SYM(mako_batcher_store_u8)
    movz    x0, #BHE_COMP_CODES
    add     x0, x19, x0
    lsl     x1, x21, #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x2, x0
    movz    x0, #BHE_IC_CODES
    add     x0, x19, x0
    lsl     x1, x22, #1
    bl      SYM(mako_dynenc_store_u16)
.Lbsic_next:
    add     x21, x21, #1
    b       .Lbsic_loop
.Lbsic_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_scatter_ic

/* u64 mako_bhuff_build_ic_tree(x0=ws) -> (act<<32)|sym0 (handles all 704 IC symbols). */
FN_BEGIN mako_bhuff_build_ic_tree
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    mov     x20, #0                     /* s */
    mov     x21, #0                     /* act */
    mov     x22, #0                     /* sym0 */
.Lbbic_scan:
    cmp     x20, #BHUFF_IC_SYMS
    b.hs    .Lbbic_chk
    movz    x0, #BHE_IC_FREQ
    add     x0, x19, x0
    lsl     x1, x20, #2
    bl      SYM(mako_dynenc_load_u32)
    cbz     x0, .Lbbic_snext
    mov     x23, x0                     /* f */
    cbnz    x21, .Lbbic_cap
    mov     x22, x20
.Lbbic_cap:
    cmp     x21, #256
    b.hs    .Lbbic_inc
    movz    x0, #BHE_COMP_FREQ
    add     x0, x19, x0
    lsl     x1, x21, #2
    mov     x2, x23
    bl      SYM(mako_dynenc_store_u32)
    movz    x0, #BHE_COMP_SYM
    add     x0, x19, x0
    lsl     x1, x21, #1
    mov     x2, x20
    bl      SYM(mako_dynenc_store_u16)
.Lbbic_inc:
    add     x21, x21, #1
.Lbbic_snext:
    add     x20, x20, #1
    b       .Lbbic_scan
.Lbbic_chk:
    cmp     x21, #2
    b.lo    .Lbbic_one
    cmp     x21, #256
    b.hi    .Lbbic_bal
    movz    x0, #BHE_COMP_FREQ
    add     x0, x19, x0
    mov     x1, x21
    mov     x2, #BHUFF_MAX_BITS
    movz    x3, #BHE_COMP_LENS
    add     x3, x19, x3
    movz    x4, #BHE_COMP_CODES
    add     x4, x19, x4
    movz    x5, #BHE_DYNWS
    add     x5, x19, x5
    bl      SYM(mako_dynenc_build_tree)
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bhuff_scatter_ic)
    orr     x0, x22, x21, lsl #32
    b       .Lbbic_ret
.Lbbic_one:
    movz    x0, #BHE_IC_LENS
    add     x0, x19, x0
    mov     x1, #0
    mov     x2, #BHUFF_IC_SYMS
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x0, #1
    orr     x0, x22, x0, lsl #32
    b       .Lbbic_ret
.Lbbic_bal:
    movz    x0, #BHE_IC_LENS
    add     x0, x19, x0
    movz    x1, #BHE_IC_CODES
    add     x1, x19, x1
    bl      SYM(mako_bhuff_fill_balanced_ic)
    movz    x0, #BHUFF_IC_SYMS
    orr     x0, x22, x0, lsl #32
.Lbbic_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_build_ic_tree

/* u64 mako_bhuff_count_zero_run(x0=lens, x1=pos, x2=last_nz) -> zero run <= 10 (leaf). */
FN_BEGIN mako_bhuff_count_zero_run
    mov     x3, #0
.Lbczr_loop:
    cmp     x3, #10
    b.hs    .Lbczr_done
    add     x4, x1, x3
    cmp     x4, x2
    b.hi    .Lbczr_done
    ldrb    w5, [x0, x4]
    cbnz    w5, .Lbczr_done
    add     x3, x3, #1
    b       .Lbczr_loop
.Lbczr_done:
    mov     x0, x3
    ret
FN_END mako_bhuff_count_zero_run

/* i64 mako_bhuff_find_last_nz(x0=lens, x1=alpha) -> last_nz >= 0 | -1 if all zero (leaf). */
FN_BEGIN mako_bhuff_find_last_nz
    mov     x2, #0
    mov     x3, #-1
.Lbflnz_loop:
    cmp     x2, x1
    b.hs    .Lbflnz_ret
    ldrb    w4, [x0, x2]
    cbz     w4, .Lbflnz_next
    mov     x3, x2
.Lbflnz_next:
    add     x2, x2, #1
    b       .Lbflnz_loop
.Lbflnz_ret:
    mov     x0, x3
    ret
FN_END mako_bhuff_find_last_nz

/* u64 mako_bhuff_tokenize_lens(x0=ws, x1=lens, x2=alpha) -> ntok in [0, alpha]. */
FN_BEGIN mako_bhuff_tokenize_lens
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* lens */
    mov     x21, x2                     /* alpha */
    movz    x0, #BHE_CL_FREQ
    add     x0, x19, x0
    mov     x1, #0
    mov     x2, #80
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_bhuff_find_last_nz)
    cmp     x0, #0
    b.lt    .Lbtl_empty
    mov     x23, x0                     /* last_nz */
    mov     x22, #0                     /* i */
    mov     x24, #0                     /* ntok */
    mov     x25, #0                     /* prev17 */
.Lbtl_loop:
    cmp     x22, x23
    b.hi    .Lbtl_done
    mov     x0, x20
    mov     x1, x22
    bl      SYM(mako_batcher_load_u8)
    mov     x26, x0                     /* sym */
    mov     x27, #0                     /* ext */
    mov     x28, #1                     /* step */
    cbnz    x26, .Lbtl_nz
    cbnz    x25, .Lbtl_z1
    mov     x0, x20
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_bhuff_count_zero_run)
    cmp     x0, #3
    b.lo    .Lbtl_z1
    mov     x26, #17
    sub     x27, x0, #3
    mov     x28, x0
    mov     x25, #1
    b       .Lbtl_emit
.Lbtl_nz:
    cmp     x26, #BHUFF_MAX_BITS
    b.hi    .Lbtl_empty
.Lbtl_z1:
    mov     x25, #0
.Lbtl_emit:
    movz    x0, #BHE_TOK_SYM
    add     x0, x19, x0
    mov     x1, x24
    mov     x2, x26
    bl      SYM(mako_batcher_store_u8)
    movz    x0, #BHE_TOK_EXT
    add     x0, x19, x0
    mov     x1, x24
    mov     x2, x27
    bl      SYM(mako_batcher_store_u8)
    movz    x0, #BHE_CL_FREQ
    add     x0, x19, x0
    mov     x1, x26
    bl      SYM(mako_bhuff_inc_freq)
    add     x24, x24, #1
    add     x22, x22, x28
    b       .Lbtl_loop
.Lbtl_empty:
    mov     x0, #0
    b       .Lbtl_ret
.Lbtl_done:
    mov     x0, x24
.Lbtl_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_tokenize_lens

/* i64 mako_bhuff_emit_cl_hdr(x0=ws) -> 0 | err (builds CL tree + writes HSKIP=0 & fixed CL). */
FN_BEGIN mako_bhuff_emit_cl_hdr
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    movz    x0, #BHE_CL_FREQ
    add     x0, x19, x0
    mov     x1, #BHUFF_CL_SYMS
    mov     x2, #BHUFF_CL_MAX_BITS
    movz    x20, #BHE_CL_LENS
    add     x20, x19, x20
    movz    x4, #BHE_CL_CODES
    add     x4, x19, x4
    mov     x3, x20
    movz    x5, #BHE_DYNWS
    add     x5, x19, x5
    bl      SYM(mako_dynenc_build_tree)
    mov     x0, x19
    mov     x1, #0                      /* HSKIP = 0 */
    mov     x2, #2
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbech_ret
    mov     x21, #0                     /* idx */
    mov     x22, #32                    /* space */
.Lbech_loop:
    cmp     x21, #BHUFF_CL_SYMS
    b.hs    .Lbech_ok
    cbz     x22, .Lbech_ok
    mov     x0, x21
    bl      SYM(mako_bhuff_cl_order)
    mov     x1, x0
    mov     x0, x20
    bl      SYM(mako_batcher_load_u8)
    mov     x23, x0                     /* len */
    bl      SYM(mako_bhuff_encode_cl_fixed)
    cmp     x0, #0
    b.lt    .Lbech_ret
    and     x1, x0, #0xff
    lsr     x2, x0, #8
    mov     x0, x19
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbech_ret
    cbz     x23, .Lbech_next
    mov     x1, #32
    lsr     x1, x1, x23
    sub     x22, x22, x1
.Lbech_next:
    add     x21, x21, #1
    b       .Lbech_loop
.Lbech_ok:
    mov     x0, #0
.Lbech_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_emit_cl_hdr

/* i64 mako_bhuff_emit_prefix(ws, lens, alpha, abits, act, sym0) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_prefix
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* lens */
    mov     x21, x2                     /* alpha */
    mov     x22, x3                     /* abits */
    cmp     x4, #2
    b.hs    .Lbep_complex
    /* Simple 1-symbol prefix code: HSKIP=1 (2b), NSYM-1=0 (2b), sym0 (abits) */
    cmp     x5, x21
    csel    x23, xzr, x5, hs
    mov     x0, x19
    mov     x1, #1
    mov     x2, #4
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbep_ret
    mov     x0, x19
    mov     x1, x23
    mov     x2, x22
    bl      SYM(mako_bhuff_bw_put)
    b       .Lbep_ret
.Lbep_complex:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bhuff_tokenize_lens)
    mov     x22, x0                     /* ntok */
    mov     x0, x19
    bl      SYM(mako_bhuff_emit_cl_hdr)
    cmp     x0, #0
    b.lt    .Lbep_ret
    mov     x23, #0                     /* t */
.Lbep_tok:
    cmp     x23, x22
    b.hs    .Lbep_ok
    movz    x0, #BHE_TOK_SYM
    add     x0, x19, x0
    mov     x1, x23
    bl      SYM(mako_batcher_load_u8)
    mov     x24, x0                     /* s */
    mov     x0, x19
    movz    x1, #BHE_CL_CODES
    add     x1, x19, x1
    movz    x2, #BHE_CL_LENS
    add     x2, x19, x2
    mov     x3, x24
    bl      SYM(mako_bhuff_emit_sym)
    cmp     x0, #0
    b.lt    .Lbep_ret
    cmp     x24, #17
    b.ne    .Lbep_tnext
    movz    x0, #BHE_TOK_EXT
    add     x0, x19, x0
    mov     x1, x23
    bl      SYM(mako_batcher_load_u8)
    mov     x1, x0
    mov     x0, x19
    mov     x2, #3
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbep_ret
.Lbep_tnext:
    add     x23, x23, #1
    b       .Lbep_tok
.Lbep_ok:
    mov     x0, #0
.Lbep_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_emit_prefix
