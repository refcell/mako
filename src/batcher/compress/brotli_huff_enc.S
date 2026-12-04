/* Pure-AArch64 RFC 7932 Two-Pass LZ77-HT + Canonical Huffman Brotli Encoder.
 *
 * Per 32 KiB chunk: runs deterministic O(1) hash-table LZ77 matching (with RLE
 * dist=1 fallback & persistent last_dist for implicit dist0 IC rows 0–1), builds
 * optimal length-limited canonical LIT/IC/DIST prefix trees, serializes with
 * non-chained RLE-17 complex / 1-symbol simple prefix codes, and rolls back to
 * uncompressed meta-blocks on incompressible chunks. 100% brotli -d compatible.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "brotli_huff.inc"

.text

/* Leaf bit-writer cursor helpers on ws->BHW_ENC_BSTATE (+ init BES_LAST_DIST=4). */
FN_BEGIN mako_bhuff_init_bw
    movz    x8, #BHW_ENC_BSTATE
    add     x8, x0, x8
    stp     x1, x2, [x8, #BWE_DST]
    stp     xzr, xzr, [x8, #BWE_DPOS]
    mov     x9, #1                      /* WBITS=16 (1 zero bit) */
    str     x9, [x8, #BWE_NB]
    movz    x8, #BHE_ESTATE
    add     x8, x0, x8
    mov     x9, #4                      /* RFC 7932 initial last distance */
    str     x9, [x8, #BES_LAST_DIST]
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

/* void mako_bhuff_inc_freq(x0=freq_base, x1=sym) — increments u32 freq[sym]. */
FN_BEGIN mako_bhuff_inc_freq
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    lsl     x20, x1, #2
    mov     x1, x20
    bl      SYM(mako_dynenc_load_u32)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_dynenc_store_u32)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bhuff_inc_freq

/* i64 mako_bhuff_emit_sym(x0=ws, x1=codes, x2=lens, x3=sym) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_sym
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* codes */
    mov     x21, x3                     /* sym */
    mov     x0, x2                      /* lens */
    mov     x1, x21
    bl      SYM(mako_batcher_load_u8)
    cbz     x0, .Lbes_ok
    mov     x22, x0                     /* nbits */
    mov     x0, x20
    lsl     x1, x21, #1
    bl      SYM(mako_dynenc_load_u16)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x22
    bl      SYM(mako_bhuff_bw_put)
    b       .Lbes_ret
.Lbes_ok:
    mov     x0, #0
.Lbes_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_emit_sym

/* void mako_bhuff_scan_lits(x0=ws, x1=src, x2=start, x3=end): LIT_FREQ[src[start..end)]. */
FN_BEGIN mako_bhuff_scan_lits
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    movz    x19, #BHE_LIT_FREQ
    add     x19, x0, x19
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* i */
    mov     x22, x3                     /* end */
.Lbsl_loop:
    cmp     x21, x22
    b.hs    .Lbsl_ret
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_batcher_load_u8)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_bhuff_inc_freq)
    add     x21, x21, #1
    b       .Lbsl_loop
.Lbsl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_scan_lits

/* i64 mako_bhuff_emit_lit_range(x0=ws, x1=src, x2=start, x3=end) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_lit_range
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* i */
    mov     x22, x3                     /* end */
.Lbelr_loop:
    cmp     x21, x22
    b.hs    .Lbelr_ok
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_batcher_load_u8)
    mov     x3, x0
    mov     x0, x19
    movz    x1, #BHE_LIT_CODES
    add     x1, x19, x1
    movz    x2, #BHE_LIT_LENS
    add     x2, x19, x2
    bl      SYM(mako_bhuff_emit_sym)
    cmp     x0, #0
    b.lt    .Lbelr_ret
    add     x21, x21, #1
    b       .Lbelr_loop
.Lbelr_ok:
    mov     x0, #0
.Lbelr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_emit_lit_range

/* u64 mako_bhuff_scan_cmd(ws, src, anchor, pos, ml, md, ld) -> new_ld (Pass 1 freq update). */
FN_BEGIN mako_bhuff_scan_cmd
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* anchor */
    mov     x22, x3                     /* pos */
    mov     x23, x5                     /* md */
    mov     x24, x6                     /* ld */
    mov     x26, x4                     /* ml (preserved across bl) */
    sub     x0, x22, x21                /* ilen */
    bl      SYM(mako_bhuff_encode_ilen)
    lsr     x25, x0, #32                /* icode */
    mov     x0, x26                     /* ml */
    bl      SYM(mako_bhuff_encode_clen)
    lsr     x26, x0, #32                /* ccode */
    mov     x2, #0                      /* use_d0 */
    cmp     x23, x24
    b.ne    .Lbsc_ic
    cmp     x25, #8
    b.hs    .Lbsc_ic
    cmp     x26, #16
    cset    x2, lo
.Lbsc_ic:
    mov     x24, x2                     /* preserve use_d0 */
    mov     x0, x25
    mov     x1, x26
    bl      SYM(mako_bhuff_encode_ic_full)
    cmp     x0, #0
    b.lt    .Lbsc_done
    mov     x1, x0
    movz    x0, #BHE_IC_FREQ
    add     x0, x19, x0
    bl      SYM(mako_bhuff_inc_freq)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bhuff_scan_lits)
    cbnz    x24, .Lbsc_done
    mov     x0, x23
    bl      SYM(mako_bhuff_encode_dist)
    cmp     x0, #0
    b.lt    .Lbsc_done
    lsr     x1, x0, #32                 /* dsym */
    movz    x0, #BHE_DIST_FREQ
    add     x0, x19, x0
    bl      SYM(mako_bhuff_inc_freq)
.Lbsc_done:
    mov     x0, x23                     /* new_ld = md (unchanged when use_d0==1) */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_scan_cmd

/* void mako_bhuff_scan_chunk(x0=ws, x1=src, x2=chunk) — Pass 1 deterministic LZ77 scan. */
FN_BEGIN mako_bhuff_scan_chunk
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* chunk */
    /* Reset HT to 0xff and zero LIT/IC/DIST freqs (1024+2816+256 = 4096B) */
    mov     x1, #0
    movz    x2, #32768
    mov     x3, #0xff
    bl      SYM(mako_huff_fill_u8)
    movz    x0, #BHE_LIT_FREQ
    add     x0, x19, x0
    mov     x1, #0
    mov     x2, #4096
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    movz    x0, #BHE_ESTATE
    add     x0, x19, x0
    mov     x1, #BES_LAST_DIST
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* ld */
    mov     x22, #0                     /* pos */
    mov     x23, #0                     /* anchor */
.Lbsck_loop:
    cmp     x22, x21
    b.hs    .Lbsck_tail
    mov     x0, x20
    mov     x1, x22
    mov     x2, x21
    mov     x3, x19
    bl      SYM(mako_bhuff_lz_match)
    lsr     x25, x0, #32                /* ml */
    cbnz    x25, .Lbsck_match
    add     x22, x22, #1
    b       .Lbsck_loop
.Lbsck_match:
    and     x5, x0, #0xffffffff         /* md */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x22
    mov     x4, x25
    mov     x6, x24
    bl      SYM(mako_bhuff_scan_cmd)
    mov     x24, x0
    cmp     x25, #64
    b.hi    .Lbsck_adv
    mov     x0, x20
    add     x1, x22, #1
    sub     x2, x25, #1
    mov     x3, x21
    mov     x4, x19
    bl      SYM(mako_bhuff_lz_insert_span)
.Lbsck_adv:
    add     x22, x22, x25
    mov     x23, x22
    b       .Lbsck_loop
.Lbsck_tail:
    cmp     x23, x21
    b.hs    .Lbsck_ret
    sub     x0, x21, x23
    bl      SYM(mako_bhuff_encode_ilen)
    lsr     x0, x0, #32                 /* icode */
    mov     x1, #0                      /* ccode=0 (clen=2) */
    mov     x2, #0
    bl      SYM(mako_bhuff_encode_ic_full)
    cmp     x0, #0
    b.lt    .Lbsck_ret
    mov     x1, x0
    movz    x0, #BHE_IC_FREQ
    add     x0, x19, x0
    bl      SYM(mako_bhuff_inc_freq)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x21
    bl      SYM(mako_bhuff_scan_lits)
.Lbsck_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_scan_chunk

/* void mako_bhuff_build_chunk_trees(x0=ws) — builds LIT/IC/DIST trees & stores act/sym0. */
FN_BEGIN mako_bhuff_build_chunk_trees
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    movz    x20, #BHE_ESTATE
    add     x20, x19, x20
    /* 1. LIT (256) */
    movz    x0, #BHE_LIT_FREQ
    add     x0, x19, x0
    mov     x1, #BHUFF_LIT_SYMS
    mov     x2, #BHUFF_MAX_BITS
    movz    x3, #BHE_LIT_LENS
    add     x3, x19, x3
    movz    x4, #BHE_LIT_CODES
    add     x4, x19, x4
    movz    x5, #BHE_DYNWS
    add     x5, x19, x5
    bl      SYM(mako_bhuff_build_small_tree)
    mov     x21, x0
    mov     x0, x20
    mov     x1, #BES_LIT_ACT
    lsr     x2, x21, #32
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
    mov     x1, #BES_LIT_SYM0
    and     x2, x21, #0xffffffff
    bl      SYM(mako_channel_store_u64)
    /* 2. IC (704) */
    mov     x0, x19
    bl      SYM(mako_bhuff_build_ic_tree)
    mov     x21, x0
    mov     x0, x20
    mov     x1, #BES_IC_ACT
    lsr     x2, x21, #32
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
    mov     x1, #BES_IC_SYM0
    and     x2, x21, #0xffffffff
    bl      SYM(mako_channel_store_u64)
    /* 3. DIST (64) */
    movz    x0, #BHE_DIST_FREQ
    add     x0, x19, x0
    mov     x1, #BHUFF_DIST_ENC_SYMS
    mov     x2, #BHUFF_MAX_BITS
    movz    x3, #BHE_DIST_LENS
    add     x3, x19, x3
    movz    x4, #BHE_DIST_CODES
    add     x4, x19, x4
    movz    x5, #BHE_DYNWS
    add     x5, x19, x5
    bl      SYM(mako_bhuff_build_small_tree)
    mov     x21, x0
    mov     x0, x20
    mov     x1, #BES_DIST_ACT
    lsr     x2, x21, #32
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
    mov     x1, #BES_DIST_SYM0
    and     x2, x21, #0xffffffff
    bl      SYM(mako_channel_store_u64)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_build_chunk_trees

/* i64 mako_bhuff_emit_chunk_hdr(x0=ws, x1=chunk) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_chunk_hdr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    movz    x20, #BHE_ESTATE
    add     x20, x19, x20
    sub     x1, x1, #1
    lsl     x1, x1, #3                  /* ISLAST=0, MNIBBLES=4, MLEN=chunk-1, UNCOMP=0 */
    mov     x2, #20
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbechd_ret
    mov     x0, x19
    mov     x1, #0                      /* 13 zero bits: 1 blk type, np=0, nd=0, 1 tree */
    mov     x2, #13
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbechd_ret
    /* Emit LIT prefix */
    mov     x0, x20
    mov     x1, #BES_LIT_ACT
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x20
    mov     x1, #BES_LIT_SYM0
    bl      SYM(mako_channel_load_u64)
    mov     x5, x0
    mov     x0, x19
    movz    x1, #BHE_LIT_LENS
    add     x1, x19, x1
    mov     x2, #BHUFF_LIT_SYMS
    mov     x3, #8
    mov     x4, x21
    bl      SYM(mako_bhuff_emit_prefix)
    cmp     x0, #0
    b.lt    .Lbechd_ret
    /* Emit IC prefix */
    mov     x0, x20
    mov     x1, #BES_IC_ACT
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x20
    mov     x1, #BES_IC_SYM0
    bl      SYM(mako_channel_load_u64)
    mov     x5, x0
    mov     x0, x19
    movz    x1, #BHE_IC_LENS
    add     x1, x19, x1
    mov     x2, #BHUFF_IC_SYMS
    mov     x3, #10
    mov     x4, x21
    bl      SYM(mako_bhuff_emit_prefix)
    cmp     x0, #0
    b.lt    .Lbechd_ret
    /* Emit DIST prefix */
    mov     x0, x20
    mov     x1, #BES_DIST_ACT
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x20
    mov     x1, #BES_DIST_SYM0
    bl      SYM(mako_channel_load_u64)
    mov     x5, x0
    mov     x0, x19
    movz    x1, #BHE_DIST_LENS
    add     x1, x19, x1
    mov     x2, #BHUFF_DIST_ENC_SYMS
    mov     x3, #6
    mov     x4, x21
    bl      SYM(mako_bhuff_emit_prefix)
.Lbechd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_emit_chunk_hdr

/* i64 mako_bhuff_emit_dist(x0=ws, x1=md) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_dist
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* ws */
    mov     x0, x1
    bl      SYM(mako_bhuff_encode_dist)
    cmp     x0, #0
    b.lt    .Lbedi_ret
    mov     x20, x0                     /* packed dist */
    mov     x0, x19
    movz    x1, #BHE_DIST_CODES
    add     x1, x19, x1
    movz    x2, #BHE_DIST_LENS
    add     x2, x19, x2
    lsr     x3, x20, #32
    bl      SYM(mako_bhuff_emit_sym)
    cmp     x0, #0
    b.lt    .Lbedi_ret
    mov     x0, x19
    and     x1, x20, #0xffffff
    lsr     x2, x20, #24
    and     x2, x2, #0xff
    bl      SYM(mako_bhuff_bw_put)
.Lbedi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_emit_dist

/* i64 mako_bhuff_emit_cmd(ws, src, anchor, pos, ml, md, ld) -> new_ld (>0) | err. */
FN_BEGIN mako_bhuff_emit_cmd
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* anchor */
    mov     x22, x3                     /* pos */
    mov     x23, x5                     /* md */
    mov     x24, x6                     /* ld */
    mov     x26, x4                     /* ml (preserved across bl) */
    sub     x0, x22, x21
    bl      SYM(mako_bhuff_encode_ilen)
    cmp     x0, #0
    b.lt    .Lbecm_ret
    mov     x25, x0                     /* packed ilen */
    mov     x0, x26                     /* ml */
    bl      SYM(mako_bhuff_encode_clen)
    cmp     x0, #0
    b.lt    .Lbecm_ret
    mov     x26, x0                     /* packed clen */
    lsr     x0, x25, #32                /* icode */
    lsr     x1, x26, #32                /* ccode */
    mov     x27, #0                     /* use_d0 */
    cmp     x23, x24
    b.ne    .Lbecm_ic
    cmp     x0, #8
    b.hs    .Lbecm_ic
    cmp     x1, #16
    cset    x27, lo
.Lbecm_ic:
    mov     x2, x27
    bl      SYM(mako_bhuff_encode_ic_full)
    cmp     x0, #0
    b.lt    .Lbecm_ret
    mov     x3, x0
    mov     x0, x19
    movz    x1, #BHE_IC_CODES
    add     x1, x19, x1
    movz    x2, #BHE_IC_LENS
    add     x2, x19, x2
    bl      SYM(mako_bhuff_emit_sym)
    cmp     x0, #0
    b.lt    .Lbecm_ret
    mov     x0, x19
    and     x1, x25, #0xffffff
    lsr     x2, x25, #24
    and     x2, x2, #0xff
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbecm_ret
    mov     x0, x19
    and     x1, x26, #0xffffff
    lsr     x2, x26, #24
    and     x2, x2, #0xff
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbecm_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bhuff_emit_lit_range)
    cmp     x0, #0
    b.lt    .Lbecm_ret
    cbnz    x27, .Lbecm_ok
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_bhuff_emit_dist)
    cmp     x0, #0
    b.lt    .Lbecm_ret
.Lbecm_ok:
    mov     x0, x23                     /* new_ld */
.Lbecm_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_emit_cmd

/* i64 mako_bhuff_emit_tail_lits(x0=ws, x1=src, x2=anchor, x3=chunk) -> 0 | err. */
FN_BEGIN mako_bhuff_emit_tail_lits
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* anchor */
    mov     x22, x3                     /* chunk */
    sub     x0, x22, x21
    bl      SYM(mako_bhuff_encode_ilen)
    cmp     x0, #0
    b.lt    .Lbetl_ret
    mov     x23, x0                     /* packed ilen */
    lsr     x0, x23, #32
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_bhuff_encode_ic_full)
    cmp     x0, #0
    b.lt    .Lbetl_ret
    mov     x3, x0
    mov     x0, x19
    movz    x1, #BHE_IC_CODES
    add     x1, x19, x1
    movz    x2, #BHE_IC_LENS
    add     x2, x19, x2
    bl      SYM(mako_bhuff_emit_sym)
    cmp     x0, #0
    b.lt    .Lbetl_ret
    mov     x0, x19
    and     x1, x23, #0xffffff
    lsr     x2, x23, #24
    and     x2, x2, #0xff
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbetl_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bhuff_emit_lit_range)
.Lbetl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_emit_tail_lits

/* i64 mako_bhuff_emit_chunk_body(x0=ws, x1=src, x2=chunk) -> 0 | err (Pass 2). */
FN_BEGIN mako_bhuff_emit_chunk_body
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* chunk */
    mov     x1, #0
    movz    x2, #32768
    mov     x3, #0xff
    bl      SYM(mako_huff_fill_u8)
    movz    x0, #BHE_ESTATE
    add     x0, x19, x0
    mov     x1, #BES_LAST_DIST
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* ld */
    mov     x22, #0                     /* pos */
    mov     x23, #0                     /* anchor */
.Lbecb_loop:
    cmp     x22, x21
    b.hs    .Lbecb_tail
    mov     x0, x20
    mov     x1, x22
    mov     x2, x21
    mov     x3, x19
    bl      SYM(mako_bhuff_lz_match)
    lsr     x25, x0, #32
    cbnz    x25, .Lbecb_match
    add     x22, x22, #1
    b       .Lbecb_loop
.Lbecb_match:
    and     x5, x0, #0xffffffff
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x22
    mov     x4, x25
    mov     x6, x24
    bl      SYM(mako_bhuff_emit_cmd)
    cmp     x0, #0
    b.lt    .Lbecb_ret
    mov     x24, x0
    cmp     x25, #64
    b.hi    .Lbecb_adv
    mov     x0, x20
    add     x1, x22, #1
    sub     x2, x25, #1
    mov     x3, x21
    mov     x4, x19
    bl      SYM(mako_bhuff_lz_insert_span)
.Lbecb_adv:
    add     x22, x22, x25
    mov     x23, x22
    b       .Lbecb_loop
.Lbecb_tail:
    cmp     x23, x21
    b.hs    .Lbecb_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x21
    bl      SYM(mako_bhuff_emit_tail_lits)
    cmp     x0, #0
    b.lt    .Lbecb_ret
.Lbecb_done:
    movz    x0, #BHE_ESTATE
    add     x0, x19, x0
    mov     x1, #BES_NEW_LAST_DIST
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
.Lbecb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_emit_chunk_body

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

/* i64 mako_bhuff_encode_chunk(x0=ws, x1=src, x2=chunk) -> 0 | err (LZ77-HT w/ uncomp rollback). */
FN_BEGIN mako_bhuff_encode_chunk
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* src */
    mov     x21, x2                     /* chunk */
    bl      SYM(mako_bhuff_load_bw)
    mov     x22, x2                     /* save_dpos */
    mov     x23, x3                     /* save_buf */
    mov     x24, x4                     /* save_nb */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bhuff_scan_chunk)
    mov     x0, x19
    bl      SYM(mako_bhuff_build_chunk_trees)
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_bhuff_emit_chunk_hdr)
    cmp     x0, #0
    b.lt    .Lbeck_rb
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bhuff_emit_chunk_body)
    cmp     x0, #0
    b.lt    .Lbeck_rb
    mov     x0, x19
    bl      SYM(mako_bhuff_load_bw)
    sub     x5, x2, x22                 /* emitted_bytes */
    add     x6, x21, #5
    cmp     x5, x6
    b.hs    .Lbeck_rb
    /* Commit new last_dist */
    movz    x25, #BHE_ESTATE
    add     x25, x19, x25
    mov     x0, x25
    mov     x1, #BES_NEW_LAST_DIST
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x25
    mov     x1, #BES_LAST_DIST
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    b       .Lbeck_ret
.Lbeck_rb:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_bhuff_store_bw)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, #0
    bl      SYM(mako_bhuff_emit_fallback)
.Lbeck_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_encode_chunk

/* i64 mako_brotli_compress_huff(src, slen, dst, dcap, ws) -> out_len | err. */
FN_BEGIN mako_brotli_compress_huff
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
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
    sub     x23, x20, x22               /* rem */
    movz    x1, #BHUFF_MAX_CHUNK
    cmp     x23, x1
    csel    x23, x1, x23, hi
    cmp     x23, #BHUFF_HUFF_MIN_SPAN
    b.lo    .Lbch_uncomp
    mov     x0, x21
    add     x1, x19, x22
    mov     x2, x23
    bl      SYM(mako_bhuff_encode_chunk)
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
    mov     x1, #3                      /* ISLAST=1, ISLASTEMPTY=1 */
    mov     x2, #2
    bl      SYM(mako_bhuff_bw_put)
    cmp     x0, #0
    b.lt    .Lbch_ret
    mov     x0, x21
    bl      SYM(mako_bhuff_load_bw)
    bl      SYM(mako_bw_flush)
.Lbch_ret:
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
