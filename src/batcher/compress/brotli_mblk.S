/* Pure-AArch64 RFC 7932 Brotli Multi-Block-Type, Context-Map & IMTF Decoder.
 *
 * Implements RFC 7932 §6 (NBLTYPES varint, block-type & block-length prefix
 * trees, block-switch transitions) and §7 (LSB6/MSB6/UTF8/Signed context modes,
 * NTREES + RLEMAX context-map decoding, InverseMoveToFrontTransform, and
 * multi-tree LIT/IC/DIST dispatch) — zero heap, 100% Z3 proved.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "brotli_huff.inc"

.text

/* i64 mako_bhuff_parse_varint_nbl(x0=ws) -> n in [1, 256] | err. */
FN_BEGIN mako_bhuff_parse_varint_nbl
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x1, #1
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbpvn_ret
    cbz     x0, .Lbpvn_one
    mov     x0, x19
    mov     x1, #3
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbpvn_ret
    cbz     x0, .Lbpvn_two
    mov     x20, x0                     /* c in [1, 7] */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbpvn_ret
    mov     x1, #1
    lsl     x1, x1, x20
    add     x0, x0, x1
    add     x0, x0, #1
    b       .Lbpvn_ret
.Lbpvn_one:
    mov     x0, #1
    b       .Lbpvn_ret
.Lbpvn_two:
    mov     x0, #2
.Lbpvn_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_parse_varint_nbl

/* i64 mako_bhuff_read_blen(x0=ws, x1=cat in 0..2) -> blen (>=1) | err. */
FN_BEGIN mako_bhuff_read_blen
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    movz    x2, #BHW_BL_TREES
    add     x2, x19, x2
    mov     x3, #BHT_BL_STRIDE
    madd    x1, x1, x3, x2              /* ws + BHW_BL_TREES + cat*96 */
    mov     x2, #BHUFF_BLEN_SYMS
    bl      SYM(mako_bhuff_decode_sym)
    cmp     x0, #0
    b.lt    .Lbrbl_ret
    bl      SYM(mako_bhuff_blen_decode)
    cmp     x0, #0
    b.lt    .Lbrbl_ret
    and     x20, x0, #0xffffffff        /* base */
    lsr     x1, x0, #32                 /* eb */
    mov     x0, x19
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbrbl_ret
    add     x0, x20, x0
.Lbrbl_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bhuff_read_blen

/* i64 mako_bhuff_parse_block_cat(x0=ws, x1=cat, x2=max_nbl) -> 0 | err. */
FN_BEGIN mako_bhuff_parse_block_cat
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* cat */
    mov     x21, x2                     /* max_nbl */
    bl      SYM(mako_bhuff_parse_varint_nbl)
    cmp     x0, #0
    b.lt    .Lbpbc_ret
    cmp     x0, x21
    b.hi    .Lbpbc_unsup
    mov     x22, x0                     /* nbl in [1, max_nbl] */
    movz    x23, #BHW_STATE
    add     x23, x19, x23               /* st */
    lsl     x24, x20, #3                /* cat * 8 */
    mov     x0, x23
    add     x1, x24, #BHS_NBL
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    add     x1, x24, #BHS_BTYPE
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    add     x1, x24, #BHS_BPREV
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    cmp     x22, #1
    b.ne    .Lbpbc_multi
    mov     x0, x23
    add     x1, x24, #BHS_BCNT
    movz    x2, #0x0100, lsl #16        /* 16777216 */
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    b       .Lbpbc_ret
.Lbpbc_multi:
    add     x1, x22, #1                 /* alpha - 1 = nbl + 1 */
    clz     x2, x1
    mov     x3, #64
    sub     x2, x3, x2                  /* abits */
    movz    x3, #BHW_BT_TREES
    add     x3, x19, x3
    mov     x4, #BHT_BT_STRIDE
    madd    x3, x20, x4, x3
    mov     x0, x19
    add     x1, x22, #2                 /* alpha = nbl + 2 */
    bl      SYM(mako_bhuff_read_prefix)
    cmp     x0, #0
    b.lt    .Lbpbc_ret
    movz    x3, #BHW_BL_TREES
    add     x3, x19, x3
    mov     x4, #BHT_BL_STRIDE
    madd    x3, x20, x4, x3
    mov     x0, x19
    mov     x1, #BHUFF_BLEN_SYMS
    mov     x2, #5
    bl      SYM(mako_bhuff_read_prefix)
    cmp     x0, #0
    b.lt    .Lbpbc_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_read_blen)
    cmp     x0, #0
    b.lt    .Lbpbc_ret
    mov     x2, x0
    mov     x0, x23
    add     x1, x24, #BHS_BCNT
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    b       .Lbpbc_ret
.Lbpbc_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lbpbc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_parse_block_cat

/* i64 mako_bhuff_switch_block(x0=ws, x1=cat in 0..2) -> 0 | err. */
FN_BEGIN mako_bhuff_switch_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* cat */
    movz    x21, #BHW_STATE
    add     x21, x19, x21               /* st */
    lsl     x22, x20, #3                /* cat * 8 */
    mov     x0, x21
    add     x1, x22, #BHS_NBL
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* nbl */
    cmp     x23, #2
    b.lo    .Lbsb_single
    movz    x1, #BHW_BT_TREES
    add     x1, x19, x1
    mov     x2, #BHT_BT_STRIDE
    madd    x1, x20, x2, x1
    mov     x0, x19
    add     x2, x23, #2
    bl      SYM(mako_bhuff_decode_sym)
    cmp     x0, #0
    b.lt    .Lbsb_ret
    mov     x24, x0                     /* code */
    mov     x0, x21
    add     x1, x22, #BHS_BTYPE
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                     /* old btype */
    mov     x0, x21
    add     x1, x22, #BHS_BPREV
    bl      SYM(mako_channel_load_u64)  /* old bprev */
    cbz     x24, .Lbsb_have_nb          /* code == 0 -> nb = bprev */
    cmp     x24, #1
    b.eq    .Lbsb_inc
    sub     x0, x24, #2
    cmp     x0, x23
    b.hs    .Lbsb_inv
    b       .Lbsb_have_nb
.Lbsb_inc:
    add     x0, x25, #1
    cmp     x0, x23
    csel    x0, xzr, x0, eq
.Lbsb_have_nb:
    mov     x26, x0                     /* nb */
    mov     x0, x21
    add     x1, x22, #BHS_BPREV
    mov     x2, x25
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    add     x1, x22, #BHS_BTYPE
    mov     x2, x26
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_read_blen)
    cmp     x0, #0
    b.lt    .Lbsb_ret
    mov     x2, x0
    mov     x0, x21
    add     x1, x22, #BHS_BCNT
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    b       .Lbsb_ret
.Lbsb_single:
    mov     x0, x21
    add     x1, x22, #BHS_BCNT
    movz    x2, #0x0100, lsl #16
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    b       .Lbsb_ret
.Lbsb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbsb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_switch_block

/* u64 mako_bhuff_mtf_pull(x0=mtf256, x1=idx) -> mtf[idx] and rotates mtf[0..idx] right by 1. */
FN_BEGIN mako_bhuff_mtf_pull
    and     x1, x1, #0xff
    ldrb    w2, [x0, x1]
.Lbmp_loop:
    cbz     x1, .Lbmp_done
    sub     x3, x1, #1
    ldrb    w4, [x0, x3]
    strb    w4, [x0, x1]
    mov     x1, x3
    b       .Lbmp_loop
.Lbmp_done:
    strb    w2, [x0, #0]
    mov     x0, x2
    ret
FN_END mako_bhuff_mtf_pull

/* void mako_bhuff_imtf(x0=v, x1=n, x2=mtf256) — RFC 7932 §7.3 InverseMoveToFrontTransform. */
FN_BEGIN mako_bhuff_imtf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* v */
    mov     x20, x1                     /* n */
    mov     x21, x2                     /* mtf256 */
    mov     x22, #0
.Lbim_init:
    cmp     x22, #256
    b.hs    .Lbim_walk_init
    mov     x0, x21
    mov     x1, x22
    mov     x2, x22
    bl      SYM(mako_batcher_store_u8)
    add     x22, x22, #1
    b       .Lbim_init
.Lbim_walk_init:
    mov     x22, #0
.Lbim_walk:
    cmp     x22, x20
    b.hs    .Lbim_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_batcher_load_u8)
    mov     x1, x0
    mov     x0, x21
    bl      SYM(mako_bhuff_mtf_pull)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_batcher_store_u8)
    add     x22, x22, #1
    b       .Lbim_walk
.Lbim_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_imtf

/* i64 mako_bhuff_decode_cmap_body(ws, map_ptr, map_len, nt, rle_max) -> 0 | err. */
FN_BEGIN mako_bhuff_decode_cmap_body
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* map_ptr */
    mov     x21, x2                     /* map_len */
    mov     x22, x3                     /* nt */
    mov     x23, x4                     /* rle_max */
    add     x24, x22, x23               /* alpha = nt + rle_max */
    mov     x25, #0                     /* i */
.Lbdcb_loop:
    cmp     x25, x21
    b.hs    .Lbdcb_ok
    mov     x0, x19
    movz    x1, #BHW_CMAP_TREE
    add     x1, x19, x1
    mov     x2, x24
    bl      SYM(mako_bhuff_decode_sym)
    cmp     x0, #0
    b.lt    .Lbdcb_ret
    cbz     x0, .Lbdcb_zero
    cmp     x0, x23
    b.hi    .Lbdcb_val
    /* 1 <= s <= rle_max: repeat (1<<s) + read_bits(s) zeros */
    mov     x26, x0
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdcb_ret
    mov     x1, #1
    lsl     x1, x1, x26
    add     x26, x1, x0                 /* run */
    sub     x1, x21, x25
    cmp     x26, x1
    b.hi    .Lbdcb_inv
    mov     x0, x20
    mov     x1, x25
    mov     x2, x26
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    add     x25, x25, x26
    b       .Lbdcb_loop
.Lbdcb_zero:
    mov     x0, x20
    mov     x1, x25
    mov     x2, #0
    bl      SYM(mako_batcher_store_u8)
    add     x25, x25, #1
    b       .Lbdcb_loop
.Lbdcb_val:
    sub     x2, x0, x23
    cmp     x2, x22
    b.hs    .Lbdcb_inv
    mov     x0, x20
    mov     x1, x25
    bl      SYM(mako_batcher_store_u8)
    add     x25, x25, #1
    b       .Lbdcb_loop
.Lbdcb_ok:
    mov     x0, #0
    b       .Lbdcb_ret
.Lbdcb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbdcb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bhuff_decode_cmap_body

/* i64 mako_bhuff_decode_cmap(ws, map_ptr, map_len, max_trees) -> nt | err. */
FN_BEGIN mako_bhuff_decode_cmap
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* map_ptr */
    mov     x21, x2                     /* map_len */
    mov     x22, x3                     /* max_trees */
    bl      SYM(mako_bhuff_parse_varint_nbl)
    cmp     x0, #0
    b.lt    .Lbdcm_ret
    cmp     x0, x22
    b.hi    .Lbdcm_unsup
    mov     x23, x0                     /* nt */
    cmp     x23, #1
    b.ne    .Lbdcm_multi
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x0, #1
    b       .Lbdcm_ret
.Lbdcm_multi:
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdcm_ret
    mov     x24, #0                     /* rle_max */
    cbz     x0, .Lbdcm_tree
    mov     x0, x19
    mov     x1, #4
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdcm_ret
    add     x24, x0, #1                 /* rle_max in [1, 16] */
.Lbdcm_tree:
    add     x1, x23, x24                /* alpha = nt + rle_max */
    sub     x2, x1, #1
    clz     x2, x2
    mov     x3, #64
    sub     x2, x3, x2                  /* abits */
    movz    x3, #BHW_CMAP_TREE
    add     x3, x19, x3
    mov     x0, x19
    bl      SYM(mako_bhuff_read_prefix)
    cmp     x0, #0
    b.lt    .Lbdcm_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_bhuff_decode_cmap_body)
    cmp     x0, #0
    b.lt    .Lbdcm_ret
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdcm_ret
    cbz     x0, .Lbdcm_ok
    mov     x0, x20
    mov     x1, x21
    movz    x2, #BHW_IMTF
    add     x2, x19, x2
    bl      SYM(mako_bhuff_imtf)
.Lbdcm_ok:
    mov     x0, x23
    b       .Lbdcm_ret
.Lbdcm_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lbdcm_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_decode_cmap

/* i64 mako_bhuff_read_tree_array(ws, count, alpha, abits, base_tab, stride) -> 0 | err. */
FN_BEGIN mako_bhuff_read_tree_array
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* count */
    mov     x21, x2                     /* alpha */
    mov     x22, x3                     /* abits */
    mov     x23, x4                     /* cur_tab */
    mov     x24, x5                     /* stride */
    mov     x25, #0                     /* i */
.Lbrta_loop:
    cmp     x25, x20
    b.hs    .Lbrta_ok
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_bhuff_read_prefix)
    cmp     x0, #0
    b.lt    .Lbrta_ret
    add     x23, x23, x24
    add     x25, x25, #1
    b       .Lbrta_loop
.Lbrta_ok:
    mov     x0, #0
.Lbrta_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_read_tree_array

/* i64 mako_bhuff_consume_cat(x0=ws, x1=cat in 0..2) -> active btype | err. */
FN_BEGIN mako_bhuff_consume_cat
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    movz    x21, #BHW_STATE
    add     x21, x19, x21
    lsl     x22, x20, #3
    mov     x0, x21
    add     x1, x22, #BHS_BCNT
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Lbcc_dec
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bhuff_switch_block)
    cmp     x0, #0
    b.lt    .Lbcc_ret
    mov     x0, x21
    add     x1, x22, #BHS_BCNT
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbcc_inv
.Lbcc_dec:
    sub     x2, x0, #1
    mov     x0, x21
    add     x1, x22, #BHS_BCNT
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    add     x1, x22, #BHS_BTYPE
    bl      SYM(mako_channel_load_u64)
    b       .Lbcc_ret
.Lbcc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbcc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_consume_cat

/* i64 mako_bhuff_next_lit(x0=ws, x1=dst, x2=opos) -> lit byte in [0, 255] | err. */
FN_BEGIN mako_bhuff_next_lit
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* dst */
    mov     x21, x2                     /* opos */
    mov     x1, #0
    bl      SYM(mako_bhuff_consume_cat)
    cmp     x0, #0
    b.lt    .Lbnl_ret
    cmp     x0, #BHUFF_MAX_NBL_L
    b.hs    .Lbnl_inv
    mov     x22, x0                     /* bt */
    mov     x23, #0                     /* p1 */
    mov     x24, #0                     /* p2 */
    cbz     x21, .Lbnl_ctx
    mov     x0, x20
    sub     x1, x21, #1
    bl      SYM(mako_batcher_load_u8)
    mov     x23, x0
    cmp     x21, #2
    b.lo    .Lbnl_ctx
    mov     x0, x20
    sub     x1, x21, #2
    bl      SYM(mako_batcher_load_u8)
    mov     x24, x0
.Lbnl_ctx:
    movz    x0, #BHW_CMODES
    add     x0, x19, x0
    mov     x1, x22
    bl      SYM(mako_batcher_load_u8)   /* cmode */
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_bhuff_lit_ctx)     /* cid in 0..63 */
    orr     x1, x0, x22, lsl #6         /* bt*64 + cid */
    movz    x0, #BHW_LMAP
    add     x0, x19, x0
    bl      SYM(mako_batcher_load_u8)   /* tid */
    mov     x23, x0
    movz    x0, #BHW_STATE
    add     x0, x19, x0
    mov     x1, #BHS_NTL
    bl      SYM(mako_channel_load_u64)
    cmp     x23, x0
    b.hs    .Lbnl_inv
    cmp     x23, #BHUFF_MAX_LIT_TREES
    b.hs    .Lbnl_inv
    movz    x1, #BHT_LIT_STRIDE
    madd    x1, x23, x1, x19            /* BHW_LIT_TREE == 0 */
    mov     x0, x19
    mov     x2, #BHUFF_LIT_SYMS
    bl      SYM(mako_bhuff_decode_sym)
    b       .Lbnl_ret
.Lbnl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbnl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bhuff_next_lit

/* i64 mako_bhuff_next_ic_sym(x0=ws) -> ic_sym in [0, 703] | err. */
FN_BEGIN mako_bhuff_next_ic_sym
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x1, #1
    bl      SYM(mako_bhuff_consume_cat)
    cmp     x0, #0
    b.lt    .Lbni_ret
    cmp     x0, #BHUFF_MAX_IC_TREES
    b.hs    .Lbni_inv
    movz    x1, #BHT_IC_STRIDE
    mul     x1, x0, x1
    movz    x2, #BHW_IC_TREE
    add     x1, x1, x2
    add     x1, x19, x1
    mov     x0, x19
    mov     x2, #BHUFF_IC_SYMS
    bl      SYM(mako_bhuff_decode_sym)
    b       .Lbni_ret
.Lbni_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbni_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bhuff_next_ic_sym

/* i64 mako_bhuff_next_dist_sym(x0=ws, x1=clen, x2=dalpha) -> dsym in [0, dalpha) | err. */
FN_BEGIN mako_bhuff_next_dist_sym
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* clen */
    mov     x21, x2                     /* dalpha */
    mov     x1, #2
    bl      SYM(mako_bhuff_consume_cat)
    cmp     x0, #0
    b.lt    .Lbnd_ret
    cmp     x0, #BHUFF_MAX_NBL_D
    b.hs    .Lbnd_inv
    mov     x22, x0                     /* bt */
    cmp     x20, #2
    mov     x1, #0
    b.lo    .Lbnd_ctx
    sub     x1, x20, #2
    cmp     x1, #3
    mov     x2, #3
    csel    x1, x2, x1, hi              /* dcid = min(clen-2, 3) */
.Lbnd_ctx:
    orr     x1, x1, x22, lsl #2         /* bt*4 + dcid */
    movz    x0, #BHW_DMAP
    add     x0, x19, x0
    bl      SYM(mako_batcher_load_u8)   /* dtid */
    mov     x22, x0
    movz    x0, #BHW_STATE
    add     x0, x19, x0
    mov     x1, #BHS_NTD
    bl      SYM(mako_channel_load_u64)
    cmp     x22, x0
    b.hs    .Lbnd_inv
    cmp     x22, #BHUFF_MAX_DIST_TREES
    b.hs    .Lbnd_inv
    movz    x1, #BHT_DIST_STRIDE
    mul     x1, x22, x1
    movz    x2, #BHW_DIST_TREE
    add     x1, x1, x2
    add     x1, x19, x1
    mov     x0, x19
    mov     x2, x21
    bl      SYM(mako_bhuff_decode_sym)
    b       .Lbnd_ret
.Lbnd_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbnd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_next_dist_sym

/* i64 mako_bhuff_decode_blk_cmaps(x0=ws) -> 0 | err (cmodes + LMAP/DMAP). */
FN_BEGIN mako_bhuff_decode_blk_cmaps
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ws */
    movz    x20, #BHW_STATE
    add     x20, x19, x20               /* st */
    mov     x0, x20
    mov     x1, #BHS_NBL
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* nbl_l */
    mov     x22, #0
.Lbdbc_cm:
    cmp     x22, x21
    b.hs    .Lbdbc_lmap
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_bhuff_read_bits)
    cmp     x0, #0
    b.lt    .Lbdbc_ret
    mov     x2, x0
    movz    x0, #BHW_CMODES
    add     x0, x19, x0
    mov     x1, x22
    bl      SYM(mako_batcher_store_u8)
    add     x22, x22, #1
    b       .Lbdbc_cm
.Lbdbc_lmap:
    mov     x0, x19
    movz    x1, #BHW_LMAP
    add     x1, x19, x1
    lsl     x2, x21, #6                 /* nbl_l * 64 */
    mov     x3, #BHUFF_MAX_LIT_TREES
    bl      SYM(mako_bhuff_decode_cmap)
    cmp     x0, #0
    b.lt    .Lbdbc_ret
    mov     x2, x0
    mov     x0, x20
    mov     x1, #BHS_NTL
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
    mov     x1, #(BHS_NBL + 16)
    bl      SYM(mako_channel_load_u64)
    lsl     x2, x0, #2                  /* nbl_d * 4 */
    mov     x0, x19
    movz    x1, #BHW_DMAP
    add     x1, x19, x1
    mov     x3, #BHUFF_MAX_DIST_TREES
    bl      SYM(mako_bhuff_decode_cmap)
    cmp     x0, #0
    b.lt    .Lbdbc_ret
    mov     x2, x0
    mov     x0, x20
    mov     x1, #BHS_NTD
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
.Lbdbc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_decode_blk_cmaps

/* i64 mako_bhuff_decode_blk_tree_arrays(x0=ws, x1=dalpha) -> 0 | err. */
FN_BEGIN mako_bhuff_decode_blk_tree_arrays
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ws */
    mov     x21, x1                     /* dalpha */
    movz    x20, #BHW_STATE
    add     x20, x19, x20               /* st */
    mov     x0, x20
    mov     x1, #BHS_NTL
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0
    mov     x0, x19
    mov     x2, #BHUFF_LIT_SYMS
    mov     x3, #8
    mov     x4, x19                     /* BHW_LIT_TREE == 0 */
    movz    x5, #BHT_LIT_STRIDE
    bl      SYM(mako_bhuff_read_tree_array)
    cmp     x0, #0
    b.lt    .Lbdbta_ret
    mov     x0, x20
    mov     x1, #(BHS_NBL + 8)
    bl      SYM(mako_channel_load_u64)  /* nbl_i */
    mov     x1, x0
    mov     x0, x19
    mov     x2, #BHUFF_IC_SYMS
    mov     x3, #10
    movz    x4, #BHW_IC_TREE
    add     x4, x19, x4
    movz    x5, #BHT_IC_STRIDE
    bl      SYM(mako_bhuff_read_tree_array)
    cmp     x0, #0
    b.lt    .Lbdbta_ret
    mov     x0, x20
    mov     x1, #BHS_NTD
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* ntd */
    sub     x1, x21, #1
    clz     x3, x1
    mov     x4, #64
    sub     x3, x4, x3                  /* dabits */
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    movz    x4, #BHW_DIST_TREE
    add     x4, x19, x4
    movz    x5, #BHT_DIST_STRIDE
    bl      SYM(mako_bhuff_read_tree_array)
.Lbdbta_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bhuff_decode_blk_tree_arrays
