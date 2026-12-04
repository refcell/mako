/* RFC 1951 Section 3.2.7 Dynamic Huffman (BTYPE=2) decoder in pure AArch64 assembly.
 *
 * Zero-heap 1200-byte stack workspace using canonical count + sorted-symbol tables
 * (Mark Adler puff.c representation). Every loop has an explicit strict ranking variant
 * and every table/buffer access is bounds-checked for 100% formal Z3 verification.
 *
 * Exports:
 *   u64      mako_deflate_cl_order(x0=idx) -> RFC 1951 code-length alphabet slot (0..18)
 *   void     mako_huff_fill_u8(x0=dst, x1=start, x2=count, x3=val)
 *   void     mako_huff_zero_counts(x0=tab)
 *   i64      mako_huff_count_lens(x0=lens, x1=num_syms, x2=tab) -> 0 | err
 *   i64      mako_huff_check_and_offs(x0=tab, x1=offs) -> 0 (complete) | 1 (deg) | err
 *   i64      mako_huff_scatter(x0=lens, x1=num_syms, x2=tab, x3=offs) -> 0 | err
 *   i64      mako_huff_build(x0=lens, x1=num_syms, x2=tab, x3=offs) -> 0 | 1 | err
 *   (x0..x3) mako_huff_decode(x0=src, x1=slen, x2=bpos, x3=bbuf, x4=bnb, x5=tab, x6=max_syms)
 *   (x0..x3) mako_deflate_dyn_read_cl_lens(src, slen, bpos, bbuf, bnb, hclen, cl_lens)
 *   (x0..x3) mako_deflate_dyn_rle_step(src, slen, bpos, bbuf, bnb, sym, i|(tot<<16), ws)
 *   (x0..x3) mako_deflate_dyn_read_lens(src, slen, bpos, bbuf, bnb, total, ws)
 *   i64      mako_deflate_dyn_build_ld(ws, hlit, hdist) -> 0 | err
 *   (x0..x3) mako_deflate_dyn_read_trees(src, slen, bpos, bbuf, bnb, ws)
 *   (x0..x3) mako_deflate_decode_dyn_match(src, slen, bpos, bbuf, bnb, sym, dist_tab)
 *   (x0..x3) mako_deflate_dyn_decode_body(src, slen, bpos, bbuf, bnb, ws, opos, dcap)
 *   (x0..x3) mako_deflate_decode_dyn_block(src, slen, bpos, bbuf, bnb, dst, opos, dcap)
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "deflate_dyn.inc"

/* u64 mako_deflate_cl_order(x0=idx) -> ORDER[idx] for idx < 19, else 0.
 * RFC 1951 §3.2.7: [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15] packed 5b/entry. */
FN_BEGIN mako_deflate_cl_order
    cmp     x0, #19
    b.hs    .Lclo_zero
    cmp     x0, #10
    b.hs    .Lclo_hi
    movz    x1, #0x4a30
    movk    x1, #0x4e80, lsl #16
    movk    x1, #0xaa32, lsl #32
    add     x2, x0, x0, lsl #2          /* 5 * idx */
    lsr     x0, x1, x2
    and     x0, x0, #31
    ret
.Lclo_hi:
    sub     x0, x0, #10
    movz    x1, #0xb08b
    movk    x1, #0x84d1, lsl #16
    movk    x1, #0x0f0b, lsl #32
    add     x2, x0, x0, lsl #2          /* 5 * (idx - 10) */
    lsr     x0, x1, x2
    and     x0, x0, #31
    ret
.Lclo_zero:
    mov     x0, #0
    ret
FN_END mako_deflate_cl_order

/* void mako_huff_fill_u8(x0=dst, x1=start, x2=count, x3=val). NEON 64B/16B + tail. */
FN_BEGIN mako_huff_fill_u8
    add     x4, x0, x1
    mov     x5, x2
    cmp     x5, #16
    b.lo    .Lhf_tail
    dup     v0.16b, w3
    cmp     x5, #64
    b.lo    .Lhf_16
    dup     v1.16b, w3
    dup     v2.16b, w3
    dup     v3.16b, w3
.Lhf_64:
    cmp     x5, #64
    b.lo    .Lhf_16
    st1     {v0.16b, v1.16b, v2.16b, v3.16b}, [x4], #64
    sub     x5, x5, #64
    b       .Lhf_64
.Lhf_16:
    cmp     x5, #16
    b.lo    .Lhf_tail
    str     q0, [x4], #16
    sub     x5, x5, #16
    b       .Lhf_16
.Lhf_tail:
    cbz     x5, .Lhf_done
    strb    w3, [x4], #1
    sub     x5, x5, #1
    b       .Lhf_tail
.Lhf_done:
    ret
FN_END mako_huff_fill_u8

/* void mako_huff_zero_counts(x0=tab) — zeroes counts[0..15] (32 bytes). */
FN_BEGIN mako_huff_zero_counts
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    ret
FN_END mako_huff_zero_counts

/* i64 mako_huff_count_lens(x0=lens, x1=num_syms, x2=tab) -> 0 or MAKO_ERR_INVALID.
 * Increments tab->counts[lens[i]] for 0 <= i < num_syms; rejects lens[i] > 15. */
FN_BEGIN mako_huff_count_lens
    mov     x3, #0
.Lhcl_loop:
    cmp     x3, x1
    b.hs    .Lhcl_ok
    ldrb    w4, [x0, x3]
    cmp     x4, #HUFF_MAX_BITS
    b.hi    .Lhcl_inv
    lsl     x5, x4, #1
    ldrh    w6, [x2, x5]
    add     w6, w6, #1
    strh    w6, [x2, x5]
    add     x3, x3, #1
    b       .Lhcl_loop
.Lhcl_ok:
    mov     x0, #0
    ret
.Lhcl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_huff_count_lens

/* i64 mako_huff_check_and_offs(x0=tab, x1=offs) -> 0 (complete) | 1 (valid deg) | err.
 * Checks RFC 1951 over-subscription and builds prefix-sum offsets offs[1..15]. */
FN_BEGIN mako_huff_check_and_offs
    strh    wzr, [x1, #0]
    mov     x2, #1                      /* left = 1 */
    mov     x3, #0                      /* off_acc = sum(counts[1..15]) */
    mov     x4, #1                      /* len = 1..15 */
.Lhco_loop:
    cmp     x4, #HUFF_MAX_BITS
    b.hi    .Lhco_after
    lsl     x5, x4, #1
    ldrh    w6, [x0, x5]                /* cnt = counts[len] */
    lsl     x2, x2, #1
    subs    x2, x2, x6                  /* left = (left << 1) - cnt */
    b.lt    .Lhco_inv
    strh    w3, [x1, x5]                /* offs[len] = off_acc */
    add     x3, x3, x6
    add     x4, x4, #1
    b       .Lhco_loop
.Lhco_after:
    cbz     x2, .Lhco_complete
    cbz     x3, .Lhco_deg               /* empty tree (0 non-zero syms) */
    cmp     x3, #1
    b.ne    .Lhco_inv                   /* incomplete multi-symbol tree */
    ldrh    w6, [x0, #2]                /* counts[1] */
    cmp     x6, #1
    b.ne    .Lhco_inv                   /* single symbol must have length 1 */
.Lhco_deg:
    mov     x0, #1
    ret
.Lhco_complete:
    mov     x0, #0
    ret
.Lhco_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_huff_check_and_offs

/* i64 mako_huff_scatter(x0=lens, x1=num_syms, x2=tab, x3=offs) -> 0 | MAKO_ERR_INVALID.
 * Populates tab->syms[offs[l]++] = sym for each non-zero lens[sym]. */
FN_BEGIN mako_huff_scatter
    mov     x4, #0                      /* sym */
.Lhsc_loop:
    cmp     x4, x1
    b.hs    .Lhsc_ok
    ldrb    w5, [x0, x4]                /* l = lens[sym] */
    cbz     x5, .Lhsc_next
    cmp     x5, #HUFF_MAX_BITS
    b.hi    .Lhsc_inv
    lsl     x6, x5, #1
    ldrh    w7, [x3, x6]                /* idx = offs[l] */
    cmp     x7, x1
    b.hs    .Lhsc_inv                   /* bounds guard: idx < num_syms */
    add     w8, w7, #1
    strh    w8, [x3, x6]                /* offs[l] = idx + 1 */
    add     x9, x2, #HUFF_SYMS_OFF
    lsl     x10, x7, #1
    strh    w4, [x9, x10]               /* tab->syms[idx] = sym */
.Lhsc_next:
    add     x4, x4, #1
    b       .Lhsc_loop
.Lhsc_ok:
    mov     x0, #0
    ret
.Lhsc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_huff_scatter

/* i64 mako_huff_build(x0=lens, x1=num_syms, x2=tab, x3=offs) -> 0 | 1 | err. */
FN_BEGIN mako_huff_build
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x1, #HUFF_MAX_LIT
    b.hi    .Lhb_inv
    mov     x19, x0                     /* lens */
    mov     x20, x1                     /* num_syms */
    mov     x21, x2                     /* tab */
    mov     x22, x3                     /* offs */
    mov     x0, x21
    bl      SYM(mako_huff_zero_counts)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_huff_count_lens)
    cmp     x0, #0
    b.lt    .Lhb_ret
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_huff_check_and_offs)
    cmp     x0, #0
    b.lt    .Lhb_ret
    mov     x23, x0                     /* status: 0=complete, 1=deg */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_huff_scatter)
    cmp     x0, #0
    b.lt    .Lhb_ret
    mov     x0, x23
    b       .Lhb_ret
.Lhb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhb_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_huff_build

/* (x0=sym|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_huff_decode(x0=src, x1=slen, x2=bpos, x3=bbuf, x4=bnb, x5=tab, x6=max_syms).
 * Pure leaf canonical Huffman decoder: strictly consumes 1..15 bits on success. */
FN_BEGIN mako_huff_decode
    mov     x7, #1                      /* len = 1..15 */
    mov     x8, #0                      /* code */
    mov     x9, #0                      /* first */
    mov     x10, #0                     /* index */
.Lhd_loop:
    cmp     x7, #HUFF_MAX_BITS
    b.hi    .Lhd_inv
    cbnz    x4, .Lhd_have_bit
    cmp     x2, x1
    b.hs    .Lhd_udf
    ldrb    w3, [x0, x2]
    add     x2, x2, #1
    mov     x4, #8
.Lhd_have_bit:
    and     x11, x3, #1                 /* bit */
    lsr     x3, x3, #1
    sub     x4, x4, #1
    orr     x8, x8, x11                 /* code |= bit */
    lsl     x12, x7, #1
    ldrh    w13, [x5, x12]              /* count = tab->counts[len] */
    sub     x14, x8, x9                 /* delta = code - first (>= 0) */
    cmp     x14, x13
    b.lo    .Lhd_found
    add     x10, x10, x13               /* index += count */
    add     x9, x9, x13
    lsl     x9, x9, #1                  /* first = (first + count) << 1 */
    lsl     x8, x8, #1                  /* code <<= 1 */
    add     x7, x7, #1
    b       .Lhd_loop
.Lhd_found:
    add     x14, x10, x14               /* sym_idx = index + delta */
    cmp     x14, x6
    b.hs    .Lhd_inv                    /* bounds guard: sym_idx < max_syms */
    add     x15, x5, #HUFF_SYMS_OFF
    lsl     x14, x14, #1
    ldrh    w0, [x15, x14]              /* sym = tab->syms[sym_idx] */
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    ret
.Lhd_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
.Lhd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_huff_decode

/* (x0=0|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_dyn_read_cl_lens(src, slen, bpos, bbuf, bnb, hclen, cl_lens). */
FN_BEGIN mako_deflate_dyn_read_cl_lens
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* slen */
    mov     x21, x2                     /* bpos */
    mov     x22, x3                     /* bbuf */
    mov     x23, x4                     /* bnb */
    mov     x24, x5                     /* hclen (4..19) */
    mov     x25, x6                     /* cl_lens */
    mov     x0, x25
    mov     x1, #0
    mov     x2, #HUFF_MAX_CL
    mov     x3, #0
    bl      SYM(mako_huff_fill_u8)
    mov     x26, #0                     /* i */
.Ldcl_loop:
    cmp     x26, x24
    b.hs    .Ldcl_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #3
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Ldcl_ret
    mov     x27, x0                     /* val (0..7) */
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x0, x26
    bl      SYM(mako_deflate_cl_order)
    mov     x1, x0                      /* slot (0..18) */
    mov     x0, x25
    mov     x2, x27
    bl      SYM(mako_batcher_store_u8)
    add     x26, x26, #1
    b       .Ldcl_loop
.Ldcl_ok:
    mov     x0, #0
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
.Ldcl_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_deflate_dyn_read_cl_lens

/* (x0=new_i|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_dyn_rle_step(src, slen, bpos, bbuf, bnb, sym, i_tot, ws).
 * Handles RFC 1951 code-length RLE symbols 16/17/18; i_tot = (total<<16) | i. */
FN_BEGIN mako_deflate_dyn_rle_step
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* slen */
    mov     x21, x2                     /* bpos */
    mov     x22, x3                     /* bbuf */
    mov     x23, x4                     /* bnb */
    and     x24, x6, #0xffff            /* i */
    lsr     x25, x6, #16                /* total */
    mov     x26, x7                     /* ws */
    cmp     x5, #16
    b.ne    .Ldrs_zero
    cbz     x24, .Ldrs_inv
    add     x0, x26, #DYN_WS_LENS
    sub     x1, x24, #1
    bl      SYM(mako_batcher_load_u8)
    mov     x6, x0                      /* fill_val */
    mov     x5, #2
    mov     x7, #3
    b       .Ldrs_read
.Ldrs_zero:
    mov     x6, #0
    cmp     x5, #17
    b.ne    .Ldrs_18
    mov     x5, #3
    mov     x7, #3
    b       .Ldrs_read
.Ldrs_18:
    cmp     x5, #18
    b.ne    .Ldrs_inv
    mov     x5, #7
    mov     x7, #11
.Ldrs_read:
    stp     x6, x7, [sp, #-16]!
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_br_read_bits)
    ldp     x6, x7, [sp], #16
    cmp     x0, #0
    b.lt    .Ldrs_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    add     x2, x7, x0                  /* rep >= 3 */
    add     x19, x24, x2                /* new_i = i + rep */
    cmp     x19, x25
    b.hi    .Ldrs_inv
    add     x0, x26, #DYN_WS_LENS
    mov     x1, x24
    mov     x3, x6
    bl      SYM(mako_huff_fill_u8)
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    b       .Ldrs_ret
.Ldrs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldrs_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_dyn_rle_step

/* (x0=0|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_dyn_read_lens(src, slen, bpos, bbuf, bnb, total, ws). */
FN_BEGIN mako_deflate_dyn_read_lens
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* slen */
    mov     x21, x2                     /* bpos */
    mov     x22, x3                     /* bbuf */
    mov     x23, x4                     /* bnb */
    mov     x24, x5                     /* total (<=316) */
    mov     x25, x6                     /* ws */
    mov     x26, #0                     /* i */
.Ldrl_loop:
    cmp     x26, x24
    b.hs    .Ldrl_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    add     x5, x25, #DYN_WS_CL_TAB
    mov     x6, #HUFF_MAX_CL
    bl      SYM(mako_huff_decode)
    cmp     x0, #0
    b.lt    .Ldrl_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    cmp     x0, #16
    b.hs    .Ldrl_rle
    mov     x2, x0
    add     x0, x25, #DYN_WS_LENS
    mov     x1, x26
    bl      SYM(mako_batcher_store_u8)
    add     x26, x26, #1
    b       .Ldrl_loop
.Ldrl_rle:
    mov     x5, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    orr     x6, x26, x24, lsl #16
    mov     x7, x25
    bl      SYM(mako_deflate_dyn_rle_step)
    cmp     x0, #0
    b.lt    .Ldrl_ret
    mov     x26, x0
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    b       .Ldrl_loop
.Ldrl_ok:
    mov     x0, #0
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
.Ldrl_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_dyn_read_lens

/* i64 mako_deflate_dyn_build_ld(x0=ws, x1=hlit, x2=hdist) -> 0 | err.
 * Checks EOB (sym 256) present and builds lit_tab & dist_tab from ws+DYN_WS_LENS. */
FN_BEGIN mako_deflate_dyn_build_ld
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ws */
    mov     x20, x1                     /* hlit (257..286) */
    mov     x21, x2                     /* hdist (1..30) */
    add     x0, x19, #DYN_WS_LENS
    mov     x1, #256
    bl      SYM(mako_batcher_load_u8)
    cbz     x0, .Lbld_inv
    add     x0, x19, #DYN_WS_LENS
    mov     x1, x20
    add     x2, x19, #DYN_WS_LIT_TAB
    add     x3, x19, #DYN_WS_OFFS
    bl      SYM(mako_huff_build)
    cmp     x0, #0
    b.lt    .Lbld_ret
    add     x0, x19, #DYN_WS_LENS
    add     x0, x0, x20
    mov     x1, x21
    add     x2, x19, #DYN_WS_DIST_TAB
    add     x3, x19, #DYN_WS_OFFS
    bl      SYM(mako_huff_build)
    cmp     x0, #0
    b.lt    .Lbld_ret
    mov     x0, #0
    b       .Lbld_ret
.Lbld_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbld_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_deflate_dyn_build_ld

/* (x0=0|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_dyn_read_trees(src, slen, bpos, bbuf, bnb, ws). */
FN_BEGIN mako_deflate_dyn_read_trees
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* slen */
    mov     x21, x2                     /* bpos */
    mov     x22, x3                     /* bbuf */
    mov     x23, x4                     /* bnb */
    mov     x24, x5                     /* ws */
    mov     x5, #14
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Ldrt_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    and     x25, x0, #31
    add     x25, x25, #257              /* hlit in 257..288 */
    cmp     x25, #286
    b.hi    .Ldrt_inv
    lsr     x26, x0, #5
    and     x26, x26, #31
    add     x26, x26, #1                /* hdist in 1..32 */
    cmp     x26, #30
    b.hi    .Ldrt_inv
    lsr     x5, x0, #10
    add     x5, x5, #4                  /* hclen in 4..19 */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    add     x6, x24, #DYN_WS_CL_LENS
    bl      SYM(mako_deflate_dyn_read_cl_lens)
    cmp     x0, #0
    b.lt    .Ldrt_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    add     x0, x24, #DYN_WS_CL_LENS
    mov     x1, #HUFF_MAX_CL
    add     x2, x24, #DYN_WS_CL_TAB
    add     x3, x24, #DYN_WS_OFFS
    bl      SYM(mako_huff_build)
    cbnz    x0, .Ldrt_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    add     x5, x25, x26
    mov     x6, x24
    bl      SYM(mako_deflate_dyn_read_lens)
    cmp     x0, #0
    b.lt    .Ldrt_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x0, x24
    mov     x1, x25
    mov     x2, x26
    bl      SYM(mako_deflate_dyn_build_ld)
    cmp     x0, #0
    b.lt    .Ldrt_ret
    mov     x0, #0
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    b       .Ldrt_ret
.Ldrt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldrt_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_dyn_read_trees

/* (x0=(mlen<<16)|dist | err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_decode_dyn_match(x0=src, x1=slen, x2=bpos, x3=bbuf, x4=bnb, x5=sym, x6=dist_tab). */
FN_BEGIN mako_deflate_decode_dyn_match
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* slen */
    mov     x21, x2                     /* bpos */
    mov     x22, x3                     /* bbuf */
    mov     x23, x4                     /* bnb */
    mov     x26, x6                     /* dist_tab */
    mov     x0, x5
    bl      SYM(mako_deflate_decode_len)
    cmp     x0, #0
    b.lt    .Lddm_ret
    and     x24, x0, #0xffff            /* base_len */
    lsr     x5, x0, #16                 /* len_eb */
    cbz     x5, .Lddm_dist
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lddm_ret
    add     x24, x24, x0                /* mlen */
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
.Lddm_dist:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x26
    mov     x6, #HUFF_MAX_DIST
    bl      SYM(mako_huff_decode)
    cmp     x0, #0
    b.lt    .Lddm_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    bl      SYM(mako_deflate_decode_dist)
    cmp     x0, #0
    b.lt    .Lddm_ret
    and     x25, x0, #0xffff            /* base_dist */
    lsr     x5, x0, #16                 /* dist_eb */
    cbz     x5, .Lddm_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lddm_ret
    add     x25, x25, x0                /* dist */
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
.Lddm_ok:
    orr     x0, x25, x24, lsl #16
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
.Lddm_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_decode_dyn_match

/* (x0=opos'|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_dyn_decode_body(src, slen, bpos, bbuf, bnb, ws, opos, dcap).
 * Decodes literal/length/distance symbols until EOB (256); dst is at ws+DYN_WS_DST. */
FN_BEGIN mako_deflate_dyn_decode_body
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* slen */
    mov     x21, x2                     /* bpos */
    mov     x22, x3                     /* bbuf */
    mov     x23, x4                     /* bnb */
    mov     x27, x5                     /* ws */
    mov     x25, x6                     /* opos */
    mov     x26, x7                     /* dcap */
    mov     x0, x27
    mov     x1, #DYN_WS_DST
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* dst */
.Lddb_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    add     x5, x27, #DYN_WS_LIT_TAB
    mov     x6, #HUFF_MAX_LIT
    bl      SYM(mako_huff_decode)
    cmp     x0, #0
    b.lt    .Lddb_ret
    mov     x28, x0                     /* sym */
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    cmp     x28, #256
    b.eq    .Lddb_ok
    b.hi    .Lddb_match
    cmp     x25, x26
    b.hs    .Lddb_full
    mov     x0, x24
    mov     x1, x25
    mov     x2, x28
    bl      SYM(mako_batcher_store_u8)
    add     x25, x25, #1
    b       .Lddb_loop
.Lddb_match:
    cmp     x28, #285
    b.hi    .Lddb_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x28
    add     x6, x27, #DYN_WS_DIST_TAB
    bl      SYM(mako_deflate_decode_dyn_match)
    cmp     x0, #0
    b.lt    .Lddb_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    lsr     x4, x0, #16                 /* mlen */
    and     x3, x0, #0xffff             /* dist */
    mov     x0, x24
    mov     x1, x25
    mov     x2, x26
    bl      SYM(mako_deflate_lz77_copy)
    cmp     x0, #0
    b.lt    .Lddb_ret
    mov     x25, x0
    b       .Lddb_loop
.Lddb_ok:
    mov     x0, x25
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    b       .Lddb_ret
.Lddb_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lddb_ret
.Lddb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lddb_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_deflate_dyn_decode_body

/* (x0=opos'|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_decode_dyn_block(src, slen, bpos, bbuf, bnb, dst, opos, dcap).
 * Allocates 1200B stack workspace, reads dynamic Huffman trees, and decodes the block. */
FN_BEGIN mako_deflate_decode_dyn_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    sub     sp, sp, #DYN_WS_SIZE
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* slen */
    mov     x21, x2                     /* bpos */
    mov     x22, x3                     /* bbuf */
    mov     x23, x4                     /* bnb */
    mov     x24, x5                     /* dst */
    mov     x25, x6                     /* opos */
    mov     x26, x7                     /* dcap */
    mov     x0, sp
    mov     x1, #DYN_WS_DST
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, sp
    bl      SYM(mako_deflate_dyn_read_trees)
    cmp     x0, #0
    b.lt    .Ldyn_ret
    mov     x4, x3                      /* bnb' */
    mov     x3, x2                      /* bbuf' */
    mov     x2, x1                      /* bpos' */
    mov     x0, x19
    mov     x1, x20
    mov     x5, sp
    mov     x6, x25
    mov     x7, x26
    bl      SYM(mako_deflate_dyn_decode_body)
.Ldyn_ret:
    add     sp, sp, #DYN_WS_SIZE
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_decode_dyn_block
