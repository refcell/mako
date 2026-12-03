/* RFC 7932 Brotli (uncompressed + static-LZ77/RLE) & OP Stack 0x01 channel framing.
 *
 * Exports:
 *   u64      mako_brotli_run_len(src, pos, len) -> identical byte run len (<=65536)
 *   u64      mako_brotli_lit_span(src, pos, len) -> literal span before >=16 run (<=65536)
 *   (x0..x2) mako_brotli_emit_uncomp_blk(dst, cap, dpos, buf, nb, src, chunk)
 *   (x0..x2) mako_brotli_emit_rle_hdr(dst, cap, dpos, buf, nb, bval, rlen, ic_sym)
 *   (x0..x2) mako_brotli_emit_rle_blk(dst, cap, dpos, buf, nb, bval, rlen)
 *   i64      mako_brotli_compress(src, slen, dst, dcap) -> out_len | err
 *   (x0..x3) mako_brotli_read_rle_trees(src, slen, bpos, bbuf, bnb)
 *   (x0..x3) mako_brotli_read_copy_extra(src, slen, bpos, bbuf, bnb, eb)
 *   (x0..x3) mako_brotli_decode_comp_blk(src, slen, bpos, bbuf, bnb, dst, opos, mlen)
 *   (x0..x3) mako_brotli_read_blk_hdr(src, slen, bpos, bbuf, bnb)
 *   i64      mako_brotli_decompress(src, slen, dst, dcap) -> out_len | err
 *   i64      mako_brotli_channel_compress(src, slen, dst, dcap) -> out_len | err
 *   i64      mako_brotli_channel_decompress(src, slen, dst, dcap) -> out_len | err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* u64 mako_brotli_run_len(const u8 *src, u64 pos, u64 len) -> run length in [0, 65536]. */
FN_BEGIN mako_brotli_run_len
    cmp     x1, x2
    b.hs    .Lbrl_zero
    sub     x3, x2, x1
    movz    x4, #65535
    add     x4, x4, #1
    cmp     x3, x4
    csel    x3, x4, x3, hi
    ldrb    w5, [x0, x1]
    mov     x6, #1
.Lbrl_loop:
    cmp     x6, x3
    b.hs    .Lbrl_done
    add     x7, x1, x6
    ldrb    w8, [x0, x7]
    cmp     w8, w5
    b.ne    .Lbrl_done
    add     x6, x6, #1
    b       .Lbrl_loop
.Lbrl_done:
    mov     x0, x6
    ret
.Lbrl_zero:
    mov     x0, #0
    ret
FN_END mako_brotli_run_len

/* u64 mako_brotli_lit_span(const u8 *src, u64 pos, u64 len) -> span in [1, 65536]. */
FN_BEGIN mako_brotli_lit_span
    cmp     x1, x2
    b.hs    .Lbls_zero
    sub     x3, x2, x1
    movz    x4, #65535
    add     x4, x4, #1
    cmp     x3, x4
    csel    x3, x4, x3, hi
    mov     x5, #1
    ldrb    w6, [x0, x1]
    mov     x7, #1
.Lbls_loop:
    cmp     x5, x3
    b.hs    .Lbls_done
    add     x8, x1, x5
    ldrb    w9, [x0, x8]
    cmp     w9, w6
    b.ne    .Lbls_diff
    add     x7, x7, #1
    cmp     x7, #16
    b.lo    .Lbls_next
    sub     x5, x5, #15
    cbnz    x5, .Lbls_done
    mov     x5, #1
    b       .Lbls_done
.Lbls_diff:
    mov     w6, w9
    mov     x7, #1
.Lbls_next:
    add     x5, x5, #1
    b       .Lbls_loop
.Lbls_done:
    mov     x0, x5
    ret
.Lbls_zero:
    mov     x0, #0
    ret
FN_END mako_brotli_lit_span

/* (x0=dpos'|err, x1=0, x2=0)
 * mako_brotli_emit_uncomp_blk(dst, cap, dpos, buf, nb, src, chunk) for 1<=chunk<=65536. */
FN_BEGIN mako_brotli_emit_uncomp_blk
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x5
    mov     x22, x6
    sub     x7, x22, #1
    lsl     x5, x7, #3
    movz    x8, #0x0008, lsl #16
    orr     x5, x5, x8
    mov     x6, #20
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lbeu_ret
    mov     x4, x2
    mov     x3, x1
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_bw_flush)
    cmp     x0, #0
    b.lt    .Lbeu_ret
    sub     x7, x20, x0
    cmp     x22, x7
    b.hi    .Lbeu_full
    str     x0, [sp, #48]
    add     x0, x19, x0
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_batcher_memcpy)
    ldr     x0, [sp, #48]
    add     x0, x0, x22
    mov     x1, #0
    mov     x2, #0
    b       .Lbeu_ret
.Lbeu_full:
    mov     x0, #MAKO_ERR_FULL
.Lbeu_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_brotli_emit_uncomp_blk

/* (x0=dpos'|err, x1=buf', x2=nb')
 * mako_brotli_emit_rle_hdr(dst, cap, dpos, buf, nb, bval, rlen, ic_sym). */
FN_BEGIN mako_brotli_emit_rle_hdr
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x24, x5             /* bval */
    mov     x25, x7             /* ic_sym */
    sub     x5, x6, #1
    lsl     x5, x5, #3
    mov     x6, #20
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lbrh_ret
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #0x2000
    mov     x6, #17
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lbrh_ret
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    and     x5, x24, #0xff
    orr     x5, x5, #0x100
    orr     x5, x5, x25, lsl #12
    mov     x6, #22
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lbrh_ret
    mov     x4, x2
    mov     x3, x1
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    mov     x5, #0x101
    mov     x6, #10
    bl      SYM(mako_bw_put_bits)
.Lbrh_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_brotli_emit_rle_hdr

/* (x0=dpos'|err, x1=buf', x2=nb')
 * mako_brotli_emit_rle_blk(dst, cap, dpos, buf, nb, bval, rlen) (3<=rlen<=65536). */
FN_BEGIN mako_brotli_emit_rle_blk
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
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    sub     x0, x25, #1
    bl      SYM(mako_brotli_encode_copy_len)
    cmp     x0, #0
    b.lt    .Lber_ret
    mov     x26, x0
    lsr     x7, x26, #24
    mov     x8, #136
    cmp     x7, #8
    b.lo    .Lber_ic
    mov     x8, #192
    cmp     x7, #16
    b.lo    .Lber_ic
    mov     x8, #376
.Lber_ic:
    add     x7, x7, x8
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_brotli_emit_rle_hdr)
    cmp     x0, #0
    b.lt    .Lber_ret
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    lsr     x6, x26, #16
    and     x6, x6, #0xff
    cbz     x6, .Lber_d0
    and     x5, x26, #0xffff
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lber_ret
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
.Lber_d0:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #0
    mov     x6, #1
    bl      SYM(mako_bw_put_bits)
.Lber_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_brotli_emit_rle_blk

/* i64 mako_brotli_compress(src, slen, dst, dcap) -> out_len | err. */
FN_BEGIN mako_brotli_compress
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, #0
    mov     x24, #0
    mov     x25, #1
    mov     x26, #0
.Lbc_loop:
    cmp     x26, x20
    b.hs    .Lbc_end
    mov     x0, x19
    mov     x1, x26
    mov     x2, x20
    bl      SYM(mako_brotli_run_len)
    mov     x27, x0
    cmp     x27, #16
    b.lo    .Lbc_uncomp
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_batcher_load_u8)
    mov     x5, x0
    mov     x6, x27
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_brotli_emit_rle_blk)
    cmp     x0, #0
    b.lt    .Lbc_ret
    mov     x23, x0
    mov     x24, x1
    mov     x25, x2
    add     x26, x26, x27
    b       .Lbc_loop
.Lbc_uncomp:
    mov     x0, x19
    mov     x1, x26
    mov     x2, x20
    bl      SYM(mako_brotli_lit_span)
    mov     x27, x0
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    add     x5, x19, x26
    mov     x6, x27
    bl      SYM(mako_brotli_emit_uncomp_blk)
    cmp     x0, #0
    b.lt    .Lbc_ret
    mov     x23, x0
    mov     x24, x1
    mov     x25, x2
    add     x26, x26, x27
    b       .Lbc_loop
.Lbc_end:
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    mov     x5, #3
    mov     x6, #2
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lbc_ret
    mov     x4, x2
    mov     x3, x1
    mov     x2, x0
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_bw_flush)
.Lbc_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_brotli_compress

/* (x0=(dist_sym<<20)|(ic_sym<<8)|lit_sym | err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_brotli_read_rle_trees(src, slen, bpos, bbuf, bnb). */
FN_BEGIN mako_brotli_read_rle_trees
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x5, #13
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbrt_ret
    cbnz    x0, .Lbrt_unsup
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #12
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbrt_ret
    and     x5, x0, #0xf
    cmp     x5, #1
    b.ne    .Lbrt_unsup
    lsr     x24, x0, #4
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #14
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbrt_ret
    and     x5, x0, #0xf
    cmp     x5, #1
    b.ne    .Lbrt_unsup
    lsr     x25, x0, #4
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #10
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbrt_ret
    and     x5, x0, #0xf
    cmp     x5, #1
    b.ne    .Lbrt_unsup
    lsr     x26, x0, #4
    orr     x0, x24, x25, lsl #8
    orr     x0, x0, x26, lsl #20
    b       .Lbrt_ret
.Lbrt_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lbrt_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_brotli_read_rle_trees

/* (x0=extra_val|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_brotli_read_copy_extra(src, slen, bpos, bbuf, bnb, eb) for eb in 0..10 or 24. */
FN_BEGIN mako_brotli_read_copy_extra
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x5, .Lbce_zero
    cmp     x5, #24
    b.eq    .Lbce_24
    bl      SYM(mako_br_read_bits)
    b       .Lbce_ret
.Lbce_zero:
    mov     x0, #0
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    b       .Lbce_ret
.Lbce_24:
    mov     x19, x0
    mov     x20, x1
    mov     x5, #16
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbce_ret
    mov     x21, x0
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x0, x19
    mov     x1, x20
    mov     x5, #8
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbce_ret
    add     x0, x21, x0, lsl #16
.Lbce_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_brotli_read_copy_extra

/* (x0=dist|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_brotli_read_dist(src, slen, bpos, bbuf, bnb, dcode). */
FN_BEGIN mako_brotli_read_dist
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x5
    bl      SYM(mako_brotli_decode_dist_code)
    cmp     x0, #0
    b.lt    .Lbrd_ret
    and     x24, x0, #0xffffffff
    lsr     x5, x0, #32
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbrd_ret
    add     x0, x24, x0
.Lbrd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_brotli_read_dist

/* (x0=opos'|err, x1=bpos')
 * mako_brotli_decode_uncomp_blk(src, slen, bpos, bnb, dst, opos, mlen). */
FN_BEGIN mako_brotli_decode_uncomp_blk
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x22, x4
    mov     x23, x5
    mov     x24, x6
    mov     x0, x2
    mov     x1, x3
    bl      SYM(mako_br_align)
    mov     x21, x0
    sub     x6, x20, x21
    cmp     x24, x6
    b.hi    .Lbdu_udf
    add     x0, x22, x23
    add     x1, x19, x21
    mov     x2, x24
    bl      SYM(mako_batcher_memcpy)
    add     x0, x23, x24
    add     x1, x21, x24
    b       .Lbdu_ret
.Lbdu_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lbdu_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_brotli_decode_uncomp_blk


/* (x0=copy_len|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_brotli_read_copy_len(src, slen, bpos, bbuf, bnb, ic_sym). */
FN_BEGIN mako_brotli_read_copy_len
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x5
    bl      SYM(mako_brotli_decode_ic_sym)
    cmp     x0, #0
    b.lt    .Lbrcl_ret
    lsr     x5, x0, #16
    cbnz    x5, .Lbrcl_unsup
    lsr     x5, x0, #8
    and     x5, x5, #0xff
    cmp     x5, #1
    b.ne    .Lbrcl_unsup
    and     x0, x0, #0xff
    bl      SYM(mako_brotli_decode_copy_len)
    cmp     x0, #0
    b.lt    .Lbrcl_ret
    and     x24, x0, #0xffff
    lsr     x5, x0, #16
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_brotli_read_copy_extra)
    cmp     x0, #0
    b.lt    .Lbrcl_ret
    add     x0, x24, x0
    b       .Lbrcl_ret
.Lbrcl_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lbrcl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_brotli_read_copy_len

/* (x0=0|err, x1=bpos, x2=bbuf, x3=bnb) mako_brotli_read_header(src, slen). */
FN_BEGIN mako_brotli_read_header
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x1, .Lbrh2_inv
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_br_peek9)
    mov     x19, x1
    mov     x20, x2
    mov     x21, x3
    bl      SYM(mako_brotli_decode_wbits)
    cmp     x0, #0
    b.lt    .Lbrh2_ret
    lsr     x5, x0, #8
    cmp     x21, x5
    b.lo    .Lbrh2_udf
    lsr     x2, x20, x5
    sub     x3, x21, x5
    mov     x1, x19
    mov     x0, #MAKO_OK
    b       .Lbrh2_ret
.Lbrh2_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    b       .Lbrh2_ret
.Lbrh2_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbrh2_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_brotli_read_header


/* (x0=opos'|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_brotli_decode_comp_blk(src, slen, bpos, bbuf, bnb, dst, opos, mlen). */
FN_BEGIN mako_brotli_decode_comp_blk
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x24, x5
    mov     x25, x6
    mov     x26, x7
    bl      SYM(mako_brotli_read_rle_trees)
    cmp     x0, #0
    b.lt    .Lbcb_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    and     x27, x0, #0xff          /* lit_sym */
    lsr     x5, x0, #20             /* dist_sym */
    str     x5, [sp, #96]
    lsr     x5, x0, #8
    and     x5, x5, #0x3ff          /* ic_sym */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_brotli_read_copy_len)
    cmp     x0, #0
    b.lt    .Lbcb_ret
    mov     x28, x0
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    cbz     x26, .Lbcb_inv
    mov     x0, x24
    mov     x1, x25
    mov     x2, x27
    bl      SYM(mako_batcher_store_u8)
    add     x25, x25, #1
    sub     x26, x26, #1
    cbz     x26, .Lbcb_ok
    cmp     x28, x26
    b.ne    .Lbcb_inv
    ldr     x5, [sp, #96]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_brotli_read_dist)
    cmp     x0, #0
    b.lt    .Lbcb_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x3, x0
    mov     x0, x24
    mov     x1, x25
    add     x2, x25, x26
    mov     x4, x26
    bl      SYM(mako_deflate_lz77_copy)
    cmp     x0, #0
    b.lt    .Lbcb_ret
    mov     x25, x0
.Lbcb_ok:
    mov     x0, x25
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    b       .Lbcb_ret
.Lbcb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbcb_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_brotli_decode_comp_blk

/* (x0=(isuncomp<<25)|(islast<<24)|mlen | 0(done) | err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_brotli_read_blk_hdr(src, slen, bpos, bbuf, bnb). */
FN_BEGIN mako_brotli_read_blk_hdr
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x5, #1
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbbh_ret
    mov     x24, x0             /* islast */
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    cbz     x24, .Lbbh_mnib
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #1
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbbh_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    cbnz    x0, .Lbbh_empty
.Lbbh_mnib:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #2
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbbh_ret
    cbnz    x0, .Lbbh_unsup
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x0, x19
    mov     x1, x20
    mov     x5, #16
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbbh_ret
    add     x25, x0, #1         /* mlen in 1..65536 */
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x26, #0             /* isuncomp */
    cbnz    x24, .Lbbh_pack
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #1
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Lbbh_ret
    mov     x26, x0
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
.Lbbh_pack:
    orr     x0, x25, x24, lsl #24
    orr     x0, x0, x26, lsl #25
    b       .Lbbh_ok
.Lbbh_empty:
    mov     x0, #0
.Lbbh_ok:
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    b       .Lbbh_ret
.Lbbh_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lbbh_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_brotli_read_blk_hdr

/* i64 mako_brotli_decompress(src, slen, dst, dcap) -> out_len | err. */
FN_BEGIN mako_brotli_decompress
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x24, x2
    mov     x26, x3
    mov     x25, #0
    bl      SYM(mako_brotli_read_header)
    cmp     x0, #0
    b.lt    .Lbd_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
.Lbd_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_brotli_read_blk_hdr)
    cmp     x0, #0
    b.lt    .Lbd_ret
    cbz     x0, .Lbd_ok
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    and     x27, x0, #0xffffff  /* mlen in 1..65536 */
    lsr     x28, x0, #24        /* bit0=islast, bit1=isuncomp */
    sub     x6, x26, x25
    cmp     x27, x6
    b.hi    .Lbd_full
    tbz     x28, #1, .Lbd_comp
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    mov     x6, x27
    bl      SYM(mako_brotli_decode_uncomp_blk)
    cmp     x0, #0
    b.lt    .Lbd_ret
    mov     x25, x0
    mov     x21, x1
    mov     x22, #0
    mov     x23, #0
    b       .Lbd_loop
.Lbd_comp:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    mov     x7, x27
    bl      SYM(mako_brotli_decode_comp_blk)
    cmp     x0, #0
    b.lt    .Lbd_ret
    mov     x25, x0
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    tbz     x28, #0, .Lbd_loop
.Lbd_ok:
    mov     x0, x25
    b       .Lbd_ret
.Lbd_full:
    mov     x0, #MAKO_ERR_FULL
.Lbd_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_brotli_decompress

/* i64 mako_brotli_channel_compress(src, slen, dst, dcap) -> out_len | err. */
FN_BEGIN mako_brotli_channel_compress
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x3, .Lbcc_full
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x21
    mov     x1, #0
    mov     x2, #1
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #1
    sub     x3, x22, #1
    bl      SYM(mako_brotli_compress)
    cmp     x0, #0
    b.lt    .Lbcc_ret
    add     x0, x0, #1
    b       .Lbcc_ret
.Lbcc_full:
    mov     x0, #MAKO_ERR_FULL
.Lbcc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_brotli_channel_compress

/* i64 mako_brotli_channel_decompress(src, slen, dst, dcap) -> out_len | err. */
FN_BEGIN mako_brotli_channel_decompress
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x1, .Lbcd_inv
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_batcher_load_u8)
    cmp     x0, #1
    b.ne    .Lbcd_inv
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_brotli_decompress)
    b       .Lbcd_ret
.Lbcd_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbcd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_brotli_channel_decompress
