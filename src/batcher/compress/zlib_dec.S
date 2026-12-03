/* RFC 1950/1951 DEFLATE decoder and zlib compress/decompress in pure AArch64 assembly.
 *
 * Exports:
 *   (x0..x3) mako_deflate_decode_match(src, slen, bpos, bbuf, bnb, sym)
 *   (x0..x3) mako_deflate_decode_fixed_block(src, slen, bpos, bbuf, bnb, dst, opos, dcap)
 *   i64      mako_deflate_decode(src, slen, dst, dcap, out_consumed) -> out_len | err
 *   i64      mako_zlib_compress(src, slen, dst, dcap) -> out_len | err
 *   i64      mako_zlib_decompress(src, slen, dst, dcap) -> out_len | err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* (x0=(mlen<<16)|dist | err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_decode_match(x0=src, x1=slen, x2=bpos, x3=bbuf, x4=bnb, x5=sym). */
FN_BEGIN mako_deflate_decode_match
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0             /* src */
    mov     x20, x1             /* slen */
    mov     x21, x2             /* bpos */
    mov     x22, x3             /* bbuf */
    mov     x23, x4             /* bnb */
    mov     x0, x5
    bl      SYM(mako_deflate_decode_len)
    cmp     x0, #0
    b.lt    .Ldm_ret
    and     x24, x0, #0xffff    /* base_len */
    lsr     x5, x0, #16         /* len_eb */
    cbz     x5, .Ldm_dist
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Ldm_ret
    add     x24, x24, x0        /* mlen */
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
.Ldm_dist:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #5
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Ldm_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    bl      SYM(mako_deflate_bitrev5)
    bl      SYM(mako_deflate_decode_dist)
    cmp     x0, #0
    b.lt    .Ldm_ret
    and     x25, x0, #0xffff    /* base_dist */
    lsr     x5, x0, #16         /* dist_eb */
    cbz     x5, .Ldm_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Ldm_ret
    add     x25, x25, x0        /* dist */
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
.Ldm_ok:
    orr     x0, x25, x24, lsl #16
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
.Ldm_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_decode_match

/* (x0=opos'|err, x1=bpos', x2=bbuf', x3=bnb')
 * mako_deflate_decode_fixed_block(src, slen, bpos, bbuf, bnb, dst, opos, dcap). */
FN_BEGIN mako_deflate_decode_fixed_block
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0             /* src */
    mov     x20, x1             /* slen */
    mov     x21, x2             /* bpos */
    mov     x22, x3             /* bbuf */
    mov     x23, x4             /* bnb */
    mov     x24, x5             /* dst */
    mov     x25, x6             /* opos */
    mov     x26, x7             /* dcap */
.Ldfb_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_br_peek9)
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    bl      SYM(mako_deflate_fixed_decode_sym)
    lsr     x2, x0, #16         /* sym_nb in 7..9 */
    and     x27, x0, #0xffff    /* sym in 0..287 */
    cmp     x23, x2
    b.lo    .Ldfb_udf
    lsr     x22, x22, x2
    sub     x23, x23, x2
    cmp     x27, #256
    b.eq    .Ldfb_ok
    b.hi    .Ldfb_match
    cmp     x25, x26
    b.hs    .Ldfb_full
    mov     x0, x24
    mov     x1, x25
    mov     x2, x27
    bl      SYM(mako_batcher_store_u8)
    add     x25, x25, #1
    b       .Ldfb_loop
.Ldfb_match:
    cmp     x27, #285
    b.hi    .Ldfb_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x27
    bl      SYM(mako_deflate_decode_match)
    cmp     x0, #0
    b.lt    .Ldfb_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    lsr     x4, x0, #16         /* mlen */
    and     x3, x0, #0xffff     /* dist */
    mov     x0, x24
    mov     x1, x25
    mov     x2, x26
    bl      SYM(mako_deflate_lz77_copy)
    cmp     x0, #0
    b.lt    .Ldfb_ret
    mov     x25, x0
    b       .Ldfb_loop
.Ldfb_ok:
    mov     x0, x25
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    b       .Ldfb_ret
.Ldfb_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    b       .Ldfb_ret
.Ldfb_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Ldfb_ret
.Ldfb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldfb_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_deflate_decode_fixed_block

/* (x0=opos'|err, x1=bpos')
 * mako_deflate_decode_stored_block(src, slen, bpos, bnb, dst, opos, dcap). */
FN_BEGIN mako_deflate_decode_stored_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0             /* src */
    mov     x20, x1             /* slen */
    mov     x22, x4             /* dst */
    mov     x23, x5             /* opos */
    mov     x24, x6             /* dcap */
    mov     x0, x2
    mov     x1, x3
    bl      SYM(mako_br_align)
    mov     x21, x0             /* aligned bpos */
    add     x0, x19, x21
    sub     x1, x20, x21
    bl      SYM(mako_deflate_stored_decode_header)
    cmp     x0, #0
    b.lt    .Ldsb_ret
    mov     x25, x0             /* block_len */
    add     x21, x21, #4
    sub     x6, x24, x23
    cmp     x25, x6
    b.hi    .Ldsb_full
    add     x0, x22, x23
    add     x1, x19, x21
    mov     x2, x25
    bl      SYM(mako_batcher_memcpy)
    add     x0, x23, x25
    add     x1, x21, x25
    b       .Ldsb_ret
.Ldsb_full:
    mov     x0, #MAKO_ERR_FULL
.Ldsb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_decode_stored_block


/* i64 mako_deflate_decode(src, slen, dst, dcap, out_consumed) -> out_len | err. */
FN_BEGIN mako_deflate_decode
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0             /* src */
    mov     x20, x1             /* slen */
    mov     x21, #0             /* bpos */
    mov     x22, #0             /* bbuf */
    mov     x23, #0             /* bnb */
    mov     x24, x2             /* dst */
    mov     x25, #0             /* opos */
    mov     x26, x3             /* dcap */
    mov     x27, x4             /* out_consumed */
.Ldd_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, #3
    bl      SYM(mako_br_read_bits)
    cmp     x0, #0
    b.lt    .Ldd_ret
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    and     x28, x0, #1         /* bfinal */
    lsr     x5, x0, #1          /* btype */
    cbz     x5, .Ldd_stored
    cmp     x5, #1
    b.eq    .Ldd_fixed
    mov     x0, #MAKO_ERR_UNSUPPORTED
    mov     x1, #MAKO_ERR_INVALID
    cmp     x5, #2
    csel    x0, x0, x1, eq
    b       .Ldd_ret
.Ldd_stored:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    mov     x6, x26
    bl      SYM(mako_deflate_decode_stored_block)
    cmp     x0, #0
    b.lt    .Ldd_ret
    mov     x25, x0
    mov     x21, x1
    mov     x22, #0
    mov     x23, #0
    b       .Ldd_chk_fin
.Ldd_fixed:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    mov     x7, x26
    bl      SYM(mako_deflate_decode_fixed_block)
    cmp     x0, #0
    b.lt    .Ldd_ret
    mov     x25, x0
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
.Ldd_chk_fin:
    cbz     x28, .Ldd_loop
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_br_align)
    mov     x1, x0
    mov     x0, x27
    bl      SYM(mako_batcher_store_u64_opt)
.Ldd_ok:
    mov     x0, x25
.Ldd_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_deflate_decode

/* i64 mako_zlib_compress(src, slen, dst, dcap) -> out_len | err.
 * Emits RFC 1950 header (0x78 0x9c), DEFLATE fixed-Huffman (or stored fallback),
 * and 4-byte big-endian Adler-32 trailer. */
FN_BEGIN mako_zlib_compress
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x3, #6
    b.lo    .Lzc_full
    mov     x19, x0             /* src */
    mov     x20, x1             /* slen */
    mov     x21, x2             /* dst */
    mov     x22, x3             /* dcap */
    add     x2, x21, #2
    sub     x3, x22, #6
    bl      SYM(mako_deflate_fixed_encode)
    cmp     x0, #0
    b.lt    .Lzc_fallback
    movz    x4, #65535
    cmp     x20, x4
    b.hi    .Lzc_have_len
    add     x5, x20, #5
    cmp     x0, x5
    b.ls    .Lzc_have_len
.Lzc_fallback:
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #2
    sub     x3, x22, #6
    bl      SYM(mako_deflate_stored_encode)
    cmp     x0, #0
    b.lt    .Lzc_ret
.Lzc_have_len:
    mov     x23, x0             /* comp_len <= dcap - 6 */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_adler32)
    mov     x2, x0
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_zlib_write_frame)
    b       .Lzc_ret
.Lzc_full:
    mov     x0, #MAKO_ERR_FULL
.Lzc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_zlib_compress

/* i64 mako_zlib_decompress(src, slen, dst, dcap) -> out_len | err.
 * Validates RFC 1950 header, decodes DEFLATE blocks, checks exact stream end & Adler-32. */
FN_BEGIN mako_zlib_decompress
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x1, #6
    b.lo    .Lzd_inv
    mov     x19, x0             /* src */
    mov     x20, x1             /* slen */
    mov     x21, x2             /* dst */
    mov     x22, x3             /* dcap */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_batcher_load_u8)
    mov     x23, x0
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_batcher_load_u8)
    mov     x1, x0
    mov     x0, x23
    bl      SYM(mako_zlib_parse_header)
    cmp     x0, #0
    b.lt    .Lzd_ret
    add     x0, x19, #2
    sub     x1, x20, #6
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #64
    bl      SYM(mako_deflate_decode)
    cmp     x0, #0
    b.lt    .Lzd_ret
    mov     x23, x0             /* out_len */
    ldr     x1, [sp, #64]       /* consumed */
    sub     x2, x20, #6
    cmp     x1, x2
    b.ne    .Lzd_inv
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_adler32)
    mov     x24, x0             /* actual adler32 */
    mov     x0, x19
    sub     x1, x20, #4
    bl      SYM(mako_batcher_load_be32)
    cmp     w24, w0
    b.ne    .Lzd_inv
    mov     x0, x23
    b       .Lzd_ret
.Lzd_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lzd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_zlib_decompress
