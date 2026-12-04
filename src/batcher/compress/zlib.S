/* RFC 1950/1951 zlib & DEFLATE (stored + LZ77 fixed Huffman) in pure AArch64 assembly.
 *
 * Zero external runtime dependencies, zero heap allocation, register-resident hot paths.
 *
 * Exports:
 *   void mako_batcher_memcpy(u8 *dst, const u8 *src, u64 len)
 *   i64  mako_deflate_stored_encode_block(src, len, dst, dst_cap, bfinal) -> len+5 | err
 *   i64  mako_deflate_stored_decode_header(src, rem) -> block_len | err
 *   i64  mako_deflate_stored_encode(src, src_len, dst, dst_cap) -> out_len | err
 *   u64  mako_deflate_match_len(a, b, max_len) -> common prefix len
 *   u64  mako_deflate_find_match(src, pos, len) -> (best_len<<16)|best_dist
 *   i64  mako_deflate_lz77_copy(dst, out_pos, dst_cap, dist, match_len) -> out_pos' | err
 *   (x0,x1,x2) mako_deflate_emit_match(dst, cap, dpos, buf, nb, mlen, mdist)
 *   i64  mako_deflate_fixed_encode(src, src_len, dst, dst_cap) -> out_len | err
 *   (x0..x3) mako_deflate_decode_match(src, slen, bpos, bbuf, bnb, sym)
 *   (x0..x3) mako_deflate_decode_fixed_block(src, slen, bpos, bbuf, bnb, dst, opos, dcap)
 *   i64  mako_deflate_decode(src, src_len, dst, dst_cap, out_consumed) -> out_len | err
 *   i64  mako_zlib_compress(src, src_len, dst, dst_cap) -> out_len | err
 *   i64  mako_zlib_decompress(src, src_len, dst, dst_cap) -> out_len | err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

/* void mako_batcher_memcpy(u8 *dst, const u8 *src, u64 len). Disjoint buffers (NEON 64B/16B). */
FN_BEGIN mako_batcher_memcpy
    mov     x4, x0
    mov     x5, x1
    mov     x3, x2
.Lbmcp_64:
    cmp     x3, #64
    b.lo    .Lbmcp_16
    ld1     {v0.16b, v1.16b, v2.16b, v3.16b}, [x5], #64
    st1     {v0.16b, v1.16b, v2.16b, v3.16b}, [x4], #64
    sub     x3, x3, #64
    b       .Lbmcp_64
.Lbmcp_16:
    cmp     x3, #16
    b.lo    .Lbmcp_tail
    ldr     q0, [x5], #16
    str     q0, [x4], #16
    sub     x3, x3, #16
    b       .Lbmcp_16
.Lbmcp_tail:
    cbz     x3, .Lbmcp_done
    ldrb    w6, [x5], #1
    strb    w6, [x4], #1
    sub     x3, x3, #1
    b       .Lbmcp_tail
.Lbmcp_done:
    ret
FN_END mako_batcher_memcpy

/* u64 mako_batcher_load_u8(const u8 *p, u64 off) -> byte. */
FN_BEGIN mako_batcher_load_u8
    ldrb    w0, [x0, x1]
    ret
FN_END mako_batcher_load_u8

/* void mako_batcher_store_u8(u8 *p, u64 off, u64 val). */
FN_BEGIN mako_batcher_store_u8
    strb    w2, [x0, x1]
    ret
FN_END mako_batcher_store_u8

/* u64 mako_batcher_load_be32(const u8 *p, u64 off) -> big-endian u32. */
FN_BEGIN mako_batcher_load_be32
    add     x0, x0, x1
    ldrb    w2, [x0, #0]
    ldrb    w3, [x0, #1]
    ldrb    w4, [x0, #2]
    ldrb    w5, [x0, #3]
    orr     w2, w3, w2, lsl #8
    orr     w2, w4, w2, lsl #8
    orr     w0, w5, w2, lsl #8
    ret
FN_END mako_batcher_load_be32

/* u64 mako_batcher_match3(const u8 *a, const u8 *b) -> 1 if a[0..2]==b[0..2] else 0. */
FN_BEGIN mako_batcher_match3
    ldrh    w2, [x0, #0]
    ldrh    w3, [x1, #0]
    ldrb    w4, [x0, #2]
    ldrb    w5, [x1, #2]
    eor     w2, w2, w3
    eor     w4, w4, w5
    orr     w2, w2, w4
    cmp     w2, #0
    cset    x0, eq
    ret
FN_END mako_batcher_match3

/* void mako_batcher_store_u64_opt(u64 *ptr, u64 val). No-op if ptr == 0. */
FN_BEGIN mako_batcher_store_u64_opt
    cbz     x0, .Ls64_done
    str     x1, [x0]
.Ls64_done:
    ret
FN_END mako_batcher_store_u64_opt

/* u64 mako_zlib_write_frame(u8 *dst, u64 comp_len, u64 adler) -> comp_len + 6.
 * Writes RFC 1950 header (0x78 0x9c) at dst[0..1] and BE32 adler at dst[2+comp_len..5+comp_len]. */
FN_BEGIN mako_zlib_write_frame
    mov     w3, #0x78
    strb    w3, [x0, #0]
    mov     w3, #0x9c
    strb    w3, [x0, #1]
    add     x4, x0, #2
    add     x4, x4, x1
    lsr     w3, w2, #24
    strb    w3, [x4, #0]
    lsr     w3, w2, #16
    strb    w3, [x4, #1]
    lsr     w3, w2, #8
    strb    w3, [x4, #2]
    strb    w2, [x4, #3]
    add     x0, x1, #6
    ret
FN_END mako_zlib_write_frame

/* i64 mako_deflate_stored_encode_block(src, len, dst, dst_cap, bfinal) -> len+5 | err. */
FN_BEGIN mako_deflate_stored_encode_block
    movz    x5, #65535
    cmp     x1, x5
    b.hi    .Lseb_inv
    cmp     x3, #5
    b.lo    .Lseb_full
    sub     x6, x3, #5
    cmp     x1, x6
    b.hi    .Lseb_full
    and     w4, w4, #1
    strb    w4, [x2, #0]
    strb    w1, [x2, #1]
    lsr     w5, w1, #8
    strb    w5, [x2, #2]
    mvn     w6, w1
    strb    w6, [x2, #3]
    lsr     w6, w6, #8
    strb    w6, [x2, #4]
    mov     x7, #0
    add     x8, x2, #5
.Lseb_copy:
    cmp     x7, x1
    b.hs    .Lseb_ok
    ldrb    w9, [x0, x7]
    strb    w9, [x8, x7]
    add     x7, x7, #1
    b       .Lseb_copy
.Lseb_ok:
    add     x0, x1, #5
    ret
.Lseb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lseb_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_deflate_stored_encode_block

/* i64 mako_deflate_stored_decode_header(const u8 *src, u64 rem) -> block_len | err. */
FN_BEGIN mako_deflate_stored_decode_header
    cmp     x1, #4
    b.lo    .Lsdh_udf
    ldrb    w2, [x0, #0]
    ldrb    w3, [x0, #1]
    orr     w2, w2, w3, lsl #8
    ldrb    w4, [x0, #2]
    ldrb    w5, [x0, #3]
    orr     w4, w4, w5, lsl #8
    eor     w6, w2, w4
    movz    w7, #0xffff
    cmp     w6, w7
    b.ne    .Lsdh_inv
    sub     x8, x1, #4
    cmp     x2, x8
    b.hi    .Lsdh_udf
    mov     x0, x2
    ret
.Lsdh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsdh_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_deflate_stored_decode_header

/* i64 mako_deflate_stored_encode(src, src_len, dst, dst_cap) -> out_len | err. */
FN_BEGIN mako_deflate_stored_encode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    cbnz    x20, .Lse_nonempty
    mov     x1, #0
    mov     x4, #1
    bl      SYM(mako_deflate_stored_encode_block)
    b       .Lse_ret
.Lse_nonempty:
    mov     x23, #0
    mov     x24, #0
.Lse_loop:
    cmp     x23, x20
    b.hs    .Lse_done
    sub     x1, x20, x23
    movz    x5, #65535
    cmp     x1, x5
    csel    x1, x5, x1, hi
    add     x6, x23, x1
    cmp     x6, x20
    cset    x4, eq
    add     x0, x19, x23
    add     x2, x21, x24
    sub     x3, x22, x24
    mov     x23, x6
    bl      SYM(mako_deflate_stored_encode_block)
    cmp     x0, #0
    b.lt    .Lse_ret
    add     x24, x24, x0
    b       .Lse_loop
.Lse_done:
    mov     x0, x24
.Lse_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_deflate_stored_encode

/* u64 mako_deflate_match_len(const u8 *a, const u8 *b, u64 max_len) -> prefix_len.
 * 16B LDP + 8B LDR SWAR fast path (EOR + RBIT + CLZ >> 3) + scalar tail. */
FN_BEGIN mako_deflate_match_len
    mov     x3, #0
    mov     x7, x0
    mov     x8, x1
.Lmlen_loop16:
    sub     x6, x2, x3
    cmp     x6, #16
    b.lo    .Lmlen_chk8
    ldp     x4, x5, [x7], #16
    ldp     x9, x10, [x8], #16
    eor     x4, x4, x9
    eor     x5, x5, x10
    orr     x11, x4, x5
    cbnz    x11, .Lmlen_diff16
    add     x3, x3, #16
    b       .Lmlen_loop16
.Lmlen_diff16:
    cbnz    x4, .Lmlen_diff8
    add     x3, x3, #8
    mov     x4, x5
.Lmlen_diff8:
    rbit    x4, x4
    clz     x4, x4
    add     x0, x3, x4, lsr #3
    ret
.Lmlen_chk8:
    cmp     x6, #8
    b.lo    .Lmlen_tail
    ldr     x4, [x7]
    ldr     x9, [x8]
    eor     x4, x4, x9
    cbnz    x4, .Lmlen_diff8
    add     x3, x3, #8
.Lmlen_tail:
    cmp     x3, x2
    b.hs    .Lmlen_done
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lmlen_done
    add     x3, x3, #1
    b       .Lmlen_tail
.Lmlen_done:
    mov     x0, x3
    ret
FN_END mako_deflate_match_len

/* u64 mako_deflate_find_match(const u8 *src, u64 pos, u64 len) -> (best_len<<16)|dist. */
FN_BEGIN mako_deflate_find_match
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    cbz     x1, .Lfm_none
    sub     x3, x2, x1
    cmp     x3, #3
    b.lo    .Lfm_none
    mov     x4, #258
    cmp     x3, x4
    csel    x22, x4, x3, hi     /* max_match in [3, 258] */
    mov     x4, #512
    cmp     x1, x4
    csel    x23, x4, x1, hi     /* max_dist in [1, min(pos, 512)] */
    mov     x19, x0             /* src */
    mov     x20, x1             /* pos */
    mov     x21, #1             /* d = 1 */
    mov     x24, #0             /* best_len */
    mov     x25, #0             /* best_dist */
    add     x26, x19, x20       /* cur = src + pos */
.Lfm_loop:
    cmp     x21, x23
    b.hi    .Lfm_done
    sub     x0, x26, x21        /* cand = cur - d */
    mov     x1, x26
    bl      SYM(mako_batcher_match3)
    cbz     x0, .Lfm_next
    sub     x0, x26, x21
    add     x0, x0, #3
    add     x1, x26, #3
    sub     x2, x22, #3
    bl      SYM(mako_deflate_match_len)
    add     x0, x0, #3
    cmp     x0, x24
    b.ls    .Lfm_next
    mov     x24, x0
    mov     x25, x21
    cmp     x24, x22
    b.eq    .Lfm_done
.Lfm_next:
    add     x21, x21, #1
    b       .Lfm_loop
.Lfm_done:
    orr     x0, x25, x24, lsl #16
    b       .Lfm_ret
.Lfm_none:
    mov     x0, #0
.Lfm_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_find_match

/* i64 mako_deflate_lz77_copy(dst, out_pos, dst_cap, dist, match_len) -> out_pos' | err.
 * Byte-by-byte copy supporting overlapping RLE back-references (dist < match_len). */
FN_BEGIN mako_deflate_lz77_copy
    cbz     x3, .Llzc_inv
    cmp     x3, x1
    b.hi    .Llzc_inv
    sub     x5, x2, x1
    cmp     x4, x5
    b.hi    .Llzc_full
    mov     x6, #0
    sub     x7, x1, x3
.Llzc_loop:
    cmp     x6, x4
    b.hs    .Llzc_ok
    add     x8, x7, x6
    ldrb    w9, [x0, x8]
    add     x8, x1, x6
    strb    w9, [x0, x8]
    add     x6, x6, #1
    b       .Llzc_loop
.Llzc_ok:
    add     x0, x1, x4
    ret
.Llzc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Llzc_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_deflate_lz77_copy

/* (x0=dpos'|err, x1=buf', x2=nb')
 * mako_deflate_emit_match(x0=dst, x1=cap, x2=dpos, x3=buf, x4=nb, x5=mlen, x6=mdist). */
FN_BEGIN mako_deflate_emit_match
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0             /* dst */
    mov     x20, x1             /* cap */
    mov     x21, x2             /* dpos */
    mov     x22, x3             /* buf */
    mov     x23, x4             /* nb */
    mov     x26, x6             /* mdist */
    mov     x0, x5
    bl      SYM(mako_deflate_encode_len)
    cmp     x0, #0
    b.lt    .Lem_ret
    mov     x24, x0             /* packed len: (sym<<16)|(eb<<8)|ev */
    lsr     x0, x24, #16
    bl      SYM(mako_deflate_fixed_encode_sym)
    cmp     x0, #0
    b.lt    .Lem_ret
    and     x5, x0, #0xffff
    lsr     x6, x0, #16
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lem_ret
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    lsr     x6, x24, #8
    and     x6, x6, #0xff
    cbz     x6, .Lem_dist
    and     x5, x24, #0xff
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lem_ret
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
.Lem_dist:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x26
    bl      SYM(mako_deflate_emit_dist)
.Lem_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_emit_match

/* (x0=dpos'|err, x1=buf', x2=nb')
 * mako_deflate_emit_dist(x0=dst, x1=cap, x2=dpos, x3=buf, x4=nb, x5=mdist). */
FN_BEGIN mako_deflate_emit_dist
    stp     x29, x30, [sp, #-80]!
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
    bl      SYM(mako_deflate_encode_dist)
    cmp     x0, #0
    b.lt    .Led_ret
    mov     x24, x0
    lsr     x0, x24, #24
    bl      SYM(mako_deflate_bitrev5)
    mov     x5, x0
    mov     x6, #5
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Led_ret
    mov     x21, x0
    mov     x22, x1
    mov     x23, x2
    lsr     x6, x24, #16
    and     x6, x6, #0xff
    cbz     x6, .Led_ok
    and     x5, x24, #0xffff
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_bw_put_bits)
    b       .Led_ret
.Led_ok:
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
.Led_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_emit_dist

/* i64 mako_deflate_fixed_encode(src, src_len, dst, dst_cap) -> out_len | err. */
FN_BEGIN mako_deflate_fixed_encode
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0             /* src */
    mov     x20, x1             /* src_len */
    mov     x21, x2             /* dst */
    mov     x22, x3             /* dst_cap */
    /* BFINAL=1, BTYPE=01 -> 0b011 = 3 (initial 3 bits in buf, 0 bytes written) */
    mov     x23, #0             /* dpos */
    mov     x24, #3             /* buf = 0b011 */
    mov     x25, #3             /* nb = 3 */
    mov     x26, #0             /* spos */
.Lfe_loop:
    cmp     x26, x20
    b.hs    .Lfe_eob
    mov     x0, x19
    mov     x1, x26
    mov     x2, x20
    bl      SYM(mako_deflate_find_match)
    lsr     x27, x0, #16        /* mlen */
    and     x28, x0, #0xffff    /* mdist */
    cmp     x27, #3
    b.lo    .Lfe_lit
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    mov     x5, x27
    mov     x6, x28
    bl      SYM(mako_deflate_emit_match)
    cmp     x0, #0
    b.lt    .Lfe_ret
    mov     x23, x0
    mov     x24, x1
    mov     x25, x2
    add     x26, x26, x27
    b       .Lfe_loop
.Lfe_lit:
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_batcher_load_u8)
    bl      SYM(mako_deflate_fixed_encode_sym)
    and     x5, x0, #0xffff
    lsr     x6, x0, #16
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lfe_ret
    mov     x23, x0
    mov     x24, x1
    mov     x25, x2
    add     x26, x26, #1
    b       .Lfe_loop
.Lfe_eob:
    /* EOB symbol 256: 7 zero bits, then flush partial byte */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    mov     x5, #0
    mov     x6, #7
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lfe_ret
    mov     x4, x2
    mov     x3, x1
    mov     x2, x0
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_bw_flush)
.Lfe_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_deflate_fixed_encode
