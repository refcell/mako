/* O(1) 3-byte hash-table full-32KiB-window LZ77 DEFLATE encoder in pure AArch64 assembly.
 *
 * Uses a caller/stack-owned 1024-entry u32 hash table (4096 bytes, zero heap allocation)
 * to find back-references across the entire RFC 1951 32,768-byte sliding window in O(1)/byte.
 *
 * Exports:
 *   u64  mako_deflate_hash3(const u8 *p) -> bucket index in [0, 1023]
 *   void mako_deflate_ht_init(u32 ht[1024])
 *   u64  mako_deflate_ht_swap(u32 ht[1024], u64 idx, u64 new_pos) -> old u32 pos
 *   u64  mako_deflate_find_match_ht(src, pos, len, ht) -> (mlen<<16)|dist
 *   i64  mako_deflate_fixed_encode_fast(src, src_len, dst, dst_cap, ht) -> out_len|err
 *   i64  mako_zlib_compress_ht(src, src_len, dst, dst_cap, ht) -> out_len|err
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

#define HT_ENTRIES      16384
#define HT_BYTES        65536
#define LZ77_MAX_DIST   32768
#define LZ77_MAX_LEN    258

/* u64 mako_deflate_hash3(const u8 *p) -> [0, 16383].
 * Knuth/LZ4 3-byte multiplicative hash: ((b0 | b1<<8 | b2<<16) * 0x1e35a7bd) >> 18. */
FN_BEGIN mako_deflate_hash3
    ldrh    w1, [x0, #0]
    ldrb    w2, [x0, #2]
    orr     w1, w1, w2, lsl #16
    movz    w4, #0xa7bd
    movk    w4, #0x1e35, lsl #16
    mul     w0, w1, w4
    lsr     w0, w0, #18
    ret
FN_END mako_deflate_hash3

/* void mako_deflate_ht_init(u32 ht[16384]). NEON 64B/iter fill with 0xffffffff sentinel. */
FN_BEGIN mako_deflate_ht_init
    movi    v0.16b, #0xff
    movi    v1.16b, #0xff
    movi    v2.16b, #0xff
    movi    v3.16b, #0xff
    mov     x1, x0
    movz    x2, #0x0001, lsl #16        /* HT_BYTES = 65536 */
    add     x2, x0, x2                  /* end = ht + 65536 */
.Lhti_loop:
    cmp     x1, x2
    b.hs    .Lhti_done
    st1     {v0.16b, v1.16b, v2.16b, v3.16b}, [x1], #64
    b       .Lhti_loop
.Lhti_done:
    ret
FN_END mako_deflate_ht_init

/* u64 mako_deflate_ht_swap(u32 ht[1024], u64 idx, u64 new_pos) -> old u32 (zero-ext). */
FN_BEGIN mako_deflate_ht_swap
    ldr     w3, [x0, x1, lsl #2]
    str     w2, [x0, x1, lsl #2]
    mov     w0, w3
    ret
FN_END mako_deflate_ht_swap

/* u64 mako_deflate_find_match_ht(src, pos, len, ht) -> (best_len<<16)|best_dist.
 * O(1) probe across full 32,768-byte RFC 1951 window with RLE dist=1 fallback. */
FN_BEGIN mako_deflate_find_match_ht
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     x4, x2, x1
    cmp     x4, #3
    b.lo    .Lfmh_none
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* pos */
    mov     x5, #LZ77_MAX_LEN
    cmp     x4, x5
    csel    x21, x5, x4, hi             /* max_match in [3, 258] */
    mov     x22, x3                     /* ht */
    add     x0, x19, x20
    bl      SYM(mako_deflate_hash3)     /* bucket in [0, 1023] */
    mov     x1, x0
    mov     x0, x22
    mov     x2, x20
    bl      SYM(mako_deflate_ht_swap)   /* x0 = old candidate pos */
    mov     x23, x0                     /* cand */
    cbz     x20, .Lfmh_none
    /* Check if cand is valid within 32KiB window */
    cmp     x23, x20
    b.hs    .Lfmh_rle
    sub     x24, x20, x23               /* dist = pos - cand >= 1 */
    movz    x5, #LZ77_MAX_DIST
    cmp     x24, x5
    b.hi    .Lfmh_rle
    add     x0, x19, x23
    add     x1, x19, x20
    bl      SYM(mako_batcher_match3)
    cbnz    x0, .Lfmh_extend
.Lfmh_rle:
    /* Fast RLE dist=1 check when hash slot missed or collided */
    sub     x23, x20, #1
    mov     x24, #1
    add     x0, x19, x23
    add     x1, x19, x20
    bl      SYM(mako_batcher_match3)
    cbz     x0, .Lfmh_none
.Lfmh_extend:
    add     x0, x19, x23
    add     x0, x0, #3
    add     x1, x19, x20
    add     x1, x1, #3
    sub     x2, x21, #3
    bl      SYM(mako_deflate_match_len)
    add     x0, x0, #3                  /* mlen in [3, max_match] */
    orr     x0, x24, x0, lsl #16
    b       .Lfmh_ret
.Lfmh_none:
    mov     x0, #0
.Lfmh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_deflate_find_match_ht

/* i64 mako_deflate_fixed_encode_fast(src, src_len, dst, dst_cap, ht) -> out_len | err.
 * Full-32KiB-window O(N) hash-table DEFLATE Fixed Huffman encoder. */
FN_BEGIN mako_deflate_fixed_encode_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dst_cap */
    str     x4, [sp, #96]               /* ht */
    mov     x0, x4
    bl      SYM(mako_deflate_ht_init)
    mov     x23, #0                     /* dpos */
    mov     x24, #3                     /* buf = 0b011 (BFINAL=1, BTYPE=01) */
    mov     x25, #3                     /* nb = 3 */
    mov     x26, #0                     /* spos */
.Lfef_loop:
    cmp     x26, x20
    b.hs    .Lfef_eob
    mov     x0, x19
    mov     x1, x26
    mov     x2, x20
    ldr     x3, [sp, #96]
    bl      SYM(mako_deflate_find_match_ht)
    lsr     x27, x0, #16                /* mlen */
    and     x28, x0, #0xffff            /* mdist */
    cmp     x27, #3
    b.lo    .Lfef_lit
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    mov     x5, x27
    mov     x6, x28
    bl      SYM(mako_deflate_emit_match)
    cmp     x0, #0
    b.lt    .Lfef_ret
    mov     x23, x0
    mov     x24, x1
    mov     x25, x2
    add     x26, x26, x27
    b       .Lfef_loop
.Lfef_lit:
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
    b.lt    .Lfef_ret
    mov     x23, x0
    mov     x24, x1
    mov     x25, x2
    add     x26, x26, #1
    b       .Lfef_loop
.Lfef_eob:
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    mov     x5, #0
    mov     x6, #7
    bl      SYM(mako_bw_put_bits)
    cmp     x0, #0
    b.lt    .Lfef_ret
    mov     x4, x2
    mov     x3, x1
    mov     x2, x0
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_bw_flush)
.Lfef_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_deflate_fixed_encode_fast

/* i64 mako_zlib_compress_ht(src, src_len, dst, dst_cap, ht) -> out_len | err.
 * RFC 1950 zlib stream using O(1) 16384-bucket 32KiB-window LZ77 fixed Huffman encoder. */
FN_BEGIN mako_zlib_compress_ht
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    cmp     x3, #6
    b.lo    .Lzcht_full
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dst_cap */
    mov     x23, x4                     /* ht */
    /* 1. Write 2-byte RFC 1950 header: CMF=0x78, FLG=0x9c. */
    mov     x0, x21
    mov     x1, #0
    mov     x2, #0x78
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    mov     x1, #1
    mov     x2, #0x9c
    bl      SYM(mako_batcher_store_u8)
    /* 2. Encode DEFLATE body into dst[2 .. dst_cap - 4). */
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #2
    sub     x3, x22, #6
    mov     x4, x23
    bl      SYM(mako_deflate_fixed_encode_fast)
    cmp     x0, #0
    b.lt    .Lzcht_ret
    add     x24, x0, #2                 /* trailer offset = 2 + dlen <= dst_cap - 4 */
    /* 3. Compute Adler-32 over raw input and write big-endian 4-byte trailer. */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_adler32)
    mov     x23, x0
    mov     x0, x21
    mov     x1, x24
    lsr     x2, x23, #24
    and     x2, x2, #0xff
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    add     x1, x24, #1
    lsr     x2, x23, #16
    and     x2, x2, #0xff
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    add     x1, x24, #2
    lsr     x2, x23, #8
    and     x2, x2, #0xff
    bl      SYM(mako_batcher_store_u8)
    mov     x0, x21
    add     x1, x24, #3
    and     x2, x23, #0xff
    bl      SYM(mako_batcher_store_u8)
    add     x0, x24, #4
    b       .Lzcht_ret
.Lzcht_full:
    mov     x0, #MAKO_ERR_FULL
.Lzcht_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_zlib_compress_ht
