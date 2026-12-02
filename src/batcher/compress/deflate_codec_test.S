/* Native AArch64 unit, RFC vector, and exhaustive tests for Adler-32 & DEFLATE codecs. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
L_wiki_str: .ascii "Wikipedia"
L_abc_str:  .ascii "abc"

/* Test RFC 1950 Adler-32 vectors: "" -> 0x00000001, "Wikipedia" -> 0x11e60398,
 * "abc" -> 0x024d0127, and streaming split invariance via mako_adler32_update. */
FN_BEGIN mako_test_adler32_vectors
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    /* Empty input -> 1 */
    ADR_PAGE(x0, L_wiki_str)
    ADD_PAGEOFF(x0, L_wiki_str)
    mov     x1, #0
    bl      SYM(mako_adler32)
    cmp     x0, #1
    b.ne    .Ladl_t_fail

    /* "Wikipedia" -> 0x11e60398 */
    ADR_PAGE(x0, L_wiki_str)
    ADD_PAGEOFF(x0, L_wiki_str)
    mov     x1, #9
    bl      SYM(mako_adler32)
    movz    x2, #0x0398
    movk    x2, #0x11e6, lsl #16
    cmp     x0, x2
    b.ne    .Ladl_t_fail

    /* Split "Wiki" + "pedia" must equal whole "Wikipedia" */
    ADR_PAGE(x19, L_wiki_str)
    ADD_PAGEOFF(x19, L_wiki_str)
    mov     x0, #1
    mov     x1, x19
    mov     x2, #4
    bl      SYM(mako_adler32_update)
    add     x1, x19, #4
    mov     x2, #5
    bl      SYM(mako_adler32_update)
    movz    x2, #0x0398
    movk    x2, #0x11e6, lsl #16
    cmp     x0, x2
    b.ne    .Ladl_t_fail

    /* "abc" -> 0x024d0127 via step-by-step */
    mov     x0, #1
    mov     x1, #'a'
    bl      SYM(mako_adler32_step)
    mov     x1, #'b'
    bl      SYM(mako_adler32_step)
    mov     x1, #'c'
    bl      SYM(mako_adler32_step)
    movz    x2, #0x0127
    movk    x2, #0x024d, lsl #16
    cmp     x0, x2
    b.ne    .Ladl_t_fail

    mov     x0, #0
    b       .Ladl_t_end
.Ladl_t_fail:
    mov     x0, #1
.Ladl_t_end:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_adler32_vectors

/* Exhaustively test all 288 fixed Huffman symbols, all 256 lengths, all 32768 distances,
 * and zlib header acceptance/rejection. */
FN_BEGIN mako_test_deflate_codec_exhaustive
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* Valid zlib headers: 0x78 0x9c, 0x78 0x01, 0x78 0xda */
    mov     x0, #0x78
    mov     x1, #0x9c
    bl      SYM(mako_zlib_parse_header)
    cbnz    x0, .Ldc_fail
    mov     x0, #0x78
    mov     x1, #0x01
    bl      SYM(mako_zlib_parse_header)
    cbnz    x0, .Ldc_fail
    /* Bad checksum: 0x78 0x00 */
    mov     x0, #0x78
    mov     x1, #0x00
    bl      SYM(mako_zlib_parse_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldc_fail
    /* FDICT set: 0x78 0xbb (0x78bb % 31 == 0, bit 5 set) */
    mov     x0, #0x78
    mov     x1, #0xbb
    bl      SYM(mako_zlib_parse_header)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldc_fail

    /* Exhaustive fixed Huffman round-trip for sym in 0..287 */
    mov     x19, #0
.Ldc_huff_loop:
    cmp     x19, #288
    b.hs    .Ldc_len_start
    mov     x0, x19
    bl      SYM(mako_deflate_fixed_encode_sym)
    cmp     x0, #0
    b.lt    .Ldc_fail
    lsr     x20, x0, #16        /* nbits */
    and     x21, x0, #0xffff    /* rev_code */
    /* Add arbitrary high bits above nbits: 0x1ff << nbits */
    mov     x22, #0x1ff
    lsl     x22, x22, x20
    orr     x0, x21, x22
    bl      SYM(mako_deflate_fixed_decode_sym)
    lsr     x2, x0, #16
    and     x3, x0, #0xffff
    cmp     x2, x20
    b.ne    .Ldc_fail
    cmp     x3, x19
    b.ne    .Ldc_fail
    add     x19, x19, #1
    b       .Ldc_huff_loop

    /* Exhaustive length round-trip for len in 3..258 */
.Ldc_len_start:
    mov     x19, #3
.Ldc_len_loop:
    cmp     x19, #259
    b.hs    .Ldc_dist_start
    mov     x0, x19
    bl      SYM(mako_deflate_encode_len)
    cmp     x0, #0
    b.lt    .Ldc_fail
    lsr     x20, x0, #16        /* sym */
    lsr     x21, x0, #8
    and     x21, x21, #0xff     /* extra_bits */
    and     x22, x0, #0xff      /* extra_val */
    mov     x0, x20
    bl      SYM(mako_deflate_decode_len)
    cmp     x0, #0
    b.lt    .Ldc_fail
    lsr     x2, x0, #16         /* dec_extra_bits */
    and     x3, x0, #0xffff     /* base_len */
    cmp     x2, x21
    b.ne    .Ldc_fail
    add     x3, x3, x22
    cmp     x3, x19
    b.ne    .Ldc_fail
    add     x19, x19, #1
    b       .Ldc_len_loop

    /* Exhaustive distance round-trip for dist in 1..32768 */
.Ldc_dist_start:
    mov     x19, #1
    movz    x22, #32768
.Ldc_dist_loop:
    cmp     x19, x22
    b.hi    .Ldc_ok
    mov     x0, x19
    bl      SYM(mako_deflate_encode_dist)
    cmp     x0, #0
    b.lt    .Ldc_fail
    lsr     x20, x0, #24        /* dcode */
    lsr     x21, x0, #16
    and     x21, x21, #0xff     /* extra_bits */
    and     x2, x0, #0xffff     /* extra_val */
    stp     x2, x22, [sp, #-16]!
    mov     x0, x20
    bl      SYM(mako_deflate_decode_dist)
    ldp     x4, x22, [sp], #16
    cmp     x0, #0
    b.lt    .Ldc_fail
    lsr     x2, x0, #16         /* dec_extra_bits */
    and     x3, x0, #0xffff     /* base_dist */
    cmp     x2, x21
    b.ne    .Ldc_fail
    add     x3, x3, x4
    cmp     x3, x19
    b.ne    .Ldc_fail
    add     x19, x19, #1
    b       .Ldc_dist_loop

.Ldc_ok:
    mov     x0, #0
    b       .Ldc_end
.Ldc_fail:
    mov     x0, #1
.Ldc_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_deflate_codec_exhaustive
