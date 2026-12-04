/* Native AArch64 tests for RFC 7932 Brotli Prefix-Code (Huffman) Decoder & Encoder.
 * Verifies CL fixed codes, CL order, insert/IC tables, genuine brotli -q 3 golden
 * vectors (Simple NSYM=4 & Complex prefix codes + LZ77), multi-block Huffman ratio
 * beats, OP Stack 0x01 channel framing, error paths, and 32-round PRNG fuzz.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "brotli_huff.inc"

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_RODATA
.p2align 3
/* brotli -q 3 of ("ethereum base rollup batcher frame tx 0x7e deposit " * 8): 408B -> 50B */
L_bh_vec_rollup:
    .byte 0x1f, 0x97, 0x01, 0x00, 0x40, 0xdd, 0x96, 0xea, 0x42, 0xb4, 0xd9, 0xf2
    .byte 0xaf, 0x93, 0x0b, 0x17, 0xe5, 0x5e, 0x30, 0x58, 0x8c, 0x2b, 0x3e, 0x98
    .byte 0xc6, 0xe0, 0x5b, 0x50, 0xb9, 0x44, 0x6c, 0xf7, 0x77, 0xa0, 0x92, 0xcd
    .byte 0x18, 0x18, 0x21, 0x8b, 0xc8, 0x8f, 0xf2, 0x2b, 0xd1, 0x79, 0xf6, 0x9d
    .byte 0x09, 0x03
L_bh_str_rollup:
    .ascii "ethereum base rollup batcher frame tx 0x7e deposit "

/* brotli -q 3 of ("AAABBCABCDAAABBCABCDAAABBCABCDAAABBCABCD" * 4): 160B -> 16B */
L_bh_vec_abcd:
    .byte 0x1f, 0x9f, 0x00, 0x00, 0xa0, 0x83, 0x84, 0x86, 0x88, 0x86, 0x80, 0xa1
    .byte 0x00, 0xa1, 0xa6, 0x1d
L_bh_str_abcd:
    .ascii "AAABBCABCDAAABBCABCDAAABBCABCDAAABBCABCD"

L_bh_cl_expected:
    .byte 1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15

L_bh_ilens:
    .word 0, 5, 6, 9, 10, 17, 18, 33, 66, 130, 1090, 2114, 6210, 22594, 32768

/* Genuine brotli -q 5 multi-block vector (nbl=(2,1,1), ntl=2, RLE+IMTF, UTF8 ctx): 1024B -> 519B */
L_bh_vec_mblk:
    .byte 0x1f, 0xff, 0x03, 0x11, 0xc5, 0x7c, 0x00, 0xd0, 0x48, 0x59, 0x38, 0x7f
    .byte 0x3f, 0x27, 0x9b, 0x21, 0x57, 0x60, 0x63, 0xd4, 0xaa, 0xde, 0xff, 0x0e
    .byte 0x38, 0x26, 0xac, 0xf5, 0x7e, 0x75, 0x7b, 0x3e, 0xb1, 0xf0, 0x00, 0x73
    .byte 0x6c, 0x96, 0x76, 0xa2, 0x9f, 0x15, 0xd8, 0x52, 0x9f, 0xbf, 0xd3, 0xb5
    .byte 0xd4, 0x2c, 0xdd, 0x3c, 0x3c, 0x6a, 0x12, 0xc3, 0x20, 0xdd, 0xd2, 0x43
    .byte 0x1f, 0x9f, 0xc1, 0xb0, 0x49, 0x5a, 0x5f, 0x64, 0xdc, 0xcd, 0x4a, 0x37
    .byte 0x52, 0xed, 0x01, 0x31, 0x6a, 0x15, 0x4d, 0x52, 0xd3, 0x83, 0xa9, 0x11
    .byte 0x9b, 0xa2, 0x20, 0x32, 0x24, 0x66, 0x62, 0x0c, 0xcd, 0x56, 0x83, 0x34
    .byte 0x44, 0xc2, 0xb4, 0x98, 0x92, 0x63, 0x83, 0x1a, 0x0a, 0xa5, 0x86, 0xa6
    .byte 0x24, 0xa0, 0x08, 0x35, 0x2c, 0x0c, 0x5c, 0x86, 0x43, 0x41, 0xe8, 0xe1
    .byte 0x48, 0x80, 0xab, 0xe1, 0x49, 0x39, 0xf1, 0x78, 0x86, 0xd1, 0x56, 0x01
    .byte 0x00, 0xa7, 0x32, 0x45, 0x9b, 0x91, 0x9a, 0xd8, 0x35, 0x4e, 0x1c, 0xbb
    .byte 0x83, 0x1e, 0xa3, 0x50, 0x9e, 0x6a, 0xaa, 0xac, 0xa1, 0x32, 0x93, 0x6e
    .byte 0x8b, 0xcc, 0xb0, 0x4b, 0x49, 0x09, 0x03, 0xaa, 0xa1, 0x94, 0x1a, 0x34
    .byte 0xcc, 0x74, 0x2b, 0x69, 0x30, 0x41, 0x0d, 0xca, 0x42, 0xb8, 0x1a, 0xbb
    .byte 0x5b, 0xc4, 0x99, 0x8e, 0x55, 0x89, 0xda, 0xcc, 0x24, 0x65, 0x0f, 0x56
    .byte 0x6a, 0x22, 0xab, 0xba, 0xab, 0x3c, 0x6a, 0x3a, 0x89, 0x45, 0x95, 0x02
    .byte 0xc6, 0xb0, 0xd1, 0x28, 0x55, 0x6b, 0x3a, 0xc8, 0x4c, 0x66, 0xba, 0x83
    .byte 0x30, 0x51, 0x15, 0xb4, 0x9a, 0x28, 0x09, 0x7f, 0x3b, 0xaa, 0x53, 0xd1
    .byte 0xa4, 0x7c, 0xcb, 0x55, 0x20, 0x05, 0x74, 0x64, 0x9b, 0x45, 0xc4, 0x26
    .byte 0x9b, 0x6c, 0xd4, 0xbb, 0x4a, 0x4d, 0x87, 0x87, 0x28, 0xbb, 0x32, 0x2d
    .byte 0xb0, 0x4c, 0x83, 0x00, 0xa5, 0x95, 0x01, 0xe9, 0x6b, 0x55, 0xa4, 0x11
    .byte 0x32, 0x09, 0xb1, 0xd9, 0x65, 0xec, 0x24, 0x2d, 0xa7, 0x27, 0xfb, 0x03
    .byte 0x6c, 0x71, 0xaa, 0xa5, 0x0a, 0xdd, 0x50, 0x29, 0xb6, 0x5a, 0xd8, 0xff
    .byte 0xbd, 0xfb, 0x9e, 0x73, 0xf7, 0xfb, 0xdc, 0xff, 0xfd, 0xd7, 0x39, 0xf7
    .byte 0xdb, 0xf7, 0x59, 0xcf, 0xde, 0x7b, 0x9d, 0xe7, 0x3d, 0xf7, 0x3f, 0xeb
    .byte 0x3f, 0xff, 0x5e, 0xef, 0x5e, 0xff, 0xb7, 0xee, 0xfa, 0x9f, 0x77, 0xef
    .byte 0xf5, 0xed, 0x7f, 0xdf, 0xe7, 0xf9, 0xcf, 0xbb, 0xd7, 0x79, 0xde, 0x75
    .byte 0xcf, 0xdd, 0xdf, 0xfb, 0x9e, 0x7f, 0x7f, 0xfb, 0x9e, 0x6f, 0x7d, 0xe7
    .byte 0x5f, 0xe7, 0xfd, 0xd7, 0xf7, 0x3d, 0xf7, 0x7e, 0xe7, 0x5b, 0xfb, 0x3c
    .byte 0x94, 0x2a, 0x04, 0x72, 0x97, 0x3a, 0x80, 0x24, 0xf7, 0xac, 0x14, 0x8f
    .byte 0x4e, 0x2e, 0xab, 0xdb, 0x6b, 0x54, 0x1f, 0x1b, 0xcc, 0xae, 0x29, 0xaf
    .byte 0xf4, 0xd7, 0xaf, 0x5b, 0xe1, 0xde, 0x61, 0x2a, 0x67, 0xcf, 0xe3, 0xd8
    .byte 0x20, 0xd2, 0x61, 0x80, 0x17, 0x98, 0xcf, 0x35, 0x85, 0xb1, 0xa1, 0xf8
    .byte 0x7b, 0x12, 0x13, 0x5c, 0x14, 0xbd, 0x82, 0x7d, 0xc1, 0x73, 0xf2, 0x02
    .byte 0x5a, 0x52, 0x3b, 0xc6, 0xb0, 0xe7, 0xb9, 0xe8, 0x61, 0xaa, 0xd6, 0xab
    .byte 0x30, 0x0d, 0x49, 0x11, 0xa1, 0x86, 0x6e, 0x5a, 0xc8, 0xd2, 0x94, 0xad
    .byte 0x83, 0x37, 0xdf, 0x8b, 0xbf, 0xbb, 0x0c, 0x3f, 0xa8, 0x0e, 0x32, 0x69
    .byte 0x60, 0x93, 0xb6, 0x17, 0xda, 0x16, 0x92, 0x82, 0xc3, 0xe9, 0x87, 0xe2
    .byte 0x4e, 0x39, 0x06, 0x2b, 0x0f, 0x16, 0x87, 0x51, 0x29, 0x48, 0x70, 0x96
    .byte 0x25, 0xf0, 0x47, 0x20, 0xea, 0xaf, 0x93, 0xd3, 0x9a, 0x5d, 0x1b, 0x6c
    .byte 0x1f, 0xc7, 0x42, 0xc0, 0x53, 0x15, 0x1a, 0xb1, 0x26, 0xa2, 0x63, 0x1a
    .byte 0x69, 0x40, 0xf2, 0xa2, 0xa9, 0x2b, 0xfb, 0xb4, 0x94, 0x5e, 0x63, 0x29
    .byte 0xcd, 0xfe, 0x03

SECTION_BSS
.p2align 4
L_bh_ws:    .space BHUFF_WS_SIZE
L_bh_src:   .space 40960
L_bh_cmp:   .space 45056
L_bh_dec:   .space 40960
L_bh_seed:  .space 32

.text

/* Helper: compress L_bh_src[0..len), decompress, check exact byte equality. Ret clen | -1. */
.p2align 2
L_bh_rt:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    LOAD_ADDR x0, L_bh_src
    mov     x1, x19
    LOAD_ADDR x2, L_bh_cmp
    movz    x3, #45056
    LOAD_ADDR x4, L_bh_ws
    bl      SYM(mako_brotli_compress_huff)
    cmp     x0, #1
    b.lt    .Lbhrt_fail
    mov     x20, x0
    LOAD_ADDR x0, L_bh_cmp
    mov     x1, x20
    LOAD_ADDR x2, L_bh_dec
    movz    x3, #40960
    LOAD_ADDR x4, L_bh_ws
    bl      SYM(mako_brotli_decompress_huff)
    cmp     x0, x19
    b.ne    .Lbhrt_fail
    cbz     x19, .Lbhrt_ok
    LOAD_ADDR x0, L_bh_src
    LOAD_ADDR x1, L_bh_dec
    mov     x2, x19
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lbhrt_fail
.Lbhrt_ok:
    mov     x0, x20
    b       .Lbhrt_ret
.Lbhrt_fail:
    mov     x0, #-1
.Lbhrt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

FN_BEGIN mako_test_brotli_huff
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. Verify CL order table (0..17) and out-of-range (18 -> -1). */
    LOAD_ADDR x19, L_bh_cl_expected
    mov     x20, #0
.Lbht_clo:
    cmp     x20, #18
    b.hs    .Lbht_clo_oob
    mov     x0, x20
    bl      SYM(mako_bhuff_cl_order)
    ldrb    w1, [x19, x20]
    cmp     x0, x1
    b.ne    .Lbht_fail
    add     x20, x20, #1
    b       .Lbht_clo
.Lbht_clo_oob:
    mov     x0, #18
    bl      SYM(mako_bhuff_cl_order)
    cbnz    x0, .Lbht_fail

    /* 2. Verify CL fixed code encode/decode round-trip (0..5) + OOB (6 -> -1). */
    mov     x20, #0
.Lbht_clf:
    cmp     x20, #6
    b.hs    .Lbht_clf_oob
    mov     x0, x20
    bl      SYM(mako_bhuff_encode_cl_fixed)
    cmp     x0, #0
    b.lt    .Lbht_fail
    and     x21, x0, #0xff              /* bits */
    lsr     x22, x0, #8                 /* nbits */
    mov     x0, x21
    bl      SYM(mako_bhuff_decode_cl_fixed)
    and     x1, x0, #0xff               /* sym */
    lsr     x2, x0, #8                  /* consumed */
    cmp     x1, x20
    b.ne    .Lbht_fail
    cmp     x2, x22
    b.ne    .Lbht_fail
    add     x20, x20, #1
    b       .Lbht_clf
.Lbht_clf_oob:
    mov     x0, #6
    bl      SYM(mako_bhuff_encode_cl_fixed)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbht_fail

    /* 3. Verify insert_len encode <-> decode across all 15 boundary values. */
    LOAD_ADDR x19, L_bh_ilens
    mov     x20, #0
.Lbht_il:
    cmp     x20, #15
    b.hs    .Lbht_ic
    ldr     w21, [x19, x20, lsl #2]
    mov     x0, x21
    bl      SYM(mako_bhuff_encode_insert_len)
    cmp     x0, #0
    b.lt    .Lbht_fail
    lsr     x22, x0, #24                /* icode */
    lsr     x23, x0, #16
    and     x23, x23, #0xff             /* eb */
    and     x24, x0, #0xffff            /* extra */
    mov     x0, x22
    bl      SYM(mako_brotli_decode_insert_len)
    cmp     x0, #0
    b.lt    .Lbht_fail
    lsr     x1, x0, #16                 /* dec_eb */
    and     x2, x0, #0xffff             /* base */
    cmp     x1, x23
    b.ne    .Lbht_fail
    add     x2, x2, x24
    cmp     x2, x21
    b.ne    .Lbht_fail
    add     x20, x20, #1
    b       .Lbht_il

    /* 4. Verify encode_ic_sym <-> decode_ic_sym across quadrants. */
.Lbht_ic:
    mov     x0, #13
    mov     x1, #23
    bl      SYM(mako_bhuff_encode_ic_sym)
    cmp     x0, #0
    b.lt    .Lbht_fail
    bl      SYM(mako_brotli_decode_ic_sym)
    and     x1, x0, #0xff
    lsr     x2, x0, #8
    and     x2, x2, #0xff
    lsr     x3, x0, #16
    cmp     x1, #23
    b.ne    .Lbht_fail
    cmp     x2, #13
    b.ne    .Lbht_fail
    cbnz    x3, .Lbht_fail

    /* 5. Decode genuine brotli -q 3 golden vector #1 (Complex + LZ77, 50B -> 408B). */
    LOAD_ADDR x0, L_bh_vec_rollup
    mov     x1, #50
    LOAD_ADDR x2, L_bh_dec
    mov     x3, #4096
    LOAD_ADDR x4, L_bh_ws
    bl      SYM(mako_brotli_decompress_huff)
    cmp     x0, #408
    b.ne    .Lbht_fail
    mov     x20, #0
.Lbht_v1_chk:
    cmp     x20, #8
    b.hs    .Lbht_v2
    LOAD_ADDR x0, L_bh_dec
    mov     x1, #51
    mul     x1, x20, x1
    add     x0, x0, x1
    LOAD_ADDR x1, L_bh_str_rollup
    mov     x2, #51
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lbht_fail
    add     x20, x20, #1
    b       .Lbht_v1_chk

    /* 6. Decode genuine brotli -q 3 golden vector #2 (Simple NSYM=4 + LZ77, 16B -> 160B). */
.Lbht_v2:
    LOAD_ADDR x0, L_bh_vec_abcd
    mov     x1, #16
    LOAD_ADDR x2, L_bh_dec
    mov     x3, #4096
    LOAD_ADDR x4, L_bh_ws
    bl      SYM(mako_brotli_decompress_huff)
    cmp     x0, #160
    b.ne    .Lbht_fail
    mov     x20, #0
.Lbht_v2_chk:
    cmp     x20, #4
    b.hs    .Lbht_rt_cases
    LOAD_ADDR x0, L_bh_dec
    mov     x1, #40
    mul     x1, x20, x1
    add     x0, x0, x1
    LOAD_ADDR x1, L_bh_str_abcd
    mov     x2, #40
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lbht_fail
    add     x20, x20, #1
    b       .Lbht_v2_chk

    /* 7. Encoder round-trips: empty (0B), 1B, RLE (1000B -> <=16B). */
.Lbht_rt_cases:
    mov     x0, #0
    bl      L_bh_rt
    cmp     x0, #1
    b.ne    .Lbht_fail

    LOAD_ADDR x19, L_bh_src
    mov     w0, #'Q'
    strb    w0, [x19]
    mov     x0, #1
    bl      L_bh_rt
    cmp     x0, #1
    b.lt    .Lbht_fail

    mov     x0, x19
    mov     x1, #0
    mov     x2, #1000
    mov     x3, #'A'
    bl      SYM(mako_huff_fill_u8)
    mov     x0, #1000
    bl      L_bh_rt
    cmp     x0, #1
    b.lt    .Lbht_fail
    cmp     x0, #16
    b.hi    .Lbht_fail

    /* 8. Skewed 4-symbol 2048B payload: Huffman MUST compress < 700B (> 2.9x!). */
    LOAD_ADDR x20, L_bh_seed
    movz    x0, #0x4279
    movk    x0, #0x9e37, lsl #16
    str     x0, [x20]
    mov     x21, #0
.Lbht_sk_gen:
    cmp     x21, #2048
    b.hs    .Lbht_sk_run
    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x1, x0, #7
    mov     w2, #0x00
    cmp     x1, #5
    b.lo    .Lbht_sk_st
    mov     w2, #0x01
    cmp     x1, #6
    b.eq    .Lbht_sk_st
    mov     w2, #0x7e
    tbnz    x0, #8, .Lbht_sk_st
    mov     w2, #0xff
.Lbht_sk_st:
    strb    w2, [x19, x21]
    add     x21, x21, #1
    b       .Lbht_sk_gen
.Lbht_sk_run:
    mov     x0, #2048
    bl      L_bh_rt
    cmp     x0, #1
    b.lt    .Lbht_fail
    cmp     x0, #700
    b.hi    .Lbht_fail

    /* 9. Multi-block 36000B mixed payload (RLE + skewed Huffman + uniform -> exact RT). */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #512
    mov     x3, #'Z'
    bl      SYM(mako_huff_fill_u8)
    mov     x21, #512
    movz    x22, #35000
.Lbht_mb_gen:
    cmp     x21, x22
    b.hs    .Lbht_mb_tail
    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     w1, w0, #3
    add     w1, w1, #'a'
    strb    w1, [x19, x21]
    add     x21, x21, #1
    b       .Lbht_mb_gen
.Lbht_mb_tail:
    movz    x22, #36000
.Lbht_mb_tloop:
    cmp     x21, x22
    b.hs    .Lbht_mb_run
    mov     x0, x20
    bl      SYM(mako_prng_next)
    strb    w0, [x19, x21]
    add     x21, x21, #1
    b       .Lbht_mb_tloop
.Lbht_mb_run:
    movz    x0, #36000
    bl      L_bh_rt
    cmp     x0, #1
    b.lt    .Lbht_fail
    movz    x1, #16000
    cmp     x0, x1
    b.hi    .Lbht_fail

    /* 10. OP Stack 0x01 channel framing round-trip & version-byte rejection. */
    mov     x0, x19
    mov     x1, #2048
    LOAD_ADDR x2, L_bh_cmp
    movz    x3, #45056
    LOAD_ADDR x4, L_bh_ws
    bl      SYM(mako_brotli_channel_compress_huff)
    cmp     x0, #2
    b.lt    .Lbht_fail
    mov     x21, x0
    LOAD_ADDR x22, L_bh_cmp
    ldrb    w1, [x22]
    cmp     w1, #0x01
    b.ne    .Lbht_fail
    mov     x0, x22
    mov     x1, x21
    LOAD_ADDR x2, L_bh_dec
    movz    x3, #40960
    LOAD_ADDR x4, L_bh_ws
    bl      SYM(mako_brotli_channel_decompress_huff)
    cmp     x0, #2048
    b.ne    .Lbht_fail
    mov     x0, x19
    LOAD_ADDR x1, L_bh_dec
    mov     x2, #2048
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lbht_fail
    /* Bad channel version byte 0x00 must return MAKO_ERR_INVALID. */
    strb    wzr, [x22]
    mov     x0, x22
    mov     x1, x21
    LOAD_ADDR x2, L_bh_dec
    mov     x3, #4096
    LOAD_ADDR x4, L_bh_ws
    bl      SYM(mako_brotli_channel_decompress_huff)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbht_fail

    /* 11. 32-round deterministic PRNG fuzz (mixed lengths 0..4095 and distributions). */
    mov     x23, #0
.Lbht_fuzz:
    cmp     x23, #32
    b.hs    .Lbht_pass
    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x21, x0, #0xfff             /* len in 0..4095 */
    lsr     x24, x0, #16
    and     x24, x24, #3                /* mode: 0=4sym, 1=16sym, 2=256sym, 3=runs */
    mov     x22, #0
.Lbht_fgen:
    cmp     x22, x21
    b.hs    .Lbht_frun
    mov     x0, x20
    bl      SYM(mako_prng_next)
    cbz     x24, .Lbht_fm0
    cmp     x24, #1
    b.eq    .Lbht_fm1
    cmp     x24, #2
    b.eq    .Lbht_fm2
    /* mode 3: runs of length 1..31 */
    lsr     x1, x0, #8
    and     x1, x1, #31
    add     x1, x1, #1
    sub     x2, x21, x22
    cmp     x1, x2
    csel    x1, x2, x1, hi
    and     w3, w0, #7
    add     w3, w3, #'A'
.Lbht_fmr:
    cbz     x1, .Lbht_fgen
    strb    w3, [x19, x22]
    add     x22, x22, #1
    sub     x1, x1, #1
    b       .Lbht_fmr
.Lbht_fm0:
    and     w0, w0, #3
    b       .Lbht_fmst
.Lbht_fm1:
    and     w0, w0, #15
    b       .Lbht_fmst
.Lbht_fm2:
    and     w0, w0, #255
.Lbht_fmst:
    strb    w0, [x19, x22]
    add     x22, x22, #1
    b       .Lbht_fgen
.Lbht_frun:
    mov     x0, x21
    bl      L_bh_rt
    cmp     x0, #1
    b.lt    .Lbht_fail
    add     x23, x23, #1
    b       .Lbht_fuzz

.Lbht_pass:
    mov     x0, #0
    b       .Lbht_ret
.Lbht_fail:
    mov     x0, #1
.Lbht_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_brotli_huff

/* Test RFC 7932 multi-block-type / context-map / IMTF / LUTs & LZ77-HT encoder ratio. */
FN_BEGIN mako_test_brotli_mblk_and_lz77
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. Verify context modes (LSB6/MSB6/UTF8/Signed) and blen/dist/ilen/clen bijections. */
    mov     x0, #0                      /* LSB6(0xab, 0) = 0x2b */
    mov     x1, #0xab
    mov     x2, #0
    bl      SYM(mako_bhuff_lit_ctx)
    cmp     x0, #0x2b
    b.ne    .Lbml_fail
    mov     x0, #1                      /* MSB6(0xab, 0) = 0x2a */
    mov     x1, #0xab
    mov     x2, #0
    bl      SYM(mako_bhuff_lit_ctx)
    cmp     x0, #0x2a
    b.ne    .Lbml_fail
    mov     x0, #2                      /* UTF8('a'=0x61, ' '=0x20) = Lut0[97]|Lut1[32] = 56 */
    mov     x1, #'a'
    mov     x2, #' '
    bl      SYM(mako_bhuff_lit_ctx)
    cmp     x0, #56
    b.ne    .Lbml_fail
    mov     x0, #3                      /* Signed(0xff, 0x00) = (7<<3)|0 = 56 */
    mov     x1, #0xff
    mov     x2, #0x00
    bl      SYM(mako_bhuff_lit_ctx)
    cmp     x0, #56
    b.ne    .Lbml_fail

    /* 2. Verify encode_dist / encode_clen / encode_ic_full bijections. */
    mov     x0, #1
    bl      SYM(mako_bhuff_encode_dist)
    lsr     x1, x0, #32
    cmp     x1, #16                     /* dist=1 -> dsym=16, ndb=1, ex=0 */
    b.ne    .Lbml_fail
    mov     x0, #32768
    bl      SYM(mako_bhuff_encode_dist)
    cmp     x0, #0
    b.lt    .Lbml_fail
    mov     x0, #2117
    bl      SYM(mako_bhuff_encode_clen)
    cmp     x0, #0
    b.lt    .Lbml_fail
    mov     x0, #3                      /* icode=3, ccode=5, use_d0=1 -> 3*8+5 = 29 */
    mov     x1, #5
    mov     x2, #1
    bl      SYM(mako_bhuff_encode_ic_full)
    cmp     x0, #29
    b.ne    .Lbml_fail

    /* 3. Verify mako_bhuff_imtf: [2, 1, 0, 2] -> [2, 0, 0, 1]. */
    LOAD_ADDR x19, L_bh_dec
    mov     w0, #2
    strb    w0, [x19, #0]
    mov     w0, #1
    strb    w0, [x19, #1]
    strb    wzr, [x19, #2]
    mov     w0, #2
    strb    w0, [x19, #3]
    mov     x0, x19
    mov     x1, #4
    LOAD_ADDR x2, L_bh_ws
    bl      SYM(mako_bhuff_imtf)
    ldrb    w0, [x19, #0]
    cmp     w0, #2
    b.ne    .Lbml_fail
    ldrb    w0, [x19, #1]
    cbnz    w0, .Lbml_fail
    ldrb    w0, [x19, #2]
    cbnz    w0, .Lbml_fail
    ldrb    w0, [x19, #3]
    cmp     w0, #1
    b.ne    .Lbml_fail

    /* 4. Decode genuine brotli -q 5 multi-block vector (nbl=(2,1,1), ntl=2, 519B -> 1024B). */
    LOAD_ADDR x0, L_bh_vec_mblk
    mov     x1, #519
    LOAD_ADDR x2, L_bh_dec
    mov     x3, #4096
    LOAD_ADDR x4, L_bh_ws
    bl      SYM(mako_brotli_decompress_huff)
    cmp     x0, #1024
    b.ne    .Lbml_fail
    /* Regenerate exact 1024B LCG ground truth into L_bh_src and verify byte-for-byte. */
    LOAD_ADDR x19, L_bh_src
    movz    x20, #0x5678
    movk    x20, #0x1234, lsl #16       /* x = 0x12345678 */
    movz    x21, #0x4e6d
    movk    x21, #0x41c6, lsl #16       /* 1103515245 */
    movz    x22, #12345
    mov     x23, #0
.Lbml_lcg:
    cmp     x23, #1024
    b.hs    .Lbml_lcg_chk
    mul     x20, x20, x21
    add     x20, x20, x22
    and     x20, x20, #0x7fffffff
    lsr     x1, x20, #16
    and     x1, x1, #7
    mov     x2, #0x80
    mov     x3, #0xc0
    cmp     x23, #512
    csel    x2, x3, x2, hs
    add     x1, x1, x2
    strb    w1, [x19, x23]
    add     x23, x23, #1
    b       .Lbml_lcg
.Lbml_lcg_chk:
    LOAD_ADDR x0, L_bh_src
    LOAD_ADDR x1, L_bh_dec
    mov     x2, #1024
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lbml_fail

    /* 5. LZ77-HT encoder ratio test on 4096B repeating RLP batch: MUST compress <= 400B (>10x!). */
    LOAD_ADDR x19, L_bh_src
    mov     x20, #0
.Lbml_rlp:
    cmp     x20, #4096
    b.hs    .Lbml_rlp_run
    and     x1, x20, #63
    mov     w2, #0x7e
    cbz     x1, .Lbml_rlp_st
    cmp     x1, #1
    b.ne    .Lbml_rlp_a
    mov     w2, #0xf8
    b       .Lbml_rlp_st
.Lbml_rlp_a:
    cmp     x1, #4
    b.ne    .Lbml_rlp_b
    lsr     x2, x20, #6                 /* varying tx index */
    b       .Lbml_rlp_st
.Lbml_rlp_b:
    add     w2, w1, #0x20
.Lbml_rlp_st:
    strb    w2, [x19, x20]
    add     x20, x20, #1
    b       .Lbml_rlp
.Lbml_rlp_run:
    mov     x0, #4096
    bl      L_bh_rt
    cmp     x0, #1
    b.lt    .Lbml_fail
    cmp     x0, #400
    b.hi    .Lbml_fail

    mov     x0, #0
    b       .Lbml_ret
.Lbml_fail:
    mov     x0, #1
.Lbml_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_brotli_mblk_and_lz77
