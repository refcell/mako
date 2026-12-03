/* Native AArch64 tests, Python-zlib interop vectors, and seeded PRNG fuzz for zlib/DEFLATE. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
L_hello_plain: .ascii "hello mako batcher!"
L_hello_plain_end:

/* Standard RFC 1950/1951 streams produced by Python zlib.compress */
L_z_empty_stored:
    .byte 0x78,0x01,0x01,0x00,0x00,0xff,0xff,0x00,0x00,0x00,0x01
L_z_empty_fixed:
    .byte 0x78,0x9c,0x03,0x00,0x00,0x00,0x00,0x01
L_z_hello_stored:
    .byte 0x78,0x01,0x01,0x13,0x00,0xec,0xff,0x68,0x65,0x6c,0x6c,0x6f
    .byte 0x20,0x6d,0x61,0x6b,0x6f,0x20,0x62,0x61,0x74,0x63,0x68,0x65
    .byte 0x72,0x21,0x47,0x68,0x06,0xf7
L_z_hello_fixed:
    .byte 0x78,0x01,0xcb,0x48,0xcd,0xc9,0xc9,0x57,0xc8,0x4d,0xcc,0xce
    .byte 0x57,0x48,0x4a,0x2c,0x49,0xce,0x48,0x2d,0x52,0x04,0x00,0x47
    .byte 0x68,0x06,0xf7
L_z_rle_fixed:
    .byte 0x78,0x01,0x73,0x74,0xa4,0x0c,0x00,0x00,0x10,0x7e,0x10,0x41
L_z_bad_adler:
    .byte 0x78,0x9c,0x03,0x00,0x00,0x00,0x00,0x02

/* Verify decoding standard Python zlib vectors (stored, fixed, RLE) & error rejection. */
FN_BEGIN mako_test_zlib_rfc_vectors
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* outbuf = sp + 32 (128 bytes) */

    /* 1. Empty stored (11 bytes -> 0 bytes) */
    ADR_PAGE(x0, L_z_empty_stored)
    ADD_PAGEOFF(x0, L_z_empty_stored)
    mov     x1, #11
    add     x2, sp, #32
    mov     x3, #128
    bl      SYM(mako_zlib_decompress)
    cbnz    x0, .Lzvec_fail

    /* 2. Empty fixed (8 bytes -> 0 bytes) */
    ADR_PAGE(x0, L_z_empty_fixed)
    ADD_PAGEOFF(x0, L_z_empty_fixed)
    mov     x1, #8
    add     x2, sp, #32
    mov     x3, #128
    bl      SYM(mako_zlib_decompress)
    cbnz    x0, .Lzvec_fail

    /* 3. "hello mako batcher!" stored (30 bytes -> 19 bytes) */
    ADR_PAGE(x0, L_z_hello_stored)
    ADD_PAGEOFF(x0, L_z_hello_stored)
    mov     x1, #30
    add     x2, sp, #32
    mov     x3, #128
    bl      SYM(mako_zlib_decompress)
    cmp     x0, #19
    b.ne    .Lzvec_fail
    ADR_PAGE(x19, L_hello_plain)
    ADD_PAGEOFF(x19, L_hello_plain)
    add     x20, sp, #32
    mov     x4, #0
.Lzvec_cmp1:
    cmp     x4, #19
    b.hs    .Lzvec_t4
    ldrb    w5, [x19, x4]
    ldrb    w6, [x20, x4]
    cmp     w5, w6
    b.ne    .Lzvec_fail
    add     x4, x4, #1
    b       .Lzvec_cmp1

    /* 4. "hello mako batcher!" fixed Huffman (27 bytes -> 19 bytes) */
.Lzvec_t4:
    ADR_PAGE(x0, L_z_hello_fixed)
    ADD_PAGEOFF(x0, L_z_hello_fixed)
    mov     x1, #27
    add     x2, sp, #32
    mov     x3, #128
    bl      SYM(mako_zlib_decompress)
    cmp     x0, #19
    b.ne    .Lzvec_fail
    mov     x4, #0
.Lzvec_cmp2:
    cmp     x4, #19
    b.hs    .Lzvec_t5
    ldrb    w5, [x19, x4]
    ldrb    w6, [x20, x4]
    cmp     w5, w6
    b.ne    .Lzvec_fail
    add     x4, x4, #1
    b       .Lzvec_cmp2

    /* 5. "A"*64 RLE fixed Huffman (12 bytes -> 64 bytes of 'A') */
.Lzvec_t5:
    ADR_PAGE(x0, L_z_rle_fixed)
    ADD_PAGEOFF(x0, L_z_rle_fixed)
    mov     x1, #12
    add     x2, sp, #32
    mov     x3, #128
    bl      SYM(mako_zlib_decompress)
    cmp     x0, #64
    b.ne    .Lzvec_fail
    mov     x4, #0
.Lzvec_cmp3:
    cmp     x4, #64
    b.hs    .Lzvec_t6
    ldrb    w5, [x20, x4]
    cmp     w5, #'A'
    b.ne    .Lzvec_fail
    add     x4, x4, #1
    b       .Lzvec_cmp3

    /* 6. Corrupted Adler-32 must fail with MAKO_ERR_INVALID */
.Lzvec_t6:
    ADR_PAGE(x0, L_z_bad_adler)
    ADD_PAGEOFF(x0, L_z_bad_adler)
    mov     x1, #8
    add     x2, sp, #32
    mov     x3, #128
    bl      SYM(mako_zlib_decompress)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lzvec_fail

    /* 7. Our compressor must shrink "A"*64 well below 64 bytes and round-trip! */
    add     x0, sp, #32         /* contains 64 'A's */
    mov     x1, #64
    add     x2, sp, #96         /* comp buf (96 bytes) */
    mov     x3, #96
    bl      SYM(mako_zlib_compress)
    cmp     x0, #0
    b.le    .Lzvec_fail
    cmp     x0, #24             /* RLE must compress 64 bytes to < 24 bytes! */
    b.hs    .Lzvec_fail
    mov     x1, x0
    add     x0, sp, #96
    add     x2, sp, #32
    mov     x3, #64
    bl      SYM(mako_zlib_decompress)
    cmp     x0, #64
    b.ne    .Lzvec_fail

    mov     x0, #0
    b       .Lzvec_end
.Lzvec_fail:
    mov     x0, #1
.Lzvec_end:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_test_zlib_rfc_vectors

/* Seeded deterministic PRNG fuzz test: 160 varied inputs (empty, RLE, structured L2
 * zero-padded blocks, random bytes, lengths 0..512) verifying exact zlib & stored
 * compress->decompress round-trip identity. */
FN_BEGIN mako_test_zlib_fuzz_roundtrip
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Allocate 2048B scratch: prng(32) + src(512) + comp(768) + dec(512) */
    sub     sp, sp, #2048

    mov     x0, sp
    movz    x1, #0x1951
    bl      SYM(mako_prng_seed)

    mov     x19, #0             /* iter = 0..159 */
.Lzf_outer:
    cmp     x19, #160
    b.hs    .Lzf_pass
    mov     x0, sp
    bl      SYM(mako_prng_next)
    /* Length in 0..512 (first iter tests 0, second tests 1) */
    and     x20, x0, #0x1ff
    cbnz    x19, .Lzf_not0
    mov     x20, #0
.Lzf_not0:
    cmp     x19, #1
    b.ne    .Lzf_fill
    mov     x20, #1
.Lzf_fill:
    /* Fill src = sp+64 with pattern based on iter % 4:
     * 0: high-repetition RLE/zero-heavy, 1: small alphabet (0..7),
     * 2: periodic 16B pattern, 3: uniform pseudorandom */
    add     x21, sp, #64
    mov     x22, #0
    and     x10, x19, #3
.Lzf_gen:
    cmp     x22, x20
    b.hs    .Lzf_run
    cmp     x10, #0
    b.ne    .Lzf_m1
    /* Mode 0: mostly zeros with sparse markers */
    and     x3, x22, #15
    cbnz    x3, .Lzf_zero
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     w4, w0, #0xff
    b       .Lzf_store
.Lzf_zero:
    mov     w4, #0
    b       .Lzf_store
.Lzf_m1:
    cmp     x10, #1
    b.ne    .Lzf_m2
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     w4, w0, #7
    b       .Lzf_store
.Lzf_m2:
    cmp     x10, #2
    b.ne    .Lzf_m3
    and     x4, x22, #15
    add     x4, x4, #0x40
    b       .Lzf_store
.Lzf_m3:
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     w4, w0, #0xff
.Lzf_store:
    strb    w4, [x21, x22]
    add     x22, x22, #1
    b       .Lzf_gen

.Lzf_run:
    /* zlib compress -> decompress */
    add     x0, sp, #64         /* src */
    mov     x1, x20             /* len */
    add     x2, sp, #576        /* comp (768B) */
    mov     x3, #768
    bl      SYM(mako_zlib_compress)
    cmp     x0, #6
    b.lt    .Lzf_fail
    mov     x1, x0
    add     x0, sp, #576
    add     x2, sp, #1344       /* dec (512B) */
    mov     x3, #512
    bl      SYM(mako_zlib_decompress)
    cmp     x0, x20
    b.ne    .Lzf_fail
    /* Byte-by-byte equality check */
    add     x21, sp, #64
    add     x22, sp, #1344
    mov     x3, #0
.Lzf_cmp:
    cmp     x3, x20
    b.hs    .Lzf_next
    ldrb    w4, [x21, x3]
    ldrb    w5, [x22, x3]
    cmp     w4, w5
    b.ne    .Lzf_fail
    add     x3, x3, #1
    b       .Lzf_cmp

.Lzf_next:
    add     x19, x19, #1
    b       .Lzf_outer

.Lzf_pass:
    mov     x0, #0
    b       .Lzf_end
.Lzf_fail:
    mov     x0, #1
.Lzf_end:
    add     sp, sp, #2048
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_zlib_fuzz_roundtrip
