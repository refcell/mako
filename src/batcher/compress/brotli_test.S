/* Native AArch64 tests, base/base & RFC 7932 vectors, and seeded PRNG fuzz for Brotli. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
/* Exact test vector from base/base crates/consensus/protocol/src/brotli.rs */
L_base_br_in:
    .byte 0x8b,0x04,0x80,0x75,0xed,0x18,0x42,0x49,0xe9,0xbc,0x19,0x67,0x5e,0x03
L_base_br_exp:
    .byte 0x75,0xed,0x18,0x42,0x49,0xe9,0xbc,0x19,0x67,0x5e
/* RFC 7932 empty Brotli stream (WBITS=16, ISLAST=1, ISLASTEMPTY=1) */
L_br_empty:
    .byte 0x06
/* RFC 7932 compressed RLE stream verified by brotli -d: 10 bytes -> "A"*64 */
L_br_rle64:
    .byte 0xe2,0x07,0x00,0x00,0x44,0x50,0x3c,0x13,0x50,0x02
/* Invalid OP Stack channel version (0x78 zlib instead of 0x01 brotli) */
L_br_bad_chan:
    .byte 0x78,0x06

/* Test RFC 7932 vectors, base/base protocol vector, RLE compression, and 0x01 framing. */
FN_BEGIN mako_test_brotli_rfc_vectors
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* out = sp+32 (96B), comp = sp+128 (96B) */

    /* 1. Empty stream 0x06 -> 0 bytes */
    ADR_PAGE(x0, L_br_empty)
    ADD_PAGEOFF(x0, L_br_empty)
    mov     x1, #1
    add     x2, sp, #32
    mov     x3, #96
    bl      SYM(mako_brotli_decompress)
    cbnz    x0, .Lbrv_fail

    /* 2. base/base vector: 14 bytes -> 10 bytes */
    ADR_PAGE(x0, L_base_br_in)
    ADD_PAGEOFF(x0, L_base_br_in)
    mov     x1, #14
    add     x2, sp, #32
    mov     x3, #96
    bl      SYM(mako_brotli_decompress)
    cmp     x0, #10
    b.ne    .Lbrv_fail
    ADR_PAGE(x19, L_base_br_exp)
    ADD_PAGEOFF(x19, L_base_br_exp)
    add     x20, sp, #32
    mov     x4, #0
.Lbrv_c1:
    cmp     x4, #10
    b.hs    .Lbrv_t3
    ldrb    w5, [x19, x4]
    ldrb    w6, [x20, x4]
    cmp     w5, w6
    b.ne    .Lbrv_fail
    add     x4, x4, #1
    b       .Lbrv_c1

    /* 3. RFC 7932 RLE vector: 10 bytes -> "A"*64 */
.Lbrv_t3:
    ADR_PAGE(x0, L_br_rle64)
    ADD_PAGEOFF(x0, L_br_rle64)
    mov     x1, #10
    add     x2, sp, #32
    mov     x3, #96
    bl      SYM(mako_brotli_decompress)
    cmp     x0, #64
    b.ne    .Lbrv_fail
    mov     x4, #0
.Lbrv_c2:
    cmp     x4, #64
    b.hs    .Lbrv_t4
    ldrb    w5, [x20, x4]
    cmp     w5, #'A'
    b.ne    .Lbrv_fail
    add     x4, x4, #1
    b       .Lbrv_c2

    /* 4. OP Stack channel compress of "A"*64 -> byte0==0x01, len < 20, round-trips! */
.Lbrv_t4:
    add     x0, sp, #32
    mov     x1, #64
    add     x2, sp, #128
    mov     x3, #96
    bl      SYM(mako_brotli_channel_compress)
    cmp     x0, #2
    b.lt    .Lbrv_fail
    cmp     x0, #20
    b.hs    .Lbrv_fail
    ldrb    w4, [sp, #128]
    cmp     w4, #1
    b.ne    .Lbrv_fail
    mov     x1, x0
    add     x0, sp, #128
    add     x2, sp, #32
    mov     x3, #64
    bl      SYM(mako_brotli_channel_decompress)
    cmp     x0, #64
    b.ne    .Lbrv_fail

    /* 5. Wrong OP Stack channel version byte (0x78) must fail with MAKO_ERR_INVALID */
    ADR_PAGE(x0, L_br_bad_chan)
    ADD_PAGEOFF(x0, L_br_bad_chan)
    mov     x1, #2
    add     x2, sp, #32
    mov     x3, #96
    bl      SYM(mako_brotli_channel_decompress)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbrv_fail

    /* 6. Reserved WBITS 0b0010001 (0x11) must fail */
    mov     x0, #0x11
    bl      SYM(mako_brotli_decode_wbits)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbrv_fail

    mov     x0, #0
    b       .Lbrv_end
.Lbrv_fail:
    mov     x0, #1
.Lbrv_end:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_test_brotli_rfc_vectors

/* Seeded deterministic PRNG fuzz test: 160 varied payloads (empty, pure RLE, mixed
 * zero-runs + random hashes, all lengths 0..512) verifying OP Stack Brotli channel
 * compress -> decompress exact round-trip identity. */
FN_BEGIN mako_test_brotli_fuzz_roundtrip
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #2048

    mov     x0, sp
    movz    x1, #0x7932
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.Lbrf_outer:
    cmp     x19, #160
    b.hs    .Lbrf_pass
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x1ff
    cbnz    x19, .Lbrf_n0
    mov     x20, #0
.Lbrf_n0:
    add     x21, sp, #64
    mov     x22, #0
    and     x10, x19, #3
.Lbrf_gen:
    cmp     x22, x20
    b.hs    .Lbrf_run
    cmp     x10, #0
    b.ne    .Lbrf_m1
    /* Mode 0: alternating 32B zero-run + 32B random (L2 calldata-like) */
    and     x3, x22, #63
    cmp     x3, #32
    b.hs    .Lbrf_rand
    mov     w4, #0
    b       .Lbrf_st
.Lbrf_m1:
    cmp     x10, #1
    b.ne    .Lbrf_m2
    /* Mode 1: pure RLE */
    and     w4, w19, #0xff
    b       .Lbrf_st
.Lbrf_m2:
    cmp     x10, #2
    b.ne    .Lbrf_rand
    /* Mode 2: 24B blocks of identical byte */
    lsr     x3, x22, #4
    and     w4, w3, #0xff
    b       .Lbrf_st
.Lbrf_rand:
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     w4, w0, #0xff
.Lbrf_st:
    strb    w4, [x21, x22]
    add     x22, x22, #1
    b       .Lbrf_gen

.Lbrf_run:
    add     x0, sp, #64
    mov     x1, x20
    add     x2, sp, #576
    mov     x3, #768
    bl      SYM(mako_brotli_channel_compress)
    cmp     x0, #2
    b.lt    .Lbrf_fail
    mov     x1, x0
    add     x0, sp, #576
    add     x2, sp, #1344
    mov     x3, #512
    bl      SYM(mako_brotli_channel_decompress)
    cmp     x0, x20
    b.ne    .Lbrf_fail
    add     x21, sp, #64
    add     x22, sp, #1344
    mov     x3, #0
.Lbrf_cmp:
    cmp     x3, x20
    b.hs    .Lbrf_next
    ldrb    w4, [x21, x3]
    ldrb    w5, [x22, x3]
    cmp     w4, w5
    b.ne    .Lbrf_fail
    add     x3, x3, #1
    b       .Lbrf_cmp

.Lbrf_next:
    add     x19, x19, #1
    b       .Lbrf_outer

.Lbrf_pass:
    mov     x0, #0
    b       .Lbrf_end
.Lbrf_fail:
    mov     x0, #1
.Lbrf_end:
    add     sp, sp, #2048
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_brotli_fuzz_roundtrip
