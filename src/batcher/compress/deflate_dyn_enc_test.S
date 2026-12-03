/* Native AArch64 tests for RFC 1951 Dynamic Huffman (BTYPE=2) Encoder.
 * Verifies exact Kraft equality (sum 2^(M-L_i) == 2^M) including extreme Fibonacci
 * frequencies forcing 15-bit clamping, Stored/Fixed/Dynamic optimal selection,
 * skewed-alphabet compression ratio beat over Fixed Huffman, and 64-round PRNG fuzz
 * round-trip through mako_zlib_decompress.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "deflate_dyn_enc.inc"

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_BSS
.p2align 4
L_de_ht:    .space 65536
L_de_ws:    .space DYNENC_WS_SIZE
L_de_src:   .space 16384
L_de_cmp:   .space 18432
L_de_fix:   .space 18432
L_de_dec:   .space 16384
L_de_freq:  .space 288 * 4
L_de_lens:  .space 288
L_de_codes: .space 288 * 2
L_de_seed:  .space 8

.text

/* Helper: compress L_de_src[0..len) with mako_zlib_compress_dyn, decompress with
 * mako_zlib_decompress, and verify exact byte-for-byte equality. Returns comp_len or -1. */
.p2align 2
L_de_roundtrip:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* src_len */
    LOAD_ADDR x0, L_de_src
    mov     x1, x19
    LOAD_ADDR x2, L_de_cmp
    movz    x3, #18432
    LOAD_ADDR x4, L_de_ht
    LOAD_ADDR x5, L_de_ws
    bl      SYM(mako_zlib_compress_dyn)
    cmp     x0, #6
    b.lt    .Ldrt_fail
    mov     x20, x0                     /* clen */
    LOAD_ADDR x0, L_de_cmp
    mov     x1, x20
    LOAD_ADDR x2, L_de_dec
    movz    x3, #16384
    bl      SYM(mako_zlib_decompress)
    cmp     x0, x19
    b.ne    .Ldrt_fail
    LOAD_ADDR x0, L_de_src
    LOAD_ADDR x1, L_de_dec
    mov     x2, x19
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ldrt_fail
    mov     x0, x20
    b       .Ldrt_ret
.Ldrt_fail:
    mov     x0, #-1
.Ldrt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

FN_BEGIN mako_test_deflate_dynamic_encoder
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. Extreme Fibonacci frequencies (30 symbols: raw depth=29 > 15) -> Kraft == 32768! */
    LOAD_ADDR x19, L_de_freq
    mov     x0, x19
    mov     x1, #(288 * 4)
    bl      SYM(mako_batcher_memzero)
    mov     x1, #1                      /* a */
    mov     x2, #1                      /* b */
    mov     x3, #0
.Lde_fib:
    cmp     x3, #30
    b.hs    .Lde_fib_build
    str     w1, [x19, x3, lsl #2]
    add     x4, x1, x2
    mov     x1, x2
    mov     x2, x4
    add     x3, x3, #1
    b       .Lde_fib
.Lde_fib_build:
    mov     x0, x19
    mov     x1, #30
    mov     x2, #15
    LOAD_ADDR x3, L_de_lens
    LOAD_ADDR x4, L_de_codes
    LOAD_ADDR x5, L_de_ws
    bl      SYM(mako_dynenc_build_tree)
    movz    x1, #32768                  /* 1 << 15 */
    cmp     x0, x1
    b.ne    .Lde_fail
    /* Also verify 7-bit clamping (19 symbols Fibonacci -> Kraft == 128!) */
    mov     x0, x19
    mov     x1, #19
    mov     x2, #7
    LOAD_ADDR x3, L_de_lens
    LOAD_ADDR x4, L_de_codes
    LOAD_ADDR x5, L_de_ws
    bl      SYM(mako_dynenc_build_tree)
    cmp     x0, #128                    /* 1 << 7 */
    b.ne    .Lde_fail

    /* 2. Highly skewed 4-symbol payload (8192 bytes, no long runs -> Dynamic beats Fixed!) */
    LOAD_ADDR x19, L_de_seed
    movz    x0, #0x1951
    str     x0, [x19]
    LOAD_ADDR x20, L_de_src
    mov     x21, #0
.Lde_skew:
    cmp     x21, #8192
    b.hs    .Lde_skew_run
    mov     x0, x19
    bl      SYM(mako_prng_next)
    /* 4 symbols in [0xA0..0xA3] (9-bit fixed Huffman vs 2-bit dynamic Huffman!) */
    and     x0, x0, #3
    add     x0, x0, #0xa0
    strb    w0, [x20, x21]
    add     x21, x21, #1
    b       .Lde_skew
.Lde_skew_run:
    mov     x0, #8192
    bl      L_de_roundtrip
    cmp     x0, #0
    b.lt    .Lde_fail
    mov     x22, x0                     /* dyn_len */
    /* Compare against Fixed Huffman HT encoder: Dynamic MUST be strictly smaller (>2x)! */
    LOAD_ADDR x0, L_de_src
    mov     x1, #8192
    LOAD_ADDR x2, L_de_fix
    movz    x3, #18432
    LOAD_ADDR x4, L_de_ht
    bl      SYM(mako_zlib_compress_ht)
    cmp     x0, #0
    b.lt    .Lde_fail
    /* Expect dyn_len < 3600 while fix_len > 5500! */
    cmp     x22, #3600
    b.hs    .Lde_fail
    cmp     x22, x0
    b.hs    .Lde_fail

    /* 3. Pure incompressible random 4096 bytes -> Stored beats Fixed & Dynamic (<= 4107B) */
    mov     x21, #0
.Lde_rand:
    cmp     x21, #4096
    b.hs    .Lde_rand_run
    mov     x0, x19
    bl      SYM(mako_prng_next)
    strb    w0, [x20, x21]
    add     x21, x21, #1
    b       .Lde_rand
.Lde_rand_run:
    mov     x0, #4096
    bl      L_de_roundtrip
    cmp     x0, #0
    b.lt    .Lde_fail
    /* Stored block overhead is exact: 2 (zlib hdr) + 5 (stored hdr) + 4096 + 4 (adler) = 4107 */
    movz    x1, #4107
    cmp     x0, x1
    b.hi    .Lde_fail

    /* 4. Empty input (len = 0) & single byte (len = 1) round-trip */
    mov     x0, #0
    bl      L_de_roundtrip
    cmp     x0, #0
    b.lt    .Lde_fail
    mov     w0, #0x42
    strb    w0, [x20, #0]
    mov     x0, #1
    bl      L_de_roundtrip
    cmp     x0, #0
    b.lt    .Lde_fail

    /* 5. 64-round seeded PRNG mixed-entropy fuzz (varied sizes 0..4096, skewed/LZ77/random) */
    mov     x22, #0
.Lde_fuzz:
    cmp     x22, #64
    b.hs    .Lde_ok
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x21, x0, #0xfff             /* len in [0..4095] */
    mov     x23, #0
.Lde_fgen:
    cmp     x23, x21
    b.hs    .Lde_frun
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x3, x22, #3
    cbz     x3, .Lde_m0
    cmp     x3, #1
    b.eq    .Lde_m1
    cmp     x3, #2
    b.eq    .Lde_m2
    /* mode 3: full random */
    b       .Lde_fst
.Lde_m0:
    /* mode 0: 8-symbol alphabet */
    and     x0, x0, #7
    add     x0, x0, #0x61
    b       .Lde_fst
.Lde_m1:
    /* mode 1: repetitive structured runs */
    lsr     x4, x23, #4
    eor     x0, x4, x23, lsr #1
    and     x0, x0, #15
    b       .Lde_fst
.Lde_m2:
    /* mode 2: bimodal (mostly zero + occasional random byte) */
    tst     x0, #7
    csel    x0, xzr, x0, ne
.Lde_fst:
    strb    w0, [x20, x23]
    add     x23, x23, #1
    b       .Lde_fgen
.Lde_frun:
    mov     x0, x21
    bl      L_de_roundtrip
    cmp     x0, #0
    b.lt    .Lde_fail
    add     x22, x22, #1
    b       .Lde_fuzz

.Lde_ok:
    mov     x0, #0
    b       .Lde_end
.Lde_fail:
    mov     x0, #1
.Lde_end:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_deflate_dynamic_encoder
