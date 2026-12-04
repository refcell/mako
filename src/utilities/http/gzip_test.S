/* Tests for src/utilities/http/gzip.S:
 * RFC 1952 IEEE CRC-32 vectors, real Python/RFC 1952 GZIP golden vectors (plain + FEXTRA/FNAME/
 * FCOMMENT/FHCRC), GZIP compress/decompress round-trip + compression ratio check + tamper checks,
 * RFC 1950 ZLIB envelope inspection & Adler-32 check, HTTP Content-Encoding/Accept-Encoding
 * (incl. q=0 exclusion), and 64-iter seeded PRNG fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

    .text

FN_BEGIN mako_test_http_gzip
    /* Frame 4096B:
     *   [sp, #64..112)    MakoGzipHdr / MakoZlibInfo (48B)
     *   [sp, #128..160)   MakoPrng (32B)
     *   [sp, #192..448)   plain buffer (256B)
     *   [sp, #512..1024)  compressed buffer (512B)
     *   [sp, #1024..1536) decompressed buffer (512B) */
    sub     sp, sp, #4096
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. IEEE 802.3 CRC-32 vectors: "" -> 0, "123456789" -> 0xCBF43926, 0x00*32 -> 0x190A55AD. */
    ADR_PAGE(x0, .Lgz_vec_123)
    ADD_PAGEOFF(x0, .Lgz_vec_123)
    mov     x1, #0
    bl      SYM(mako_gzip_crc32)
    cbnz    w0, .Ltg_fail

    ADR_PAGE(x0, .Lgz_vec_123)
    ADD_PAGEOFF(x0, .Lgz_vec_123)
    mov     x1, #9
    bl      SYM(mako_gzip_crc32)
    movz    w9, #0x3926
    movk    w9, #0xcbf4, lsl #16
    cmp     w0, w9
    b.ne    .Ltg_fail

    add     x19, sp, #192
    mov     x9, #0
.Ltg_z32:
    strb    wzr, [x19, x9]
    add     x9, x9, #1
    cmp     x9, #32
    b.lo    .Ltg_z32
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_gzip_crc32)
    movz    w9, #0x55ad
    movk    w9, #0x190a, lsl #16
    cmp     w0, w9
    b.ne    .Ltg_fail

    /* 2. Decompress canonical RFC 1952 golden vector (35B -> "Hello, Base L2!", 15B). */
    ADR_PAGE(x0, .Lgz_gold_min)
    ADD_PAGEOFF(x0, .Lgz_gold_min)
    mov     x1, #35
    add     x2, sp, #1024
    mov     x3, #512
    bl      SYM(mako_gzip_decompress)
    cmp     x0, #15
    b.ne    .Ltg_fail
    add     x0, sp, #1024
    mov     x1, #15
    ADR_PAGE(x2, .Lgz_hello)
    ADD_PAGEOFF(x2, .Lgz_hello)
    mov     x3, #15
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltg_fail

    /* 3. Decompress full optional-header RFC 1952 vector (FEXTRA+FNAME+FCOMMENT+FHCRC, 51B). */
    ADR_PAGE(x0, .Lgz_gold_full)
    ADD_PAGEOFF(x0, .Lgz_gold_full)
    mov     x1, #51
    add     x2, sp, #64
    bl      SYM(mako_gzip_parse_hdr)
    cbnz    x0, .Ltg_fail
    ldr     x9, [sp, #64 + GZIP_H_FLAGS]
    cmp     x9, #0x1e
    b.ne    .Ltg_fail
    ldr     x9, [sp, #64 + GZIP_H_HDR_LEN]
    cmp     x9, #26                 /* 10 + 4 + 7 + 3 + 2 */
    b.ne    .Ltg_fail

    ADR_PAGE(x0, .Lgz_gold_full)
    ADD_PAGEOFF(x0, .Lgz_gold_full)
    mov     x1, #51
    add     x2, sp, #1024
    mov     x3, #512
    bl      SYM(mako_gzip_decompress)
    cmp     x0, #15
    b.ne    .Ltg_fail

    /* 4. Copy 51B vector to stack: flip FHCRC -> ERR_CRYPTO; set RESERVED flag -> ERR_INVALID. */
    add     x19, sp, #512
    ADR_PAGE(x1, .Lgz_gold_full)
    ADD_PAGEOFF(x1, .Lgz_gold_full)
    mov     x0, x19
    mov     x2, #51
    bl      SYM(mako_bufio_copy)
    ldrb    w9, [x19, #24]
    eor     w9, w9, #1
    strb    w9, [x19, #24]
    mov     x0, x19
    mov     x1, #51
    add     x2, sp, #64
    bl      SYM(mako_gzip_parse_hdr)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltg_fail

    ldrb    w9, [x19, #3]
    orr     w9, w9, #0x20
    strb    w9, [x19, #3]
    mov     x0, x19
    mov     x1, #51
    add     x2, sp, #64
    bl      SYM(mako_gzip_parse_hdr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltg_fail

    /* 5. Compress compressible 160B repeating JSON payload -> verify compression & round-trip. */
    add     x19, sp, #192
    mov     x9, #0
.Ltg_rep:
    cmp     x9, #160
    b.hs    .Ltg_rep_comp
    and     x10, x9, #7
    add     w11, w10, #'a'
    strb    w11, [x19, x9]
    add     x9, x9, #1
    b       .Ltg_rep
.Ltg_rep_comp:
    mov     x0, x19
    mov     x1, #160
    add     x2, sp, #512
    mov     x3, #512
    bl      SYM(mako_gzip_compress)
    cmp     x0, #18
    b.lo    .Ltg_fail
    cmp     x0, #160                /* actually compressed! */
    b.hs    .Ltg_fail
    mov     x20, x0                 /* comp_len */

    add     x0, sp, #512
    mov     x1, x20
    add     x2, sp, #1024
    mov     x3, #512
    bl      SYM(mako_gzip_decompress)
    cmp     x0, #160
    b.ne    .Ltg_fail
    add     x0, sp, #1024
    mov     x1, #160
    mov     x2, x19
    mov     x3, #160
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltg_fail

    /* Corrupt trailer CRC byte -> ERR_CRYPTO. */
    add     x21, sp, #512
    sub     x9, x20, #8
    ldrb    w10, [x21, x9]
    eor     w10, w10, #1
    strb    w10, [x21, x9]
    mov     x0, x21
    mov     x1, x20
    add     x2, sp, #1024
    mov     x3, #512
    bl      SYM(mako_gzip_decompress)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltg_fail

    /* 6. RFC 1950 ZLIB envelope inspect + Adler-32 verify over mako_zlib_compress output. */
    ADR_PAGE(x0, .Lgz_hello)
    ADD_PAGEOFF(x0, .Lgz_hello)
    mov     x1, #15
    add     x2, sp, #512
    mov     x3, #512
    bl      SYM(mako_zlib_compress)
    cmp     x0, #6
    b.lo    .Ltg_fail
    mov     x20, x0
    add     x0, sp, #512
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_gzip_zlib_inspect)
    cbnz    x0, .Ltg_fail
    ldr     x9, [sp, #64 + ZLIB_I_WIN_BITS]
    cmp     x9, #15
    b.ne    .Ltg_fail
    ADR_PAGE(x0, .Lgz_hello)
    ADD_PAGEOFF(x0, .Lgz_hello)
    mov     x1, #15
    ldr     x2, [sp, #64 + ZLIB_I_ADLER32]
    bl      SYM(mako_gzip_zlib_verify_adler)
    cmp     x0, #1
    b.ne    .Ltg_fail

    /* 7. HTTP Content-Encoding & Accept-Encoding (including q=0 opt-out). */
    ADR_PAGE(x0, .Lgz_ce_xgz)
    ADD_PAGEOFF(x0, .Lgz_ce_xgz)
    mov     x1, #8                  /* " X-GZIP " */
    bl      SYM(mako_gzip_parse_content_enc)
    cmp     x0, #HTTP_ENC_GZIP
    b.ne    .Ltg_fail

    ADR_PAGE(x0, .Lgz_ce_def)
    ADD_PAGEOFF(x0, .Lgz_ce_def)
    mov     x1, #7                  /* "Deflate" */
    bl      SYM(mako_gzip_parse_content_enc)
    cmp     x0, #HTTP_ENC_DEFLATE
    b.ne    .Ltg_fail

    ADR_PAGE(x0, .Lgz_ae_yes)
    ADD_PAGEOFF(x0, .Lgz_ae_yes)
    mov     x1, #17                 /* "br, gzip, deflate" */
    bl      SYM(mako_gzip_accepts_gzip)
    cmp     x0, #1
    b.ne    .Ltg_fail

    ADR_PAGE(x0, .Lgz_ae_q0)
    ADD_PAGEOFF(x0, .Lgz_ae_q0)
    mov     x1, #17                 /* "gzip;q=0, deflate" */
    bl      SYM(mako_gzip_accepts_gzip)
    cbnz    x0, .Ltg_fail

    ADR_PAGE(x0, .Lgz_ae_q05)
    ADD_PAGEOFF(x0, .Lgz_ae_q05)
    mov     x1, #27                 /* "deflate;q=0.8, x-gzip;q=0.5" */
    bl      SYM(mako_gzip_accepts_gzip)
    cmp     x0, #1
    b.ne    .Ltg_fail

    /* 8. 64-iter seeded PRNG fuzz: compress + decompress + byte-exact match. */
    add     x0, sp, #128
    movz    x1, #0x1952
    movk    x1, #0x1f8b, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x24, #0
.Ltg_fuzz:
    cmp     x24, #64
    b.hs    .Ltg_ok
    add     x0, sp, #128
    bl      SYM(mako_prng_next)
    and     x23, x0, #0x7f          /* len 0..127 */
    add     x19, sp, #192
    mov     x9, #0
.Ltg_fgen:
    cmp     x9, x23
    b.hs    .Ltg_fdo
    eor     x10, x9, x24
    strb    w10, [x19, x9]
    add     x9, x9, #1
    b       .Ltg_fgen
.Ltg_fdo:
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #512
    mov     x3, #512
    bl      SYM(mako_gzip_compress)
    cmp     x0, #18
    b.lo    .Ltg_fail
    mov     x20, x0
    add     x0, sp, #512
    mov     x1, x20
    add     x2, sp, #1024
    mov     x3, #512
    bl      SYM(mako_gzip_decompress)
    cmp     x0, x23
    b.ne    .Ltg_fail
    add     x0, sp, #1024
    mov     x1, x23
    mov     x2, x19
    mov     x3, x23
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltg_fail
    add     x24, x24, #1
    b       .Ltg_fuzz

.Ltg_ok:
    mov     x0, #0
    b       .Ltg_exit
.Ltg_fail:
    mov     x0, #1
.Ltg_exit:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #4096
    ret
FN_END mako_test_http_gzip

    SECTION_RODATA
.Lgz_vec_123:
    .ascii "123456789"
.Lgz_hello:
    .ascii "Hello, Base L2!"
.Lgz_gold_min:
    .byte 0x1f,0x8b,0x08,0x00,0x00,0x00,0x00,0x00,0x00,0xff
    .byte 0xf3,0x48,0xcd,0xc9,0xc9,0xd7,0x51,0x70,0x4a,0x2c
    .byte 0x4e,0x55,0xf0,0x31,0x52,0x04,0x00
    .byte 0x50,0x8e,0xc4,0x95,0x0f,0x00,0x00,0x00
.Lgz_gold_full:
    .byte 0x1f,0x8b,0x08,0x1e,0x00,0x00,0x00,0x00,0x00,0xff
    .byte 0x02,0x00,0x61,0x62
    .byte 0x68,0x69,0x2e,0x74,0x78,0x74,0x00
    .byte 0x6f,0x6b,0x00
    .byte 0xbf,0xec
    .byte 0xf3,0x48,0xcd,0xc9,0xc9,0xd7,0x51,0x70,0x4a,0x2c
    .byte 0x4e,0x55,0xf0,0x31,0x52,0x04,0x00
    .byte 0x50,0x8e,0xc4,0x95,0x0f,0x00,0x00,0x00
.Lgz_ce_xgz:
    .ascii " X-GZIP "
.Lgz_ce_def:
    .ascii "Deflate"
.Lgz_ae_yes:
    .ascii "br, gzip, deflate"
.Lgz_ae_q0:
    .ascii "gzip;q=0, deflate"
.Lgz_ae_q05:
    .ascii "deflate;q=0.8, x-gzip;q=0.5"
