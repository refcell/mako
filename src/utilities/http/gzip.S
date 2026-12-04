/* RFC 1952 GZIP & RFC 1950 ZLIB envelope codec + RFC 9110 Content-Encoding negotiation:
 * IEEE 802.3 CRC-32 (poly 0xEDB88320), full optional-flag GZIP header parser/writer
 * (FEXTRA/FNAME/FCOMMENT/FHCRC), DEFLATE-backed GZIP compress/decompress, ZLIB envelope
 * inspector & Adler-32 verifier, and HTTP Content-Encoding / Accept-Encoding negotiation. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

    .text

/* 1. u32 mako_gzip_crc32_byte(u32 state, u8 byte) -> u32 updated state.
 * Pure leaf, 8-step reflected IEEE 802.3 CRC-32 (poly 0xEDB88320). */
FN_BEGIN mako_gzip_crc32_byte
    mov     w0, w0
    and     w1, w1, #0xff
    eor     w0, w0, w1
    movz    w2, #0x8320
    movk    w2, #0xedb8, lsl #16
    mov     x3, #0
.Lgcrcb_loop:
    cmp     x3, #8
    b.hs    .Lgcrcb_done
    tst     w0, #1
    lsr     w4, w0, #1
    eor     w5, w4, w2
    csel    w0, w5, w4, ne
    add     x3, x3, #1
    b       .Lgcrcb_loop
.Lgcrcb_done:
    ret
FN_END mako_gzip_crc32_byte

/* 2. u32 mako_gzip_crc32_update(u32 state, const u8 *buf, u64 len) -> u32 updated state. */
FN_BEGIN mako_gzip_crc32_update
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     w19, w0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0
.Lgcrcu_loop:
    cmp     x22, x21
    b.hs    .Lgcrcu_done
    mov     w0, w19
    ldrb    w1, [x20, x22]
    bl      SYM(mako_gzip_crc32_byte)
    mov     w19, w0
    add     x22, x22, #1
    b       .Lgcrcu_loop
.Lgcrcu_done:
    mov     w0, w19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_gzip_crc32_update

/* 3. u32 mako_gzip_crc32(const u8 *buf, u64 len) -> u32 IEEE 802.3 / RFC 1952 CRC-32. */
FN_BEGIN mako_gzip_crc32
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    mov     x1, x0
    mov     w0, #0xffffffff
    bl      SYM(mako_gzip_crc32_update)
    mvn     w0, w0
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_gzip_crc32

/* 4. i64 mako_gzip_skip_cstr(const u8 *buf, u64 pos, u64 end)
 * -> offset immediately after NUL terminator (<= end) | MAKO_ERR_UNDERFLOW. Pure leaf. */
FN_BEGIN mako_gzip_skip_cstr
    mov     x3, x1
.Lgsc_loop:
    cmp     x3, x2
    b.hs    .Lgsc_und
    ldrb    w4, [x0, x3]
    add     x3, x3, #1
    cbnz    w4, .Lgsc_loop
    mov     x0, x3
    ret
.Lgsc_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_gzip_skip_cstr

/* 5. i64 mako_gzip_parse_hdr_opt(const u8 *src, u64 len, u64 flg, u64 pos, u64 *pos_out)
 * -> MAKO_OK | ERR_UNDERFLOW | ERR_CRYPTO.
 * Parses optional RFC 1952 FEXTRA, FNAME, FCOMMENT, and FHCRC fields starting at pos. */
FN_BEGIN mako_gzip_parse_hdr_opt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* src */
    mov     x20, x1                 /* len */
    mov     x21, x2                 /* flg */
    mov     x22, x3                 /* pos */
    mov     x23, x4                 /* pos_out */

    /* FEXTRA (0x04): 2B LE xlen + xlen bytes. */
    tst     x21, #GZIP_FLG_FEXTRA
    b.eq    .Lgho_fname
    sub     x9, x20, x22
    cmp     x9, #2
    b.lo    .Lgho_und
    ldrh    w10, [x19, x22]
    add     x22, x22, #2
    sub     x9, x20, x22
    cmp     x10, x9
    b.hi    .Lgho_und
    add     x22, x22, x10

.Lgho_fname:
    tst     x21, #GZIP_FLG_FNAME
    b.eq    .Lgho_fcomm
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_gzip_skip_cstr)
    tbnz    x0, #63, .Lgho_ret
    mov     x22, x0

.Lgho_fcomm:
    tst     x21, #GZIP_FLG_FCOMMENT
    b.eq    .Lgho_fhcrc
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_gzip_skip_cstr)
    tbnz    x0, #63, .Lgho_ret
    mov     x22, x0

.Lgho_fhcrc:
    tst     x21, #GZIP_FLG_FHCRC
    b.eq    .Lgho_ok
    sub     x9, x20, x22
    cmp     x9, #2
    b.lo    .Lgho_und
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_gzip_crc32)
    and     w0, w0, #0xffff
    ldrh    w9, [x19, x22]
    cmp     w0, w9
    b.ne    .Lgho_bad_crc
    add     x22, x22, #2

.Lgho_ok:
    mov     x9, x22
    mov     x10, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x10]
    mov     x0, #MAKO_OK
    ret
.Lgho_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
    b       .Lgho_ret
.Lgho_bad_crc:
    mov     x0, #MAKO_ERR_CRYPTO
.Lgho_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_gzip_parse_hdr_opt

/* 6. i64 mako_gzip_parse_hdr(const u8 *src, u64 len, MakoGzipHdr *out)
 * -> MAKO_OK | ERR_UNDERFLOW | ERR_INVALID | ERR_CRYPTO.
 * Validates RFC 1952 magic/CM/flags/optional fields and reserves 8-byte trailer. */
FN_BEGIN mako_gzip_parse_hdr
    cmp     x1, #GZIP_MIN_FRAME_LEN
    b.lo    .Lgph_und
    ldrb    w9, [x0, #0]
    cmp     w9, #GZIP_ID1
    b.ne    .Lgph_inv
    ldrb    w9, [x0, #1]
    cmp     w9, #GZIP_ID2
    b.ne    .Lgph_inv
    ldrb    w9, [x0, #2]
    cmp     w9, #GZIP_CM_DEFLATE
    b.ne    .Lgph_inv
    ldrb    w10, [x0, #3]           /* flg */
    tst     w10, #GZIP_FLG_RESERVED
    b.ne    .Lgph_inv
    ldr     w11, [x0, #4]           /* mtime */
    ldrb    w12, [x0, #8]           /* xfl */
    ldrb    w13, [x0, #9]           /* os */

    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                 /* len */
    mov     x20, x2                 /* out */
    mov     x21, x10                /* flg */
    mov     x22, x11                /* mtime */
    mov     x23, x12                /* xfl */
    mov     x24, x13                /* os */

    /* Parse optional header fields within [10, len - 8] so trailer always fits. */
    sub     x1, x19, #GZIP_TRAILER_LEN
    mov     x2, x21
    mov     x3, #GZIP_BASE_HDR_LEN
    add     x4, sp, #64
    bl      SYM(mako_gzip_parse_hdr_opt)
    tbnz    x0, #63, .Lgph_ret

    ldr     x9, [sp, #64]           /* hdr_len <= len - 8 */
    sub     x10, x19, #GZIP_TRAILER_LEN
    cmp     x9, x10
    b.hi    .Lgph_und_ep
    sub     x11, x10, x9            /* payload_len */

    /* Defer stores to external out until after epilogue ldp. */
    mov     x12, x20
    mov     x13, x21
    mov     x14, x22
    mov     x15, x23
    mov     x16, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x13, [x12, #GZIP_H_FLAGS]
    str     x14, [x12, #GZIP_H_MTIME]
    str     x15, [x12, #GZIP_H_XFL]
    str     x16, [x12, #GZIP_H_OS]
    str     x9, [x12, #GZIP_H_HDR_LEN]
    str     x11, [x12, #GZIP_H_PAYLOAD_LEN]
    mov     x0, #MAKO_OK
    ret
.Lgph_und_ep:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lgph_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lgph_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
.Lgph_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gzip_parse_hdr

/* 7. i64 mako_gzip_write_hdr(u8 *dst, u64 cap, u32 mtime, u8 os) -> 10 | MAKO_ERR_BOUNDS. Leaf. */
FN_BEGIN mako_gzip_write_hdr
    cmp     x1, #GZIP_BASE_HDR_LEN
    b.lo    .Lgwh_bnds
    mov     w9, #GZIP_ID1
    strb    w9, [x0, #0]
    mov     w9, #GZIP_ID2
    strb    w9, [x0, #1]
    mov     w9, #GZIP_CM_DEFLATE
    strb    w9, [x0, #2]
    strb    wzr, [x0, #3]           /* FLG = 0 */
    str     w2, [x0, #4]            /* MTIME LE */
    strb    wzr, [x0, #8]           /* XFL = 0 */
    strb    w3, [x0, #9]            /* OS */
    mov     x0, #GZIP_BASE_HDR_LEN
    ret
.Lgwh_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_gzip_write_hdr

/* 8. i64 mako_gzip_write_trailer(u8 *dst, u64 cap, u32 crc32, u32 isize) -> 8 | ERR_BOUNDS. */
FN_BEGIN mako_gzip_write_trailer
    cmp     x1, #GZIP_TRAILER_LEN
    b.lo    .Lgwt_bnds
    str     w2, [x0, #0]
    str     w3, [x0, #4]
    mov     x0, #GZIP_TRAILER_LEN
    ret
.Lgwt_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_gzip_write_trailer

/* 9. i64 mako_gzip_read_trailer(const u8 *src, u64 len, u64 *crc_out, u64 *isize_out)
 * -> MAKO_OK | MAKO_ERR_UNDERFLOW. Pure leaf. */
FN_BEGIN mako_gzip_read_trailer
    cmp     x1, #GZIP_TRAILER_LEN
    b.lo    .Lgrt_und
    sub     x9, x1, #GZIP_TRAILER_LEN
    ldr     w10, [x0, x9]
    add     x11, x9, #4
    ldr     w12, [x0, x11]
    str     x10, [x2]
    str     x12, [x3]
    mov     x0, #MAKO_OK
    ret
.Lgrt_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_gzip_read_trailer

/* 10. i64 mako_gzip_compress(const u8 *src, u64 slen, u8 *dst, u64 dcap)
 * -> total gzip bytes (>= 18) | ERR_INVALID | ERR_BOUNDS | ERR_FULL.
 * Emits 10B RFC 1952 header + DEFLATE fixed-Huffman (or stored fallback) + 8B CRC32/ISIZE. */
FN_BEGIN mako_gzip_compress
    movz    x9, #256, lsl #16       /* GZIP_MAX_LEN = 16 MiB */
    cmp     x1, x9
    b.hi    .Lgc_inv
    cmp     x3, #GZIP_MIN_FRAME_LEN
    b.lo    .Lgc_bnds

    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* src */
    mov     x20, x1                 /* slen */
    mov     x21, x2                 /* dst */
    mov     x22, x3                 /* dcap */

    mov     x0, x21
    mov     x1, x22
    mov     x2, #0
    mov     x3, #GZIP_OS_UNKNOWN
    bl      SYM(mako_gzip_write_hdr)
    tbnz    x0, #63, .Lgc_ret

    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #GZIP_BASE_HDR_LEN
    sub     x3, x22, #GZIP_MIN_FRAME_LEN
    bl      SYM(mako_deflate_fixed_encode)
    tbnz    x0, #63, .Lgc_fallback
    movz    x9, #65535
    cmp     x20, x9
    b.hi    .Lgc_have_len
    add     x10, x20, #5
    cmp     x0, x10
    b.ls    .Lgc_have_len

.Lgc_fallback:
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #GZIP_BASE_HDR_LEN
    sub     x3, x22, #GZIP_MIN_FRAME_LEN
    bl      SYM(mako_deflate_stored_encode)
    tbnz    x0, #63, .Lgc_ret

.Lgc_have_len:
    mov     x23, x0                 /* comp_len <= dcap - 18 */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_gzip_crc32)
    mov     x2, x0                  /* crc32 */
    add     x9, x23, #GZIP_BASE_HDR_LEN
    add     x0, x21, x9
    sub     x1, x22, x9
    mov     w3, w20                 /* isize = slen mod 2^32 */
    bl      SYM(mako_gzip_write_trailer)
    tbnz    x0, #63, .Lgc_ret
    add     x0, x23, #GZIP_MIN_FRAME_LEN
.Lgc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lgc_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_gzip_compress

/* 11. i64 mako_gzip_decompress(const u8 *src, u64 slen, u8 *dst, u64 dcap)
 * -> plaintext length | ERR_UNDERFLOW | ERR_INVALID | ERR_BOUNDS | ERR_FULL | ERR_CRYPTO. */
FN_BEGIN mako_gzip_decompress
    cmp     x1, #GZIP_MIN_FRAME_LEN
    b.lo    .Lgd_und
    movz    x9, #256, lsl #16       /* GZIP_MAX_LEN = 16 MiB */
    cmp     x1, x9
    b.hi    .Lgd_inv

    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* src */
    mov     x20, x1                 /* slen */
    mov     x21, x2                 /* dst */
    mov     x22, x3                 /* dcap */

    /* Parse header into [sp, #64..112). */
    add     x2, sp, #64
    bl      SYM(mako_gzip_parse_hdr)
    tbnz    x0, #63, .Lgd_ret

    /* Decode DEFLATE stream [src + hdr_len .. +payload_len). */
    ldr     x9, [sp, #64 + GZIP_H_HDR_LEN]
    ldr     x23, [sp, #64 + GZIP_H_PAYLOAD_LEN]
    add     x0, x19, x9
    mov     x1, x23
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #112            /* consumed_out */
    bl      SYM(mako_deflate_decode)
    tbnz    x0, #63, .Lgd_ret
    mov     x24, x0                 /* out_len */

    ldr     x9, [sp, #112]
    cmp     x9, x23
    b.ne    .Lgd_inv_ep

    /* Read trailer into [sp, #120] (crc) & [sp, #128] (isize). */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #120
    add     x3, sp, #128
    bl      SYM(mako_gzip_read_trailer)
    tbnz    x0, #63, .Lgd_ret

    ldr     x9, [sp, #128]
    mov     w10, w24
    cmp     x9, x10
    b.ne    .Lgd_crc_ep

    mov     x0, x21
    mov     x1, x24
    bl      SYM(mako_gzip_crc32)
    ldr     x9, [sp, #120]
    cmp     x0, x9
    b.ne    .Lgd_crc_ep
    mov     x0, x24
    b       .Lgd_ret
.Lgd_inv_ep:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lgd_ret
.Lgd_crc_ep:
    mov     x0, #MAKO_ERR_CRYPTO
.Lgd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lgd_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
.Lgd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gzip_decompress

/* 12. i64 mako_gzip_zlib_inspect(const u8 *src, u64 slen, MakoZlibInfo *out)
 * -> MAKO_OK | ERR_UNDERFLOW | ERR_INVALID.
 * Validates RFC 1950 CMF/FLG (CM=8, CINFO<=7, FDICT=0, FCHECK) and extracts Adler-32 trailer. */
FN_BEGIN mako_gzip_zlib_inspect
    cmp     x1, #ZLIB_MIN_FRAME_LEN
    b.lo    .Lgzi_und
    ldrb    w9, [x0, #0]            /* cmf */
    ldrb    w10, [x0, #1]           /* flg */
    sub     x11, x1, #4
    ldr     w12, [x0, x11]
    rev     w12, w12                /* BE Adler-32 trailer */

    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x1                 /* slen */
    mov     x20, x2                 /* out */
    mov     x21, x9                 /* cmf */
    mov     x22, x10                /* flg */
    mov     x23, x12                /* adler32 */

    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_zlib_parse_header)
    tbnz    x0, #63, .Lgzi_ret

    lsr     x9, x21, #4
    add     x9, x9, #8              /* window_bits = CINFO + 8 */
    lsr     x10, x22, #6
    and     x10, x10, #3            /* flevel */
    mov     x11, #2                 /* payload_off */
    sub     x12, x19, #ZLIB_MIN_FRAME_LEN
    mov     x13, x23                /* adler32 */
    mov     x14, x20                /* out */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x14, #ZLIB_I_WIN_BITS]
    str     x10, [x14, #ZLIB_I_FLEVEL]
    str     x11, [x14, #ZLIB_I_PAYLOAD_OFF]
    str     x12, [x14, #ZLIB_I_PAYLOAD_LEN]
    str     x13, [x14, #ZLIB_I_ADLER32]
    str     xzr, [x14, #ZLIB_I_RESERVED]
    mov     x0, #MAKO_OK
    ret
.Lgzi_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgzi_und:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_gzip_zlib_inspect

/* 13. u64 mako_gzip_zlib_verify_adler(const u8 *plain, u64 plen, u32 expected) -> 1 | 0. */
FN_BEGIN mako_gzip_zlib_verify_adler
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     w19, w2
    bl      SYM(mako_adler32)
    cmp     w0, w19
    cset    x0, eq
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_gzip_zlib_verify_adler

/* 14. u64 mako_gzip_parse_content_enc(const u8 *val, u64 len) -> HTTP_ENC_*.
 * OWS-trimmed, case-insensitive Content-Encoding classifier (identity/gzip/x-gzip/deflate). */
FN_BEGIN mako_gzip_parse_content_enc
    cmp     x1, #HTTP_ENC_MAX_HDR
    b.hi    .Lgce_unk_leaf
    cbz     x1, .Lgce_ident_leaf

    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* val */
    mov     x20, x1                 /* len */

    mov     x2, #0
    add     x3, sp, #48             /* s_out */
    add     x4, sp, #56             /* e_out */
    bl      SYM(mako_http_pool_next_tok)
    ldr     x9, [sp, #48]
    ldr     x10, [sp, #56]
    cmp     x9, x10
    b.hs    .Lgce_ident
    add     x21, x19, x9            /* tok ptr */
    sub     x22, x10, x9            /* tok len */

    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, .Lgz_str_gzip)
    ADD_PAGEOFF(x2, .Lgz_str_gzip)
    mov     x3, #4
    bl      SYM(mako_http_pool_tok_eq_ci)
    cbnz    x0, .Lgce_gzip

    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, .Lgz_str_xgzip)
    ADD_PAGEOFF(x2, .Lgz_str_xgzip)
    mov     x3, #6
    bl      SYM(mako_http_pool_tok_eq_ci)
    cbnz    x0, .Lgce_gzip

    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, .Lgz_str_deflate)
    ADD_PAGEOFF(x2, .Lgz_str_deflate)
    mov     x3, #7
    bl      SYM(mako_http_pool_tok_eq_ci)
    cbnz    x0, .Lgce_def

    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, .Lgz_str_identity)
    ADD_PAGEOFF(x2, .Lgz_str_identity)
    mov     x3, #8
    bl      SYM(mako_http_pool_tok_eq_ci)
    cbnz    x0, .Lgce_ident

    mov     x0, #HTTP_ENC_UNKNOWN
    b       .Lgce_ret
.Lgce_ident:
    mov     x0, #HTTP_ENC_IDENTITY
    b       .Lgce_ret
.Lgce_gzip:
    mov     x0, #HTTP_ENC_GZIP
    b       .Lgce_ret
.Lgce_def:
    mov     x0, #HTTP_ENC_DEFLATE
.Lgce_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lgce_ident_leaf:
    mov     x0, #HTTP_ENC_IDENTITY
    ret
.Lgce_unk_leaf:
    mov     x0, #HTTP_ENC_UNKNOWN
    ret
FN_END mako_gzip_parse_content_enc

/* 15. u64 mako_gzip_split_coding(const u8 *buf, u64 s, u64 e, u64 *q_zero_out)
 * -> coding_end (s <= coding_end <= e); sets *q_zero_out = 1 iff ";q=0[.0*]" rejects coding.
 * Pure leaf. */
FN_BEGIN mako_gzip_split_coding
    mov     x4, x1                  /* scan = s */
    mov     x5, x2                  /* coding_end = e */
    mov     x6, #0                  /* q_zero = 0 */
.Lgsc2_semi:
    cmp     x4, x2
    b.hs    .Lgsc2_trim
    ldrb    w7, [x0, x4]
    cmp     w7, #';'
    b.eq    .Lgsc2_found_semi
    add     x4, x4, #1
    b       .Lgsc2_semi
.Lgsc2_found_semi:
    mov     x5, x4                  /* coding_end before ';' */
    add     x4, x4, #1              /* advance past ';' */
.Lgsc2_ws1:
    cmp     x4, x2
    b.hs    .Lgsc2_trim
    ldrb    w7, [x0, x4]
    cmp     w7, #' '
    b.eq    .Lgsc2_ws1_inc
    cmp     w7, #'\t'
    b.ne    .Lgsc2_chk_q
.Lgsc2_ws1_inc:
    add     x4, x4, #1
    b       .Lgsc2_ws1
.Lgsc2_chk_q:
    orr     w7, w7, #0x20
    cmp     w7, #'q'
    b.ne    .Lgsc2_trim
    add     x4, x4, #1
    cmp     x4, x2
    b.hs    .Lgsc2_trim
    ldrb    w7, [x0, x4]
    cmp     w7, #'='
    b.ne    .Lgsc2_trim
    add     x4, x4, #1
    cmp     x4, x2
    b.hs    .Lgsc2_trim
    ldrb    w7, [x0, x4]
    cmp     w7, #'0'
    b.ne    .Lgsc2_trim             /* q=1... is nonzero */
    add     x4, x4, #1
    mov     x6, #1                  /* assume q=0 unless a nonzero digit follows */
.Lgsc2_qfrac:
    cmp     x4, x2
    b.hs    .Lgsc2_trim
    ldrb    w7, [x0, x4]
    sub     w8, w7, #'1'
    cmp     w8, #8
    b.hi    .Lgsc2_qfrac_next
    mov     x6, #0                  /* found '1'..'9' -> nonzero q */
    b       .Lgsc2_trim
.Lgsc2_qfrac_next:
    add     x4, x4, #1
    b       .Lgsc2_qfrac
.Lgsc2_trim:
    cmp     x5, x1
    b.ls    .Lgsc2_done
    sub     x7, x5, #1
    ldrb    w8, [x0, x7]
    cmp     w8, #' '
    b.eq    .Lgsc2_tdec
    cmp     w8, #'\t'
    b.ne    .Lgsc2_done
.Lgsc2_tdec:
    mov     x5, x7
    b       .Lgsc2_trim
.Lgsc2_done:
    str     x6, [x3]
    mov     x0, x5
    ret
FN_END mako_gzip_split_coding

/* 16. u64 mako_gzip_accepts_gzip(const u8 *val, u64 len) -> 1 | 0.
 * RFC 9110 Accept-Encoding scanner: matches "gzip" or "x-gzip" unless explicitly rejected (q=0). */
FN_BEGIN mako_gzip_accepts_gzip
    cbz     x1, .Lgag_no_leaf
    cmp     x1, #HTTP_ENC_MAX_HDR
    b.hi    .Lgag_no_leaf

    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* val */
    mov     x20, x1                 /* len */
    mov     x21, #0                 /* pos */
    mov     x22, #0                 /* matched_pos = 0 */
    mov     x23, #0                 /* denied_zero = 0 */
.Lgag_loop:
    cmp     x21, x20
    b.hs    .Lgag_done
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #64             /* s_out */
    add     x4, sp, #72             /* e_out */
    bl      SYM(mako_http_pool_next_tok)
    cmp     x0, x21
    b.ls    .Lgag_done              /* strict progress guard */
    mov     x21, x0
    ldr     x24, [sp, #64]          /* s */
    ldr     x2, [sp, #72]           /* e */
    cmp     x24, x2
    b.hs    .Lgag_loop

    mov     x0, x19
    mov     x1, x24
    add     x3, sp, #80             /* q_zero_out */
    bl      SYM(mako_gzip_split_coding)
    sub     x9, x0, x24             /* coding_len */
    str     x9, [sp, #88]           /* save coding_len */

    add     x0, x19, x24
    mov     x1, x9
    ADR_PAGE(x2, .Lgz_str_gzip)
    ADD_PAGEOFF(x2, .Lgz_str_gzip)
    mov     x3, #4
    bl      SYM(mako_http_pool_tok_eq_ci)
    cbnz    x0, .Lgag_hit

    add     x0, x19, x24
    ldr     x1, [sp, #88]
    ADR_PAGE(x2, .Lgz_str_xgzip)
    ADD_PAGEOFF(x2, .Lgz_str_xgzip)
    mov     x3, #6
    bl      SYM(mako_http_pool_tok_eq_ci)
    cbz     x0, .Lgag_loop
.Lgag_hit:
    ldr     x9, [sp, #80]           /* q_zero */
    cbnz    x9, .Lgag_deny
    mov     x22, #1
    b       .Lgag_loop
.Lgag_deny:
    mov     x23, #1
    b       .Lgag_loop
.Lgag_done:
    cmp     x23, #0
    cset    x9, eq
    and     x0, x22, x9
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lgag_no_leaf:
    mov     x0, #0
    ret
FN_END mako_gzip_accepts_gzip

    SECTION_RODATA
.Lgz_str_gzip:
    .ascii "gzip"
.Lgz_str_xgzip:
    .ascii "x-gzip"
.Lgz_str_deflate:
    .ascii "deflate"
.Lgz_str_identity:
    .ascii "identity"
