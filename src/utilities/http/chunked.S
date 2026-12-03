/* RFC 9112 §7.1 HTTP/1.1 Transfer-Encoding: chunked streaming decoder & encoder
 * with anti-smuggling CRLF/overflow guards in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

SECTION_RODATA
L_ch_crlf:
    .ascii  "\r\n"

.text

/* 1. i64 mako_http_hex_nibble(u64 byte) -> 0..15 or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_http_hex_nibble
    sub     x8, x0, #48                 /* '0'..'9' */
    cmp     x8, #9
    b.ls    .Lch_hn_ok
    sub     x8, x0, #97                 /* 'a'..'f' */
    cmp     x8, #5
    b.ls    .Lch_hn_af
    sub     x8, x0, #65                 /* 'A'..'F' */
    cmp     x8, #5
    b.hi    .Lch_hn_inv
.Lch_hn_af:
    add     x0, x8, #10
    ret
.Lch_hn_ok:
    mov     x0, x8
    ret
.Lch_hn_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_hex_nibble


/* 3. i64 mako_http_skip_crlf_line(const u8 *buf, u64 pos, u64 len, u64 max_scan)
 *      -> next_pos after "\r\n", MAKO_ERR_BOUNDS (truncated), or MAKO_ERR_INVALID (bare CR/LF
 *         or exceeded max_scan). Pure leaf. */
FN_BEGIN mako_http_skip_crlf_line
    mov     x4, #0                      /* scanned = 0..max_scan */
.Lch_sc_loop:
    cmp     x4, x3
    b.hi    .Lch_sc_inv                 /* exceeded max_scan */
    add     x5, x1, x4                  /* cur = pos + scanned */
    cmp     x5, x2
    b.hs    .Lch_sc_oob                 /* truncated before CRLF */
    ldrb    w6, [x0, x5]
    cmp     w6, #10                     /* bare LF -> smuggling reject */
    b.eq    .Lch_sc_inv
    cmp     w6, #13                     /* CR */
    b.eq    .Lch_sc_cr
    add     x4, x4, #1
    b       .Lch_sc_loop
.Lch_sc_cr:
    add     x7, x5, #1
    cmp     x7, x2
    b.hs    .Lch_sc_oob                 /* truncated right after CR */
    ldrb    w6, [x0, x7]
    cmp     w6, #10                     /* must be LF */
    b.ne    .Lch_sc_inv
    add     x0, x5, #2
    ret
.Lch_sc_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lch_sc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_skip_crlf_line

/* 4. i64 mako_http_chunk_parse_size(const u8 *buf, u64 pos, u64 len,
 *                                   u64 *size_out, u64 *data_off_out)
 *      -> MAKO_OK, MAKO_ERR_BOUNDS (truncated), or MAKO_ERR_INVALID.
 * Parses 1..16 hex digits + optional ";chunk-ext" + strict "\r\n"; caps size at 16 MiB. */
FN_BEGIN mako_http_chunk_parse_size
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* pos */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* size_out */
    mov     x23, x4                     /* data_off_out */
    mov     x24, #0                     /* digits = 0..16 */
    mov     x9, #0                      /* acc = 0 */
.Lch_ps_loop:
    add     x10, x20, x24               /* cur = pos + digits */
    cmp     x10, x21
    b.hs    .Lch_ps_oob
    ldrb    w8, [x19, x10]
    sub     x11, x8, #48
    cmp     x11, #9
    b.ls    .Lch_ps_dig
    sub     x11, x8, #97
    cmp     x11, #5
    b.ls    .Lch_ps_af
    sub     x11, x8, #65
    cmp     x11, #5
    b.hi    .Lch_ps_end_dig
.Lch_ps_af:
    add     x11, x11, #10
.Lch_ps_dig:
    cmp     x24, #16
    b.hs    .Lch_ps_inv                 /* > 16 hex digits */
    lsl     x9, x9, #4
    orr     x9, x9, x11
    add     x24, x24, #1
    b       .Lch_ps_loop
.Lch_ps_end_dig:
    cbz     x24, .Lch_ps_inv            /* 0 hex digits */
    movz    x12, #(HTTP_MAX_BODY_BYTES & 0xFFFF)
    movk    x12, #(HTTP_MAX_BODY_BYTES >> 16), lsl #16
    cmp     x9, x12
    b.hi    .Lch_ps_inv                 /* > 16 MiB */
    cmp     w8, #13                     /* '\r' -> immediate CRLF */
    b.eq    .Lch_ps_crlf
    cmp     w8, #59                     /* ';' -> optional chunk-ext */
    b.ne    .Lch_ps_inv
    mov     x24, x9                     /* save acc across call */
    mov     x0, x19
    add     x1, x10, #1
    mov     x2, x21
    mov     x3, #HTTP_CHUNK_MAX_EXT
    bl      SYM(mako_http_skip_crlf_line)
    cmp     x0, #0
    b.lt    .Lch_ps_ret
    mov     x9, x24
    mov     x13, x0
    b       .Lch_ps_ok
.Lch_ps_crlf:
    add     x13, x10, #1
    cmp     x13, x21
    b.hs    .Lch_ps_oob
    ldrb    w14, [x19, x13]
    cmp     w14, #10                    /* '\n' */
    b.ne    .Lch_ps_inv
    add     x13, x10, #2
.Lch_ps_ok:
    mov     x1, x22
    mov     x2, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x1]
    str     x13, [x2]
    mov     x0, #MAKO_OK
    ret
.Lch_ps_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lch_ps_ret
.Lch_ps_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lch_ps_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_http_chunk_parse_size

/* 5. i64 mako_http_check_crlf(const u8 *buf, u64 off, u64 len)
 *      -> MAKO_OK if buf[off..off+1] == "\r\n", MAKO_ERR_BOUNDS if off+2 > len, else INVALID. */
FN_BEGIN mako_http_check_crlf
    cmp     x1, x2
    b.hs    .Lch_cc_oob
    sub     x8, x2, x1
    cmp     x8, #2
    b.lo    .Lch_cc_oob
    ldrb    w9, [x0, x1]
    cmp     w9, #13
    b.ne    .Lch_cc_inv
    add     x10, x1, #1
    ldrb    w9, [x0, x10]
    cmp     w9, #10
    b.ne    .Lch_cc_inv
    mov     x0, #MAKO_OK
    ret
.Lch_cc_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lch_cc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_check_crlf

/* 6. i64 mako_http_chunk_next(const u8 *buf, u64 pos, u64 len,
 *                             u64 *data_off_out, u64 *data_len_out, u64 *next_pos_out)
 *      -> 1 (data chunk), 0 (terminal 0-chunk), MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID. */
FN_BEGIN mako_http_chunk_next
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=csize, [sp+72]=doff */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* data_off_out */
    mov     x22, x4                     /* data_len_out */
    mov     x23, x5                     /* next_pos_out */
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_http_chunk_parse_size)
    cbnz    x0, .Lch_cn_ret
    ldp     x8, x9, [sp, #64]           /* csize, doff */
    cbz     x8, .Lch_cn_term
    /* Data chunk: need doff + csize + 2 <= len and trailing "\r\n" at doff + csize */
    add     x24, x9, x8                 /* end_data = doff + csize */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_http_check_crlf)
    cbnz    x0, .Lch_cn_ret
    ldp     x8, x9, [sp, #64]
    add     x10, x24, #2
    mov     x0, #1
    b       .Lch_cn_store
.Lch_cn_term:
    /* Terminal 0-chunk: require terminating "\r\n" at doff */
    mov     x24, x9
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_http_check_crlf)
    cbnz    x0, .Lch_cn_ret
    mov     x9, x24
    mov     x8, #0
    add     x10, x24, #2
    mov     x0, #0
.Lch_cn_store:
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x9, [x1]
    str     x8, [x2]
    str     x10, [x3]
    ret
.Lch_cn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_http_chunk_next

/* 7. i64 mako_http_chunk_decode_step(const u8 *src, u64 src_len, u8 *dst, u64 dst_cap,
 *                                    u64 *pos_io, u64 *out_len_io)
 *      -> 1 (copied chunk), 0 (done), MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID. */
FN_BEGIN mako_http_chunk_decode_step
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=doff, [sp+72]=dlen, [sp+80]=npos */
    mov     x19, x0                     /* src */
    mov     x20, x2                     /* dst */
    mov     x21, x3                     /* dst_cap */
    mov     x22, x4                     /* pos_io */
    mov     x23, x5                     /* out_len_io */
    mov     x2, x1                      /* src_len */
    ldr     x1, [x22]                   /* pos */
    add     x3, sp, #64
    add     x4, sp, #72
    add     x5, sp, #80
    bl      SYM(mako_http_chunk_next)
    cmp     x0, #0
    b.lt    .Lch_ds_ret
    mov     x24, x0                     /* 0=done or 1=chunk */
    ldr     x8, [sp, #80]               /* npos */
    str     x8, [x22]
    cbz     x24, .Lch_ds_done
    ldp     x9, x10, [sp, #64]          /* doff, dlen */
    ldr     x11, [x23]                  /* out_len */
    sub     x12, x21, x11               /* rem cap */
    cmp     x10, x12
    b.hi    .Lch_ds_oob
    add     x0, x20, x11                /* dst + out_len */
    add     x1, x19, x9                 /* src + doff */
    mov     x2, x10
    bl      SYM(mako_http_copy_bytes)
    ldr     x10, [sp, #72]
    ldr     x11, [x23]
    add     x11, x11, x10
    str     x11, [x23]
    mov     x0, #1
    b       .Lch_ds_ret
.Lch_ds_done:
    mov     x0, #0
    b       .Lch_ds_ret
.Lch_ds_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lch_ds_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_http_chunk_decode_step

/* 8. i64 mako_http_chunk_decode(const u8 *src, u64 src_len, u8 *dst, u64 dst_cap,
 *                               u64 *consumed_out)
 *      -> decoded_len, MAKO_ERR_BOUNDS, or MAKO_ERR_INVALID. Capped at HTTP_MAX_CHUNKS (4096). */
FN_BEGIN mako_http_chunk_decode
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=pos, [sp+72]=out_len */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dst_cap */
    mov     x23, x4                     /* consumed_out */
    stp     xzr, xzr, [sp, #64]
    mov     x24, #0                     /* chunks = 0..HTTP_MAX_CHUNKS */
.Lch_cd_loop:
    cmp     x24, #HTTP_MAX_CHUNKS
    b.hs    .Lch_cd_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #64
    add     x5, sp, #72
    bl      SYM(mako_http_chunk_decode_step)
    cmp     x0, #0
    b.lt    .Lch_cd_ret
    cbz     x0, .Lch_cd_ok
    add     x24, x24, #1
    b       .Lch_cd_loop
.Lch_cd_ok:
    ldp     x8, x9, [sp, #64]           /* pos, out_len */
    mov     x1, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x8, [x1]
    mov     x0, x9
    ret
.Lch_cd_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lch_cd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_http_chunk_decode

/* 9. u64 mako_http_u64_to_hex_min(u64 val, u8 *dst) -> len in [1, 16].
 * Writes canonical minimal lowercase hex ASCII into dst[0..len-1] (needs >= 16 bytes). Leaf. */
FN_BEGIN mako_http_u64_to_hex_min
    cbnz    x0, .Lch_hx_nz
    mov     w2, #48                     /* '0' */
    strb    w2, [x1, #0]
    mov     x0, #1
    ret
.Lch_hx_nz:
    clz     x2, x0
    mov     x3, #67
    sub     x3, x3, x2
    lsr     x3, x3, #2                  /* n = 1..16 hex digits */
    mov     x4, #0                      /* i = 0..n */
.Lch_hx_loop:
    cmp     x4, x3
    b.hs    .Lch_hx_done
    sub     x5, x3, x4
    sub     x5, x5, #1
    lsl     x5, x5, #2                  /* shift = (n - 1 - i) * 4 */
    lsr     x6, x0, x5
    and     x6, x6, #0xF
    cmp     x6, #10
    add     x7, x6, #48                 /* '0' + d */
    add     x8, x6, #87                 /* 'a' - 10 + d */
    csel    x7, x7, x8, lo
    strb    w7, [x1, x4]
    add     x4, x4, #1
    b       .Lch_hx_loop
.Lch_hx_done:
    mov     x0, x3
    ret
FN_END mako_http_u64_to_hex_min

/* 10. i64 mako_http_chunk_encode(const u8 *data, u64 data_len, u8 *dst, u64 dst_cap)
 *       -> written bytes, MAKO_ERR_INVALID (> 16 MiB), or MAKO_ERR_BOUNDS.
 * Encodes "<hex>\r\n<data>\r\n" (or canonical "0\r\n\r\n" when data_len == 0). */
FN_BEGIN mako_http_chunk_encode
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..79] = 16-byte hex scratch */
    mov     x19, x0                     /* data */
    mov     x20, x1                     /* data_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dst_cap */
    movz    x8, #(HTTP_MAX_BODY_BYTES & 0xFFFF)
    movk    x8, #(HTTP_MAX_BODY_BYTES >> 16), lsl #16
    cmp     x20, x8
    b.hi    .Lch_ce_inv
    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_http_u64_to_hex_min)
    mov     x23, x0                     /* hex_len in 1..16 */
    add     x24, x23, #4                /* hex_len + 4 */
    add     x24, x24, x20               /* total = hex_len + 2 + data_len + 2 */
    cmp     x22, x24
    b.lo    .Lch_ce_oob
    /* Copy hex digits */
    mov     x0, x21
    add     x1, sp, #64
    mov     x2, x23
    bl      SYM(mako_http_copy_bytes)
    /* Copy first "\r\n" */
    add     x0, x21, x23
    ADR_PAGE(x1, L_ch_crlf)
    ADD_PAGEOFF(x1, L_ch_crlf)
    mov     x2, #2
    bl      SYM(mako_http_copy_bytes)
    add     x23, x23, #2                /* cursor = hex_len + 2 */
    cbz     x20, .Lch_ce_tail
    add     x0, x21, x23
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_http_copy_bytes)
    add     x23, x23, x20
.Lch_ce_tail:
    add     x0, x21, x23
    ADR_PAGE(x1, L_ch_crlf)
    ADD_PAGEOFF(x1, L_ch_crlf)
    mov     x2, #2
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x24
    b       .Lch_ce_ret
.Lch_ce_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lch_ce_ret
.Lch_ce_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lch_ce_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_http_chunk_encode
