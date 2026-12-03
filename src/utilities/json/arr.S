/* RFC 8259 JSON string unescaper (incl. UTF-16 surrogates -> UTF-8) & array iterator. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "json_defs.inc"

.text

/* 1. i64 mako_json_parse_u4_hex(const u8 *p) -> u16 in [0, 0xFFFF] or MAKO_ERR_INVALID. */
FN_BEGIN mako_json_parse_u4_hex
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* p */
    mov     x20, #0                     /* acc */
    mov     x21, #0                     /* i = 0..3 */
.Ljpu4_loop:
    cmp     x21, #4
    b.hs    .Ljpu4_ok
    ldrb    w0, [x19, x21]
    bl      SYM(mako_hex_decode_nibble)
    cmp     x0, #0
    b.lt    .Ljpu4_inv
    lsl     x20, x20, #4
    orr     x20, x20, x0
    add     x21, x21, #1
    b       .Ljpu4_loop
.Ljpu4_ok:
    mov     x0, x20
    b       .Ljpu4_ret
.Ljpu4_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ljpu4_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_json_parse_u4_hex

/* 2. i64 mako_json_encode_utf8(u8 *dst, u64 cap, u64 cp)
 *      -> bytes written (1..4), MAKO_ERR_INVALID (surrogate or > 0x10FFFF), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_json_encode_utf8
    cmp     x2, #0x80
    b.hs    .Lju8_2
    cmp     x1, #1
    b.lo    .Lju8_bnd
    strb    w2, [x0]
    mov     x0, #1
    ret
.Lju8_2:
    cmp     x2, #0x800
    b.hs    .Lju8_3
    cmp     x1, #2
    b.lo    .Lju8_bnd
    lsr     x3, x2, #6
    orr     x3, x3, #0xc0
    and     x4, x2, #0x3f
    orr     x4, x4, #0x80
    strb    w3, [x0, #0]
    strb    w4, [x0, #1]
    mov     x0, #2
    ret
.Lju8_3:
    movz    x5, #0xd800
    sub     x6, x2, x5
    cmp     x6, #0x800                  /* reject UTF-16 surrogates 0xD800..0xDFFF */
    b.lo    .Lju8_inv
    movz    x5, #0xffff
    cmp     x2, x5
    b.hi    .Lju8_4
    cmp     x1, #3
    b.lo    .Lju8_bnd
    lsr     x3, x2, #12
    orr     x3, x3, #0xe0
    lsr     x4, x2, #6
    and     x4, x4, #0x3f
    orr     x4, x4, #0x80
    and     x5, x2, #0x3f
    orr     x5, x5, #0x80
    strb    w3, [x0, #0]
    strb    w4, [x0, #1]
    strb    w5, [x0, #2]
    mov     x0, #3
    ret
.Lju8_4:
    movz    x5, #0xffff
    movk    x5, #0x0010, lsl #16        /* 0x10FFFF */
    cmp     x2, x5
    b.hi    .Lju8_inv
    cmp     x1, #4
    b.lo    .Lju8_bnd
    lsr     x3, x2, #18
    orr     x3, x3, #0xf0
    lsr     x4, x2, #12
    and     x4, x4, #0x3f
    orr     x4, x4, #0x80
    lsr     x5, x2, #6
    and     x5, x5, #0x3f
    orr     x5, x5, #0x80
    and     x6, x2, #0x3f
    orr     x6, x6, #0x80
    strb    w3, [x0, #0]
    strb    w4, [x0, #1]
    strb    w5, [x0, #2]
    strb    w6, [x0, #3]
    mov     x0, #4
    ret
.Lju8_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lju8_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_json_encode_utf8

/* 2b. u64 mako_json_is_u_esc(const u8 *p) -> 1 if p[0]=='\\' && p[1]=='u', else 0. */
FN_BEGIN mako_json_is_u_esc
    ldrb    w8, [x0]
    cmp     w8, #'\\'
    b.ne    .Ljiue_no
    ldrb    w8, [x0, #1]
    cmp     w8, #'u'
    b.ne    .Ljiue_no
    mov     x0, #1
    ret
.Ljiue_no:
    mov     x0, #0
    ret
FN_END mako_json_is_u_esc

/* 3. i64 mako_json_unescape_u(const u8 *src, u64 pos, u64 len, u8 *dst, u64 cap,
 *                             u64 *src_next_out)
 *      -> bytes written (1..4), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Called with src[pos - 1] == 'u'; handles BMP \uXXXX and surrogate pairs \uD800..\uDFFF. */
FN_BEGIN mako_json_unescape_u
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* pos (first hex digit) */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* dst */
    mov     x23, x4                     /* cap */
    mov     x24, x5                     /* src_next_out */
    sub     x8, x21, x20                /* rem = len - pos */
    cmp     x8, #4
    b.lo    .Ljuu_inv
    add     x0, x19, x20
    bl      SYM(mako_json_parse_u4_hex)
    cmp     x0, #0
    b.lt    .Ljuu_inv
    /* Check high surrogate [0xD800, 0xDBFF] */
    movz    x8, #0xd800
    sub     x9, x0, x8
    cmp     x9, #0x400
    b.hs    .Ljuu_bmp
    /* High surrogate: require "\u" + 4 hex digits (10 bytes total from pos). */
    sub     x8, x21, x20
    cmp     x8, #10
    b.lo    .Ljuu_inv
    mov     x21, x9                     /* save (hi - 0xD800) in x21 */
    add     x0, x19, x20
    add     x0, x0, #4
    bl      SYM(mako_json_is_u_esc)
    cbz     x0, .Ljuu_inv
    add     x0, x19, x20
    add     x0, x0, #6
    bl      SYM(mako_json_parse_u4_hex)
    cmp     x0, #0
    b.lt    .Ljuu_inv
    movz    x8, #0xdc00
    sub     x10, x0, x8
    cmp     x10, #0x400                 /* low surrogate [0xDC00, 0xDFFF] */
    b.hs    .Ljuu_inv
    lsl     x2, x21, #10
    orr     x2, x2, x10
    add     x2, x2, #0x10000
    add     x20, x20, #10
    b       .Ljuu_emit
.Ljuu_bmp:
    mov     x2, x0
    add     x20, x20, #4
.Ljuu_emit:
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_json_encode_utf8)
    cmp     x0, #0
    b.lt    .Ljuu_ret
    mov     x1, x20
    mov     x2, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x2]
    ret
.Ljuu_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ljuu_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_json_unescape_u

/* 4. i64 mako_json_unescape_esc(const u8 *src, u64 pos, u64 len, u8 *dst, u64 cap,
 *                               u64 *src_next_out)
 *      -> bytes written (1..4), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Called with pos pointing at the byte immediately after '\'. */
FN_BEGIN mako_json_unescape_esc
    cmp     x1, x2
    b.hs    .Ljue_inv
    ldrb    w8, [x0, x1]
    cmp     w8, #'u'
    b.eq    .Ljue_u
    cmp     w8, #'"'
    b.eq    .Ljue_same
    cmp     w8, #'\\'
    b.eq    .Ljue_same
    cmp     w8, #'/'
    b.eq    .Ljue_same
    cmp     w8, #'b'
    b.eq    .Ljue_b
    cmp     w8, #'f'
    b.eq    .Ljue_f
    cmp     w8, #'n'
    b.eq    .Ljue_n
    cmp     w8, #'r'
    b.eq    .Ljue_r
    cmp     w8, #'t'
    b.ne    .Ljue_inv
    mov     w8, #0x09
    b       .Ljue_same
.Ljue_b:
    mov     w8, #0x08
    b       .Ljue_same
.Ljue_f:
    mov     w8, #0x0c
    b       .Ljue_same
.Ljue_n:
    mov     w8, #0x0a
    b       .Ljue_same
.Ljue_r:
    mov     w8, #0x0d
.Ljue_same:
    cmp     x4, #1
    b.lo    .Ljue_bnd
    strb    w8, [x3]
    add     x1, x1, #1
    str     x1, [x5]
    mov     x0, #1
    ret
.Ljue_u:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x1, #1
    bl      SYM(mako_json_unescape_u)
    ldp     x29, x30, [sp], #16
    ret
.Ljue_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ljue_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_json_unescape_esc

/* 5. i64 mako_json_unescape_str(const u8 *src, u64 src_len, u8 *dst, u64 dst_cap)
 *      -> decoded length (<= dst_cap), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Decodes inner RFC 8259 JSON string bytes (excluding outer quotes). */
FN_BEGIN mako_json_unescape_str
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64] = src_next_out */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dst_cap */
    mov     x23, #0                     /* i = 0 */
    mov     x24, #0                     /* out = 0 */
.Ljus_loop:
    cmp     x23, x20
    b.hs    .Ljus_done
    ldrb    w8, [x19, x23]
    cmp     w8, #0x20                   /* unescaped control chars forbidden */
    b.lo    .Ljus_inv
    cmp     w8, #'\\'
    b.eq    .Ljus_esc
    cmp     x24, x22
    b.hs    .Ljus_bnd
    strb    w8, [x21, x24]
    add     x24, x24, #1
    add     x23, x23, #1
    b       .Ljus_loop
.Ljus_esc:
    mov     x0, x19
    add     x1, x23, #1
    mov     x2, x20
    add     x3, x21, x24
    sub     x4, x22, x24
    add     x5, sp, #64
    bl      SYM(mako_json_unescape_esc)
    cmp     x0, #0
    b.lt    .Ljus_ret
    add     x24, x24, x0
    ldr     x23, [sp, #64]
    b       .Ljus_loop
.Ljus_done:
    mov     x0, x24
    b       .Ljus_ret
.Ljus_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Ljus_ret
.Ljus_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ljus_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_json_unescape_str

/* 6. i64 mako_json_arr_init(const u8 *buf, u64 arr_pos, u64 len, u64 *cursor_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Consumes leading '[' token. */
FN_BEGIN mako_json_arr_init
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* tok=[sp+32..55] (24B) */
    mov     x19, x3                     /* cursor_out */
    add     x3, sp, #32
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljai_inv
    ldr     x4, [sp, #32 + JSON_TOK_KIND]
    cmp     x4, #JSON_TOK_LBRACK
    b.ne    .Ljai_inv
    str     x0, [x19]
    mov     x0, #MAKO_OK
    b       .Ljai_ret
.Ljai_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ljai_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_json_arr_init

/* 7. i64 mako_json_arr_next(const u8 *buf, u64 len, u64 *cursor_io,
 *                           u64 *elem_off_out, u64 *elem_len_out)
 *      -> 1 (element yielded), 0 (done at ']'), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Strict RFC 8259 streaming array iterator (rejects trailing commas). */
FN_BEGIN mako_json_arr_next
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* tok=[sp+80..103] (24B) */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* cursor_io */
    mov     x22, x3                     /* elem_off_out */
    mov     x23, x4                     /* elem_len_out */
    ldr     x24, [x21]                  /* cur = *cursor_io */
    /* Skip leading whitespace to get exact element start offset. */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_json_skip_ws)
    mov     x24, x0                     /* elem_start */
    /* Peek token: if ']', consume and return 0. */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    add     x3, sp, #80
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljan_inv
    ldr     x4, [sp, #80 + JSON_TOK_KIND]
    cmp     x4, #JSON_TOK_RBRACK
    b.ne    .Ljan_elem
    str     x0, [x21]                   /* advance cursor past ']' */
    mov     x0, #0
    b       .Ljan_ret
.Ljan_elem:
    /* Validate & skip full JSON value starting at elem_start. */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_json_skip_value)
    cmp     x0, #0
    b.lt    .Ljan_ret
    mov     x25, x0                     /* end_pos */
    /* Read delimiter: ',' (more elements) or ']' (end after this element). */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    add     x3, sp, #80
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljan_inv
    ldr     x4, [sp, #80 + JSON_TOK_KIND]
    cmp     x4, #JSON_TOK_RBRACK
    b.eq    .Ljan_at_end
    cmp     x4, #JSON_TOK_COMMA
    b.ne    .Ljan_inv
    mov     x26, x0                     /* pos after ',' */
    /* Reject trailing comma ",]" per strict RFC 8259. */
    mov     x0, x19
    mov     x1, x26
    mov     x2, x20
    add     x3, sp, #80
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljan_inv
    ldr     x4, [sp, #80 + JSON_TOK_KIND]
    cbz     x4, .Ljan_inv
    cmp     x4, #JSON_TOK_RBRACK
    b.eq    .Ljan_inv
    str     x26, [x21]                  /* *cursor_io = pos after ',' */
    b       .Ljan_yield
.Ljan_at_end:
    str     x25, [x21]                  /* leave cursor at ']' for next call -> 0 */
.Ljan_yield:
    str     x24, [x22]                  /* *elem_off_out = elem_start */
    sub     x1, x25, x24
    str     x1, [x23]                   /* *elem_len_out = end_pos - elem_start */
    mov     x0, #1
    b       .Ljan_ret
.Ljan_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ljan_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_json_arr_next
