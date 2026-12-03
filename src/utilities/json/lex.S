/* Zero-alloc RFC 8259 JSON lexer and Ethereum hex quantity parser in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "json_defs.inc"

/* u64 mako_json_skip_ws(const u8 *buf, u64 pos, u64 len) -> next_pos in [pos, len].
 * Skips strict RFC 8259 whitespace: SP (0x20), HTAB (0x09), LF (0x0a), CR (0x0d). */
FN_BEGIN mako_json_skip_ws
.Ljs_ws_loop:
    cmp     x1, x2
    b.hs    .Ljs_ws_done
    ldrb    w3, [x0, x1]
    cmp     w3, #32
    b.eq    .Ljs_ws_next
    cmp     w3, #9
    b.eq    .Ljs_ws_next
    cmp     w3, #10
    b.eq    .Ljs_ws_next
    cmp     w3, #13
    b.ne    .Ljs_ws_done
.Ljs_ws_next:
    add     x1, x1, #1
    b       .Ljs_ws_loop
.Ljs_ws_done:
    mov     x0, x1
    ret
FN_END mako_json_skip_ws

/* u64 mako_json_punct_kind(u8 ch) -> JSON_TOK_{LBRACE..COMMA} (1..6) or 0. */
FN_BEGIN mako_json_punct_kind
    and     w0, w0, #0xff
    mov     x1, #0
    mov     x2, #JSON_TOK_LBRACE
    cmp     w0, #123
    csel    x1, x2, x1, eq
    mov     x2, #JSON_TOK_RBRACE
    cmp     w0, #125
    csel    x1, x2, x1, eq
    mov     x2, #JSON_TOK_LBRACK
    cmp     w0, #91
    csel    x1, x2, x1, eq
    mov     x2, #JSON_TOK_RBRACK
    cmp     w0, #93
    csel    x1, x2, x1, eq
    mov     x2, #JSON_TOK_COLON
    cmp     w0, #58
    csel    x1, x2, x1, eq
    mov     x2, #JSON_TOK_COMMA
    cmp     w0, #44
    csel    x0, x2, x1, eq
    ret
FN_END mako_json_punct_kind

/* i64 mako_json_check_u4(const u8 *buf, u64 pos, u64 len) -> pos+4 or MAKO_ERR_INVALID. */
FN_BEGIN mako_json_check_u4
    add     x3, x1, #4
    cmp     x3, x1
    b.lo    .Ljs_u4_err
    cmp     x3, x2
    b.hi    .Ljs_u4_err
    mov     x4, x1
.Ljs_u4_loop:
    cmp     x4, x3
    b.hs    .Ljs_u4_ok
    ldrb    w5, [x0, x4]
    sub     w6, w5, #48
    cmp     w6, #10
    b.lo    .Ljs_u4_next
    orr     w6, w5, #0x20
    sub     w6, w6, #97
    cmp     w6, #6
    b.hs    .Ljs_u4_err
.Ljs_u4_next:
    add     x4, x4, #1
    b       .Ljs_u4_loop
.Ljs_u4_ok:
    mov     x0, x3
    ret
.Ljs_u4_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_json_check_u4

/* i64 mako_json_scan_string(const u8 *buf, u64 pos, u64 len, u64 *end_out)
 *   -> MAKO_OK (pos+2 <= *end_out <= len) or MAKO_ERR_INVALID. */
FN_BEGIN mako_json_scan_string
    cmp     x1, x2
    b.hs    .Ljs_str_err
    ldrb    w4, [x0, x1]
    cmp     w4, #34                     /* '"' */
    b.ne    .Ljs_str_err
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    add     x22, x1, #1
.Ljs_str_loop:
    cmp     x22, x20
    b.hs    .Ljs_str_err_pop
    ldrb    w4, [x19, x22]
    cmp     w4, #34
    b.eq    .Ljs_str_ok
    cmp     w4, #32
    b.lo    .Ljs_str_err_pop
    cmp     w4, #92
    b.ne    .Ljs_str_adv
    add     x22, x22, #1
    cmp     x22, x20
    b.hs    .Ljs_str_err_pop
    ldrb    w4, [x19, x22]
    cmp     w4, #34
    b.eq    .Ljs_str_adv
    cmp     w4, #92
    b.eq    .Ljs_str_adv
    cmp     w4, #47
    b.eq    .Ljs_str_adv
    cmp     w4, #98
    b.eq    .Ljs_str_adv
    cmp     w4, #102
    b.eq    .Ljs_str_adv
    cmp     w4, #110
    b.eq    .Ljs_str_adv
    cmp     w4, #114
    b.eq    .Ljs_str_adv
    cmp     w4, #116
    b.eq    .Ljs_str_adv
    cmp     w4, #117
    b.ne    .Ljs_str_err_pop
    mov     x0, x19
    add     x1, x22, #1
    mov     x2, x20
    bl      SYM(mako_json_check_u4)
    cmp     x0, #0
    b.lt    .Ljs_str_err_pop
    mov     x22, x0
    b       .Ljs_str_loop
.Ljs_str_adv:
    add     x22, x22, #1
    b       .Ljs_str_loop
.Ljs_str_ok:
    add     x0, x22, #1
    mov     x3, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x0, [x3]
    mov     x0, #MAKO_OK
    ret
.Ljs_str_err_pop:
    mov     x0, #MAKO_ERR_INVALID
.Ljs_str_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ljs_str_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_json_scan_string

/* i64 mako_json_scan_number(const u8 *buf, u64 pos, u64 len, u64 *end_out)
 *   -> MAKO_OK (pos < *end_out <= len) or MAKO_ERR_INVALID. */
FN_BEGIN mako_json_scan_number
    cmp     x1, x2
    b.hs    .Ljs_num_err
    mov     x4, x1
    ldrb    w5, [x0, x4]
    cmp     w5, #45                     /* optional '-' */
    b.ne    .Ljs_num_int
    add     x4, x4, #1
    cmp     x4, x2
    b.hs    .Ljs_num_err
    ldrb    w5, [x0, x4]
.Ljs_num_int:
    cmp     w5, #48                     /* '0' -> single zero digit */
    b.ne    .Ljs_num_nz
    add     x4, x4, #1
    b       .Ljs_num_frac
.Ljs_num_nz:
    sub     w6, w5, #49                 /* '1'..'9' */
    cmp     w6, #9
    b.hs    .Ljs_num_err
    add     x4, x4, #1
.Ljs_num_digs:
    cmp     x4, x2
    b.hs    .Ljs_num_ok
    ldrb    w5, [x0, x4]
    sub     w6, w5, #48
    cmp     w6, #10
    b.hs    .Ljs_num_frac
    add     x4, x4, #1
    b       .Ljs_num_digs
.Ljs_num_frac:
    cmp     x4, x2
    b.hs    .Ljs_num_ok
    ldrb    w5, [x0, x4]
    cmp     w5, #46                     /* '.' */
    b.ne    .Ljs_num_ok
    add     x4, x4, #1
    cmp     x4, x2
    b.hs    .Ljs_num_err
    ldrb    w5, [x0, x4]
    sub     w6, w5, #48
    cmp     w6, #10
    b.hs    .Ljs_num_err
    add     x4, x4, #1
.Ljs_num_fdigs:
    cmp     x4, x2
    b.hs    .Ljs_num_ok
    ldrb    w5, [x0, x4]
    sub     w6, w5, #48
    cmp     w6, #10
    b.hs    .Ljs_num_ok
    add     x4, x4, #1
    b       .Ljs_num_fdigs
.Ljs_num_ok:
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Ljs_num_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_json_scan_number

/* i64 mako_json_scan_lit(const u8 *buf, u64 pos, u64 len, u64 *kind_out)
 *   -> next_pos (> pos) on true/false/null, or MAKO_ERR_INVALID. */
FN_BEGIN mako_json_scan_lit
    sub     x4, x2, x1
    cmp     x4, #4
    b.lo    .Ljs_lit_err
    ldr     w5, [x0, x1]
    movz    w6, #0x7274                 /* "true" */
    movk    w6, #0x6575, lsl #16
    cmp     w5, w6
    b.ne    .Ljs_lit_null
    mov     x7, #JSON_TOK_TRUE
    str     x7, [x3]
    add     x0, x1, #4
    ret
.Ljs_lit_null:
    movz    w6, #0x756e                 /* "null" */
    movk    w6, #0x6c6c, lsl #16
    cmp     w5, w6
    b.ne    .Ljs_lit_false
    mov     x7, #JSON_TOK_NULL
    str     x7, [x3]
    add     x0, x1, #4
    ret
.Ljs_lit_false:
    cmp     x4, #5
    b.lo    .Ljs_lit_err
    movz    w6, #0x6166                 /* "fals" */
    movk    w6, #0x736c, lsl #16
    cmp     w5, w6
    b.ne    .Ljs_lit_err
    add     x8, x1, #4
    ldrb    w5, [x0, x8]
    cmp     w5, #101                    /* 'e' */
    b.ne    .Ljs_lit_err
    mov     x7, #JSON_TOK_FALSE
    str     x7, [x3]
    add     x0, x1, #5
    ret
.Ljs_lit_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_json_scan_lit

/* i64 mako_json_peek_byte(const u8 *buf, u64 pos, u64 len) -> byte (0..255) or -1 (EOF). */
FN_BEGIN mako_json_peek_byte
    cmp     x1, x2
    b.hs    .Ljs_pk_eof
    ldrb    w0, [x0, x1]
    ret
.Ljs_pk_eof:
    mov     x0, #-1
    ret
FN_END mako_json_peek_byte

/* i64 mako_json_next_tok(const u8 *buf, u64 pos, u64 len, MakoJsonTok *tok_out)
 *   -> next_pos in [pos, len] (> pos if kind != EOF), or MAKO_ERR_INVALID. */
FN_BEGIN mako_json_next_tok
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* end_tmp=[sp,#48] */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* tok_out */
    bl      SYM(mako_json_skip_ws)
    mov     x22, x0                     /* p */
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #0
    b.lt    .Ljs_nt_eof
    str     x0, [sp, #56]               /* save byte ch */
    bl      SYM(mako_json_punct_kind)
    cbz     x0, .Ljs_nt_non_punct
    mov     x5, x0
    mov     x6, x22
    mov     x7, #1
    add     x0, x22, #1
    b       .Ljs_nt_emit
.Ljs_nt_non_punct:
    ldr     x4, [sp, #56]               /* ch in 0..255 */
    cmp     w4, #34                     /* '"' */
    b.ne    .Ljs_nt_lit
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    add     x3, sp, #48
    bl      SYM(mako_json_scan_string)
    cbnz    x0, .Ljs_nt_err
    ldr     x0, [sp, #48]
    mov     x5, #JSON_TOK_STRING
    add     x6, x22, #1
    sub     x7, x0, x22
    sub     x7, x7, #2
    b       .Ljs_nt_emit
.Ljs_nt_lit:
    cmp     w4, #97                     /* 'a'..'z' -> true / false / null */
    b.lo    .Ljs_nt_num
.Ljs_nt_do_lit:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    add     x3, sp, #48
    bl      SYM(mako_json_scan_lit)
    cmp     x0, #0
    b.lt    .Ljs_nt_err
    ldr     x5, [sp, #48]
    mov     x6, x22
    sub     x7, x0, x22
    b       .Ljs_nt_emit
.Ljs_nt_num:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    add     x3, sp, #48
    bl      SYM(mako_json_scan_number)
    cbnz    x0, .Ljs_nt_err
    ldr     x0, [sp, #48]
    mov     x5, #JSON_TOK_NUMBER
    mov     x6, x22
    sub     x7, x0, x22
    b       .Ljs_nt_emit
.Ljs_nt_eof:
    mov     x5, #JSON_TOK_EOF
    mov     x6, x22
    mov     x7, #0
    mov     x0, x22
.Ljs_nt_emit:
    mov     x3, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x5, x6, [x3, #JSON_TOK_KIND]
    str     x7, [x3, #JSON_TOK_LEN]
    ret
.Ljs_nt_err:
    mov     x0, #MAKO_ERR_INVALID
.Ljs_nt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_json_next_tok

/* i64 mako_json_parse_hex_u64(const u8 *src, u64 len, u64 *out)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_json_parse_hex_u64
    cmp     x1, #3
    b.lo    .Ljs_hq_inv
    ldrb    w3, [x0, #0]
    cmp     w3, #48                     /* '0' */
    b.ne    .Ljs_hq_inv
    ldrb    w3, [x0, #1]
    cmp     w3, #120                    /* 'x' */
    b.ne    .Ljs_hq_inv
    cmp     x1, #18
    b.hi    .Ljs_hq_ovf
    ldrb    w3, [x0, #2]
    cmp     x1, #3
    b.eq    .Ljs_hq_start
    cmp     w3, #48                     /* reject leading zero "0x0..." */
    b.eq    .Ljs_hq_inv
.Ljs_hq_start:
    mov     x4, #0
    mov     x5, #2
    mov     x12, #MAKO_ERR_INVALID
.Ljs_hq_loop:
    cmp     x5, x1
    b.hs    .Ljs_hq_ok
    ldrb    w6, [x0, x5]
    sub     x7, x6, #48
    orr     x8, x6, #0x20
    sub     x8, x8, #97
    add     x9, x8, #10
    cmp     x8, #6
    csel    x9, x9, x12, lo
    cmp     x7, #10
    csel    x7, x7, x9, lo
    tbnz    x7, #63, .Ljs_hq_inv
    lsl     x4, x4, #4
    orr     x4, x4, x7
    add     x5, x5, #1
    b       .Ljs_hq_loop
.Ljs_hq_ok:
    str     x4, [x2]
    mov     x0, #MAKO_OK
    ret
.Ljs_hq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ljs_hq_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_json_parse_hex_u64
