/* Bounded zero-recursion RFC 8259 JSON value validator/skipper and object field lookup. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "json_defs.inc"

/* u64 mako_json_bytes_eq(const u8 *a, const u8 *b, u64 len) -> 1 if equal, else 0. */
FN_BEGIN mako_json_bytes_eq
    mov     x3, #0
.Ljs_beq_loop:
    cmp     x3, x2
    b.hs    .Ljs_beq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Ljs_beq_no
    add     x3, x3, #1
    b       .Ljs_beq_loop
.Ljs_beq_yes:
    mov     x0, #1
    ret
.Ljs_beq_no:
    mov     x0, #0
    ret
FN_END mako_json_bytes_eq

/* i64 mako_json_step_after_val(u64 tok_kind, u64 *state_io, u64 *depth_io, const u8 stk[32])
 *   -> 1 (done), 0 (continue), or MAKO_ERR_INVALID. Handles state == 1 (AFTER_VAL). */
FN_BEGIN mako_json_step_after_val
    ldr     x5, [x2]
    cbz     x5, .Ljs_sav_inv
    sub     x6, x5, #1
    ldrb    w7, [x3, x6]                /* 0 = array, 1 = object */
    cmp     x0, #JSON_TOK_COMMA
    b.ne    .Ljs_sav_close
    mov     x8, #5                      /* array next -> VAL_ONLY */
    mov     x9, #3                      /* object next -> OBJ_KEY_ONLY */
    cmp     w7, #0
    csel    x4, x8, x9, eq
    str     x4, [x1]
    mov     x0, #0
    ret
.Ljs_sav_close:
    mov     x8, #JSON_TOK_RBRACK
    mov     x9, #JSON_TOK_RBRACE
    cmp     w7, #0
    csel    x8, x8, x9, eq
    cmp     x0, x8
    b.ne    .Ljs_sav_inv
    str     x6, [x2]                    /* depth-- */
    cbz     x6, .Ljs_sav_done
    mov     x4, #1
    str     x4, [x1]
    mov     x0, #0
    ret
.Ljs_sav_done:
    mov     x0, #1
    ret
.Ljs_sav_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_json_step_after_val

/* i64 mako_json_skip_step(u64 tok_kind, u64 *state_io, u64 *depth_io, u8 stk[32])
 *   -> 1 (value complete), 0 (continue), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_json_skip_step
    ldr     x4, [x1]
    ldr     x5, [x2]
    cbz     x0, .Ljs_ss_inv
    cmp     x4, #1
    b.ne    .Ljs_ss_not1
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_json_step_after_val)
    ldp     x29, x30, [sp], #16
    ret
.Ljs_ss_not1:
    cmp     x4, #0
    b.eq    .Ljs_ss_val_or_rb
    cmp     x4, #5
    b.eq    .Ljs_ss_val_only
    cmp     x4, #2
    b.eq    .Ljs_ss_key_or_end
    cmp     x4, #3
    b.eq    .Ljs_ss_key_only
    cmp     x4, #4
    b.ne    .Ljs_ss_inv
    cmp     x0, #JSON_TOK_COLON
    b.ne    .Ljs_ss_inv
    mov     x4, #5
    b       .Ljs_ss_cont
.Ljs_ss_val_or_rb:
    cmp     x0, #JSON_TOK_RBRACK
    b.ne    .Ljs_ss_val_only
    cbz     x5, .Ljs_ss_inv
    sub     x6, x5, #1
    ldrb    w7, [x3, x6]
    cbnz    w7, .Ljs_ss_inv
    mov     x5, x6
    cbz     x5, .Ljs_ss_done
    mov     x4, #1
    b       .Ljs_ss_cont
.Ljs_ss_val_only:
    cmp     x0, #JSON_TOK_LBRACE
    b.eq    .Ljs_ss_push_obj
    cmp     x0, #JSON_TOK_LBRACK
    b.eq    .Ljs_ss_push_arr
    cmp     x0, #JSON_TOK_STRING
    b.lo    .Ljs_ss_inv
    cmp     x0, #JSON_TOK_NULL
    b.hi    .Ljs_ss_inv
    cbz     x5, .Ljs_ss_done
    mov     x4, #1
    b       .Ljs_ss_cont
.Ljs_ss_push_obj:
    cmp     x5, #JSON_MAX_DEPTH
    b.hs    .Ljs_ss_bnd
    mov     w7, #1
    strb    w7, [x3, x5]
    add     x5, x5, #1
    mov     x4, #2
    b       .Ljs_ss_cont
.Ljs_ss_push_arr:
    cmp     x5, #JSON_MAX_DEPTH
    b.hs    .Ljs_ss_bnd
    strb    wzr, [x3, x5]
    add     x5, x5, #1
    mov     x4, #0
    b       .Ljs_ss_cont
.Ljs_ss_key_or_end:
    cmp     x0, #JSON_TOK_RBRACE
    b.ne    .Ljs_ss_key_only
    cbz     x5, .Ljs_ss_inv
    sub     x5, x5, #1
    cbz     x5, .Ljs_ss_done
    mov     x4, #1
    b       .Ljs_ss_cont
.Ljs_ss_key_only:
    cmp     x0, #JSON_TOK_STRING
    b.ne    .Ljs_ss_inv
    mov     x4, #4
.Ljs_ss_cont:
    str     x4, [x1]
    str     x5, [x2]
    mov     x0, #0
    ret
.Ljs_ss_done:
    str     x5, [x2]
    mov     x0, #1
    ret
.Ljs_ss_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Ljs_ss_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_json_skip_step

/* i64 mako_json_skip_value(const u8 *buf, u64 pos, u64 len)
 *   -> next_pos (> pos, <= len), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS (depth > 32). */
FN_BEGIN mako_json_skip_value
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* tok=[sp,#48..71], state=[sp,#72], depth=[sp,#80], stk=[sp,#88..119] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* pos */
    mov     x21, x2                     /* len */
    mov     x3, #5                      /* initial state = VAL_ONLY */
    str     x3, [sp, #72]
    str     xzr, [sp, #80]              /* depth = 0 */
.Ljs_sv_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #48
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljs_sv_inv
    ldr     x4, [sp, #48 + JSON_TOK_KIND]
    cbz     x4, .Ljs_sv_inv
    mov     x20, x0
    mov     x0, x4
    add     x1, sp, #72
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_json_skip_step)
    cbz     x0, .Ljs_sv_loop
    cmp     x0, #1
    b.ne    .Ljs_sv_ret
    mov     x0, x20
    b       .Ljs_sv_ret
.Ljs_sv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ljs_sv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_json_skip_value

/* i64 mako_json_obj_step(const u8 *buf, u64 pos, u64 len, const u8 *key, u64 key_len,
 *                        u64 *val_off_out, u64 *val_len_out, u64 *next_pos_out)
 *   -> 1 (matched), 0 (skipped pair; *next_pos_out updated), or negative error.
 * Reads one "key":value pair starting at key token offset `pos`. */
FN_BEGIN mako_json_obj_step
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* tok=[sp,#80..103] (24 bytes) */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* key */
    mov     x22, x4                     /* key_len */
    mov     x23, x5                     /* val_off_out */
    mov     x24, x6                     /* val_len_out */
    mov     x25, x7                     /* next_pos_out */
    add     x3, sp, #80
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljs_os_inv
    ldr     x4, [sp, #80 + JSON_TOK_KIND]
    cmp     x4, #JSON_TOK_STRING
    b.ne    .Ljs_os_inv
    mov     x26, x0                     /* pos after key */
    ldr     x1, [sp, #80 + JSON_TOK_LEN]
    cmp     x1, x22
    b.ne    .Ljs_os_nomatch
    ldr     x1, [sp, #80 + JSON_TOK_OFF]
    add     x0, x19, x1
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_json_bytes_eq)
    mov     x21, x0                     /* matched = 0/1 */
    b       .Ljs_os_colon
.Ljs_os_nomatch:
    mov     x21, #0
.Ljs_os_colon:
    mov     x0, x19
    mov     x1, x26
    mov     x2, x20
    add     x3, sp, #80
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljs_os_inv
    ldr     x4, [sp, #80 + JSON_TOK_KIND]
    cmp     x4, #JSON_TOK_COLON
    b.ne    .Ljs_os_inv
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_json_skip_ws)
    mov     x26, x0                     /* val_start */
    mov     x0, x19
    mov     x1, x26
    mov     x2, x20
    bl      SYM(mako_json_skip_value)
    cmp     x0, #0
    b.lt    .Ljs_os_ret
    mov     x5, x25                     /* next_pos_out */
    mov     x6, x23                     /* val_off_out */
    mov     x7, x24                     /* val_len_out */
    mov     x2, x26                     /* val_start */
    mov     x3, x21                     /* matched */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x0, [x5]                    /* *next_pos_out = val_end */
    cbz     x3, .Ljs_os_cont
    sub     x1, x0, x2
    str     x2, [x6]
    str     x1, [x7]
    mov     x0, #1
    ret
.Ljs_os_cont:
    mov     x0, #0
    ret
.Ljs_os_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ljs_os_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_json_obj_step

/* i64 mako_json_obj_get(const u8 *buf, u64 obj_pos, u64 len, const u8 *key, u64 key_len,
 *                       u64 *val_off_out, u64 *val_len_out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_json_obj_get
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* tok=[sp,#80..103], next_pos=[sp,#104] */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* key */
    mov     x22, x4                     /* key_len */
    mov     x23, x5                     /* val_off_out */
    mov     x24, x6                     /* val_len_out */
    add     x3, sp, #80
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljs_og_inv
    ldr     x4, [sp, #80 + JSON_TOK_KIND]
    cmp     x4, #JSON_TOK_LBRACE
    b.ne    .Ljs_og_inv
    mov     x25, x0                     /* pos after '{' */
    /* Handle empty object "{}" */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    bl      SYM(mako_json_skip_ws)
    mov     x25, x0
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #0
    b.lt    .Ljs_og_inv
    cmp     x0, #125                    /* '}' */
    b.eq    .Ljs_og_nf
.Ljs_og_loop:
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x6, x24
    add     x7, sp, #104
    bl      SYM(mako_json_obj_step)
    cmp     x0, #0
    b.lt    .Ljs_og_ret
    cmp     x0, #1
    b.eq    .Ljs_og_found
    ldr     x25, [sp, #104]
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    add     x3, sp, #80
    bl      SYM(mako_json_next_tok)
    cmp     x0, #0
    b.lt    .Ljs_og_inv
    mov     x25, x0
    ldr     x4, [sp, #80 + JSON_TOK_KIND]
    cmp     x4, #JSON_TOK_COMMA
    b.eq    .Ljs_og_loop
    cmp     x4, #JSON_TOK_RBRACE
    b.eq    .Ljs_og_nf
.Ljs_og_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ljs_og_ret
.Ljs_og_found:
    mov     x0, #MAKO_OK
    b       .Ljs_og_ret
.Ljs_og_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ljs_og_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_json_obj_get
