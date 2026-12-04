/* Zero-alloc TOML config parser ([section], key = value, strings/ints/bools/#) in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "cli_defs.inc"

.text

/* 1. i64 mako_toml_peek(const u8 *buf, u64 off, u64 end) -> byte [0..255] or -1 if off >= end. */
FN_BEGIN mako_toml_peek
    cmp     x1, x2
    b.hs    .Ltm_pk_eof
    ldrb    w0, [x0, x1]
    ret
.Ltm_pk_eof:
    mov     x0, #-1
    ret
FN_END mako_toml_peek

/* 2. u64 mako_toml_trim_tail(const u8 *buf, u64 start, u64 end) -> trimmed end in [start..end].
 * Strips trailing ASCII ' ' and '\t' bytes. Pure leaf. */
FN_BEGIN mako_toml_trim_tail
    mov     x3, x2
.Ltm_tt_loop:
    cmp     x3, x1
    b.ls    .Ltm_tt_done
    sub     x4, x3, #1
    ldrb    w5, [x0, x4]
    cmp     w5, #' '
    b.eq    .Ltm_tt_step
    cmp     w5, #'\t'
    b.ne    .Ltm_tt_done
.Ltm_tt_step:
    mov     x3, x4
    b       .Ltm_tt_loop
.Ltm_tt_done:
    mov     x0, x3
    ret
FN_END mako_toml_trim_tail

/* 3. u64 mako_toml_strip_comment(const u8 *buf, u64 start, u64 end) -> off of '#' or end.
 * Scans an unquoted segment [start..end) for '#'. Pure leaf. */
FN_BEGIN mako_toml_strip_comment
    mov     x3, x1
.Ltm_sc_loop:
    cmp     x3, x2
    b.hs    .Ltm_sc_done
    ldrb    w4, [x0, x3]
    cmp     w4, #'#'
    b.eq    .Ltm_sc_done
    add     x3, x3, #1
    b       .Ltm_sc_loop
.Ltm_sc_done:
    mov     x0, x3
    ret
FN_END mako_toml_strip_comment

/* 4. i64 mako_toml_check_trail(const u8 *buf, u64 off, u64 end) -> MAKO_OK or MAKO_ERR_INVALID.
 * Succeeds iff [off..end) has only spaces/tabs followed by optional '#' comment. */
FN_BEGIN mako_toml_check_trail
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    bl      SYM(mako_env_skip_ws)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_toml_peek)
    cmp     x0, #0
    b.lt    .Ltm_ct_ok
    cmp     x0, #'#'
    b.eq    .Ltm_ct_ok
    mov     x0, #MAKO_ERR_INVALID
    b       .Ltm_ct_ret
.Ltm_ct_ok:
    mov     x0, #MAKO_OK
.Ltm_ct_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_toml_check_trail

/* 5. u64 mako_toml_scan_key(const u8 *buf, u64 start, u64 end) -> end of [A-Za-z0-9_-]* run. */
FN_BEGIN mako_toml_scan_key
    mov     x3, x1
.Ltm_sk_loop:
    cmp     x3, x2
    b.hs    .Ltm_sk_done
    ldrb    w4, [x0, x3]
    sub     w5, w4, #'A'
    cmp     w5, #26
    b.lo    .Ltm_sk_next
    sub     w5, w4, #'a'
    cmp     w5, #26
    b.lo    .Ltm_sk_next
    sub     w5, w4, #'0'
    cmp     w5, #10
    b.lo    .Ltm_sk_next
    cmp     w4, #'_'
    b.eq    .Ltm_sk_next
    cmp     w4, #'-'
    b.ne    .Ltm_sk_done
.Ltm_sk_next:
    add     x3, x3, #1
    b       .Ltm_sk_loop
.Ltm_sk_done:
    mov     x0, x3
    ret
FN_END mako_toml_scan_key

/* 6. u64 mako_toml_scan_sect(const u8 *buf, u64 start, u64 end) -> end of [A-Za-z0-9_.-]* run. */
FN_BEGIN mako_toml_scan_sect
    mov     x3, x1
.Ltm_ss_loop:
    cmp     x3, x2
    b.hs    .Ltm_ss_done
    ldrb    w4, [x0, x3]
    sub     w5, w4, #'A'
    cmp     w5, #26
    b.lo    .Ltm_ss_next
    sub     w5, w4, #'a'
    cmp     w5, #26
    b.lo    .Ltm_ss_next
    sub     w5, w4, #'0'
    cmp     w5, #10
    b.lo    .Ltm_ss_next
    cmp     w4, #'_'
    b.eq    .Ltm_ss_next
    cmp     w4, #'-'
    b.eq    .Ltm_ss_next
    cmp     w4, #'.'
    b.ne    .Ltm_ss_done
.Ltm_ss_next:
    add     x3, x3, #1
    b       .Ltm_ss_loop
.Ltm_ss_done:
    mov     x0, x3
    ret
FN_END mako_toml_scan_sect

/* 7. i64 mako_toml_scan_str(const u8 *buf, u64 start, u64 end, u64 quote)
 *   -> offset of closing quote in [start..end), or MAKO_ERR_INVALID (-1).
 * quote == '"' allows '\' escape pairs; quote == '\'' is literal. Rejects raw ctrl < 0x20 (!='\t').
 * Pure leaf. */
FN_BEGIN mako_toml_scan_str
    mov     x4, x1                      /* p = start */
.Ltm_st_loop:
    cmp     x4, x2
    b.hs    .Ltm_st_inv
    ldrb    w5, [x0, x4]
    cmp     x5, x3
    b.eq    .Ltm_st_ok
    cmp     x3, #'"'
    b.ne    .Ltm_st_chk_ctrl
    cmp     w5, #'\\'
    b.ne    .Ltm_st_chk_ctrl
    add     x6, x4, #1
    cmp     x6, x2
    b.hs    .Ltm_st_inv
    ldrb    w7, [x0, x6]
    cmp     w7, #0x20
    b.lo    .Ltm_st_inv
    add     x4, x4, #2
    b       .Ltm_st_loop
.Ltm_st_chk_ctrl:
    cmp     w5, #0x20
    b.hs    .Ltm_st_step
    cmp     w5, #'\t'
    b.ne    .Ltm_st_inv
.Ltm_st_step:
    add     x4, x4, #1
    b       .Ltm_st_loop
.Ltm_st_ok:
    mov     x0, x4
    ret
.Ltm_st_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_scan_str

/* 8. i64 mako_toml_parse_bool(const u8 *s, u64 len) -> 1 ("true"), 0 ("false"), or ERR_INVALID.
 * Strict TOML v1.0 lowercase booleans. Pure leaf. */
FN_BEGIN mako_toml_parse_bool
    cmp     x1, #4
    b.ne    .Ltm_pb_chk5
    ldr     w2, [x0]
    movz    w3, #0x7274                 /* "tr" */
    movk    w3, #0x6575, lsl #16        /* "ue" */
    cmp     w2, w3
    b.ne    .Ltm_pb_inv
    mov     x0, #1
    ret
.Ltm_pb_chk5:
    cmp     x1, #5
    b.ne    .Ltm_pb_inv
    ldr     w2, [x0]
    movz    w3, #0x6166                 /* "fa" */
    movk    w3, #0x736c, lsl #16        /* "ls" */
    cmp     w2, w3
    b.ne    .Ltm_pb_inv
    ldrb    w4, [x0, #4]
    cmp     w4, #'e'
    b.ne    .Ltm_pb_inv
    mov     x0, #0
    ret
.Ltm_pb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_parse_bool

/* 9. i64 mako_toml_parse_int(const u8 *s, u64 len, i64 *out)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW.
 * Parses TOML decimal signed i64 with optional '+'/'-' and '_' separators between digits.
 * Rejects leading zeros (except single '0'), leading/trailing/double '_', and i64 overflow. */
FN_BEGIN mako_toml_parse_int
    cbz     x1, .Ltm_pi_inv
    mov     x3, #0                      /* i = 0 */
    mov     x4, #0                      /* is_neg = 0 */
    ldrb    w5, [x0]
    cmp     w5, #'-'
    b.ne    .Ltm_pi_chk_plus
    mov     x4, #1
    mov     x3, #1
    b       .Ltm_pi_first
.Ltm_pi_chk_plus:
    cmp     w5, #'+'
    b.ne    .Ltm_pi_first
    mov     x3, #1
.Ltm_pi_first:
    cmp     x3, x1
    b.hs    .Ltm_pi_inv
    ldrb    w5, [x0, x3]
    sub     w6, w5, #'0'
    cmp     w6, #10
    b.hs    .Ltm_pi_inv
    add     x3, x3, #1
    cbnz    w6, .Ltm_pi_init_loop
    cmp     x3, x1                      /* leading '0' must be sole digit */
    b.ne    .Ltm_pi_inv
    str     xzr, [x2]
    mov     x0, #MAKO_OK
    ret
.Ltm_pi_init_loop:
    mov     x7, x6                      /* acc = first digit */
    mov     x8, #0                      /* prev_us = 0 */
    movz    x9, #0xcccc                 /* INT64_MAX / 10 = 0x0ccccccccccccccc */
    movk    x9, #0xcccc, lsl #16
    movk    x9, #0xcccc, lsl #32
    movk    x9, #0x0ccc, lsl #48
    add     x10, x4, #7                 /* max_last_digit = 7 + is_neg */
.Ltm_pi_loop:
    cmp     x3, x1
    b.hs    .Ltm_pi_done
    ldrb    w5, [x0, x3]
    cmp     w5, #'_'
    b.ne    .Ltm_pi_digit
    cbnz    x8, .Ltm_pi_inv             /* reject "__" */
    add     x11, x3, #1
    cmp     x11, x1
    b.hs    .Ltm_pi_inv                 /* reject trailing '_' */
    mov     x8, #1
    mov     x3, x11
    b       .Ltm_pi_loop
.Ltm_pi_digit:
    sub     w6, w5, #'0'
    cmp     w6, #10
    b.hs    .Ltm_pi_inv
    cmp     x7, x9
    b.hi    .Ltm_pi_ovf
    b.lo    .Ltm_pi_mul
    cmp     x6, x10
    b.hi    .Ltm_pi_ovf
.Ltm_pi_mul:
    add     x11, x7, x7, lsl #2         /* 5 * acc */
    lsl     x11, x11, #1                /* 10 * acc */
    add     x7, x11, x6                 /* 10 * acc + digit */
    mov     x8, #0
    add     x3, x3, #1
    b       .Ltm_pi_loop
.Ltm_pi_done:
    cbz     x4, .Ltm_pi_store
    neg     x7, x7
.Ltm_pi_store:
    str     x7, [x2]
    mov     x0, #MAKO_OK
    ret
.Ltm_pi_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Ltm_pi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_parse_int

/* 10. i64 mako_toml_parse_section(const u8 *buf, u64 off, u64 end, MakoTomlEntry *out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Precond: buf[off] == '['. */
FN_BEGIN mako_toml_parse_section
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* end */
    mov     x21, x3                     /* out */
    add     x1, x1, #1                  /* past '[' */
    bl      SYM(mako_env_skip_ws)
    mov     x22, x0                     /* name_start */
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_toml_scan_sect)
    sub     x23, x0, x22                /* name_len */
    cbz     x23, .Ltm_ps_inv
    cmp     x23, #TOML_MAX_SECT_LEN
    b.hi    .Ltm_ps_inv
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_env_skip_ws)
    mov     x24, x0                     /* pos at ']' */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_toml_peek)
    cmp     x0, #']'
    b.ne    .Ltm_ps_inv
    mov     x0, x19
    add     x1, x24, #1
    mov     x2, x20
    bl      SYM(mako_toml_check_trail)
    cbnz    x0, .Ltm_ps_inv
    mov     x1, x21                     /* out */
    mov     x2, x22                     /* name_start */
    mov     x3, x23                     /* name_len */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x4, #TOML_KIND_SECTION
    str     x4, [x1, #TOML_E_KIND]
    str     x2, [x1, #TOML_E_KEY_OFF]
    str     x3, [x1, #TOML_E_KEY_LEN]
    str     xzr, [x1, #TOML_E_VAL_OFF]
    str     xzr, [x1, #TOML_E_VAL_LEN]
    str     xzr, [x1, #TOML_E_NUM]
    mov     x0, #MAKO_OK
    ret
.Ltm_ps_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_parse_section

/* 11. i64 mako_toml_parse_key(const u8 *buf, u64 off, u64 end, u64 *klen_out, u64 *val_off_out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses bare key, optional ws, '=', optional ws. */
FN_BEGIN mako_toml_parse_key
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* key_off */
    mov     x21, x2                     /* end */
    mov     x22, x3                     /* klen_out */
    mov     x23, x4                     /* val_off_out */
    bl      SYM(mako_toml_scan_key)
    sub     x24, x0, x20                /* key_len */
    cbz     x24, .Ltm_pk2_inv
    cmp     x24, #TOML_MAX_KEY_LEN
    b.hi    .Ltm_pk2_inv
    mov     x1, x0
    mov     x0, x19
    mov     x2, x21
    bl      SYM(mako_env_skip_ws)
    mov     x20, x0                     /* eq_pos */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_toml_peek)
    cmp     x0, #'='
    b.ne    .Ltm_pk2_inv
    mov     x0, x19
    add     x1, x20, #1
    mov     x2, x21
    bl      SYM(mako_env_skip_ws)
    mov     x1, x22                     /* klen_out */
    mov     x2, x23                     /* val_off_out */
    mov     x3, x24                     /* key_len */
    mov     x4, x0                      /* val_off */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x3, [x1]
    str     x4, [x2]
    mov     x0, #MAKO_OK
    ret
.Ltm_pk2_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_parse_key

/* 12. i64 mako_toml_parse_string(const u8 *buf, u64 off, u64 end, u64 quote, MakoTomlEntry *out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Precond: off < end, quote in {'"', '\''}. */
FN_BEGIN mako_toml_parse_string
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* buf */
    add     x20, x1, #1                 /* val_start = off + 1 */
    mov     x21, x2                     /* end */
    mov     x22, x4                     /* out */
    mov     x1, x20
    bl      SYM(mako_toml_scan_str)
    cmp     x0, #0
    b.lt    .Ltm_str_inv
    sub     x23, x0, x20                /* val_len */
    cmp     x23, #TOML_MAX_VAL_LEN
    b.hi    .Ltm_str_inv
    add     x1, x0, #1                  /* past closing quote */
    mov     x0, x19
    mov     x2, x21
    bl      SYM(mako_toml_check_trail)
    cbnz    x0, .Ltm_str_inv
    mov     x1, x22                     /* out */
    mov     x2, x20                     /* val_start */
    mov     x3, x23                     /* val_len */
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x4, #TOML_KIND_STRING
    str     x4, [x1, #TOML_E_KIND]
    str     x2, [x1, #TOML_E_VAL_OFF]
    str     x3, [x1, #TOML_E_VAL_LEN]
    str     xzr, [x1, #TOML_E_NUM]
    mov     x0, #MAKO_OK
    ret
.Ltm_str_inv:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_parse_string

/* 13. i64 mako_toml_parse_scalar(const u8 *buf, u64 off, u64 end, MakoTomlEntry *out)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW. Parses unquoted bool or i64. */
FN_BEGIN mako_toml_parse_scalar
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48] = parsed i64 */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* off */
    mov     x21, x3                     /* out */
    bl      SYM(mako_toml_strip_comment)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_toml_trim_tail)
    sub     x22, x0, x20                /* val_len */
    cbz     x22, .Ltm_sc2_inv
    cmp     x22, #TOML_MAX_VAL_LEN
    b.hi    .Ltm_sc2_inv
    add     x0, x19, x20
    mov     x1, x22
    bl      SYM(mako_toml_parse_bool)
    cmp     x0, #0
    b.lt    .Ltm_sc2_int
    mov     x1, x21                     /* out */
    mov     x2, x20
    mov     x3, x22
    mov     x4, x0                      /* 0 or 1 */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x5, #TOML_KIND_BOOL
    str     x5, [x1, #TOML_E_KIND]
    str     x2, [x1, #TOML_E_VAL_OFF]
    str     x3, [x1, #TOML_E_VAL_LEN]
    str     x4, [x1, #TOML_E_NUM]
    mov     x0, #MAKO_OK
    ret
.Ltm_sc2_int:
    add     x0, x19, x20
    mov     x1, x22
    add     x2, sp, #48
    bl      SYM(mako_toml_parse_int)
    cbnz    x0, .Ltm_sc2_err
    ldr     x4, [sp, #48]
    mov     x1, x21                     /* out */
    mov     x2, x20
    mov     x3, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x5, #TOML_KIND_INT
    str     x5, [x1, #TOML_E_KIND]
    str     x2, [x1, #TOML_E_VAL_OFF]
    str     x3, [x1, #TOML_E_VAL_LEN]
    str     x4, [x1, #TOML_E_NUM]
    mov     x0, #MAKO_OK
    ret
.Ltm_sc2_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltm_sc2_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_toml_parse_scalar

/* 14. i64 mako_toml_parse_line(const u8 *buf, u64 start, u64 end, MakoTomlEntry *out)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_toml_parse_line
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp+56]=key_len, [sp+64]=val_off */
    mov     x19, x0                     /* buf */
    mov     x20, x3                     /* out */
    bl      SYM(mako_env_trim_cr)
    mov     x21, x0                     /* trimmed end */
    mov     x0, x19
    mov     x2, x21
    bl      SYM(mako_env_skip_ws)
    mov     x22, x0                     /* off */
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    bl      SYM(mako_toml_peek)
    cmp     x0, #0
    b.lt    .Ltm_pl_none
    cmp     x0, #'#'
    b.eq    .Ltm_pl_none
    cmp     x0, #'['
    b.ne    .Ltm_pl_kv
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    mov     x3, x20
    bl      SYM(mako_toml_parse_section)
    b       .Ltm_pl_ret
.Ltm_pl_none:
    mov     x1, x20
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     xzr, xzr, [x1, #TOML_E_KIND]
    stp     xzr, xzr, [x1, #TOML_E_KEY_LEN]
    stp     xzr, xzr, [x1, #TOML_E_VAL_LEN]
    mov     x0, #MAKO_OK
    ret
.Ltm_pl_kv:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    add     x3, sp, #56
    add     x4, sp, #64
    bl      SYM(mako_toml_parse_key)
    cbnz    x0, .Ltm_pl_ret
    ldr     x23, [sp, #64]              /* val_off */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_toml_peek)
    cmp     x0, #0
    b.lt    .Ltm_pl_inv
    mov     x3, x0                      /* quote or first scalar char */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    cmp     x3, #'"'
    b.eq    .Ltm_pl_str
    cmp     x3, #'\''
    b.eq    .Ltm_pl_str
    mov     x3, x20
    bl      SYM(mako_toml_parse_scalar)
    b       .Ltm_pl_fin
.Ltm_pl_str:
    mov     x4, x20
    bl      SYM(mako_toml_parse_string)
.Ltm_pl_fin:
    cbnz    x0, .Ltm_pl_ret
    ldr     x3, [sp, #56]               /* key_len */
    mov     x1, x20                     /* out */
    mov     x2, x22                     /* key_off */
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x2, x3, [x1, #TOML_E_KEY_OFF]
    mov     x0, #MAKO_OK
    ret
.Ltm_pl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltm_pl_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_toml_parse_line

/* 15. u64 mako_toml_classify_section(const u8 *name, u64 len) -> TOML_SECT_*. */
FN_BEGIN mako_toml_classify_section
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, L_tm_s_node)
    ADD_PAGEOFF(x2, L_tm_s_node)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_cs_root
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_tm_s_rpc)
    ADD_PAGEOFF(x2, L_tm_s_rpc)
    mov     x3, #3
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_cs_rpc
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_tm_s_metrics)
    ADD_PAGEOFF(x2, L_tm_s_metrics)
    mov     x3, #7
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_cs_met
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_tm_s_log)
    ADD_PAGEOFF(x2, L_tm_s_log)
    mov     x3, #3
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_cs_log
    mov     x0, #TOML_SECT_OTHER
    b       .Ltm_cs_ret
.Ltm_cs_root:
    mov     x0, #TOML_SECT_ROOT
    b       .Ltm_cs_ret
.Ltm_cs_rpc:
    mov     x0, #TOML_SECT_RPC
    b       .Ltm_cs_ret
.Ltm_cs_met:
    mov     x0, #TOML_SECT_METRICS
    b       .Ltm_cs_ret
.Ltm_cs_log:
    mov     x0, #TOML_SECT_LOG
.Ltm_cs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_toml_classify_section

/* 16. i64 mako_toml_apply_port(u64 *field_out, const MakoTomlEntry *e) -> MAKO_OK or ERR_INVALID.
 * Requires TOML_KIND_INT and signed value in [1..65535]. Pure leaf. */
FN_BEGIN mako_toml_apply_port
    ldr     x2, [x1, #TOML_E_KIND]
    cmp     x2, #TOML_KIND_INT
    b.ne    .Ltm_ap_inv
    ldr     x3, [x1, #TOML_E_NUM]
    cmp     x3, #1
    b.lt    .Ltm_ap_inv
    movz    x4, #65535
    cmp     x3, x4
    b.gt    .Ltm_ap_inv
    str     x3, [x0]
    mov     x0, #MAKO_OK
    ret
.Ltm_ap_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_apply_port

/* 17. i64 mako_toml_apply_node_num(MakoCliConfig *cfg, const u8 *buf, const MakoTomlEntry *e)
 *   -> 1 (handled), 0 (unknown key), or MAKO_ERR_INVALID. Handles numeric [node]/root keys. */
FN_BEGIN mako_toml_apply_node_num
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* cfg */
    mov     x20, x2                     /* e */
    ldr     x21, [x20, #TOML_E_KEY_OFF]
    add     x21, x1, x21                /* key_ptr */
    ldr     x22, [x20, #TOML_E_KEY_LEN] /* key_len */
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, L_tm_k_chain)
    ADD_PAGEOFF(x2, L_tm_k_chain)
    mov     x3, #8
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_an_chain
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, L_tm_k_http)
    ADD_PAGEOFF(x2, L_tm_k_http)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_an_http
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, L_tm_k_auth)
    ADD_PAGEOFF(x2, L_tm_k_auth)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_an_auth
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, L_tm_k_metp)
    ADD_PAGEOFF(x2, L_tm_k_metp)
    mov     x3, #12
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_an_met
    mov     x0, #0                      /* not matched */
    b       .Ltm_an_ret
.Ltm_an_chain:
    ldr     x8, [x20, #TOML_E_KIND]
    cmp     x8, #TOML_KIND_INT
    b.ne    .Ltm_an_inv
    ldr     x9, [x20, #TOML_E_NUM]
    cmp     x9, #0
    b.le    .Ltm_an_inv
    mov     x1, x19
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x9, [x1, #CLI_CFG_CHAIN_ID]
    mov     x0, #1
    ret
.Ltm_an_http:
    add     x0, x19, #CLI_CFG_HTTP_PORT
    b       .Ltm_an_port
.Ltm_an_auth:
    add     x0, x19, #CLI_CFG_AUTH_PORT
    b       .Ltm_an_port
.Ltm_an_met:
    add     x0, x19, #CLI_CFG_METRICS_PORT
.Ltm_an_port:
    mov     x1, x20
    bl      SYM(mako_toml_apply_port)
    cbnz    x0, .Ltm_an_inv
    mov     x0, #1
    b       .Ltm_an_ret
.Ltm_an_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltm_an_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_toml_apply_node_num

/* 17b. i64 mako_toml_apply_str(u64 *pair_out, const u8 *buf, const MakoTomlEntry *e)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Stores (buf+val_off, val_len) if STRING & len<=256. Leaf. */
FN_BEGIN mako_toml_apply_str
    ldr     x3, [x2, #TOML_E_KIND]
    cmp     x3, #TOML_KIND_STRING
    b.ne    .Ltm_astr_inv
    ldr     x4, [x2, #TOML_E_VAL_LEN]
    cmp     x4, #CLI_MAX_ARG_LEN
    b.hi    .Ltm_astr_inv
    ldr     x5, [x2, #TOML_E_VAL_OFF]
    add     x5, x1, x5
    stp     x5, x4, [x0]
    mov     x0, #MAKO_OK
    ret
.Ltm_astr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_apply_str

/* 17c. i64 mako_toml_apply_flag(u64 *flags_io, u64 bit, const MakoTomlEntry *e)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Sets or clears `bit` from a BOOL entry. Pure leaf. */
FN_BEGIN mako_toml_apply_flag
    ldr     x3, [x2, #TOML_E_KIND]
    cmp     x3, #TOML_KIND_BOOL
    b.ne    .Ltm_af_inv
    ldr     x4, [x2, #TOML_E_NUM]
    ldr     x5, [x0]
    bic     x6, x5, x1
    orr     x7, x5, x1
    cmp     x4, #0
    csel    x5, x6, x7, eq
    str     x5, [x0]
    mov     x0, #MAKO_OK
    ret
.Ltm_af_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_apply_flag

/* 17d. i64 mako_toml_apply_log_lvl(u64 *lvl_out, const u8 *buf, const MakoTomlEntry *e)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses STRING log level into *lvl_out. */
FN_BEGIN mako_toml_apply_log_lvl
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    ldr     x8, [x2, #TOML_E_KIND]
    cmp     x8, #TOML_KIND_STRING
    b.ne    .Ltm_al_inv
    mov     x19, x0
    ldr     x0, [x2, #TOML_E_VAL_OFF]
    add     x0, x1, x0
    ldr     x1, [x2, #TOML_E_VAL_LEN]
    bl      SYM(mako_env_parse_log_level)
    cmp     x0, #0
    b.lt    .Ltm_al_inv
    mov     x1, x19
    mov     x2, x0
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Ltm_al_inv:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_toml_apply_log_lvl

/* 18. i64 mako_toml_apply_node_misc(MakoCliConfig *cfg, const u8 *buf, const MakoTomlEntry *e)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Handles datadir/jwt_secret/sequencer/dev/log_level. */
FN_BEGIN mako_toml_apply_node_misc
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* buf */
    mov     x21, x2                     /* e */
    ldr     x22, [x21, #TOML_E_KEY_OFF]
    add     x22, x20, x22               /* key_ptr */
    ldr     x23, [x21, #TOML_E_KEY_LEN] /* key_len */
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_ddir)
    ADD_PAGEOFF(x2, L_tm_k_ddir)
    mov     x3, #7
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_am_ddir
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_jwt)
    ADD_PAGEOFF(x2, L_tm_k_jwt)
    mov     x3, #10
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_am_jwt
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_seq)
    ADD_PAGEOFF(x2, L_tm_k_seq)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_am_seq
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_dev)
    ADD_PAGEOFF(x2, L_tm_k_dev)
    mov     x3, #3
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_am_dev
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_logl)
    ADD_PAGEOFF(x2, L_tm_k_logl)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_am_logl
    mov     x0, #MAKO_OK
    b       .Ltm_am_ret
.Ltm_am_ddir:
    add     x0, x19, #CLI_CFG_DATADIR_PTR
    b       .Ltm_am_str
.Ltm_am_jwt:
    add     x0, x19, #CLI_CFG_JWT_PTR
.Ltm_am_str:
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_toml_apply_str)
    b       .Ltm_am_ret
.Ltm_am_seq:
    mov     x1, #CLI_FLAG_SEQUENCER
    b       .Ltm_am_flag
.Ltm_am_dev:
    mov     x1, #CLI_FLAG_DEV
.Ltm_am_flag:
    add     x0, x19, #CLI_CFG_FLAGS
    mov     x2, x21
    bl      SYM(mako_toml_apply_flag)
    b       .Ltm_am_ret
.Ltm_am_logl:
    add     x0, x19, #CLI_CFG_LOG_LEVEL
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_toml_apply_log_lvl)
.Ltm_am_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_toml_apply_node_misc

/* 19. i64 mako_toml_apply_subsect(MakoCliConfig *cfg, u64 sect, const u8 *buf,
 *                                 const MakoTomlEntry *e) -> MAKO_OK or MAKO_ERR_INVALID.
 * Applies keys under [rpc], [metrics], and [log]. */
FN_BEGIN mako_toml_apply_subsect
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* cfg */
    mov     x20, x2                     /* buf */
    mov     x21, x3                     /* e */
    ldr     x22, [x21, #TOML_E_KEY_OFF]
    add     x22, x20, x22               /* key_ptr */
    ldr     x23, [x21, #TOML_E_KEY_LEN] /* key_len */
    cmp     x1, #TOML_SECT_RPC
    b.eq    .Ltm_as_rpc
    cmp     x1, #TOML_SECT_METRICS
    b.eq    .Ltm_as_met
    cmp     x1, #TOML_SECT_LOG
    b.eq    .Ltm_as_log
    b       .Ltm_as_ok
.Ltm_as_rpc:
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_http)
    ADD_PAGEOFF(x2, L_tm_k_http)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_as_http
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_auth)
    ADD_PAGEOFF(x2, L_tm_k_auth)
    mov     x3, #9
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_as_auth
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_jwt)
    ADD_PAGEOFF(x2, L_tm_k_jwt)
    mov     x3, #10
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Ltm_as_jwt
    b       .Ltm_as_ok
.Ltm_as_http:
    add     x0, x19, #CLI_CFG_HTTP_PORT
    b       .Ltm_as_port
.Ltm_as_auth:
    add     x0, x19, #CLI_CFG_AUTH_PORT
    b       .Ltm_as_port
.Ltm_as_jwt:
    add     x0, x19, #CLI_CFG_JWT_PTR
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_toml_apply_str)
    b       .Ltm_as_ret
.Ltm_as_met:
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_port)
    ADD_PAGEOFF(x2, L_tm_k_port)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbz     x0, .Ltm_as_ok
    add     x0, x19, #CLI_CFG_METRICS_PORT
.Ltm_as_port:
    mov     x1, x21
    bl      SYM(mako_toml_apply_port)
    b       .Ltm_as_ret
.Ltm_as_log:
    mov     x0, x22
    mov     x1, x23
    ADR_PAGE(x2, L_tm_k_level)
    ADD_PAGEOFF(x2, L_tm_k_level)
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbz     x0, .Ltm_as_ok
    add     x0, x19, #CLI_CFG_LOG_LEVEL
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_toml_apply_log_lvl)
    b       .Ltm_as_ret
.Ltm_as_ok:
    mov     x0, #MAKO_OK
.Ltm_as_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_toml_apply_subsect

/* 20. i64 mako_toml_apply_entry(MakoCliConfig *cfg, u64 sect, const u8 *buf,
 *                               const MakoTomlEntry *e) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_toml_apply_entry
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    cmp     x1, #TOML_SECT_ROOT
    b.ne    .Ltm_ae_sub
    mov     x19, x0                     /* cfg */
    mov     x20, x2                     /* buf */
    mov     x21, x3                     /* e */
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_toml_apply_node_num)
    cmp     x0, #0
    b.lt    .Ltm_ae_ret
    cbnz    x0, .Ltm_ae_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_toml_apply_node_misc)
    b       .Ltm_ae_ret
.Ltm_ae_sub:
    bl      SYM(mako_toml_apply_subsect)
    b       .Ltm_ae_ret
.Ltm_ae_ok:
    mov     x0, #MAKO_OK
.Ltm_ae_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_toml_apply_entry

/* 21. i64 mako_toml_file_step(const u8 *buf, u64 len, u64 *off_io, u64 *sect_io,
 *                             MakoCliConfig *cfg) -> MAKO_OK or err.
 * Processes one line of a TOML document and advances *off_io. Precond: *off_io < len. */
FN_BEGIN mako_toml_file_step
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..111] = MakoTomlEntry (48 bytes) */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* off_io */
    mov     x22, x3                     /* sect_io */
    mov     x23, x4                     /* cfg */
    ldr     x24, [x21]                  /* off */
    mov     x2, x24
    bl      SYM(mako_env_find_eol)
    cmp     x0, x20
    add     x8, x0, #1
    csel    x8, x8, x20, lo             /* next_off = min(eol + 1, len) */
    str     x8, [x21]
    mov     x2, x0                      /* eol */
    mov     x0, x19
    mov     x1, x24                     /* start */
    add     x3, sp, #64                 /* &entry */
    bl      SYM(mako_toml_parse_line)
    cbnz    x0, .Ltm_fs_ret
    ldr     x8, [sp, #(64 + TOML_E_KIND)]
    cbz     x8, .Ltm_fs_ok
    cmp     x8, #TOML_KIND_SECTION
    b.ne    .Ltm_fs_kv
    ldr     x0, [sp, #(64 + TOML_E_KEY_OFF)]
    add     x0, x19, x0
    ldr     x1, [sp, #(64 + TOML_E_KEY_LEN)]
    bl      SYM(mako_toml_classify_section)
    mov     x1, x22
    mov     x2, x0
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Ltm_fs_kv:
    mov     x0, x23                     /* cfg */
    ldr     x1, [x22]                   /* sect */
    mov     x2, x19                     /* buf */
    add     x3, sp, #64                 /* &entry */
    bl      SYM(mako_toml_apply_entry)
    b       .Ltm_fs_ret
.Ltm_fs_ok:
    mov     x0, #MAKO_OK
.Ltm_fs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_toml_file_step

/* 22. i64 mako_toml_parse_file(const u8 *buf, u64 len, MakoCliConfig *cfg)
 *   -> MAKO_OK, MAKO_ERR_INVALID, MAKO_ERR_OVERFLOW, or MAKO_ERR_BOUNDS (> TOML_MAX_LINES). */
FN_BEGIN mako_toml_parse_file
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48] = off, [sp+56] = sect */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* cfg */
    mov     x22, #0                     /* lines = 0 */
    str     xzr, [sp, #48]              /* off = 0 */
    str     xzr, [sp, #56]              /* sect = TOML_SECT_ROOT (0) */
.Ltm_pf_loop:
    ldr     x8, [sp, #48]
    cmp     x8, x20
    b.hs    .Ltm_pf_ok
    cmp     x22, #TOML_MAX_LINES
    b.hs    .Ltm_pf_bnd
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #56
    mov     x4, x21
    bl      SYM(mako_toml_file_step)
    cbnz    x0, .Ltm_pf_ret
    add     x22, x22, #1
    b       .Ltm_pf_loop
.Ltm_pf_ok:
    mov     x0, #MAKO_OK
    b       .Ltm_pf_ret
.Ltm_pf_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Ltm_pf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_toml_parse_file

SECTION_RODATA
L_tm_s_node:    .ascii "node"
L_tm_s_rpc:     .ascii "rpc"
L_tm_s_metrics: .ascii "metrics"
L_tm_s_log:     .ascii "log"
L_tm_k_chain:   .ascii "chain_id"
L_tm_k_http:    .ascii "http_port"
L_tm_k_auth:    .ascii "auth_port"
L_tm_k_metp:    .ascii "metrics_port"
L_tm_k_ddir:    .ascii "datadir"
L_tm_k_jwt:     .ascii "jwt_secret"
L_tm_k_seq:     .ascii "sequencer"
L_tm_k_dev:     .ascii "dev"
L_tm_k_logl:    .ascii "log_level"
L_tm_k_port:    .ascii "port"
L_tm_k_level:   .ascii "level"
