/* Zero-alloc KEY=VALUE env/config file parser & MAKO_* MakoCliConfig overrides in AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "cli_defs.inc"

.text

/* 1. u64 mako_env_is_key_char(u64 ch, u64 is_first) -> 1 iff valid POSIX env key char.
 * First char: [A-Za-z_]; subsequent: [A-Za-z0-9_]. Pure leaf. */
FN_BEGIN mako_env_is_key_char
    sub     x2, x0, #'A'
    cmp     x2, #26
    b.lo    .Lev_kc_yes
    sub     x2, x0, #'a'
    cmp     x2, #26
    b.lo    .Lev_kc_yes
    cmp     x0, #'_'
    b.eq    .Lev_kc_yes
    cbnz    x1, .Lev_kc_no
    sub     x2, x0, #'0'
    cmp     x2, #10
    b.lo    .Lev_kc_yes
.Lev_kc_no:
    mov     x0, #0
    ret
.Lev_kc_yes:
    mov     x0, #1
    ret
FN_END mako_env_is_key_char

/* 2. i64 mako_env_parse_bool(const u8 *s, u64 len) -> 1 (true/1/yes/on), 0 (false/0/no/off),
 *    or MAKO_ERR_INVALID. */
FN_BEGIN mako_env_parse_bool
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    cmp     x20, #1
    b.ne    .Lev_pb_w
    ldrb    w8, [x19, #0]
    cmp     w8, #'1'
    b.eq    .Lev_pb_t
    cmp     w8, #'0'
    b.eq    .Lev_pb_f
    b       .Lev_pb_inv
.Lev_pb_w:
    ADR_PAGE(x2, L_env_true)
    ADD_PAGEOFF(x2, L_env_true)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_pb_t
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_yes)
    ADD_PAGEOFF(x2, L_env_yes)
    mov     x3, #3
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_pb_t
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_on)
    ADD_PAGEOFF(x2, L_env_on)
    mov     x3, #2
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_pb_t
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_false)
    ADD_PAGEOFF(x2, L_env_false)
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_pb_f
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_no)
    ADD_PAGEOFF(x2, L_env_no)
    mov     x3, #2
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_pb_f
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_off)
    ADD_PAGEOFF(x2, L_env_off)
    mov     x3, #3
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_pb_f
.Lev_pb_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lev_pb_ret
.Lev_pb_t:
    mov     x0, #1
    b       .Lev_pb_ret
.Lev_pb_f:
    mov     x0, #0
.Lev_pb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_env_parse_bool

/* 3. i64 mako_env_parse_log_level(const u8 *s, u64 len) -> LOG_LEVEL_* (0..4) or ERR_INVALID. */
FN_BEGIN mako_env_parse_log_level
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, L_env_lvl_err)
    ADD_PAGEOFF(x2, L_env_lvl_err)
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_ll_err
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_lvl_wrn)
    ADD_PAGEOFF(x2, L_env_lvl_wrn)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_ll_wrn
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_lvl_inf)
    ADD_PAGEOFF(x2, L_env_lvl_inf)
    mov     x3, #4
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_ll_inf
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_lvl_dbg)
    ADD_PAGEOFF(x2, L_env_lvl_dbg)
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_ll_dbg
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_env_lvl_trc)
    ADD_PAGEOFF(x2, L_env_lvl_trc)
    mov     x3, #5
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_ll_trc
    mov     x0, #MAKO_ERR_INVALID
    b       .Lev_ll_ret
.Lev_ll_err:
    mov     x0, #LOG_LEVEL_ERROR
    b       .Lev_ll_ret
.Lev_ll_wrn:
    mov     x0, #LOG_LEVEL_WARN
    b       .Lev_ll_ret
.Lev_ll_inf:
    mov     x0, #LOG_LEVEL_INFO
    b       .Lev_ll_ret
.Lev_ll_dbg:
    mov     x0, #LOG_LEVEL_DEBUG
    b       .Lev_ll_ret
.Lev_ll_trc:
    mov     x0, #LOG_LEVEL_TRACE
.Lev_ll_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_env_parse_log_level

/* 4. i64 mako_env_parse_port(const u8 *s, u64 len, u64 *port_out)
 *      -> MAKO_OK (1..=65535) or MAKO_ERR_INVALID. */
FN_BEGIN mako_env_parse_port
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp+24] = parsed u64 */
    mov     x19, x2                     /* port_out */
    add     x2, sp, #24
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lev_pp_inv
    ldr     x8, [sp, #24]
    cbz     x8, .Lev_pp_inv
    movz    x9, #65535
    cmp     x8, x9
    b.hi    .Lev_pp_inv
    mov     x1, x19
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x8, [x1]
    mov     x0, #MAKO_OK
    ret
.Lev_pp_inv:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_env_parse_port

/* 5. u64 mako_env_find_eol(const u8 *buf, u64 len, u64 off) -> offset of '\n' or len. Leaf. */
FN_BEGIN mako_env_find_eol
    mov     x3, x2
.Lev_fe_loop:
    cmp     x3, x1
    b.hs    .Lev_fe_done
    ldrb    w4, [x0, x3]
    cmp     w4, #10                     /* '\n' */
    b.eq    .Lev_fe_done
    add     x3, x3, #1
    b       .Lev_fe_loop
.Lev_fe_done:
    mov     x0, x3
    ret
FN_END mako_env_find_eol

/* 5b. u64 mako_env_skip_ws(const u8 *buf, u64 off, u64 end) -> first non-' '/'\t' in [off..end]. */
FN_BEGIN mako_env_skip_ws
    mov     x3, x1
.Lev_sw_loop:
    cmp     x3, x2
    b.hs    .Lev_sw_done
    ldrb    w4, [x0, x3]
    cmp     w4, #' '
    b.eq    .Lev_sw_next
    cmp     w4, #'\t'
    b.ne    .Lev_sw_done
.Lev_sw_next:
    add     x3, x3, #1
    b       .Lev_sw_loop
.Lev_sw_done:
    mov     x0, x3
    ret
FN_END mako_env_skip_ws

/* 5c. u64 mako_env_trim_cr(const u8 *buf, u64 start, u64 end) -> end-1 if '\r' else end. Leaf. */
FN_BEGIN mako_env_trim_cr
    cmp     x2, x1
    b.ls    .Lev_tc_ret
    sub     x3, x2, #1
    ldrb    w4, [x0, x3]
    cmp     w4, #13
    csel    x2, x3, x2, eq
.Lev_tc_ret:
    mov     x0, x2
    ret
FN_END mako_env_trim_cr

/* 5d. u64 mako_env_is_comment(const u8 *buf, u64 off, u64 end) -> 1 if blank or '#'. Leaf. */
FN_BEGIN mako_env_is_comment
    cmp     x1, x2
    b.hs    .Lev_ic_yes
    ldrb    w3, [x0, x1]
    cmp     w3, #'#'
    b.eq    .Lev_ic_yes
    mov     x0, #0
    ret
.Lev_ic_yes:
    mov     x0, #1
    ret
FN_END mako_env_is_comment

/* 6. i64 mako_env_parse_val(const u8 *buf, u64 start, u64 end, u64 *voff_out, u64 *vlen_out)
 *      -> MAKO_OK or MAKO_ERR_INVALID.
 * Supports unquoted (trims trailing spaces/tabs) or double-quoted "..." values; rejects
 * control chars (< 0x20) and values exceeding ENV_MAX_VAL_LEN (256). Pure leaf. */
FN_BEGIN mako_env_parse_val
    /* Trim leading spaces/tabs */
    mov     x5, x1
.Lev_pv_lws:
    cmp     x5, x2
    b.hs    .Lev_pv_trim_r
    ldrb    w6, [x0, x5]
    cmp     w6, #' '
    b.eq    .Lev_pv_lws_n
    cmp     w6, #'\t'
    b.ne    .Lev_pv_trim_r
.Lev_pv_lws_n:
    add     x5, x5, #1
    b       .Lev_pv_lws
.Lev_pv_trim_r:
    mov     x7, x2
.Lev_pv_rws:
    cmp     x7, x5
    b.ls    .Lev_pv_quote
    sub     x8, x7, #1
    ldrb    w6, [x0, x8]
    cmp     w6, #' '
    b.eq    .Lev_pv_rws_n
    cmp     w6, #'\t'
    b.ne    .Lev_pv_quote
.Lev_pv_rws_n:
    mov     x7, x8
    b       .Lev_pv_rws
.Lev_pv_quote:
    cmp     x5, x7
    b.hs    .Lev_pv_check
    ldrb    w6, [x0, x5]
    cmp     w6, #'"'
    b.ne    .Lev_pv_check
    sub     x8, x7, x5
    cmp     x8, #2
    b.lo    .Lev_pv_inv                 /* lone '"' unclosed */
    sub     x8, x7, #1
    ldrb    w6, [x0, x8]
    cmp     w6, #'"'
    b.ne    .Lev_pv_inv                 /* missing closing '"' */
    add     x5, x5, #1
    mov     x7, x8
.Lev_pv_check:
    sub     x8, x7, x5
    cmp     x8, #ENV_MAX_VAL_LEN
    b.hi    .Lev_pv_inv
    /* Reject control characters (< 0x20) or DEL (0x7F) */
    mov     x9, x5
.Lev_pv_ctl:
    cmp     x9, x7
    b.hs    .Lev_pv_ok
    ldrb    w6, [x0, x9]
    cmp     w6, #0x20
    b.lo    .Lev_pv_inv
    cmp     w6, #0x7F
    b.eq    .Lev_pv_inv
    add     x9, x9, #1
    b       .Lev_pv_ctl
.Lev_pv_ok:
    str     x5, [x3]
    str     x8, [x4]
    mov     x0, #MAKO_OK
    ret
.Lev_pv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_env_parse_val

/* 7. i64 mako_env_parse_key(const u8 *buf, u64 start, u64 end, u64 *klen_out)
 *      -> offset of '=' (in start+1..end-1) or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_env_parse_key
    mov     x4, x1                      /* pos */
.Lev_pk_loop:
    cmp     x4, x2
    b.hs    .Lev_pk_inv                 /* no '=' before EOL */
    ldrb    w5, [x0, x4]
    cmp     w5, #'='
    b.eq    .Lev_pk_eq
    sub     x6, x4, x1                  /* klen so far */
    cmp     x6, #ENV_MAX_KEY_LEN
    b.hs    .Lev_pk_inv
    /* Inline POSIX key char check: first [A-Za-z_], rest [A-Za-z0-9_] */
    sub     w7, w5, #'A'
    cmp     w7, #26
    b.lo    .Lev_pk_nxt
    sub     w7, w5, #'a'
    cmp     w7, #26
    b.lo    .Lev_pk_nxt
    cmp     w5, #'_'
    b.eq    .Lev_pk_nxt
    cbz     x6, .Lev_pk_inv             /* digit disallowed at index 0 */
    sub     w7, w5, #'0'
    cmp     w7, #10
    b.hs    .Lev_pk_inv
.Lev_pk_nxt:
    add     x4, x4, #1
    b       .Lev_pk_loop
.Lev_pk_eq:
    sub     x6, x4, x1
    cbz     x6, .Lev_pk_inv             /* empty key before '=' */
    str     x6, [x3]
    mov     x0, x4
    ret
.Lev_pk_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_env_parse_key

/* 8. i64 mako_env_parse_line(const u8 *buf, u64 len, u64 off, MakoEnvEntry *out, u64 *next_out)
 *      -> 1 (parsed KEY=VALUE), 0 (blank/comment line), or MAKO_ERR_INVALID. */
FN_BEGIN mako_env_parse_line
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=klen, [sp+72]=voff, [sp+80]=vlen */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* off */
    mov     x22, x3                     /* out */
    mov     x23, x4                     /* next_out */
    cmp     x21, x20
    b.hs    .Lev_pl_inv
    bl      SYM(mako_env_find_eol)      /* x0 = eol in [off..len] */
    mov     x24, x0                     /* eol */
    /* next_off = (eol < len) ? eol + 1 : len (strictly > off since off < len) */
    cmp     x24, x20
    add     x8, x24, #1
    csel    x8, x8, x20, lo
    mov     x20, x8                     /* x20 = next_off */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_env_trim_cr)
    mov     x24, x0                     /* line_end */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_env_skip_ws)
    mov     x21, x0
    mov     x0, x19
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_env_is_comment)
    cbnz    x0, .Lev_pl_blank
    /* Parse KEY= */
    mov     x0, x19
    mov     x1, x21                     /* key_off */
    mov     x2, x24                     /* line_end */
    add     x3, sp, #64                 /* &klen */
    bl      SYM(mako_env_parse_key)
    cmp     x0, #0
    b.lt    .Lev_pl_inv
    /* Parse VALUE starting at eq_pos + 1 */
    add     x1, x0, #1
    mov     x0, x19
    mov     x2, x24
    add     x3, sp, #72                 /* &voff */
    add     x4, sp, #80                 /* &vlen */
    bl      SYM(mako_env_parse_val)
    cbnz    x0, .Lev_pl_inv
    /* Load results into regs, restore frame, then write out & next_out */
    mov     x1, x21                     /* key_off */
    ldr     x2, [sp, #64]               /* key_len */
    ldp     x3, x4, [sp, #72]           /* val_off, val_len */
    mov     x5, x22                     /* out */
    mov     x6, x23                     /* next_out */
    mov     x7, x20                     /* next_off */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x1, x2, [x5, #ENV_KEY_OFF]
    stp     x3, x4, [x5, #ENV_VAL_OFF]
    str     x7, [x6]
    mov     x0, #1
    ret
.Lev_pl_blank:
    mov     x6, x23
    mov     x7, x20
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x7, [x6]
    mov     x0, #0
    ret
.Lev_pl_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_env_parse_line

/* 9. i64 mako_env_apply_num_kv(MakoCliConfig *cfg, const u8 *k, u64 kl, const u8 *v, u64 vl)
 *      -> 1 (matched & applied), 0 (unknown key), or MAKO_ERR_INVALID. */
FN_BEGIN mako_env_apply_num_kv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64] = parsed u64 */
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* k */
    mov     x21, x2                     /* kl */
    mov     x22, x3                     /* v */
    mov     x23, x4                     /* vl */
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_chain)
    ADD_PAGEOFF(x2, L_ek_chain)
    mov     x3, #13
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_an_chain
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_http)
    ADD_PAGEOFF(x2, L_ek_http)
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    mov     x24, #CLI_CFG_HTTP_PORT
    cbnz    x0, .Lev_an_port
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_auth)
    ADD_PAGEOFF(x2, L_ek_auth)
    mov     x3, #17
    bl      SYM(mako_cli_match_word)
    mov     x24, #CLI_CFG_AUTH_PORT
    cbnz    x0, .Lev_an_port
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_met)
    ADD_PAGEOFF(x2, L_ek_met)
    mov     x3, #17
    bl      SYM(mako_cli_match_word)
    mov     x24, #CLI_CFG_METRICS_PORT
    cbnz    x0, .Lev_an_port
    mov     x0, #0
    b       .Lev_an_ret
.Lev_an_chain:
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #64
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lev_an_inv
    ldr     x8, [sp, #64]
    cbz     x8, .Lev_an_inv
    mov     x1, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x8, [x1, #CLI_CFG_CHAIN_ID]
    mov     x0, #1
    ret
.Lev_an_port:
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #64
    bl      SYM(mako_env_parse_port)
    cbnz    x0, .Lev_an_inv
    ldr     x8, [sp, #64]
    mov     x1, x19
    mov     x2, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x8, [x1, x2]
    mov     x0, #1
    ret
.Lev_an_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lev_an_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_env_apply_num_kv

/* 10. i64 mako_env_apply_str_kv(MakoCliConfig *cfg, const u8 *k, u64 kl, const u8 *v, u64 vl)
 *       -> 1 (matched & applied), 0 (unknown key), or MAKO_ERR_INVALID. */
FN_BEGIN mako_env_apply_str_kv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* k */
    mov     x21, x2                     /* kl */
    mov     x22, x3                     /* v */
    mov     x23, x4                     /* vl */
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_log)
    ADD_PAGEOFF(x2, L_ek_log)
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    cbnz    x0, .Lev_as_log
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_data)
    ADD_PAGEOFF(x2, L_ek_data)
    mov     x3, #12
    bl      SYM(mako_cli_match_word)
    mov     x24, #CLI_CFG_DATADIR_PTR
    cbnz    x0, .Lev_as_path
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_jwt)
    ADD_PAGEOFF(x2, L_ek_jwt)
    mov     x3, #15
    bl      SYM(mako_cli_match_word)
    mov     x24, #CLI_CFG_JWT_PTR
    cbnz    x0, .Lev_as_path
    mov     x0, #0
    b       .Lev_as_ret
.Lev_as_log:
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_env_parse_log_level)
    cmp     x0, #0
    b.lt    .Lev_as_ret
    mov     x8, x0
    mov     x1, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x8, [x1, #CLI_CFG_LOG_LEVEL]
    mov     x0, #1
    ret
.Lev_as_path:
    cbz     x23, .Lev_as_inv
    cmp     x23, #ENV_MAX_VAL_LEN
    b.hi    .Lev_as_inv
    mov     x1, x19
    mov     x2, x24
    mov     x3, x22
    mov     x4, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    add     x1, x1, x2
    stp     x3, x4, [x1]
    mov     x0, #1
    ret
.Lev_as_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lev_as_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_env_apply_str_kv

/* 10b. i64 mako_env_apply_flag_kv(MakoCliConfig *cfg, const u8 *k, u64 kl, const u8 *v, u64 vl)
 *       -> 1 (matched & applied), 0 (unknown key), or MAKO_ERR_INVALID. */
FN_BEGIN mako_env_apply_flag_kv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_seq)
    ADD_PAGEOFF(x2, L_ek_seq)
    mov     x3, #14
    bl      SYM(mako_cli_match_word)
    mov     x24, #CLI_FLAG_SEQUENCER
    cbnz    x0, .Lev_af_set
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, L_ek_dev)
    ADD_PAGEOFF(x2, L_ek_dev)
    mov     x3, #8
    bl      SYM(mako_cli_match_word)
    mov     x24, #CLI_FLAG_DEV
    cbnz    x0, .Lev_af_set
    mov     x0, #0
    b       .Lev_af_ret
.Lev_af_set:
    mov     x0, x22
    mov     x1, x23
    bl      SYM(mako_env_parse_bool)
    cmp     x0, #0
    b.lt    .Lev_af_ret
    ldr     x8, [x19, #CLI_CFG_FLAGS]
    bic     x9, x8, x24
    orr     x10, x8, x24
    cmp     x0, #0
    csel    x8, x10, x9, ne
    mov     x1, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x8, [x1, #CLI_CFG_FLAGS]
    mov     x0, #1
    ret
.Lev_af_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_env_apply_flag_kv

/* 11. i64 mako_env_apply_kv(MakoCliConfig *cfg, const u8 *k, u64 kl, const u8 *v, u64 vl)
 *       -> 1 (applied), 0 (ignored unknown key), or MAKO_ERR_INVALID. */
FN_BEGIN mako_env_apply_kv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    bl      SYM(mako_env_apply_num_kv)
    cbnz    x0, .Lev_ak_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_env_apply_str_kv)
    cbnz    x0, .Lev_ak_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_env_apply_flag_kv)
.Lev_ak_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_env_apply_kv

/* 12. i64 mako_env_file_step(const u8 *buf, u64 len, u64 off, MakoCliConfig *cfg, u64 *next_out)
 *       -> 1 (override applied), 0 (blank/comment/ignored), or MAKO_ERR_INVALID. */
FN_BEGIN mako_env_file_step
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..63] = MakoEnvEntry (32B) */
    mov     x19, x0                     /* buf */
    mov     x20, x3                     /* cfg */
    add     x3, sp, #32
    /* x4 = next_out already */
    bl      SYM(mako_env_parse_line)
    cmp     x0, #1
    b.ne    .Lev_fs_ret
    ldp     x8, x2, [sp, #(32 + ENV_KEY_OFF)]  /* k_off, k_len */
    ldp     x9, x4, [sp, #(32 + ENV_VAL_OFF)]  /* v_off, v_len */
    mov     x0, x20
    add     x1, x19, x8
    add     x3, x19, x9
    bl      SYM(mako_env_apply_kv)
.Lev_fs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_env_file_step

/* 13. i64 mako_env_parse_file(const u8 *buf, u64 len, MakoCliConfig *cfg, u64 *applied_out)
 *       -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS (> ENV_MAX_LINES). */
FN_BEGIN mako_env_parse_file
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64] = next_off */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x21, x2                     /* cfg */
    mov     x22, x3                     /* applied_out */
    mov     x23, #0                     /* off */
    mov     x24, #0                     /* applied count */
    str     xzr, [sp, #72]              /* line count */
.Lev_pf_loop:
    cmp     x23, x20
    b.hs    .Lev_pf_ok
    ldr     x8, [sp, #72]
    cmp     x8, #ENV_MAX_LINES
    b.hs    .Lev_pf_bds
    add     x8, x8, #1
    str     x8, [sp, #72]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x21
    add     x4, sp, #64
    bl      SYM(mako_env_file_step)
    cmp     x0, #0
    b.lt    .Lev_pf_ret
    add     x24, x24, x0                /* applied += 0 or 1 */
    ldr     x23, [sp, #64]
    b       .Lev_pf_loop
.Lev_pf_ok:
    mov     x1, x22
    mov     x2, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lev_pf_bds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lev_pf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_env_parse_file

SECTION_RODATA
L_env_true:      .ascii "true"
L_env_false:     .ascii "false"
L_env_yes:       .ascii "yes"
L_env_no:        .ascii "no"
L_env_on:        .ascii "on"
L_env_off:       .ascii "off"
L_env_lvl_err:   .ascii "error"
L_env_lvl_wrn:   .ascii "warn"
L_env_lvl_inf:   .ascii "info"
L_env_lvl_dbg:   .ascii "debug"
L_env_lvl_trc:   .ascii "trace"
L_ek_chain:      .ascii "MAKO_CHAIN_ID"
L_ek_http:       .ascii "MAKO_HTTP_PORT"
L_ek_auth:       .ascii "MAKO_AUTHRPC_PORT"
L_ek_met:        .ascii "MAKO_METRICS_PORT"
L_ek_log:        .ascii "MAKO_LOG_LEVEL"
L_ek_data:       .ascii "MAKO_DATADIR"
L_ek_jwt:        .ascii "MAKO_JWT_SECRET"
L_ek_seq:        .ascii "MAKO_SEQUENCER"
L_ek_dev:        .ascii "MAKO_DEV"
