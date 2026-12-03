/* Zero-alloc Fetch CORS Origin allowlist & OPTIONS preflight middleware in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

.text

/* 1. u64 mako_cors_origin_valid(const u8 *orig, u64 len) -> 1 iff safe http(s):// origin.
 * Rejects CR/LF/CTL/space/comma/semicolon/wildcard and non-http(s) schemes. Pure leaf. */
FN_BEGIN mako_cors_origin_valid
    cmp     x1, #8                      /* shortest valid origin: "http://a" (8 bytes) */
    b.lo    .Lco_ov_no
    cmp     x1, #CORS_MAX_ORIGIN_LEN
    b.hi    .Lco_ov_no
    /* Must start with "http://" or "https://" */
    ldrb    w2, [x0, #0]
    cmp     w2, #'h'
    b.ne    .Lco_ov_no
    ldrb    w2, [x0, #1]
    cmp     w2, #'t'
    b.ne    .Lco_ov_no
    ldrb    w2, [x0, #2]
    cmp     w2, #'t'
    b.ne    .Lco_ov_no
    ldrb    w2, [x0, #3]
    cmp     w2, #'p'
    b.ne    .Lco_ov_no
    ldrb    w2, [x0, #4]
    cmp     w2, #'s'
    b.eq    .Lco_ov_https
    mov     x3, #4                      /* expect "://" at 4..6 */
    b       .Lco_ov_sep
.Lco_ov_https:
    cmp     x1, #9                      /* shortest https origin: "https://a" (9 bytes) */
    b.lo    .Lco_ov_no
    mov     x3, #5                      /* expect "://" at 5..7 */
.Lco_ov_sep:
    ldrb    w2, [x0, x3]
    cmp     w2, #':'
    b.ne    .Lco_ov_no
    add     x4, x3, #1
    ldrb    w2, [x0, x4]
    cmp     w2, #'/'
    b.ne    .Lco_ov_no
    add     x4, x3, #2
    ldrb    w2, [x0, x4]
    cmp     w2, #'/'
    b.ne    .Lco_ov_no
    /* Validate remaining host[:port] bytes: printable ASCII [0x21..0x7E], no ',', ';', '*' */
    add     x4, x3, #3
.Lco_ov_loop:
    cmp     x4, x1
    b.hs    .Lco_ov_yes
    ldrb    w2, [x0, x4]
    cmp     w2, #0x21
    b.lo    .Lco_ov_no
    cmp     w2, #0x7E
    b.hi    .Lco_ov_no
    cmp     w2, #','
    b.eq    .Lco_ov_no
    cmp     w2, #';'
    b.eq    .Lco_ov_no
    cmp     w2, #'*'
    b.eq    .Lco_ov_no
    add     x4, x4, #1
    b       .Lco_ov_loop
.Lco_ov_yes:
    mov     x0, #1
    ret
.Lco_ov_no:
    mov     x0, #0
    ret
FN_END mako_cors_origin_valid

/* 2. u64 mako_cors_bytes_eq(const u8 *a, const u8 *b, u64 len) -> 1 | 0. Pure leaf. */
FN_BEGIN mako_cors_bytes_eq
    cmp     x2, #CORS_MAX_ORIGIN_LEN
    b.hi    .Lco_eq_no
    mov     x3, #0
.Lco_eq_loop:
    cmp     x3, x2
    b.hs    .Lco_eq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lco_eq_no
    add     x3, x3, #1
    b       .Lco_eq_loop
.Lco_eq_yes:
    mov     x0, #1
    ret
.Lco_eq_no:
    mov     x0, #0
    ret
FN_END mako_cors_bytes_eq

/* 3. u64 mako_cors_next_token(const u8 *list, u64 pos, u64 llen, u64 *tstart, u64 *tend)
 *      -> next_pos (pos < next_pos <= llen whenever pos < llen).
 * Parses next comma-separated trimmed token [tstart, tend) from list[pos..llen). Pure leaf. */
FN_BEGIN mako_cors_next_token
    cmp     x1, x2
    b.hs    .Lco_nt_end
    mov     x5, x1                      /* scan */
.Lco_nt_lws:
    cmp     x5, x2
    b.hs    .Lco_nt_empty
    ldrb    w6, [x0, x5]
    cmp     w6, #' '
    b.eq    .Lco_nt_lws_n
    cmp     w6, #'\t'
    b.ne    .Lco_nt_tok
.Lco_nt_lws_n:
    add     x5, x5, #1
    b       .Lco_nt_lws
.Lco_nt_tok:
    mov     x7, x5                      /* tok_start */
.Lco_nt_scan:
    cmp     x5, x2
    b.hs    .Lco_nt_trim
    ldrb    w6, [x0, x5]
    cmp     w6, #','
    b.eq    .Lco_nt_trim
    add     x5, x5, #1
    b       .Lco_nt_scan
.Lco_nt_trim:
    mov     x8, x5                      /* tok_end */
.Lco_nt_rws:
    cmp     x8, x7
    b.ls    .Lco_nt_adv
    sub     x9, x8, #1
    ldrb    w6, [x0, x9]
    cmp     w6, #' '
    b.eq    .Lco_nt_rws_n
    cmp     w6, #'\t'
    b.ne    .Lco_nt_adv
.Lco_nt_rws_n:
    mov     x8, x9
    b       .Lco_nt_rws
.Lco_nt_adv:
    /* Advance past ',' if stopped at comma */
    cmp     x5, x2
    b.hs    .Lco_nt_ret
    add     x5, x5, #1
.Lco_nt_ret:
    str     x7, [x3]
    str     x8, [x4]
    mov     x0, x5
    ret
.Lco_nt_empty:
    str     x2, [x3]
    str     x2, [x4]
    mov     x0, x2
    ret
.Lco_nt_end:
    str     x2, [x3]
    str     x2, [x4]
    mov     x0, x2
    ret
FN_END mako_cors_next_token

/* 4. u64 mako_cors_match_token(const u8 *orig, u64 olen, const u8 *tok, u64 tlen, u64 flags)
 *      -> 2 (wildcard "*" allowed), 1 (exact origin match), or 0 (no match). */
FN_BEGIN mako_cors_match_token
    /* Check wildcard "*" (only allowed when CORS_FLAG_CRED == 0) */
    cmp     x3, #1
    b.ne    .Lco_mt_exact
    ldrb    w8, [x2, #0]
    cmp     w8, #'*'
    b.ne    .Lco_mt_exact
    tst     x4, #CORS_FLAG_CRED
    b.ne    .Lco_mt_no                  /* Fetch spec: forbid "*" with credentials */
    mov     x0, #2
    ret
.Lco_mt_exact:
    cmp     x3, x1
    b.ne    .Lco_mt_no
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x2                      /* b = tok */
    mov     x2, x3                      /* len = tlen */
    bl      SYM(mako_cors_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lco_mt_no:
    mov     x0, #0
    ret
FN_END mako_cors_match_token

/* 5. i64 mako_cors_match_allowlist(const u8 *orig, u64 olen, const u8 *list, u64 llen,
 *                                  u64 flags, MakoCorsDecision *out)
 *      -> MAKO_OK (out->allowed = 0|1) or MAKO_ERR_INVALID (invalid origin / oversized list). */
FN_BEGIN mako_cors_match_allowlist
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp+80]=tstart, [sp+88]=tend */
    mov     x19, x0                     /* orig */
    mov     x20, x1                     /* olen */
    mov     x21, x2                     /* list */
    mov     x22, x3                     /* llen */
    mov     x23, x4                     /* flags */
    mov     x24, x5                     /* out */
    cmp     x22, #CORS_MAX_LIST_LEN
    b.hi    .Lco_ma_inv
    bl      SYM(mako_cors_origin_valid)
    cbz     x0, .Lco_ma_inv
    mov     x25, #0                     /* pos */
    mov     x26, #0                     /* seen_wildcard = 0 */
.Lco_ma_loop:
    cmp     x25, x22
    b.hs    .Lco_ma_done
    mov     x0, x21
    mov     x1, x25
    mov     x2, x22
    add     x3, sp, #80
    add     x4, sp, #88
    bl      SYM(mako_cors_next_token)
    mov     x25, x0                     /* strictly increases toward llen */
    ldr     x8, [sp, #80]               /* tstart */
    ldr     x9, [sp, #88]               /* tend */
    cmp     x9, x8
    b.ls    .Lco_ma_loop
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, x8
    sub     x3, x9, x8
    mov     x4, x23
    bl      SYM(mako_cors_match_token)
    cmp     x0, #1
    b.eq    .Lco_ma_exact               /* exact origin beats wildcard */
    cmp     x0, #2
    b.ne    .Lco_ma_loop
    mov     x26, #1
    b       .Lco_ma_loop
.Lco_ma_exact:
    mov     x0, #MAKO_OK
    mov     x2, #1
    mov     x3, x19
    mov     x4, x20
    mov     x5, #1
    b       .Lco_ma_fin
.Lco_ma_done:
    mov     x0, #MAKO_OK
    cbz     x26, .Lco_ma_deny
    mov     x2, #1
    ADR_PAGE(x3, L_co_star)
    ADD_PAGEOFF(x3, L_co_star)
    mov     x4, #1
    mov     x5, #0
    b       .Lco_ma_fin
.Lco_ma_deny:
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #1
    b       .Lco_ma_fin
.Lco_ma_inv:
    mov     x0, #MAKO_ERR_INVALID
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
.Lco_ma_fin:
    mov     x1, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x2, x3, [x1, #CORS_DEC_ALLOWED]
    stp     x4, x5, [x1, #CORS_DEC_ECHO_LEN]
    ret
FN_END mako_cors_match_allowlist

/* 6. i64 mako_cors_write_headers(const MakoCorsDecision *dec, u64 flags, u8 *dst, u64 cap)
 *      -> bytes written (0 if disallowed), or MAKO_ERR_BOUNDS / MAKO_ERR_INVALID. */
FN_BEGIN mako_cors_write_headers
    ldr     x8, [x0, #CORS_DEC_ALLOWED]
    cbz     x8, .Lco_wh_zero
    ldr     x9, [x0, #CORS_DEC_ECHO_LEN]
    cbz     x9, .Lco_wh_inv
    cmp     x9, #CORS_MAX_ORIGIN_LEN
    b.hi    .Lco_wh_inv
    ldr     x10, [x0, #CORS_DEC_VARY_ORIGIN]
    /* Compute exact required bytes: 29 + echo_len + 2 + (cred ? 40 : 0) + (vary ? 14 : 0) */
    add     x11, x9, #31
    tst     x1, #CORS_FLAG_CRED
    add     x12, x11, #40
    csel    x11, x12, x11, ne
    cmp     x10, #0
    add     x12, x11, #14
    csel    x11, x12, x11, ne
    cmp     x11, x3
    b.hi    .Lco_wh_bds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x2                     /* dst */
    mov     x20, x1                     /* flags */
    ldr     x21, [x0, #CORS_DEC_ECHO_PTR]
    mov     x22, x9                     /* echo_len */
    mov     x23, x10                    /* vary */
    mov     x24, #0                     /* pos */
    /* "Access-Control-Allow-Origin: " (29B) */
    mov     x0, x19
    ADR_PAGE(x1, L_co_acao)
    ADD_PAGEOFF(x1, L_co_acao)
    mov     x2, #29
    bl      SYM(mako_http_copy_bytes)
    add     x24, x24, #29
    /* echo origin value */
    add     x0, x19, x24
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_http_copy_bytes)
    add     x24, x24, x22
    /* "\r\n" */
    add     x0, x19, x24
    ADR_PAGE(x1, L_co_crlf)
    ADD_PAGEOFF(x1, L_co_crlf)
    mov     x2, #2
    bl      SYM(mako_http_copy_bytes)
    add     x24, x24, #2
    /* Optional "Access-Control-Allow-Credentials: true\r\n" (40B) */
    tst     x20, #CORS_FLAG_CRED
    b.eq    .Lco_wh_vary
    add     x0, x19, x24
    ADR_PAGE(x1, L_co_cred)
    ADD_PAGEOFF(x1, L_co_cred)
    mov     x2, #40
    bl      SYM(mako_http_copy_bytes)
    add     x24, x24, #40
.Lco_wh_vary:
    cbz     x23, .Lco_wh_done
    add     x0, x19, x24
    ADR_PAGE(x1, L_co_vary)
    ADD_PAGEOFF(x1, L_co_vary)
    mov     x2, #14
    bl      SYM(mako_http_copy_bytes)
    add     x24, x24, #14
.Lco_wh_done:
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lco_wh_zero:
    mov     x0, #0
    ret
.Lco_wh_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lco_wh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_cors_write_headers

/* 7. i64 mako_cors_write_preflight(const MakoCorsDecision *dec, u64 flags, u8 *dst, u64 cap)
 *      -> full HTTP/1.1 204 (allowed) or 403 (denied) preflight response bytes, or err. */
FN_BEGIN mako_cors_write_preflight
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* dec */
    mov     x20, x1                     /* flags */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* cap */
    ldr     x8, [x19, #CORS_DEC_ALLOWED]
    cbz     x8, .Lco_wp_403
    cmp     x22, #182                   /* 25 (204) + 157 (tail) */
    b.lo    .Lco_wp_bds
    /* Write 25B status line "HTTP/1.1 204 No Content\r\n" */
    mov     x0, x21
    ADR_PAGE(x1, L_co_204)
    ADD_PAGEOFF(x1, L_co_204)
    mov     x2, #25
    bl      SYM(mako_http_copy_bytes)
    /* Write CORS headers into dst+25 with cap - 182 */
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #25
    sub     x3, x22, #182
    bl      SYM(mako_cors_write_headers)
    cmp     x0, #0
    b.lt    .Lco_wp_ret
    add     x20, x0, #25                /* pos after headers */
    /* Write 157B preflight methods/headers/max-age/clen tail */
    add     x0, x21, x20
    ADR_PAGE(x1, L_co_pre_tail)
    ADD_PAGEOFF(x1, L_co_pre_tail)
    mov     x2, #157
    bl      SYM(mako_http_copy_bytes)
    add     x0, x20, #157
    b       .Lco_wp_ret
.Lco_wp_403:
    cmp     x22, #59
    b.lo    .Lco_wp_bds
    mov     x0, x21
    ADR_PAGE(x1, L_co_403)
    ADD_PAGEOFF(x1, L_co_403)
    mov     x2, #59
    bl      SYM(mako_http_copy_bytes)
    mov     x0, #59
    b       .Lco_wp_ret
.Lco_wp_bds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lco_wp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_cors_write_preflight

SECTION_RODATA
L_co_star:     .ascii "*"
L_co_acao:     .ascii "Access-Control-Allow-Origin: "
L_co_crlf:     .ascii "\r\n"
L_co_cred:     .ascii "Access-Control-Allow-Credentials: true\r\n"
L_co_vary:     .ascii "Vary: Origin\r\n"
L_co_204:      .ascii "HTTP/1.1 204 No Content\r\n"
L_co_403:      .ascii "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nVary: Origin\r\n\r\n"
L_co_pre_tail:
    .ascii "Access-Control-Allow-Methods: POST, GET, OPTIONS\r\n"
    .ascii "Access-Control-Allow-Headers: Content-Type, Authorization\r\n"
    .ascii "Access-Control-Max-Age: 600\r\n"
    .ascii "Content-Length: 0\r\n\r\n"
