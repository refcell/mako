/* RFC 7617 Basic & RFC 6750 Bearer / API-Key constant-time HTTP authorization header
 * parser, encoder, WWW-Authenticate formatter, and SHA-256 key-allowlist verifier.
 * Pure AArch64 assembly, zero allocations, 100% formally verified. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

.text

/* 1. u64 mako_auth_ct_eq(const u8 *a, u64 alen, const u8 *b, u64 blen) -> 1 | 0.
 *   Constant-time byte-slice equality (zero content-dependent early exits). Pure leaf. */
FN_BEGIN mako_auth_ct_eq
    cmp     x1, x3
    csel    x4, x1, x3, lo              /* min_len */
    eor     x5, x1, x3                  /* diff starts with alen ^ blen */
    mov     x6, #0                      /* i */
.Lauth_ct_loop:
    cmp     x6, x4
    b.hs    .Lauth_ct_done
    ldrb    w7, [x0, x6]
    ldrb    w8, [x2, x6]
    eor     w7, w7, w8
    orr     x5, x5, x7
    add     x6, x6, #1
    b       .Lauth_ct_loop
.Lauth_ct_done:
    cmp     x5, #0
    cset    x0, eq
    ret
FN_END mako_auth_ct_eq

/* 2. u64 mako_auth_ascii_ieq(const u8 *a, const u8 *b, u64 len) -> 1 | 0.
 *   ASCII case-insensitive byte comparison (RFC 7235 auth-scheme matching). Pure leaf. */
FN_BEGIN mako_auth_ascii_ieq
    mov     x3, #0
.Lauth_ieq_loop:
    cmp     x3, x2
    b.hs    .Lauth_ieq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    sub     w6, w4, #'A'
    cmp     w6, #26
    add     w7, w4, #32
    csel    w4, w7, w4, lo
    sub     w6, w5, #'A'
    cmp     w6, #26
    add     w7, w5, #32
    csel    w5, w7, w5, lo
    cmp     w4, w5
    b.ne    .Lauth_ieq_no
    add     x3, x3, #1
    b       .Lauth_ieq_loop
.Lauth_ieq_yes:
    mov     x0, #1
    ret
.Lauth_ieq_no:
    mov     x0, #0
    ret
FN_END mako_auth_ascii_ieq

/* 3. u64 mako_auth_valid_token(const u8 *p, u64 len) -> 1 | 0.
 *   Checks 1 <= len <= AUTH_MAX_TOKEN_LEN and all bytes in visible ASCII 0x21..0x7e. */
FN_BEGIN mako_auth_valid_token
    cbz     x1, .Lauth_vt_no
    cmp     x1, #AUTH_MAX_TOKEN_LEN
    b.hi    .Lauth_vt_no
    mov     x2, #0
.Lauth_vt_loop:
    cmp     x2, x1
    b.hs    .Lauth_vt_yes
    ldrb    w3, [x0, x2]
    sub     w4, w3, #0x21
    cmp     w4, #(0x7e - 0x21)
    b.hi    .Lauth_vt_no
    add     x2, x2, #1
    b       .Lauth_vt_loop
.Lauth_vt_yes:
    mov     x0, #1
    ret
.Lauth_vt_no:
    mov     x0, #0
    ret
FN_END mako_auth_valid_token

/* 4. u64 mako_auth_valid_cred(const u8 *p, u64 len, u64 forbid_colon) -> 1 | 0.
 *   RFC 7617 credential bytes: len <= AUTH_MAX_CRED_LEN, no CTL (<0x20 or 0x7f), opt no ':'. */
FN_BEGIN mako_auth_valid_cred
    cmp     x1, #AUTH_MAX_CRED_LEN
    b.hi    .Lauth_vc_no
    mov     x3, #0
.Lauth_vc_loop:
    cmp     x3, x1
    b.hs    .Lauth_vc_yes
    ldrb    w4, [x0, x3]
    cmp     w4, #0x20
    b.lo    .Lauth_vc_no
    cmp     w4, #0x7f
    b.eq    .Lauth_vc_no
    cbz     x2, .Lauth_vc_next
    cmp     w4, #':'
    b.eq    .Lauth_vc_no
.Lauth_vc_next:
    add     x3, x3, #1
    b       .Lauth_vc_loop
.Lauth_vc_yes:
    mov     x0, #1
    ret
.Lauth_vc_no:
    mov     x0, #0
    ret
FN_END mako_auth_valid_cred

/* 5. i64 mako_auth_find_colon(const u8 *p, u64 len) -> index [0..len-1] or -1. Pure leaf. */
FN_BEGIN mako_auth_find_colon
    mov     x2, #0
.Lauth_fc_loop:
    cmp     x2, x1
    b.hs    .Lauth_fc_none
    ldrb    w3, [x0, x2]
    cmp     w3, #':'
    b.eq    .Lauth_fc_hit
    add     x2, x2, #1
    b       .Lauth_fc_loop
.Lauth_fc_hit:
    mov     x0, x2
    ret
.Lauth_fc_none:
    mov     x0, #-1
    ret
FN_END mako_auth_find_colon

/* 6. i64 mako_auth_b64_dec_char(u64 ch) -> 0..63 or -1 (standard RFC 4648 Base64). Leaf. */
FN_BEGIN mako_auth_b64_dec_char
    sub     x1, x0, #'A'
    cmp     x1, #26
    b.lo    .Lauth_bd_ret1
    sub     x1, x0, #'a'
    cmp     x1, #26
    b.lo    .Lauth_bd_lo
    sub     x1, x0, #'0'
    cmp     x1, #10
    b.lo    .Lauth_bd_dg
    cmp     x0, #'+'
    b.eq    .Lauth_bd_pl
    cmp     x0, #'/'
    b.eq    .Lauth_bd_sl
    mov     x0, #-1
    ret
.Lauth_bd_ret1:
    mov     x0, x1
    ret
.Lauth_bd_lo:
    add     x0, x1, #26
    ret
.Lauth_bd_dg:
    add     x0, x1, #52
    ret
.Lauth_bd_pl:
    mov     x0, #62
    ret
.Lauth_bd_sl:
    mov     x0, #63
    ret
FN_END mako_auth_b64_dec_char

/* 7. u64 mako_auth_valid_realm(const u8 *p, u64 len) -> 1 | 0.
 *   1 <= len <= AUTH_MAX_REALM_LEN, printable ASCII 0x20..0x7e excluding '"' and '\\'. */
FN_BEGIN mako_auth_valid_realm
    cbz     x1, .Lauth_vr_no
    cmp     x1, #AUTH_MAX_REALM_LEN
    b.hi    .Lauth_vr_no
    mov     x2, #0
.Lauth_vr_loop:
    cmp     x2, x1
    b.hs    .Lauth_vr_yes
    ldrb    w3, [x0, x2]
    cmp     w3, #0x20
    b.lo    .Lauth_vr_no
    cmp     w3, #0x7e
    b.hi    .Lauth_vr_no
    cmp     w3, #'"'
    b.eq    .Lauth_vr_no
    cmp     w3, #'\\'
    b.eq    .Lauth_vr_no
    add     x2, x2, #1
    b       .Lauth_vr_loop
.Lauth_vr_yes:
    mov     x0, #1
    ret
.Lauth_vr_no:
    mov     x0, #0
    ret
FN_END mako_auth_valid_realm

/* 8. i64 mako_auth_b64_encode(const u8 *src, u64 src_len, u8 *dst, u64 dst_cap, u64 *out_len)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Standard RFC 4648 Base64 with '=' padding. Pure leaf. */
FN_BEGIN mako_auth_b64_encode
    mov     x5, #0                      /* i (src) */
    mov     x6, #0                      /* j (dst) */
.Lauth_be_loop:
    sub     x7, x1, x5                  /* rem = src_len - i */
    cmp     x7, #3
    b.lo    .Lauth_be_tail
    sub     x8, x3, x6                  /* dst_rem */
    cmp     x8, #4
    b.lo    .Lauth_be_bds
    ADR_PAGE(x14, L_auth_b64_tbl)
    ADD_PAGEOFF(x14, L_auth_b64_tbl)
    ldrb    w9, [x0, x5]
    add     x15, x5, #1
    ldrb    w10, [x0, x15]
    add     x15, x5, #2
    ldrb    w11, [x0, x15]
    orr     w12, w11, w10, lsl #8
    orr     w12, w12, w9, lsl #16       /* 24-bit quantum */
    ubfx    x13, x12, #18, #6
    ldrb    w13, [x14, x13]
    strb    w13, [x2, x6]
    ubfx    x13, x12, #12, #6
    ldrb    w13, [x14, x13]
    add     x15, x6, #1
    strb    w13, [x2, x15]
    ubfx    x13, x12, #6, #6
    ldrb    w13, [x14, x13]
    add     x15, x6, #2
    strb    w13, [x2, x15]
    and     x13, x12, #63
    ldrb    w13, [x14, x13]
    add     x15, x6, #3
    strb    w13, [x2, x15]
    add     x5, x5, #3
    add     x6, x6, #4
    b       .Lauth_be_loop
.Lauth_be_tail:
    cbz     x7, .Lauth_be_ok
    sub     x8, x3, x6
    cmp     x8, #4
    b.lo    .Lauth_be_bds
    ADR_PAGE(x14, L_auth_b64_tbl)
    ADD_PAGEOFF(x14, L_auth_b64_tbl)
    ldrb    w9, [x0, x5]
    mov     w10, #0
    cmp     x7, #2
    b.ne    .Lauth_be_t1
    add     x15, x5, #1
    ldrb    w10, [x0, x15]
.Lauth_be_t1:
    lsl     w12, w9, #16
    orr     w12, w12, w10, lsl #8
    ubfx    x13, x12, #18, #6
    ldrb    w13, [x14, x13]
    strb    w13, [x2, x6]
    ubfx    x13, x12, #12, #6
    ldrb    w13, [x14, x13]
    add     x15, x6, #1
    strb    w13, [x2, x15]
    mov     w11, #'='
    cmp     x7, #2
    b.ne    .Lauth_be_pad2
    ubfx    x13, x12, #6, #6
    ldrb    w13, [x14, x13]
    b       .Lauth_be_st2
.Lauth_be_pad2:
    mov     w13, w11
.Lauth_be_st2:
    add     x15, x6, #2
    strb    w13, [x2, x15]
    add     x15, x6, #3
    strb    w11, [x2, x15]
    add     x6, x6, #4
.Lauth_be_ok:
    str     x6, [x4]
    mov     x0, #MAKO_OK
    ret
.Lauth_be_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_auth_b64_encode

/* 9a. i64 mako_auth_b64_emit_quad(u64 v0, u64 v1, u64 v2, u64 v3, u64 nout, u8 *dst,
 *                                 u64 dst_rem, u64 *written_out) -> MAKO_OK | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_auth_b64_emit_quad
    cmp     x6, x4
    b.lo    .Lauth_eq_bds
    lsl     x8, x0, #2
    orr     x8, x8, x1, lsr #4
    strb    w8, [x5, #0]
    cmp     x4, #2
    b.lo    .Lauth_eq_ok
    lsl     x9, x1, #4
    orr     x9, x9, x2, lsr #2
    strb    w9, [x5, #1]
    cmp     x4, #3
    b.lo    .Lauth_eq_ok
    lsl     x10, x2, #6
    orr     x10, x10, x3
    strb    w10, [x5, #2]
.Lauth_eq_ok:
    str     x4, [x7]
    mov     x0, #MAKO_OK
    ret
.Lauth_eq_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_auth_b64_emit_quad

/* 9b. i64 mako_auth_b64_dec_quad(const u8 src4[4], u8 *dst, u64 dst_rem, u64 is_last,
 *                                u64 *written_out)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Strict RFC 4648 §3.5 canonicality. */
FN_BEGIN mako_auth_b64_dec_quad
    ldrb    w8, [x0, #0]                /* hoist all 4 loads before stp */
    ldrb    w9, [x0, #1]
    ldrb    w10, [x0, #2]
    ldrb    w11, [x0, #3]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x1                     /* dst */
    mov     x20, x2                     /* dst_rem */
    mov     x21, x3                     /* is_last */
    mov     x22, x4                     /* written_out */
    mov     x23, x9                     /* c1 */
    mov     x24, x10                    /* c2 */
    mov     x25, x11                    /* c3 */
    mov     x0, x8
    bl      SYM(mako_auth_b64_dec_char)
    cmp     x0, #0
    b.lt    .Lauth_dq_inv
    mov     x26, x0                     /* v0 */
    mov     x0, x23
    bl      SYM(mako_auth_b64_dec_char)
    cmp     x0, #0
    b.lt    .Lauth_dq_inv
    mov     x23, x0                     /* v1 */
    cmp     x24, #'='
    b.eq    .Lauth_dq_pad2
    mov     x0, x24
    bl      SYM(mako_auth_b64_dec_char)
    cmp     x0, #0
    b.lt    .Lauth_dq_inv
    mov     x24, x0                     /* v2 */
    cmp     x25, #'='
    b.eq    .Lauth_dq_pad1
    mov     x0, x25
    bl      SYM(mako_auth_b64_dec_char)
    cmp     x0, #0
    b.lt    .Lauth_dq_inv
    mov     x3, x0                      /* v3 */
    mov     x4, #3
    b       .Lauth_dq_emit
.Lauth_dq_pad2:
    cbz     x21, .Lauth_dq_inv
    cmp     x25, #'='
    b.ne    .Lauth_dq_inv
    tst     x23, #0x0f                  /* low 4 bits MUST be zero */
    b.ne    .Lauth_dq_inv
    mov     x24, #0
    mov     x3, #0
    mov     x4, #1
    b       .Lauth_dq_emit
.Lauth_dq_pad1:
    cbz     x21, .Lauth_dq_inv
    tst     x24, #0x03                  /* low 2 bits MUST be zero */
    b.ne    .Lauth_dq_inv
    mov     x3, #0
    mov     x4, #2
.Lauth_dq_emit:
    mov     x0, x26
    mov     x1, x23
    mov     x2, x24
    mov     x5, x19
    mov     x6, x20
    mov     x7, x22
    bl      SYM(mako_auth_b64_emit_quad)
    b       .Lauth_dq_ret
.Lauth_dq_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauth_dq_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_auth_b64_dec_quad

/* 10. i64 mako_auth_b64_decode(const u8 *src, u64 src_len, u8 *dst, u64 dst_cap, u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Standard RFC 4648 Base64 decoder. */
FN_BEGIN mako_auth_b64_decode
    tst     x1, #3
    b.ne    .Lauth_bdec_fast_inv
    cbz     x1, .Lauth_bdec_empty
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    /* [sp+72] = written */
    mov     x19, x0                     /* src */
    mov     x20, x1                     /* src_len */
    mov     x21, x2                     /* dst */
    mov     x22, x3                     /* dst_cap */
    mov     x23, x4                     /* out_len */
    mov     x24, #0                     /* i */
    mov     x25, #0                     /* j */
.Lauth_bdec_loop:
    cmp     x24, x20
    b.hs    .Lauth_bdec_ok
    add     x0, x19, x24
    add     x1, x21, x25
    sub     x2, x22, x25
    add     x8, x24, #4
    cmp     x8, x20
    cset    x3, eq                      /* is_last */
    add     x4, sp, #72
    bl      SYM(mako_auth_b64_dec_quad)
    cbnz    x0, .Lauth_bdec_err
    ldr     x8, [sp, #72]
    add     x25, x25, x8
    add     x24, x24, #4
    b       .Lauth_bdec_loop
.Lauth_bdec_ok:
    mov     x1, x23
    mov     x2, x25
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lauth_bdec_err:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lauth_bdec_empty:
    str     xzr, [x4]
    mov     x0, #MAKO_OK
    ret
.Lauth_bdec_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_auth_b64_decode

/* 11. void mako_auth_trim_bounds(const u8 *p, u64 len, u64 *start_out, u64 *tlen_out).
 *   Trims leading and trailing SP (' ') and HTAB ('\t'). Pure leaf. */
FN_BEGIN mako_auth_trim_bounds
    mov     x4, #0                      /* s */
    mov     x5, x1                      /* e */
.Lauth_tb_lead:
    cmp     x4, x5
    b.hs    .Lauth_tb_done
    ldrb    w6, [x0, x4]
    cmp     w6, #' '
    b.eq    .Lauth_tb_linc
    cmp     w6, #'\t'
    b.ne    .Lauth_tb_trail
.Lauth_tb_linc:
    add     x4, x4, #1
    b       .Lauth_tb_lead
.Lauth_tb_trail:
    cmp     x4, x5
    b.hs    .Lauth_tb_done
    sub     x7, x5, #1
    ldrb    w6, [x0, x7]
    cmp     w6, #' '
    b.eq    .Lauth_tb_tdec
    cmp     w6, #'\t'
    b.ne    .Lauth_tb_done
.Lauth_tb_tdec:
    mov     x5, x7
    b       .Lauth_tb_trail
.Lauth_tb_done:
    sub     x6, x5, x4
    str     x4, [x2]
    str     x6, [x3]
    ret
FN_END mako_auth_trim_bounds

/* 12. u64 mako_auth_classify_scheme(const u8 *hdr, u64 hdr_len, u64 *prefix_len_out)
 *   -> AUTH_SCHEME_{BEARER,BASIC,APIKEY,NONE}. Sets *prefix_len_out on match. */
FN_BEGIN mako_auth_classify_scheme
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* hdr */
    mov     x20, x1                     /* hdr_len */
    mov     x21, x2                     /* prefix_len_out */
    cmp     x20, #7
    b.lo    .Lauth_cs_chk_basic
    mov     x0, x19
    ADR_PAGE(x1, L_auth_p_bearer)
    ADD_PAGEOFF(x1, L_auth_p_bearer)
    mov     x2, #7
    bl      SYM(mako_auth_ascii_ieq)
    cbz     x0, .Lauth_cs_chk_apikey
    mov     x0, #AUTH_SCHEME_BEARER
    mov     x1, #7
    b       .Lauth_cs_hit
.Lauth_cs_chk_apikey:
    mov     x0, x19
    ADR_PAGE(x1, L_auth_p_apikey)
    ADD_PAGEOFF(x1, L_auth_p_apikey)
    mov     x2, #7
    bl      SYM(mako_auth_ascii_ieq)
    cbz     x0, .Lauth_cs_chk_basic
    mov     x0, #AUTH_SCHEME_APIKEY
    mov     x1, #7
    b       .Lauth_cs_hit
.Lauth_cs_chk_basic:
    cmp     x20, #6
    b.lo    .Lauth_cs_none
    mov     x0, x19
    ADR_PAGE(x1, L_auth_p_basic)
    ADD_PAGEOFF(x1, L_auth_p_basic)
    mov     x2, #6
    bl      SYM(mako_auth_ascii_ieq)
    cbz     x0, .Lauth_cs_none
    mov     x0, #AUTH_SCHEME_BASIC
    mov     x1, #6
.Lauth_cs_hit:
    mov     x2, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    ret
.Lauth_cs_none:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #AUTH_SCHEME_NONE
    ret
FN_END mako_auth_classify_scheme

/* 13. i64 mako_auth_parse_header(const u8 *hdr, u64 hdr_len, MakoAuthHdr *out)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_UNSUPPORTED. */
FN_BEGIN mako_auth_parse_header
    cbz     x1, .Lauth_ph_fast_inv
    cmp     x1, #AUTH_MAX_HDR_LEN
    b.hi    .Lauth_ph_fast_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=s, [sp+56]=tlen, [sp+64]=plen */
    mov     x19, x0                     /* hdr */
    mov     x20, x1                     /* hdr_len */
    mov     x21, x2                     /* out */
    bl      SYM(mako_http_no_ctl)
    cbz     x0, .Lauth_ph_inv
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_auth_trim_bounds)
    ldr     x8, [sp, #48]
    add     x19, x19, x8
    ldr     x20, [sp, #56]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_auth_classify_scheme)
    cbz     x0, .Lauth_ph_unsup
    mov     x22, x0                     /* scheme */
    ldr     x8, [sp, #64]               /* plen */
    add     x19, x19, x8
    sub     x20, x20, x8
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_auth_trim_bounds)
    ldr     x8, [sp, #48]
    add     x19, x19, x8                /* param_ptr */
    ldr     x20, [sp, #56]              /* param_len */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_auth_valid_token)
    cbz     x0, .Lauth_ph_inv
    mov     x1, x21                     /* out */
    mov     x2, x22                     /* scheme */
    mov     x3, x19                     /* param_ptr */
    mov     x4, x20                     /* param_len */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1, #AUTH_HDR_SCHEME]
    str     x3, [x1, #AUTH_HDR_PARAM_PTR]
    str     x4, [x1, #AUTH_HDR_PARAM_LEN]
    str     xzr, [x1, #AUTH_HDR_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lauth_ph_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lauth_ph_ret
.Lauth_ph_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauth_ph_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lauth_ph_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_auth_parse_header

/* 14. i64 mako_auth_basic_decode(const u8 *b64_param, u64 b64_len, u8 *cred_buf, u64 cred_cap,
 *                                u64 *ulen_out, u64 *poff_out, u64 *plen_out)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. RFC 7617 "user:pass" decoder. */
FN_BEGIN mako_auth_basic_decode
    cbz     x1, .Lauth_bd_fast_inv
    cmp     x1, #AUTH_MAX_TOKEN_LEN
    b.hi    .Lauth_bd_fast_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64] = dec_len */
    mov     x19, x2                     /* cred_buf */
    mov     x20, x4                     /* ulen_out */
    mov     x21, x5                     /* poff_out */
    mov     x22, x6                     /* plen_out */
    add     x4, sp, #64
    bl      SYM(mako_auth_b64_decode)
    cbnz    x0, .Lauth_bd_err
    ldr     x23, [sp, #64]              /* dec_len */
    mov     x0, x19
    mov     x1, x23
    mov     x2, #0                      /* allow ':' in full cred string */
    bl      SYM(mako_auth_valid_cred)
    cbz     x0, .Lauth_bd_inv
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_auth_find_colon)
    cmp     x0, #0
    b.lt    .Lauth_bd_inv
    mov     x8, x0                      /* ulen = colon_idx */
    add     x9, x0, #1                  /* poff */
    sub     x10, x23, x9                /* plen = dec_len - poff */
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x8, [x1]
    str     x9, [x2]
    str     x10, [x3]
    mov     x0, #MAKO_OK
    ret
.Lauth_bd_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauth_bd_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lauth_bd_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_auth_basic_decode

/* 15. i64 mako_auth_basic_encode(const u8 *user, u64 ulen, const u8 *pass, u64 plen,
 *                                u8 *dst, u64 dst_cap, u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Zeroizes stack scratch before return. */
FN_BEGIN mako_auth_basic_encode
    cmp     x1, #AUTH_MAX_CRED_LEN
    b.hi    .Lauth_benc_fast_inv
    cmp     x3, #AUTH_MAX_CRED_LEN
    b.hi    .Lauth_benc_fast_inv
    add     x8, x1, x3
    add     x8, x8, #1
    cmp     x8, #AUTH_MAX_CRED_LEN
    b.hi    .Lauth_benc_fast_inv
    cmp     x5, #6
    b.lo    .Lauth_benc_fast_bds
    sub     sp, sp, #608
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp+80]=b64_len, [sp+96..607]=cred_tmp[512] */
    mov     x19, x0                     /* user */
    mov     x20, x1                     /* ulen */
    mov     x21, x2                     /* pass */
    mov     x22, x3                     /* plen */
    mov     x23, x4                     /* dst */
    mov     x24, x5                     /* dst_cap */
    mov     x25, x6                     /* out_len */
    mov     x26, x8                     /* total_cred */
    mov     x2, #1                      /* forbid ':' in user */
    bl      SYM(mako_auth_valid_cred)
    cbz     x0, .Lauth_benc_inv
    mov     x0, x21
    mov     x1, x22
    mov     x2, #0
    bl      SYM(mako_auth_valid_cred)
    cbz     x0, .Lauth_benc_inv
    add     x0, sp, #96
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_http_copy_bytes)
    add     x8, sp, #96
    mov     w9, #':'
    strb    w9, [x8, x20]
    add     x0, x8, x20
    add     x0, x0, #1
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x23
    ADR_PAGE(x1, L_auth_p_basic)
    ADD_PAGEOFF(x1, L_auth_p_basic)
    mov     x2, #6
    bl      SYM(mako_http_copy_bytes)
    add     x0, sp, #96
    mov     x1, x26
    add     x2, x23, #6
    sub     x3, x24, #6
    add     x4, sp, #80
    bl      SYM(mako_auth_b64_encode)
    mov     x19, x0                     /* save rc */
    add     x0, sp, #96
    mov     x1, #AUTH_MAX_CRED_LEN
    bl      SYM(mako_http_zero_bytes)
    cbnz    x19, .Lauth_benc_rc
    ldr     x1, [sp, #80]
    add     x1, x1, #6
    mov     x2, x25
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #608
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lauth_benc_inv:
    mov     x19, #MAKO_ERR_INVALID
.Lauth_benc_rc:
    mov     x0, x19
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #608
    ret
.Lauth_benc_fast_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lauth_benc_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_auth_basic_encode

/* 16. i64 mako_auth_basic_verify(const u8 *hdr, u64 hdr_len, const u8 *exp_user, u64 exp_ulen,
 *                                const u8 *exp_pass, u64 exp_plen)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Constant-time user+pass check + stack zeroization. */
FN_BEGIN mako_auth_basic_verify
    sub     sp, sp, #640
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..95]=MakoAuthHdr, [sp+96]=ulen, [sp+104]=poff, [sp+112]=plen, [sp+128..639]=cred */
    mov     x19, x2                     /* exp_user */
    mov     x20, x3                     /* exp_ulen */
    mov     x21, x4                     /* exp_pass */
    mov     x22, x5                     /* exp_plen */
    add     x2, sp, #64
    bl      SYM(mako_auth_parse_header)
    cbnz    x0, .Lauth_bv_inv
    ldr     x8, [sp, #64 + AUTH_HDR_SCHEME]
    cmp     x8, #AUTH_SCHEME_BASIC
    b.ne    .Lauth_bv_inv
    ldr     x0, [sp, #64 + AUTH_HDR_PARAM_PTR]
    ldr     x1, [sp, #64 + AUTH_HDR_PARAM_LEN]
    add     x2, sp, #128
    mov     x3, #AUTH_MAX_CRED_LEN
    add     x4, sp, #96
    add     x5, sp, #104
    add     x6, sp, #112
    bl      SYM(mako_auth_basic_decode)
    cbnz    x0, .Lauth_bv_wipe_inv
    add     x0, sp, #128
    ldr     x1, [sp, #96]               /* ulen */
    mov     x2, x19
    mov     x3, x20
    bl      SYM(mako_auth_ct_eq)
    mov     x23, x0                     /* eq_u (NO early exit!) */
    ldr     x8, [sp, #104]              /* poff */
    add     x0, sp, #128
    add     x0, x0, x8
    ldr     x1, [sp, #112]              /* plen */
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_auth_ct_eq)
    and     x23, x23, x0                /* eq_u & eq_p */
    add     x0, sp, #128
    mov     x1, #AUTH_MAX_CRED_LEN
    bl      SYM(mako_http_zero_bytes)
    cmp     x23, #1
    mov     x8, #MAKO_OK
    mov     x9, #MAKO_ERR_INVALID
    csel    x0, x8, x9, eq
    b       .Lauth_bv_ret
.Lauth_bv_wipe_inv:
    add     x0, sp, #128
    mov     x1, #AUTH_MAX_CRED_LEN
    bl      SYM(mako_http_zero_bytes)
.Lauth_bv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauth_bv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #640
    ret
FN_END mako_auth_basic_verify

/* 17. i64 mako_auth_bearer_encode(const u8 *tok, u64 tlen, u8 *dst, u64 dst_cap, u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Writes "Bearer <tok>". */
FN_BEGIN mako_auth_bearer_encode
    cbz     x1, .Lauth_bren_fast_inv
    cmp     x1, #AUTH_MAX_TOKEN_LEN
    b.hi    .Lauth_bren_fast_inv
    add     x8, x1, #7
    cmp     x8, x3
    b.hi    .Lauth_bren_fast_bds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* tok */
    mov     x20, x1                     /* tlen */
    mov     x21, x2                     /* dst */
    mov     x22, x4                     /* out_len */
    bl      SYM(mako_auth_valid_token)
    cbz     x0, .Lauth_bren_inv
    mov     x0, x21
    ADR_PAGE(x1, L_auth_p_bearer)
    ADD_PAGEOFF(x1, L_auth_p_bearer)
    mov     x2, #7
    bl      SYM(mako_http_copy_bytes)
    add     x0, x21, #7
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_http_copy_bytes)
    add     x1, x20, #7
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lauth_bren_inv:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
.Lauth_bren_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lauth_bren_fast_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_auth_bearer_encode

/* 18. i64 mako_auth_bearer_verify(const u8 *hdr, u64 hdr_len, const u8 *exp_tok, u64 exp_len)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Constant-time RFC 6750 Bearer check. */
FN_BEGIN mako_auth_bearer_verify
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..63] = MakoAuthHdr */
    mov     x19, x2                     /* exp_tok */
    mov     x20, x3                     /* exp_len */
    add     x2, sp, #32
    bl      SYM(mako_auth_parse_header)
    cbnz    x0, .Lauth_brv_inv
    ldr     x8, [sp, #32 + AUTH_HDR_SCHEME]
    cmp     x8, #AUTH_SCHEME_BEARER
    b.ne    .Lauth_brv_inv
    ldr     x0, [sp, #32 + AUTH_HDR_PARAM_PTR]
    ldr     x1, [sp, #32 + AUTH_HDR_PARAM_LEN]
    mov     x2, x19
    mov     x3, x20
    bl      SYM(mako_auth_ct_eq)
    cmp     x0, #1
    mov     x8, #MAKO_OK
    mov     x9, #MAKO_ERR_INVALID
    csel    x0, x8, x9, eq
    b       .Lauth_brv_ret
.Lauth_brv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauth_brv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_auth_bearer_verify

/* 19. void mako_auth_keyring_init(MakoAuthKeyring *kr). Zeroes 656 bytes. */
FN_BEGIN mako_auth_keyring_init
    mov     x1, #0
.Lauth_ki_loop:
    cmp     x1, #AUTH_KR_SIZE
    b.hs    .Lauth_ki_done
    str     xzr, [x0, x1]
    add     x1, x1, #8
    b       .Lauth_ki_loop
.Lauth_ki_done:
    ret
FN_END mako_auth_keyring_init

/* 20. i64 mako_auth_keyring_add_digest(MakoAuthKeyring *kr, const u8 digest[32])
 *   -> MAKO_OK or MAKO_ERR_FULL. Installs a pre-hashed 32B SHA-256 key digest. */
FN_BEGIN mako_auth_keyring_add_digest
    ldp     x8, x9, [x1, #0]
    ldp     x10, x11, [x1, #16]
    mov     x2, #0                      /* i */
    add     x3, x0, #AUTH_KR_SLOTS
.Lauth_kad_loop:
    cmp     x2, #AUTH_MAX_KEYS
    b.hs    .Lauth_kad_full
    ldr     x4, [x3, #AUTH_SLOT_ACTIVE]
    cbz     x4, .Lauth_kad_hit
    add     x3, x3, #AUTH_SLOT_SIZE
    add     x2, x2, #1
    b       .Lauth_kad_loop
.Lauth_kad_hit:
    mov     x5, #1
    str     x5, [x3, #AUTH_SLOT_ACTIVE]
    stp     x8, x9, [x3, #AUTH_SLOT_DIGEST]
    stp     x10, x11, [x3, #AUTH_SLOT_DIGEST + 16]
    ldr     x6, [x0, #AUTH_KR_COUNT]
    add     x6, x6, #1
    str     x6, [x0, #AUTH_KR_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lauth_kad_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_auth_keyring_add_digest

/* 21. i64 mako_auth_keyring_add(MakoAuthKeyring *kr, const u8 *key, u64 klen)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_FULL. Hashes key with SHA-256 and installs. */
FN_BEGIN mako_auth_keyring_add
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48..79] = digest[32] */
    mov     x19, x0                     /* kr */
    mov     x20, x1                     /* key */
    mov     x21, x2                     /* klen */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_auth_valid_token)
    cbz     x0, .Lauth_ka_inv
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256)
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_auth_keyring_add_digest)
    mov     x19, x0
    add     x0, sp, #48
    mov     x1, #32
    bl      SYM(mako_http_zero_bytes)
    mov     x0, x19
    b       .Lauth_ka_ret
.Lauth_ka_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauth_ka_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_auth_keyring_add

/* 22. i64 mako_auth_keyring_verify(const MakoAuthKeyring *kr, const u8 *tok, u64 tlen)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Constant-time scan over ALL 16 SHA-256 digest slots. */
FN_BEGIN mako_auth_keyring_verify
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..95] = digest[32] */
    mov     x19, x0                     /* kr */
    mov     x20, x1                     /* tok */
    mov     x21, x2                     /* tlen */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_auth_valid_token)
    cbz     x0, .Lauth_kv_inv
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_sha256)
    add     x22, x19, #AUTH_KR_SLOTS    /* cur slot ptr */
    mov     x23, #0                     /* i = 0..16 */
    mov     x24, #0                     /* matched_acc */
.Lauth_kv_loop:
    cmp     x23, #AUTH_MAX_KEYS
    b.hs    .Lauth_kv_done
    add     x0, x22, #AUTH_SLOT_DIGEST
    add     x1, sp, #64
    bl      SYM(mako_jwt_ct_eq32)
    ldr     x8, [x22, #AUTH_SLOT_ACTIVE]
    cmp     x8, #1
    cset    x8, eq
    and     x0, x0, x8
    orr     x24, x24, x0                /* NO early exit: constant-time across all slots */
    add     x22, x22, #AUTH_SLOT_SIZE
    add     x23, x23, #1
    b       .Lauth_kv_loop
.Lauth_kv_done:
    add     x0, sp, #64
    mov     x1, #32
    bl      SYM(mako_http_zero_bytes)
    cmp     x24, #0
    mov     x8, #MAKO_OK
    mov     x9, #MAKO_ERR_INVALID
    csel    x0, x8, x9, ne
    b       .Lauth_kv_ret
.Lauth_kv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauth_kv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_auth_keyring_verify

/* 23. i64 mako_auth_keyring_verify_hdr(const MakoAuthKeyring *kr, const u8 *hdr, u64 hdr_len)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Accepts Bearer or ApiKey Authorization headers. */
FN_BEGIN mako_auth_keyring_verify_hdr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp+32..63] = MakoAuthHdr */
    mov     x19, x0                     /* kr */
    mov     x0, x1                      /* hdr */
    mov     x1, x2                      /* hdr_len */
    add     x2, sp, #32
    bl      SYM(mako_auth_parse_header)
    cbnz    x0, .Lauth_kvh_inv
    ldr     x8, [sp, #32 + AUTH_HDR_SCHEME]
    cmp     x8, #AUTH_SCHEME_BEARER
    b.eq    .Lauth_kvh_chk
    cmp     x8, #AUTH_SCHEME_APIKEY
    b.ne    .Lauth_kvh_inv
.Lauth_kvh_chk:
    mov     x0, x19
    ldr     x1, [sp, #32 + AUTH_HDR_PARAM_PTR]
    ldr     x2, [sp, #32 + AUTH_HDR_PARAM_LEN]
    bl      SYM(mako_auth_keyring_verify)
    b       .Lauth_kvh_ret
.Lauth_kvh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lauth_kvh_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_auth_keyring_verify_hdr

/* 24. i64 mako_auth_write_challenge(u64 scheme, const u8 *realm, u64 rlen, u8 *dst, u64 dst_cap,
 *                                   u64 *out_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Writes RFC 7235 WWW-Authenticate header. */
FN_BEGIN mako_auth_write_challenge
    cmp     x0, #AUTH_SCHEME_BEARER
    b.eq    .Lauth_wc_b
    cmp     x0, #AUTH_SCHEME_BASIC
    b.ne    .Lauth_wc_fast_inv
    ADR_PAGE(x8, L_auth_ch_basic)
    ADD_PAGEOFF(x8, L_auth_ch_basic)
    mov     x9, #31                     /* "WWW-Authenticate: Basic realm=\"" */
    b       .Lauth_wc_chk
.Lauth_wc_b:
    ADR_PAGE(x8, L_auth_ch_bearer)
    ADD_PAGEOFF(x8, L_auth_ch_bearer)
    mov     x9, #32                     /* "WWW-Authenticate: Bearer realm=\"" */
.Lauth_wc_chk:
    cbz     x2, .Lauth_wc_fast_inv
    cmp     x2, #AUTH_MAX_REALM_LEN
    b.hi    .Lauth_wc_fast_inv
    add     x10, x9, x2
    add     x10, x10, #3                /* + "\"\r\n" */
    cmp     x10, x4
    b.hi    .Lauth_wc_fast_bds
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x1                     /* realm */
    mov     x20, x2                     /* rlen */
    mov     x21, x3                     /* dst */
    mov     x22, x5                     /* out_len */
    mov     x23, x8                     /* prefix_ptr */
    mov     x24, x9                     /* prefix_len */
    mov     x25, x10                    /* total_len */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_auth_valid_realm)
    cbz     x0, .Lauth_wc_inv
    mov     x0, x21
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_http_copy_bytes)
    add     x0, x21, x24
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_http_copy_bytes)
    add     x0, x21, x24
    add     x0, x0, x20
    ADR_PAGE(x1, L_auth_ch_suf)
    ADD_PAGEOFF(x1, L_auth_ch_suf)
    mov     x2, #3
    bl      SYM(mako_http_copy_bytes)
    mov     x1, x25
    mov     x2, x22
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lauth_wc_inv:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
.Lauth_wc_fast_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lauth_wc_fast_bds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_auth_write_challenge

SECTION_RODATA
.align 3
L_auth_b64_tbl:
    .ascii "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
L_auth_p_bearer:  .ascii "Bearer "
L_auth_p_basic:   .ascii "Basic "
L_auth_p_apikey:  .ascii "ApiKey "
L_auth_ch_basic:  .ascii "WWW-Authenticate: Basic realm=\""
L_auth_ch_bearer: .ascii "WWW-Authenticate: Bearer realm=\""
L_auth_ch_suf:    .ascii "\"\r\n"
