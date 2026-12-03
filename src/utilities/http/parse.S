/* Zero-copy HTTP/1.1 request parser with strict header/body bounds in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

SECTION_RODATA
L_hdr_clen:   .ascii "content-length"
L_hdr_auth:   .ascii "authorization"
L_bearer_pfx: .ascii "bearer "

/* i64 mako_http_find_byte(const u8 *buf, u64 start, u64 end, u8 needle)
 *   -> first index in [start, end) matching needle, or MAKO_ERR_NOT_FOUND (-13). */
FN_BEGIN mako_http_find_byte
    and     w3, w3, #0xff
    mov     x4, x1                      /* i = start */
.Lhttp_fb_loop:
    cmp     x4, x2
    b.hs    .Lhttp_fb_none
    ldrb    w5, [x0, x4]
    cmp     w5, w3
    b.eq    .Lhttp_fb_hit
    add     x4, x4, #1
    b       .Lhttp_fb_loop
.Lhttp_fb_hit:
    mov     x0, x4
    ret
.Lhttp_fb_none:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_http_find_byte

/* i64 mako_http_find_crlf(const u8 *buf, u64 start, u64 end)
 *   -> index of '\r' in first "\r\n" within [start, end), or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_http_find_crlf
    cmp     x2, #2
    b.lo    .Lhttp_crlf_none
    sub     x3, x2, #1                  /* limit = end - 1 (last valid '\r' is end - 2) */
    mov     x4, x1                      /* i = start */
    mov     w5, #0x0a0d                 /* LE "\r\n" */
.Lhttp_crlf_loop:
    cmp     x4, x3
    b.hs    .Lhttp_crlf_none
    ldrh    w6, [x0, x4]
    cmp     w6, w5
    b.eq    .Lhttp_crlf_hit
    add     x4, x4, #1
    b       .Lhttp_crlf_loop
.Lhttp_crlf_hit:
    mov     x0, x4
    ret
.Lhttp_crlf_none:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_http_find_crlf

/* i64 mako_http_find_hdr_end(const u8 *buf, u64 len)
 *   -> offset right after "\r\n\r\n" (<= 8192), MAKO_ERR_NOT_FOUND, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_http_find_hdr_end
    mov     x2, #HTTP_MAX_HDR_BYTES
    cmp     x1, x2
    csel    x3, x1, x2, lo              /* cap = min(len, 8192) */
    cmp     x3, #4
    b.lo    .Lhttp_he_nf
    sub     x4, x3, #3                  /* stop = cap - 3 (last valid start is cap - 4) */
    movz    w5, #0x0a0d
    movk    w5, #0x0a0d, lsl #16        /* LE "\r\n\r\n" */
    mov     x6, #0                      /* i = 0 */
.Lhttp_he_loop:
    cmp     x6, x4
    b.hs    .Lhttp_he_miss
    ldr     w7, [x0, x6]
    cmp     w7, w5
    b.eq    .Lhttp_he_hit
    add     x6, x6, #1
    b       .Lhttp_he_loop
.Lhttp_he_hit:
    add     x0, x6, #4
    ret
.Lhttp_he_miss:
    cmp     x1, x2
    b.hs    .Lhttp_he_bnd
.Lhttp_he_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lhttp_he_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_http_find_hdr_end

/* u64 mako_http_ascii_eq_ci(const u8 *a, const u8 *b, u64 len) -> 1 if equal CI, else 0. */
FN_BEGIN mako_http_ascii_eq_ci
    mov     x3, #0                      /* i = 0 */
.Lhttp_eqci_loop:
    cmp     x3, x2
    b.hs    .Lhttp_eqci_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    sub     w6, w4, #65                 /* 'A'..'Z' -> 0..25 */
    cmp     w6, #26
    orr     w7, w4, #0x20
    csel    w4, w7, w4, lo
    sub     w6, w5, #65
    cmp     w6, #26
    orr     w7, w5, #0x20
    csel    w5, w7, w5, lo
    cmp     w4, w5
    b.ne    .Lhttp_eqci_no
    add     x3, x3, #1
    b       .Lhttp_eqci_loop
.Lhttp_eqci_yes:
    mov     x0, #1
    ret
.Lhttp_eqci_no:
    mov     x0, #0
    ret
FN_END mako_http_ascii_eq_ci

/* void mako_http_trim_ows(const u8 *buf, u64 off, u64 len, u64 *out_off, u64 *out_len).
 * Strips leading and trailing HTTP OWS (SP 0x20 and HTAB 0x09) without copying. */
FN_BEGIN mako_http_trim_ows
    add     x5, x1, x2                  /* end = off + len */
.Lhttp_trim_l:
    cmp     x1, x5
    b.hs    .Lhttp_trim_done
    ldrb    w6, [x0, x1]
    cmp     w6, #32
    b.eq    .Lhttp_trim_l_inc
    cmp     w6, #9
    b.ne    .Lhttp_trim_r
.Lhttp_trim_l_inc:
    add     x1, x1, #1
    b       .Lhttp_trim_l
.Lhttp_trim_r:
    cmp     x5, x1
    b.ls    .Lhttp_trim_done
    sub     x7, x5, #1
    ldrb    w6, [x0, x7]
    cmp     w6, #32
    b.eq    .Lhttp_trim_r_dec
    cmp     w6, #9
    b.ne    .Lhttp_trim_done
.Lhttp_trim_r_dec:
    mov     x5, x7
    b       .Lhttp_trim_r
.Lhttp_trim_done:
    sub     x6, x5, x1
    str     x1, [x3]
    str     x6, [x4]
    ret
FN_END mako_http_trim_ows

/* i64 mako_http_check_ver(const u8 p[8]) -> 1 ("HTTP/1.1"), 0 ("HTTP/1.0"), or MAKO_ERR_INVALID. */
FN_BEGIN mako_http_check_ver
    ldr     x1, [x0, #0]
    movz    x2, #0x5448                 /* "HTTP/1.1" */
    movk    x2, #0x5054, lsl #16
    movk    x2, #0x312f, lsl #32
    movk    x2, #0x312e, lsl #48
    cmp     x1, x2
    b.eq    .Lhttp_cv_11
    movk    x2, #0x302e, lsl #48        /* "HTTP/1.0" */
    cmp     x1, x2
    b.eq    .Lhttp_cv_10
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lhttp_cv_11:
    mov     x0, #1
    ret
.Lhttp_cv_10:
    mov     x0, #0
    ret
FN_END mako_http_check_ver

/* i64 mako_http_parse_method(const u8 *buf, u64 *path_off_out)
 *   -> HTTP_METHOD_* (1..4) or MAKO_ERR_INVALID. Caller ensures buf has >= 8 bytes. */
FN_BEGIN mako_http_parse_method
    ldr     w2, [x0, #0]
    movz    w3, #0x4547                 /* "GET " */
    movk    w3, #0x2054, lsl #16
    cmp     w2, w3
    b.ne    .Lhttp_pm_post
    mov     x4, #4
    str     x4, [x1]
    mov     x0, #HTTP_METHOD_GET
    ret
.Lhttp_pm_post:
    movz    w3, #0x4f50                 /* "POST" */
    movk    w3, #0x5453, lsl #16
    cmp     w2, w3
    b.ne    .Lhttp_pm_head
    ldrb    w3, [x0, #4]
    cmp     w3, #32
    b.ne    .Lhttp_pm_inv
    mov     x4, #5
    str     x4, [x1]
    mov     x0, #HTTP_METHOD_POST
    ret
.Lhttp_pm_head:
    movz    w3, #0x4548                 /* "HEAD" */
    movk    w3, #0x4441, lsl #16
    cmp     w2, w3
    b.ne    .Lhttp_pm_opt
    ldrb    w3, [x0, #4]
    cmp     w3, #32
    b.ne    .Lhttp_pm_inv
    mov     x4, #5
    str     x4, [x1]
    mov     x0, #HTTP_METHOD_HEAD
    ret
.Lhttp_pm_opt:
    ldr     x2, [x0, #0]
    movz    x3, #0x504f                 /* "OPTIONS " */
    movk    x3, #0x4954, lsl #16
    movk    x3, #0x4e4f, lsl #32
    movk    x3, #0x2053, lsl #48
    cmp     x2, x3
    b.ne    .Lhttp_pm_inv
    mov     x4, #8
    str     x4, [x1]
    mov     x0, #HTTP_METHOD_OPTIONS
    ret
.Lhttp_pm_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_parse_method

/* i64 mako_http_parse_req_line(const u8 *buf, u64 line_len, MakoHttpReq *req)
 *   -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_http_parse_req_line
    cmp     x1, #14                     /* min "GET / HTTP/1.1" = 14 bytes */
    b.lo    .Lhttp_rl_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Reuse [sp,#48] only via saved x23/x24: allocate 80 bytes instead! */
    sub     sp, sp, #16                 /* path_off_tmp=[sp,#0] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* line_len */
    mov     x21, x2                     /* req */
    mov     x1, sp
    bl      SYM(mako_http_parse_method)
    cmp     x0, #0
    b.lt    .Lhttp_rl_inv_pop
    str     x0, [x21, #HTTP_REQ_METHOD]
    ldr     x22, [sp, #0]               /* path_off in {4, 5, 8} */
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    mov     w3, #32                     /* find ' ' after path */
    bl      SYM(mako_http_find_byte)
    cmp     x0, #0
    b.lt    .Lhttp_rl_inv_pop
    sub     x23, x0, x22                /* path_len */
    cbz     x23, .Lhttp_rl_inv_pop
    ldrb    w7, [x19, x22]
    cmp     w7, #47                     /* path must start with '/' */
    b.ne    .Lhttp_rl_inv_pop
    add     x7, x0, #1                  /* ver_off = sp_pos + 1 */
    sub     x8, x20, x7
    cmp     x8, #8                      /* exact 8-byte "HTTP/1.x" */
    b.ne    .Lhttp_rl_inv_pop
    add     x0, x19, x7
    bl      SYM(mako_http_check_ver)
    cmp     x0, #0
    b.lt    .Lhttp_rl_inv_pop
    lsl     x11, x0, #2                 /* bit 2 = HTTP_FLAG_KEEP_ALIVE when ver == 1 */
    str     x22, [x21, #HTTP_REQ_PATH_OFF]
    str     x23, [x21, #HTTP_REQ_PATH_LEN]
    ldr     x12, [x21, #HTTP_REQ_FLAGS]
    orr     x12, x12, x11
    str     x12, [x21, #HTTP_REQ_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lhttp_rl_ret
.Lhttp_rl_inv_pop:
    mov     x0, #MAKO_ERR_INVALID
.Lhttp_rl_ret:
    add     sp, sp, #16
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lhttp_rl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_parse_req_line

/* i64 mako_http_parse_clen_val(const u8 *buf, u64 val_off, u64 val_len, MakoHttpReq *req)
 *   -> MAKO_OK, MAKO_ERR_INVALID (dup/bad dec), MAKO_ERR_OVERFLOW, or MAKO_ERR_BOUNDS (>16MiB). */
FN_BEGIN mako_http_parse_clen_val
    ldr     x4, [x3, #HTTP_REQ_FLAGS]
    tbnz    x4, #0, .Lhttp_cv_inv       /* reject duplicate Content-Length */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* parsed_clen=[sp,#32] */
    mov     x19, x3                     /* req */
    mov     x20, x4                     /* flags */
    add     x0, x0, x1
    mov     x1, x2
    add     x2, sp, #32
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lhttp_cv_ret
    ldr     x1, [sp, #32]
    mov     x2, #HTTP_MAX_BODY_BYTES
    cmp     x1, x2
    b.hi    .Lhttp_cv_bnd
    str     x1, [x19, #HTTP_REQ_CONTENT_LEN]
    orr     x20, x20, #HTTP_FLAG_HAS_CLEN
    str     x20, [x19, #HTTP_REQ_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lhttp_cv_ret
.Lhttp_cv_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lhttp_cv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lhttp_cv_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_parse_clen_val

/* i64 mako_http_parse_auth_val(const u8 *buf, u64 val_off, u64 val_len, MakoHttpReq *req)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses "Bearer <token>" zero-copy. */
FN_BEGIN mako_http_parse_auth_val
    cmp     x2, #8                      /* min "Bearer x" = 8 bytes */
    b.lo    .Lhttp_av_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* tok_off=[sp,#48], tok_len=[sp,#56] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* val_off */
    mov     x21, x2                     /* val_len */
    mov     x22, x3                     /* req */
    add     x0, x19, x20
    ADR_PAGE(x1, L_bearer_pfx)
    ADD_PAGEOFF(x1, L_bearer_pfx)
    mov     x2, #7
    bl      SYM(mako_http_ascii_eq_ci)
    cbz     x0, .Lhttp_av_inv_pop
    mov     x0, x19
    add     x1, x20, #7
    sub     x2, x21, #7
    add     x3, sp, #48
    add     x4, sp, #56
    bl      SYM(mako_http_trim_ows)
    ldp     x1, x2, [sp, #48]
    cbz     x2, .Lhttp_av_inv_pop
    str     x1, [x22, #HTTP_REQ_AUTH_OFF]
    str     x2, [x22, #HTTP_REQ_AUTH_LEN]
    ldr     x3, [x22, #HTTP_REQ_FLAGS]
    orr     x3, x3, #HTTP_FLAG_HAS_BEARER
    str     x3, [x22, #HTTP_REQ_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lhttp_av_ret
.Lhttp_av_inv_pop:
    mov     x0, #MAKO_ERR_INVALID
.Lhttp_av_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lhttp_av_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_parse_auth_val

/* i64 mako_http_parse_header_line(const u8 *buf, u64 line_off, u64 line_len, MakoHttpReq *req)
 *   -> MAKO_OK, MAKO_ERR_INVALID, MAKO_ERR_OVERFLOW, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_http_parse_header_line
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* val_off=[sp,#64], val_len=[sp,#72] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* line_off */
    add     x21, x1, x2                 /* line_end */
    mov     x22, x3                     /* req */
    mov     x2, x21
    mov     w3, #58                     /* ':' */
    bl      SYM(mako_http_find_byte)
    cmp     x0, #0
    b.lt    .Lhttp_hl_inv
    sub     x23, x0, x20                /* name_len */
    cbz     x23, .Lhttp_hl_inv
    add     x1, x0, #1
    sub     x2, x21, x1
    mov     x0, x19
    add     x3, sp, #64
    add     x4, sp, #72
    bl      SYM(mako_http_trim_ows)
    cmp     x23, #14
    b.ne    .Lhttp_hl_try_auth
    add     x0, x19, x20
    ADR_PAGE(x1, L_hdr_clen)
    ADD_PAGEOFF(x1, L_hdr_clen)
    mov     x2, #14
    bl      SYM(mako_http_ascii_eq_ci)
    cbz     x0, .Lhttp_hl_ok
    mov     x0, x19
    ldp     x1, x2, [sp, #64]
    mov     x3, x22
    bl      SYM(mako_http_parse_clen_val)
    b       .Lhttp_hl_ret
.Lhttp_hl_try_auth:
    cmp     x23, #13
    b.ne    .Lhttp_hl_ok
    add     x0, x19, x20
    ADR_PAGE(x1, L_hdr_auth)
    ADD_PAGEOFF(x1, L_hdr_auth)
    mov     x2, #13
    bl      SYM(mako_http_ascii_eq_ci)
    cbz     x0, .Lhttp_hl_ok
    mov     x0, x19
    ldp     x1, x2, [sp, #64]
    mov     x3, x22
    bl      SYM(mako_http_parse_auth_val)
    b       .Lhttp_hl_ret
.Lhttp_hl_ok:
    mov     x0, #MAKO_OK
    b       .Lhttp_hl_ret
.Lhttp_hl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhttp_hl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_http_parse_header_line

/* void mako_http_req_zero(MakoHttpReq *req). Zeroes all 80 bytes of MakoHttpReq. */
FN_BEGIN mako_http_req_zero
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    ret
FN_END mako_http_req_zero

/* i64 mako_http_parse_headers(const u8 *buf, u64 pos, u64 hdr_end, MakoHttpReq *req)
 *   -> MAKO_OK or header parse error. Iterates CRLF lines in [pos, hdr_end - 2). */
FN_BEGIN mako_http_parse_headers
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* pos */
    mov     x21, x2                     /* hdr_end */
    mov     x22, x3                     /* req */
    sub     x23, x21, #2                /* hdr_stop = hdr_end - 2 */
.Lhttp_hdrs_loop:
    cmp     x20, x23
    b.hs    .Lhttp_hdrs_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_http_find_crlf)
    cmp     x0, #0
    b.lt    .Lhttp_hdrs_inv
    sub     x2, x0, x20                 /* line_len */
    mov     x1, x20                     /* line_off */
    add     x20, x0, #2                 /* next pos */
    mov     x0, x19
    mov     x3, x22
    bl      SYM(mako_http_parse_header_line)
    cbnz    x0, .Lhttp_hdrs_ret
    b       .Lhttp_hdrs_loop
.Lhttp_hdrs_ok:
    mov     x0, #MAKO_OK
    b       .Lhttp_hdrs_ret
.Lhttp_hdrs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhttp_hdrs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_http_parse_headers

/* i64 mako_http_parse_request(const u8 *buf, u64 buf_len, MakoHttpReq *req)
 *   -> MAKO_OK (0), MAKO_ERR_NOT_FOUND (incomplete), MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_http_parse_request
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* buf_len */
    mov     x21, x2                     /* req */
    mov     x0, x21
    bl      SYM(mako_http_req_zero)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_http_find_hdr_end)
    cmp     x0, #0
    b.lt    .Lhttp_pr_ret
    mov     x22, x0                     /* hdr_end in [4, min(buf_len, 8192)] */
    mov     x0, x19
    mov     x1, #0
    mov     x2, x22
    bl      SYM(mako_http_find_crlf)
    cmp     x0, #0
    b.lt    .Lhttp_pr_inv
    mov     x23, x0                     /* first_crlf */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_http_parse_req_line)
    cbnz    x0, .Lhttp_pr_ret
    mov     x0, x19
    add     x1, x23, #2                 /* pos = first_crlf + 2 */
    mov     x2, x22                     /* hdr_end */
    mov     x3, x21                     /* req */
    bl      SYM(mako_http_parse_headers)
    cbnz    x0, .Lhttp_pr_ret
    ldr     x1, [x21, #HTTP_REQ_CONTENT_LEN]
    mov     x3, #HTTP_MAX_BODY_BYTES
    cmp     x1, x3
    b.hi    .Lhttp_pr_bnd
    add     x2, x22, x1                 /* total = hdr_end + body_len */
    cmp     x2, x20
    b.hi    .Lhttp_pr_nf
    str     x22, [x21, #HTTP_REQ_BODY_OFF]
    str     x1, [x21, #HTTP_REQ_BODY_LEN]
    str     x2, [x21, #HTTP_REQ_TOTAL_LEN]
    mov     x0, #MAKO_OK
    b       .Lhttp_pr_ret
.Lhttp_pr_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lhttp_pr_ret
.Lhttp_pr_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lhttp_pr_ret
.Lhttp_pr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhttp_pr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_http_parse_request
