/* Zero-alloc HTTP/1.1 client request serializer & Engine API HTTP+JWT auth pipeline. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

SECTION_RODATA
L_m_get:     .ascii "GET"
L_m_post:    .ascii "POST"
L_m_opts:    .ascii "OPTIONS"
L_m_head:    .ascii "HEAD"
L_h_sp:      .ascii " "
L_h_v11:     .ascii " HTTP/1.1\r\nHost: "
L_h_auth:    .ascii "\r\nAuthorization: Bearer "
L_h_ctype:   .ascii "\r\nContent-Type: application/json\r\nContent-Length: "
L_h_end:     .ascii "\r\nConnection: keep-alive\r\n\r\n"
L_h_slash:   .ascii "/"

.text

/* u64 mako_http_no_ctl(const u8 *buf, u64 len) -> 1 iff buf[0..len) has no '\r', '\n', '\0'. */
FN_BEGIN mako_http_no_ctl
    mov     x2, #0
.Lhnc_loop:
    cmp     x2, x1
    b.hs    .Lhnc_ok
    ldrb    w3, [x0, x2]
    cbz     w3, .Lhnc_bad
    cmp     w3, #10                     /* '\n' */
    b.eq    .Lhnc_bad
    cmp     w3, #13                     /* '\r' */
    b.eq    .Lhnc_bad
    add     x2, x2, #1
    b       .Lhnc_loop
.Lhnc_ok:
    mov     x0, #1
    ret
.Lhnc_bad:
    mov     x0, #0
    ret
FN_END mako_http_no_ctl

/* void mako_http_zero_bytes(u8 *dst, u64 len). Zeroizes dst[0..len) (e.g. secret/JWT scratch). */
FN_BEGIN mako_http_zero_bytes
    mov     x2, #0
.Lhzb_loop:
    cmp     x2, x1
    b.hs    .Lhzb_done
    strb    wzr, [x0, x2]
    add     x2, x2, #1
    b       .Lhzb_loop
.Lhzb_done:
    ret
FN_END mako_http_zero_bytes

/* u64 mako_http_method_str(u64 method, const u8 **ptr_out) -> len in {3,4,7} or 0. */
FN_BEGIN mako_http_method_str
    cmp     x0, #HTTP_METHOD_GET
    b.ne    .Lhms_post
    ADR_PAGE(x2, L_m_get)
    ADD_PAGEOFF(x2, L_m_get)
    str     x2, [x1]
    mov     x0, #3
    ret
.Lhms_post:
    cmp     x0, #HTTP_METHOD_POST
    b.ne    .Lhms_opts
    ADR_PAGE(x2, L_m_post)
    ADD_PAGEOFF(x2, L_m_post)
    str     x2, [x1]
    mov     x0, #4
    ret
.Lhms_opts:
    cmp     x0, #HTTP_METHOD_OPTIONS
    b.ne    .Lhms_head
    ADR_PAGE(x2, L_m_opts)
    ADD_PAGEOFF(x2, L_m_opts)
    str     x2, [x1]
    mov     x0, #7
    ret
.Lhms_head:
    cmp     x0, #HTTP_METHOD_HEAD
    b.ne    .Lhms_bad
    ADR_PAGE(x2, L_m_head)
    ADD_PAGEOFF(x2, L_m_head)
    str     x2, [x1]
    mov     x0, #4
    ret
.Lhms_bad:
    str     xzr, [x1]
    mov     x0, #0
    ret
FN_END mako_http_method_str

/* i64 mako_http_write_req_validate(const MakoHttpClientReq *creq)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Enforces bounds and anti-CRLF-injection invariants. */
FN_BEGIN mako_http_write_req_validate
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* creq */
    ldr     x0, [x19, #HTTP_CREQ_METHOD]
    add     x1, sp, #32
    bl      SYM(mako_http_method_str)
    cbz     x0, .Lhwv_inv
    /* path: 1 <= len <= 2048, no CR/LF/NUL */
    ldp     x0, x1, [x19, #HTTP_CREQ_PATH_PTR]
    cbz     x1, .Lhwv_inv
    cmp     x1, #HTTP_MAX_PATH_LEN
    b.hi    .Lhwv_inv
    bl      SYM(mako_http_no_ctl)
    cbz     x0, .Lhwv_inv
    /* host: 1 <= len <= 256, no CR/LF/NUL */
    ldp     x0, x1, [x19, #HTTP_CREQ_HOST_PTR]
    cbz     x1, .Lhwv_inv
    cmp     x1, #HTTP_MAX_HOST_LEN
    b.hi    .Lhwv_inv
    bl      SYM(mako_http_no_ctl)
    cbz     x0, .Lhwv_inv
    /* optional bearer: len <= 512, if len > 0 then no CR/LF/NUL */
    ldp     x0, x1, [x19, #HTTP_CREQ_BEARER_PTR]
    cmp     x1, #HTTP_MAX_BEARER_LEN
    b.hi    .Lhwv_inv
    cbz     x1, .Lhwv_body
    bl      SYM(mako_http_no_ctl)
    cbz     x0, .Lhwv_inv
.Lhwv_body:
    ldr     x1, [x19, #HTTP_CREQ_BODY_LEN]
    mov     x2, #HTTP_MAX_BODY_BYTES
    cmp     x1, x2
    b.hi    .Lhwv_inv
    mov     x0, #MAKO_OK
    b       .Lhwv_ret
.Lhwv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhwv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_http_write_req_validate

/* i64 mako_http_write_request(MakoJsonWriter *w, const MakoHttpClientReq *creq)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Serializes HTTP/1.1 request with Host, optional Bearer auth, Content-Length, and body. */
FN_BEGIN mako_http_write_request
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* creq */
    mov     x0, x20
    bl      SYM(mako_http_write_req_validate)
    cbnz    x0, .Lhwr_ret
    /* Method */
    ldr     x0, [x20, #HTTP_CREQ_METHOD]
    add     x1, sp, #32
    bl      SYM(mako_http_method_str)
    mov     x2, x0
    mov     x0, x19
    ldr     x1, [sp, #32]
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    /* " " + path */
    mov     x0, x19
    ADR_PAGE(x1, L_h_sp)
    ADD_PAGEOFF(x1, L_h_sp)
    mov     x2, #1
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    mov     x0, x19
    ldp     x1, x2, [x20, #HTTP_CREQ_PATH_PTR]
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    /* " HTTP/1.1\r\nHost: " (17B) + host */
    mov     x0, x19
    ADR_PAGE(x1, L_h_v11)
    ADD_PAGEOFF(x1, L_h_v11)
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    mov     x0, x19
    ldp     x1, x2, [x20, #HTTP_CREQ_HOST_PTR]
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    /* Optional "\r\nAuthorization: Bearer " (24B) + token */
    ldr     x2, [x20, #HTTP_CREQ_BEARER_LEN]
    cbz     x2, .Lhwr_clen
    mov     x0, x19
    ADR_PAGE(x1, L_h_auth)
    ADD_PAGEOFF(x1, L_h_auth)
    mov     x2, #24
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    mov     x0, x19
    ldp     x1, x2, [x20, #HTTP_CREQ_BEARER_PTR]
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
.Lhwr_clen:
    /* "\r\nContent-Type: application/json\r\nContent-Length: " (50B) + dec(body_len) */
    mov     x0, x19
    ADR_PAGE(x1, L_h_ctype)
    ADD_PAGEOFF(x1, L_h_ctype)
    mov     x2, #50
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    mov     x0, x19
    ldr     x1, [x20, #HTTP_CREQ_BODY_LEN]
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lhwr_ret
    /* "\r\nConnection: keep-alive\r\n\r\n" (28B) + body */
    mov     x0, x19
    ADR_PAGE(x1, L_h_end)
    ADD_PAGEOFF(x1, L_h_end)
    mov     x2, #28
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lhwr_ret
    mov     x0, x19
    ldp     x1, x2, [x20, #HTTP_CREQ_BODY_PTR]
    bl      SYM(mako_json_w_raw)
.Lhwr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_http_write_request

/* i64 mako_http_write_engine_req(MakoJsonWriter *w, const u8 *host, u64 host_len,
 *                                const u8 secret[32], u64 now_secs,
 *                                const u8 *body, u64 body_len)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Signs fresh HS256 JWT, serializes Engine API HTTP/1.1 POST "/", zeroizes token buffer. */
FN_BEGIN mako_http_write_engine_req
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..135]: MakoHttpClientReq (72B), [sp+144..303]: jwt_buf (160B) */
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* host */
    mov     x21, x2                     /* host_len */
    mov     x22, x5                     /* body */
    mov     x23, x6                     /* body_len */
    /* Sign HS256 JWT into [sp+144..303] */
    add     x0, sp, #144
    mov     x1, #160
    mov     x2, x3                      /* secret */
    mov     x3, x4                      /* now_secs */
    bl      SYM(mako_jwt_sign_hs256)
    cmp     x0, #0
    b.lt    .Lhweng_zero
    /* Populate MakoHttpClientReq at [sp+64] */
    mov     x1, #HTTP_METHOD_POST
    str     x1, [sp, #64 + HTTP_CREQ_METHOD]
    ADR_PAGE(x1, L_h_slash)
    ADD_PAGEOFF(x1, L_h_slash)
    mov     x2, #1
    stp     x1, x2, [sp, #64 + HTTP_CREQ_PATH_PTR]
    stp     x20, x21, [sp, #64 + HTTP_CREQ_HOST_PTR]
    add     x1, sp, #144
    stp     x1, x0, [sp, #64 + HTTP_CREQ_BEARER_PTR]
    stp     x22, x23, [sp, #64 + HTTP_CREQ_BODY_PTR]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_http_write_request)
.Lhweng_zero:
    /* Zeroize 160-byte stack JWT buffer unconditionally before returning. */
    mov     x24, x0                     /* preserve return status */
    add     x0, sp, #144
    mov     x1, #160
    bl      SYM(mako_http_zero_bytes)
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_http_write_engine_req

/* i64 mako_http_engine_auth_check(const u8 *req_buf, u64 req_len, const u8 secret[32],
 *                                 u64 now_secs, MakoHttpReq *req_out, u64 *iat_out)
 *   -> MAKO_OK, MAKO_ERR_INVALID (malformed/non-POST/iat), MAKO_ERR_CRYPTO (missing/bad JWT),
 *      or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_http_engine_auth_check
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* req_buf */
    mov     x20, x2                     /* secret */
    mov     x21, x3                     /* now_secs */
    mov     x22, x4                     /* req_out */
    mov     x23, x5                     /* iat_out */
    /* 1. Parse HTTP/1.1 request */
    mov     x2, x22
    bl      SYM(mako_http_parse_request)
    cbnz    x0, .Lheac_ret
    /* 2. Engine API strictly requires HTTP POST */
    ldr     x1, [x22, #HTTP_REQ_METHOD]
    cmp     x1, #HTTP_METHOD_POST
    b.ne    .Lheac_inv
    /* 3. Require Authorization: Bearer header */
    ldr     x1, [x22, #HTTP_REQ_FLAGS]
    tst     x1, #HTTP_FLAG_HAS_BEARER
    b.eq    .Lheac_crypto
    /* 4. Verify HS256 JWT signature and ±60 s iat window */
    ldp     x1, x2, [x22, #HTTP_REQ_AUTH_OFF]
    add     x0, x19, x1                 /* tok_ptr = req_buf + auth_off */
    mov     x1, x2                      /* tok_len = auth_len */
    mov     x2, x20                     /* secret */
    mov     x3, x21                     /* now_secs */
    mov     x4, x23                     /* iat_out */
    bl      SYM(mako_jwt_verify_hs256)
    b       .Lheac_ret
.Lheac_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lheac_ret
.Lheac_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lheac_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_http_engine_auth_check
