/* Zero-alloc HTTP/1.1 response serializer & client response parser in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

SECTION_RODATA
L_http_pfx:      .ascii "HTTP/1.1 "
L_http_mid:      .ascii "\r\nContent-Type: application/json\r\nContent-Length: "
L_http_tail:     .ascii "\r\nConnection: keep-alive\r\n\r\n"
L_rsn_200:       .ascii " OK"
L_rsn_400:       .ascii " Bad Request"
L_rsn_401:       .ascii " Unauthorized"
L_rsn_404:       .ascii " Not Found"
L_rsn_405:       .ascii " Method Not Allowed"
L_rsn_413:       .ascii " Payload Too Large"
L_rsn_500:       .ascii " Internal Server Error"
L_rsn_err:       .ascii " Error"

/* void mako_http_copy_bytes(u8 *dst, const u8 *src, u64 len). */
FN_BEGIN mako_http_copy_bytes
    mov     x3, #0                      /* i = 0 */
.Lhttp_cp_loop:
    cmp     x3, x2
    b.hs    .Lhttp_cp_done
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lhttp_cp_loop
.Lhttp_cp_done:
    ret
FN_END mako_http_copy_bytes

/* u64 mako_http_status_reason(u64 status, const u8 **ptr_out) -> reason len in [3, 22]. */
FN_BEGIN mako_http_status_reason
    cmp     x0, #200
    b.ne    .Lrsn_t400
    ADR_PAGE(x2, L_rsn_200)
    ADD_PAGEOFF(x2, L_rsn_200)
    mov     x0, #3
    b       .Lrsn_ret
.Lrsn_t400:
    cmp     x0, #400
    b.ne    .Lrsn_t401
    ADR_PAGE(x2, L_rsn_400)
    ADD_PAGEOFF(x2, L_rsn_400)
    mov     x0, #12
    b       .Lrsn_ret
.Lrsn_t401:
    cmp     x0, #401
    b.ne    .Lrsn_t404
    ADR_PAGE(x2, L_rsn_401)
    ADD_PAGEOFF(x2, L_rsn_401)
    mov     x0, #13
    b       .Lrsn_ret
.Lrsn_t404:
    cmp     x0, #404
    b.ne    .Lrsn_t405
    ADR_PAGE(x2, L_rsn_404)
    ADD_PAGEOFF(x2, L_rsn_404)
    mov     x0, #10
    b       .Lrsn_ret
.Lrsn_t405:
    cmp     x0, #405
    b.ne    .Lrsn_t413
    ADR_PAGE(x2, L_rsn_405)
    ADD_PAGEOFF(x2, L_rsn_405)
    mov     x0, #19
    b       .Lrsn_ret
.Lrsn_t413:
    cmp     x0, #413
    b.ne    .Lrsn_t500
    ADR_PAGE(x2, L_rsn_413)
    ADD_PAGEOFF(x2, L_rsn_413)
    mov     x0, #18
    b       .Lrsn_ret
.Lrsn_t500:
    cmp     x0, #500
    b.ne    .Lrsn_def
    ADR_PAGE(x2, L_rsn_500)
    ADD_PAGEOFF(x2, L_rsn_500)
    mov     x0, #22
    b       .Lrsn_ret
.Lrsn_def:
    ADR_PAGE(x2, L_rsn_err)
    ADD_PAGEOFF(x2, L_rsn_err)
    mov     x0, #6
.Lrsn_ret:
    str     x2, [x1]
    ret
FN_END mako_http_status_reason

/* i64 mako_http_write_response(u8 *dst, u64 dst_cap, u64 status, const u8 *body, u64 body_len)
 *   -> total bytes written, MAKO_ERR_INVALID (bad status/len), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_http_write_response
    cmp     x2, #100
    b.lo    .Lhttp_wr_inv
    cmp     x2, #599
    b.hi    .Lhttp_wr_inv
    mov     x5, #HTTP_MAX_BODY_BYTES
    cmp     x4, x5
    b.hi    .Lhttp_wr_inv
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* dst_cap */
    mov     x24, x2                     /* status */
    mov     x21, x3                     /* body */
    mov     x22, x4                     /* body_len */
    mov     x0, x24
    add     x1, sp, #88
    bl      SYM(mako_u64_to_dec)
    mov     x25, x0                     /* status_len (3) */
    mov     x0, x24
    add     x1, sp, #80
    bl      SYM(mako_http_status_reason)
    mov     x26, x0                     /* rsn_len (3..22) */
    mov     x0, x22
    add     x1, sp, #112
    bl      SYM(mako_u64_to_dec)
    mov     x23, x0                     /* clen_len (1..8) */
    add     x24, x25, x26
    add     x24, x24, x23
    add     x24, x24, #87               /* 9 + 50 + 28 = 87 */
    add     x24, x24, x22
    cmp     x20, x24
    b.lo    .Lhttp_wr_bnd
    mov     x20, x19
    mov     x0, x20
    ADR_PAGE(x1, L_http_pfx)
    ADD_PAGEOFF(x1, L_http_pfx)
    mov     x2, #9
    bl      SYM(mako_http_copy_bytes)
    add     x20, x20, #9
    mov     x0, x20
    add     x1, sp, #88
    mov     x2, x25
    bl      SYM(mako_http_copy_bytes)
    add     x20, x20, x25
    mov     x0, x20
    ldr     x1, [sp, #80]
    mov     x2, x26
    bl      SYM(mako_http_copy_bytes)
    add     x20, x20, x26
    mov     x0, x20
    ADR_PAGE(x1, L_http_mid)
    ADD_PAGEOFF(x1, L_http_mid)
    mov     x2, #50
    bl      SYM(mako_http_copy_bytes)
    add     x20, x20, #50
    mov     x0, x20
    add     x1, sp, #112
    mov     x2, x23
    bl      SYM(mako_http_copy_bytes)
    add     x20, x20, x23
    mov     x0, x20
    ADR_PAGE(x1, L_http_tail)
    ADD_PAGEOFF(x1, L_http_tail)
    mov     x2, #28
    bl      SYM(mako_http_copy_bytes)
    add     x20, x20, #28
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x24
    b       .Lhttp_wr_ret
.Lhttp_wr_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lhttp_wr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lhttp_wr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_write_response

/* i64 mako_http_parse_status_line(const u8 *buf, u64 line_len, u64 *status_out)
 *   -> MAKO_OK (status in [100..599]) or MAKO_ERR_INVALID. */
FN_BEGIN mako_http_parse_status_line
    cmp     x1, #12                     /* min "HTTP/1.1 200" = 12 bytes */
    b.lo    .Lhttp_psl_inv
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* status_tmp=[sp,#48] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* line_len */
    mov     x21, x2                     /* status_out */
    bl      SYM(mako_http_check_ver)
    cmp     x0, #0
    b.lt    .Lhttp_psl_inv_pop
    ldrb    w3, [x19, #8]
    cmp     w3, #32
    b.ne    .Lhttp_psl_inv_pop
    cmp     x20, #12
    b.eq    .Lhttp_psl_dec
    ldrb    w3, [x19, #12]
    cmp     w3, #32
    b.ne    .Lhttp_psl_inv_pop
.Lhttp_psl_dec:
    add     x0, x19, #9
    mov     x1, #3
    add     x2, sp, #48
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lhttp_psl_inv_pop
    ldr     x3, [sp, #48]
    cmp     x3, #100
    b.lo    .Lhttp_psl_inv_pop
    cmp     x3, #599
    b.hi    .Lhttp_psl_inv_pop
    str     x3, [x21]
    mov     x0, #MAKO_OK
    b       .Lhttp_psl_ret
.Lhttp_psl_inv_pop:
    mov     x0, #MAKO_ERR_INVALID
.Lhttp_psl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lhttp_psl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_http_parse_status_line

/* i64 mako_http_parse_response(const u8 *buf, u64 buf_len, u64 *status_out,
 *                              u64 *body_off_out, u64 *body_len_out)
 *   -> MAKO_OK, MAKO_ERR_NOT_FOUND, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_http_parse_response
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* stack: req=[sp,#96..175] (80 bytes), status_tmp=[sp,#176] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* buf_len */
    mov     x21, x2                     /* status_out */
    mov     x22, x3                     /* body_off_out */
    mov     x23, x4                     /* body_len_out */
    bl      SYM(mako_http_find_hdr_end)
    cmp     x0, #0
    b.lt    .Lhttp_presp_ret
    mov     x24, x0                     /* hdr_end */
    mov     x0, x19
    mov     x1, #0
    mov     x2, x24
    bl      SYM(mako_http_find_crlf)
    cmp     x0, #0
    b.lt    .Lhttp_presp_inv
    mov     x25, x0                     /* first_crlf */
    mov     x0, x19
    mov     x1, x25
    add     x2, sp, #176
    bl      SYM(mako_http_parse_status_line)
    cbnz    x0, .Lhttp_presp_ret
    ldr     x26, [sp, #176]             /* status in [100..599] */
    add     x0, sp, #96
    bl      SYM(mako_http_req_zero)
    mov     x0, x19
    add     x1, x25, #2                 /* pos = first_crlf + 2 */
    mov     x2, x24                     /* hdr_end */
    add     x3, sp, #96                 /* stack req */
    bl      SYM(mako_http_parse_headers)
    cbnz    x0, .Lhttp_presp_ret
    ldr     x1, [sp, #96 + HTTP_REQ_CONTENT_LEN]
    mov     x3, #HTTP_MAX_BODY_BYTES
    cmp     x1, x3
    b.hi    .Lhttp_presp_bnd
    add     x2, x24, x1
    cmp     x2, x20
    b.hi    .Lhttp_presp_nf
    str     x26, [x21]
    str     x24, [x22]
    str     x1, [x23]
    mov     x0, #MAKO_OK
    b       .Lhttp_presp_ret
.Lhttp_presp_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lhttp_presp_ret
.Lhttp_presp_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lhttp_presp_ret
.Lhttp_presp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lhttp_presp_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_http_parse_response
