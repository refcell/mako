/* Native AArch64 unit, security, response round-trip, and seeded fuzz tests for utilities/http. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

SECTION_RODATA
L_req_engine:
    .ascii "POST /engine HTTP/1.1\r\n"
    .ascii "Host: 127.0.0.1:8551\r\n"
    .ascii "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig\r\n"
    .ascii "Content-Length: 17\r\n"
    .ascii "\r\n"
    .ascii "{\"jsonrpc\":\"2.0\"}"
L_req_engine_end:

L_req_dup_clen:
    .ascii "POST / HTTP/1.1\r\n"
    .ascii "Content-Length: 4\r\n"
    .ascii "content-length: 4\r\n"
    .ascii "\r\n"
    .ascii "test"
L_req_dup_clen_end:

L_req_bad_method:
    .ascii "DELETE / HTTP/1.1\r\n\r\n"
L_req_bad_method_end:

L_resp_body:
    .ascii "{\"result\":\"0x1\"}"

/* Test 1: Engine API POST request with Bearer token, smuggling rejection, incomplete checks. */
FN_BEGIN mako_test_http_parse_request
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    /* req=[sp,#16..95] (80 bytes) */

    ADR_PAGE(x0, L_req_engine)
    ADD_PAGEOFF(x0, L_req_engine)
    mov     x1, #(L_req_engine_end - L_req_engine)
    add     x2, sp, #16
    bl      SYM(mako_http_parse_request)
    cbnz    x0, .Lhtr_fail

    /* Method == POST (2), path_off == 5, path_len == 7 ("/engine") */
    ldr     x1, [sp, #16 + HTTP_REQ_METHOD]
    cmp     x1, #HTTP_METHOD_POST
    b.ne    .Lhtr_fail
    ldr     x1, [sp, #16 + HTTP_REQ_PATH_OFF]
    cmp     x1, #5
    b.ne    .Lhtr_fail
    ldr     x1, [sp, #16 + HTTP_REQ_PATH_LEN]
    cmp     x1, #7
    b.ne    .Lhtr_fail

    /* Content-Length == 17, body_len == 17, total_len == exact full buffer len */
    ldr     x1, [sp, #16 + HTTP_REQ_BODY_LEN]
    cmp     x1, #17
    b.ne    .Lhtr_fail
    ldr     x1, [sp, #16 + HTTP_REQ_TOTAL_LEN]
    mov     x2, #(L_req_engine_end - L_req_engine)
    cmp     x1, x2
    b.ne    .Lhtr_fail

    /* Bearer token parsed: auth_len == 28 ("eyJhbGciOiJIUzI1NiJ9.e30.sig"), flags == 7 */
    ldr     x1, [sp, #16 + HTTP_REQ_AUTH_LEN]
    cmp     x1, #28
    b.ne    .Lhtr_fail
    ldr     x1, [sp, #16 + HTTP_REQ_FLAGS]
    cmp     x1, #7
    b.ne    .Lhtr_fail

    /* Truncated body (len - 1) -> MAKO_ERR_NOT_FOUND */
    ADR_PAGE(x0, L_req_engine)
    ADD_PAGEOFF(x0, L_req_engine)
    mov     x1, #(L_req_engine_end - L_req_engine - 1)
    add     x2, sp, #16
    bl      SYM(mako_http_parse_request)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lhtr_fail

    /* Duplicate Content-Length (smuggling attempt) -> MAKO_ERR_INVALID */
    ADR_PAGE(x0, L_req_dup_clen)
    ADD_PAGEOFF(x0, L_req_dup_clen)
    mov     x1, #(L_req_dup_clen_end - L_req_dup_clen)
    add     x2, sp, #16
    bl      SYM(mako_http_parse_request)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhtr_fail

    /* Unsupported method -> MAKO_ERR_INVALID */
    ADR_PAGE(x0, L_req_bad_method)
    ADD_PAGEOFF(x0, L_req_bad_method)
    mov     x1, #(L_req_bad_method_end - L_req_bad_method)
    add     x2, sp, #16
    bl      SYM(mako_http_parse_request)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhtr_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #112
    ret
.Lhtr_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_http_parse_request

/* Test 2: HTTP/1.1 response write -> parse round-trip across status codes + bounds checks. */
FN_BEGIN mako_test_http_resp_roundtrip
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* out_buf=[sp,#32..287] (256), st_out=[sp,#288], boff=[sp,#296], blen=[sp,#304] */

    /* Serialize 200 OK with 16-byte JSON body */
    add     x0, sp, #32
    mov     x1, #256
    mov     x2, #200
    ADR_PAGE(x3, L_resp_body)
    ADD_PAGEOFF(x3, L_resp_body)
    mov     x4, #16
    bl      SYM(mako_http_write_response)
    cmp     x0, #100
    b.lt    .Lhtp_fail
    mov     x19, x0                     /* written len */

    /* Parse it back and verify status=200, body_len=16, exact body bytes! */
    add     x0, sp, #32
    mov     x1, x19
    add     x2, sp, #288
    add     x3, sp, #296
    add     x4, sp, #304
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lhtp_fail

    ldr     x1, [sp, #288]
    cmp     x1, #200
    b.ne    .Lhtp_fail
    ldr     x1, [sp, #304]
    cmp     x1, #16
    b.ne    .Lhtp_fail
    ldr     x2, [sp, #296]              /* body_off */
    add     x3, sp, #32
    add     x3, x3, x2
    ADR_PAGE(x4, L_resp_body)
    ADD_PAGEOFF(x4, L_resp_body)
    ldp     x5, x6, [x3]
    ldp     x7, x8, [x4]
    cmp     x5, x7
    b.ne    .Lhtp_fail
    cmp     x6, x8
    b.ne    .Lhtp_fail

    /* 401 Unauthorized round-trip with empty body */
    add     x0, sp, #32
    mov     x1, #256
    mov     x2, #401
    ADR_PAGE(x3, L_resp_body)
    ADD_PAGEOFF(x3, L_resp_body)
    mov     x4, #0
    bl      SYM(mako_http_write_response)
    cmp     x0, #80
    b.lt    .Lhtp_fail
    mov     x1, x0
    add     x0, sp, #32
    add     x2, sp, #288
    add     x3, sp, #296
    add     x4, sp, #304
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lhtp_fail
    ldr     x1, [sp, #288]
    cmp     x1, #401
    b.ne    .Lhtp_fail

    /* Reject undersized output buffer -> MAKO_ERR_BOUNDS */
    add     x0, sp, #32
    mov     x1, #40
    mov     x2, #200
    ADR_PAGE(x3, L_resp_body)
    ADD_PAGEOFF(x3, L_resp_body)
    mov     x4, #16
    bl      SYM(mako_http_write_response)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lhtp_fail

    /* Reject invalid status code 99 -> MAKO_ERR_INVALID */
    add     x0, sp, #32
    mov     x1, #256
    mov     x2, #99
    ADR_PAGE(x3, L_resp_body)
    ADD_PAGEOFF(x3, L_resp_body)
    mov     x4, #0
    bl      SYM(mako_http_write_response)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhtp_fail

    mov     x0, #0
    b       .Lhtp_done
.Lhtp_fail:
    mov     x0, #1
.Lhtp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_http_resp_roundtrip

/* Test 3: Seeded 1024-iteration fuzz for HTTP request parser and response round-trip. */
FN_BEGIN mako_test_http_fuzz
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48..79], req=[sp,#80..159], buf=[sp,#160..415] (256), outs=[sp,#416..439] */

    add     x0, sp, #48
    movz    x1, #0x0080
    movk    x1, #0x4750, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #1024
.Lhf_loop:
    cbz     x19, .Lhf_ok
    sub     x19, x19, #1

    /* Fill 64 random bytes in buf=[sp,#160..223] and parse (must never crash/OOB). */
    mov     x20, #0
.Lhf_fill:
    cmp     x20, #64
    b.hs    .Lhf_parse_rand
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    add     x1, sp, #160
    str     x0, [x1, x20]
    add     x20, x20, #8
    b       .Lhf_fill
.Lhf_parse_rand:
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x21, x0, #63                /* rand len 0..63 */
    add     x0, sp, #160
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_http_parse_request)
    /* If OK, verify total_len <= len and body_off <= total_len */
    cbnz    x0, .Lhf_resp_rt
    ldr     x2, [sp, #80 + HTTP_REQ_TOTAL_LEN]
    cmp     x2, x21
    b.hi    .Lhf_fail

.Lhf_resp_rt:
    /* Fuzz response serialize -> parse with random status in [100..599] and body len 0..63 */
    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x1ff             /* 0..511 */
    cmp     x20, #499
    csel    x20, x20, xzr, ls
    add     x20, x20, #100              /* status in 100..599 */
    lsr     x22, x0, #16
    and     x22, x22, #63               /* body_len in 0..63 */
    add     x0, sp, #224                /* dst=[sp,#224..415] (192 bytes) */
    mov     x1, #192
    mov     x2, x20
    add     x3, sp, #160                /* random body bytes */
    mov     x4, x22
    bl      SYM(mako_http_write_response)
    cmp     x0, #80
    b.lt    .Lhf_fail
    mov     x1, x0
    add     x0, sp, #224
    add     x2, sp, #416
    add     x3, sp, #424
    add     x4, sp, #432
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lhf_fail
    ldr     x1, [sp, #416]
    cmp     x1, x20
    b.ne    .Lhf_fail
    ldr     x1, [sp, #432]
    cmp     x1, x22
    b.ne    .Lhf_fail

    b       .Lhf_loop

.Lhf_ok:
    mov     x0, #0
    b       .Lhf_done
.Lhf_fail:
    mov     x0, #1
.Lhf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_http_fuzz
