/* Native AArch64 tests for /healthz, /readyz, /metrics, ALB GET /, and HealthzRpc. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../http/http_defs.inc"
#include "../json/json_defs.inc"
#include "health_defs.inc"

SECTION_RODATA
L_ht_healthz:  .ascii "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"          /* 34 */
L_ht_readyz:   .ascii "GET /readyz HTTP/1.1\r\nHost: x\r\n\r\n"           /* 33 */
L_ht_metrics:  .ascii "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"          /* 34 */
L_ht_alb:      .ascii "GET / HTTP/1.1\r\nHost: x\r\n\r\n"                 /* 27 */
L_ht_alb_q:    .ascii "GET /? HTTP/1.1\r\nHost: x\r\n\r\n"                /* 28 */
L_ht_alb_q2:   .ascii "GET /?foo=bar HTTP/1.1\r\nHost: x\r\n\r\n"         /* 35 */
L_ht_alb_body: .ascii "GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"  /* 40 */
L_ht_post_r:   .ascii "POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}"    /* 38 */
L_ht_post_hz:  .ascii "POST /healthz HTTP/1.1\r\nContent-Length: 0\r\n\r\n" /* 43 */
L_ht_prom:     .ascii "mako_blocks_total 42\n"                            /* 21 */
L_ht_id:       .ascii "9"                                                 /*  1 */
L_ht_ver:      .ascii "0.1.0-mako"                                        /* 10 */
L_ht_exp_rpc:  .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,"
               .ascii "\"result\":{\"version\":\"0.1.0-mako\"}}"          /* 60 */

.text
/* Local test helper: x0=raw_req, x1=raw_len, x2=frame_sp.
 * Parses raw HTTP request, runs mako_health_handle_http; returns handle_http rc (or -99). */
L_ht_dispatch:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                     /* raw_req */
    mov     x20, x2                     /* caller_sp */
    add     x2, x20, #64                /* &MakoHttpReq */
    bl      SYM(mako_http_parse_request)
    cmp     x0, #0
    b.lt    .Lhd_err
    add     x0, x20, #32                /* &MakoHealthState */
    mov     x1, x19                     /* raw_req */
    add     x2, x20, #64                /* &MakoHttpReq */
    ADR_PAGE(x3, L_ht_prom)
    ADD_PAGEOFF(x3, L_ht_prom)
    mov     x4, #21
    add     x5, x20, #256               /* resp_buf */
    mov     x6, #512                    /* resp_cap */
    bl      SYM(mako_health_handle_http)
    b       .Lhd_ret
.Lhd_err:
    mov     x0, #-99
.Lhd_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* i64 mako_test_health_routes_and_rpc(void) -> 0 on pass.
 * Stack: [0..31] save, [32..63] MakoHealthState (32B), [64..143] MakoHttpReq (80B),
 *        [144..175] MakoJsonWriter (24B), [176..255] scratch, [256..767] resp (512B). */
FN_BEGIN mako_test_health_routes_and_rpc
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    sub     sp, sp, #768

    add     x0, sp, #32
    bl      SYM(mako_health_init)
    add     x0, sp, #32
    bl      SYM(mako_health_is_ready)
    cbnz    x0, .Lht_fail

    /* 1. GET /healthz when NOT ready -> 200 OK */
    ADR_PAGE(x0, L_ht_healthz)
    ADD_PAGEOFF(x0, L_ht_healthz)
    mov     x1, #34
    mov     x2, sp
    bl      L_ht_dispatch
    cmp     x0, #0
    b.le    .Lht_fail
    mov     x1, x0
    add     x0, sp, #256
    add     x2, sp, #176
    add     x3, sp, #184
    add     x4, sp, #192
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lht_fail
    ldr     x1, [sp, #176]
    cmp     x1, #200
    b.ne    .Lht_fail

    /* 2. GET /readyz when NOT ready -> 503 */
    ADR_PAGE(x0, L_ht_readyz)
    ADD_PAGEOFF(x0, L_ht_readyz)
    mov     x1, #33
    mov     x2, sp
    bl      L_ht_dispatch
    cmp     x0, #0
    b.le    .Lht_fail
    mov     x1, x0
    add     x0, sp, #256
    add     x2, sp, #176
    add     x3, sp, #184
    add     x4, sp, #192
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lht_fail
    ldr     x1, [sp, #176]
    cmp     x1, #503
    b.ne    .Lht_fail

    /* 3. Flip ready = 1 (passing arbitrary nonzero 42 -> normalized to 1); GET /readyz -> 200 */
    add     x0, sp, #32
    mov     x1, #42
    bl      SYM(mako_health_set_ready)
    add     x0, sp, #32
    bl      SYM(mako_health_is_ready)
    cmp     x0, #1
    b.ne    .Lht_fail

    ADR_PAGE(x0, L_ht_readyz)
    ADD_PAGEOFF(x0, L_ht_readyz)
    mov     x1, #33
    mov     x2, sp
    bl      L_ht_dispatch
    cmp     x0, #0
    b.le    .Lht_fail
    mov     x1, x0
    add     x0, sp, #256
    add     x2, sp, #176
    add     x3, sp, #184
    add     x4, sp, #192
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lht_fail
    ldr     x1, [sp, #176]
    cmp     x1, #200
    b.ne    .Lht_fail

    /* 4. GET /metrics -> 200 with 21-byte Prometheus body */
    ADR_PAGE(x0, L_ht_metrics)
    ADD_PAGEOFF(x0, L_ht_metrics)
    mov     x1, #34
    mov     x2, sp
    bl      L_ht_dispatch
    cmp     x0, #0
    b.le    .Lht_fail
    mov     x1, x0
    add     x0, sp, #256
    add     x2, sp, #176
    add     x3, sp, #184
    add     x4, sp, #192
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lht_fail
    ldr     x1, [sp, #176]
    cmp     x1, #200
    b.ne    .Lht_fail
    ldr     x1, [sp, #192]
    cmp     x1, #21
    b.ne    .Lht_fail

    /* 5. EthHealthCheckLayer: empty GET / and GET /? -> 200 empty body */
    ADR_PAGE(x0, L_ht_alb)
    ADD_PAGEOFF(x0, L_ht_alb)
    mov     x1, #27
    mov     x2, sp
    bl      L_ht_dispatch
    cmp     x0, #0
    b.le    .Lht_fail
    mov     x1, x0
    add     x0, sp, #256
    add     x2, sp, #176
    add     x3, sp, #184
    add     x4, sp, #192
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lht_fail
    ldr     x1, [sp, #176]
    cmp     x1, #200
    b.ne    .Lht_fail

    ADR_PAGE(x0, L_ht_alb_q)
    ADD_PAGEOFF(x0, L_ht_alb_q)
    mov     x1, #28
    mov     x2, sp
    bl      L_ht_dispatch
    cmp     x0, #0
    b.le    .Lht_fail

    /* 6. Non-short-circuit cases -> PASSTHROUGH (return 0): GET /?foo=bar, GET / w/ body, POST / */
    ADR_PAGE(x0, L_ht_alb_q2)
    ADD_PAGEOFF(x0, L_ht_alb_q2)
    mov     x1, #35
    mov     x2, sp
    bl      L_ht_dispatch
    cbnz    x0, .Lht_fail

    ADR_PAGE(x0, L_ht_alb_body)
    ADD_PAGEOFF(x0, L_ht_alb_body)
    mov     x1, #42
    mov     x2, sp
    bl      L_ht_dispatch
    cbnz    x0, .Lht_fail

    ADR_PAGE(x0, L_ht_post_r)
    ADD_PAGEOFF(x0, L_ht_post_r)
    mov     x1, #40
    mov     x2, sp
    bl      L_ht_dispatch
    cbnz    x0, .Lht_fail

    /* 7. POST /healthz -> 405 Method Not Allowed */
    ADR_PAGE(x0, L_ht_post_hz)
    ADD_PAGEOFF(x0, L_ht_post_hz)
    mov     x1, #45
    mov     x2, sp
    bl      L_ht_dispatch
    cmp     x0, #0
    b.le    .Lht_fail
    mov     x1, x0
    add     x0, sp, #256
    add     x2, sp, #176
    add     x3, sp, #184
    add     x4, sp, #192
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lht_fail
    ldr     x1, [sp, #176]
    cmp     x1, #405
    b.ne    .Lht_fail

    /* 8. Verify probe counters: liveness=3 (/healthz, /, /?), ready_ok=1, ready_na=1 */
    ldr     x1, [sp, #32 + HEALTH_OFF_LIVENESS_CNT]
    cmp     x1, #3
    b.ne    .Lht_fail
    ldr     x1, [sp, #32 + HEALTH_OFF_READY_OK_CNT]
    cmp     x1, #1
    b.ne    .Lht_fail
    ldr     x1, [sp, #32 + HEALTH_OFF_READY_NA_CNT]
    cmp     x1, #1
    b.ne    .Lht_fail

    /* 9. HealthzRpc JSON-RPC 2.0 formatter exact byte match */
    add     x0, sp, #144
    add     x1, sp, #256
    mov     x2, #512
    bl      SYM(mako_json_w_init)
    add     x0, sp, #144
    ADR_PAGE(x1, L_ht_id)
    ADD_PAGEOFF(x1, L_ht_id)
    mov     x2, #1
    ADR_PAGE(x3, L_ht_ver)
    ADD_PAGEOFF(x3, L_ht_ver)
    mov     x4, #10
    bl      SYM(mako_health_write_rpc_result)
    cbnz    x0, .Lht_fail
    ldr     x1, [sp, #144 + JSON_W_LEN]
    cmp     x1, #58
    b.ne    .Lht_fail
    add     x0, sp, #256
    ADR_PAGE(x1, L_ht_exp_rpc)
    ADD_PAGEOFF(x1, L_ht_exp_rpc)
    mov     x2, #58
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lht_fail

    mov     x0, #0
    b       .Lht_ret
.Lht_fail:
    mov     x0, #1
.Lht_ret:
    add     sp, sp, #768
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_health_routes_and_rpc
