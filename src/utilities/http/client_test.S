/* Native AArch64 tests for HTTP/1.1 client serializer & Engine API HTTP+JWT+RPC pipeline. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"
#include "../json/json_defs.inc"
#include "../rpc/rpc_defs.inc"

SECTION_RODATA
L_ec_host:   .ascii "127.0.0.1:8551"
L_ec_path:   .ascii "/healthz"
L_ec_badp:   .ascii "/bad\r\nInject: 1"
L_ec_rpc:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":"
    .ascii "\"engine_forkchoiceUpdatedV3\",\"params\":[]}"
L_ec_meth:   .ascii "engine_forkchoiceUpdatedV3"
L_ec_secret:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88
    .byte 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01
    .byte 0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x10
    .byte 0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,0x0f
L_ec_wrong:
    .byte 0xff,0x22,0x33,0x44,0x55,0x66,0x77,0x88
    .byte 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01
    .byte 0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x10
    .byte 0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,0x0f

.text

/* i64 mako_test_http_client_and_engine_auth(void) -> 0 on pass, 1 on fail.
 * Tests full E2E Engine API HTTP/1.1 + HS256 JWT + JSON-RPC 2.0 round-trip,
 * wrong-secret, stale-iat, GET-on-Engine rejection, and CRLF-injection block. */
FN_BEGIN mako_test_http_client_and_engine_auth
    sub     sp, sp, #1024
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* Layout:
     * [sp+32..55]:   MakoJsonWriter (24B)
     * [sp+64..143]:  MakoHttpReq (80B)
     * [sp+144..215]: MakoHttpClientReq (72B)
     * [sp+224..287]: MakoRpcReq (64B)
     * [sp+288..295]: iat_out (8B)
     * [sp+320..959]: wire_buf (640B) */

    /* 1. Build signed Engine API POST request (now_secs = 1700000000) */
    add     x0, sp, #32
    add     x1, sp, #320
    mov     x2, #640
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    ADR_PAGE(x1, L_ec_host)
    ADD_PAGEOFF(x1, L_ec_host)
    mov     x2, #14
    ADR_PAGE(x3, L_ec_secret)
    ADD_PAGEOFF(x3, L_ec_secret)
    movz    x4, #0x1600
    movk    x4, #0x6553, lsl #16        /* 1700000000 = 0x6553f100? Let's use 0x6553_f100 */
    movz    x4, #0xf100
    movk    x4, #0x6553, lsl #16
    mov     x19, x4
    ADR_PAGE(x5, L_ec_rpc)
    ADD_PAGEOFF(x5, L_ec_rpc)
    mov     x6, #74
    bl      SYM(mako_http_write_engine_req)
    cbnz    x0, .Lhct_fail

    /* 2. Verify with mako_http_engine_auth_check at now = iat + 30 (within ±60 s) */
    ldr     x20, [sp, #32 + JSON_W_LEN]
    add     x0, sp, #320
    mov     x1, x20
    ADR_PAGE(x2, L_ec_secret)
    ADD_PAGEOFF(x2, L_ec_secret)
    add     x3, x19, #30
    add     x4, sp, #64
    add     x5, sp, #288
    bl      SYM(mako_http_engine_auth_check)
    cbnz    x0, .Lhct_fail
    ldr     x1, [sp, #288]
    cmp     x1, x19
    b.ne    .Lhct_fail

    /* 3. Feed verified HTTP body directly into mako_rpc_parse_req! */
    ldp     x1, x2, [sp, #64 + HTTP_REQ_BODY_OFF]
    cmp     x2, #74
    b.ne    .Lhct_fail
    add     x0, sp, #320
    add     x0, x0, x1
    mov     x1, #0
    add     x3, sp, #224
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Lhct_fail
    ldr     x1, [sp, #224 + RPC_REQ_METHOD_LEN]
    cmp     x1, #26
    b.ne    .Lhct_fail

    /* 4. Wrong secret must fail with MAKO_ERR_CRYPTO */
    add     x0, sp, #320
    mov     x1, x20
    ADR_PAGE(x2, L_ec_wrong)
    ADD_PAGEOFF(x2, L_ec_wrong)
    mov     x3, x19
    add     x4, sp, #64
    add     x5, sp, #288
    bl      SYM(mako_http_engine_auth_check)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lhct_fail

    /* 5. Stale timestamp (now = iat + 61) must fail with MAKO_ERR_INVALID */
    add     x0, sp, #320
    mov     x1, x20
    ADR_PAGE(x2, L_ec_secret)
    ADD_PAGEOFF(x2, L_ec_secret)
    add     x3, x19, #61
    add     x4, sp, #64
    add     x5, sp, #288
    bl      SYM(mako_http_engine_auth_check)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhct_fail

    /* 6. Plain GET /healthz without Bearer: writes OK, parses OK, fails Engine auth */
    add     x0, sp, #32
    add     x1, sp, #320
    mov     x2, #640
    bl      SYM(mako_json_w_init)
    mov     x1, #HTTP_METHOD_GET
    str     x1, [sp, #144 + HTTP_CREQ_METHOD]
    ADR_PAGE(x1, L_ec_path)
    ADD_PAGEOFF(x1, L_ec_path)
    mov     x2, #8
    stp     x1, x2, [sp, #144 + HTTP_CREQ_PATH_PTR]
    ADR_PAGE(x1, L_ec_host)
    ADD_PAGEOFF(x1, L_ec_host)
    mov     x2, #14
    stp     x1, x2, [sp, #144 + HTTP_CREQ_HOST_PTR]
    stp     xzr, xzr, [sp, #144 + HTTP_CREQ_BEARER_PTR]
    stp     xzr, xzr, [sp, #144 + HTTP_CREQ_BODY_PTR]
    add     x0, sp, #32
    add     x1, sp, #144
    bl      SYM(mako_http_write_request)
    cbnz    x0, .Lhct_fail
    /* Engine auth rejects GET with MAKO_ERR_INVALID */
    add     x0, sp, #320
    ldr     x1, [sp, #32 + JSON_W_LEN]
    ADR_PAGE(x2, L_ec_secret)
    ADD_PAGEOFF(x2, L_ec_secret)
    mov     x3, x19
    add     x4, sp, #64
    add     x5, sp, #288
    bl      SYM(mako_http_engine_auth_check)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhct_fail

    /* 7. CRLF header injection in path must be rejected with MAKO_ERR_INVALID */
    ADR_PAGE(x1, L_ec_badp)
    ADD_PAGEOFF(x1, L_ec_badp)
    mov     x2, #15
    stp     x1, x2, [sp, #144 + HTTP_CREQ_PATH_PTR]
    add     x0, sp, #32
    add     x1, sp, #144
    bl      SYM(mako_http_write_request)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lhct_fail

    mov     x0, #0
    b       .Lhct_ret
.Lhct_fail:
    mov     x0, #1
.Lhct_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1024
    ret
FN_END mako_test_http_client_and_engine_auth
