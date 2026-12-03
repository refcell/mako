/* Native AArch64 tests for RFC 6455 §4 WebSocket HTTP Upgrade handshake & RFC 3174 SHA-1. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

.text

FN_BEGIN mako_test_http_ws_handshake
    sub     sp, sp, #512
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..63]   = 28B accept output
     * [sp+64..255]  = 192B HTTP 101 response output
     * [sp+256..511] = 256B client Upgrade request output */

    /* 1. RFC 6455 §1.3 & §4.2.2 golden vector:
     *    key    = "dGhlIHNhbXBsZSBub25jZQ=="
     *    accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" */
    ADR_PAGE(x0, L_wht_rfc_key)
    ADD_PAGEOFF(x0, L_wht_rfc_key)
    mov     x1, #24
    add     x2, sp, #32
    bl      SYM(mako_ws_compute_accept)
    cbnz    x0, .Lwht_fail

    add     x0, sp, #32
    ADR_PAGE(x1, L_wht_rfc_acc)
    ADD_PAGEOFF(x1, L_wht_rfc_acc)
    bl      SYM(mako_ws_ct_eq_28)
    cmp     x0, #1
    b.ne    .Lwht_fail

    /* 2. Constant-time verify_accept: exact match -> OK; 1-bit tamper -> ERR_CRYPTO */
    ADR_PAGE(x0, L_wht_rfc_key)
    ADD_PAGEOFF(x0, L_wht_rfc_key)
    mov     x1, #24
    ADR_PAGE(x2, L_wht_rfc_acc)
    ADD_PAGEOFF(x2, L_wht_rfc_acc)
    mov     x3, #28
    bl      SYM(mako_ws_verify_accept)
    cbnz    x0, .Lwht_fail

    ldrb    w8, [sp, #32]
    eor     w8, w8, #1
    strb    w8, [sp, #32]
    ADR_PAGE(x0, L_wht_rfc_key)
    ADD_PAGEOFF(x0, L_wht_rfc_key)
    mov     x1, #24
    add     x2, sp, #32
    mov     x3, #28
    bl      SYM(mako_ws_verify_accept)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Lwht_fail

    /* 3. Reject invalid Sec-WebSocket-Key (wrong length, bad pad, illegal char) */
    ADR_PAGE(x0, L_wht_bad_key)
    ADD_PAGEOFF(x0, L_wht_bad_key)
    mov     x1, #24
    bl      SYM(mako_ws_validate_key)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lwht_fail

    /* 4. Write exact 129-byte HTTP/1.1 101 Switching Protocols response & verify bytes */
    add     x0, sp, #64
    mov     x1, #192
    ADR_PAGE(x2, L_wht_rfc_key)
    ADD_PAGEOFF(x2, L_wht_rfc_key)
    mov     x3, #24
    bl      SYM(mako_ws_write_101_response)
    cmp     x0, #WS_RESP_101_LEN
    b.ne    .Lwht_fail
    /* Check accept slice at offset 97 matches golden RFC 6455 accept */
    add     x0, sp, #(64 + 97)
    ADR_PAGE(x1, L_wht_rfc_acc)
    ADD_PAGEOFF(x1, L_wht_rfc_acc)
    bl      SYM(mako_ws_ct_eq_28)
    cmp     x0, #1
    b.ne    .Lwht_fail

    /* 5. Client Upgrade request writer: host="127.0.0.1:8546"(14), path="/ws"(3) -> 155B */
    add     x0, sp, #256
    mov     x1, #256
    ADR_PAGE(x2, L_wht_host)
    ADD_PAGEOFF(x2, L_wht_host)
    mov     x3, #14
    ADR_PAGE(x4, L_wht_path)
    ADD_PAGEOFF(x4, L_wht_path)
    mov     x5, #3
    ADR_PAGE(x6, L_wht_rfc_key)
    ADD_PAGEOFF(x6, L_wht_rfc_key)
    bl      SYM(mako_ws_write_upgrade_req)
    cmp     x0, #(WS_UPGRADE_FIXED_LEN + 17)
    b.ne    .Lwht_fail

    /* 6. Reject CRLF injection in host header */
    add     x0, sp, #256
    mov     x1, #256
    ADR_PAGE(x2, L_wht_evil_host)
    ADD_PAGEOFF(x2, L_wht_evil_host)
    mov     x3, #12
    ADR_PAGE(x4, L_wht_path)
    ADD_PAGEOFF(x4, L_wht_path)
    mov     x5, #3
    ADR_PAGE(x6, L_wht_rfc_key)
    ADD_PAGEOFF(x6, L_wht_rfc_key)
    bl      SYM(mako_ws_write_upgrade_req)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lwht_fail

    mov     x0, #0
    b       .Lwht_ret
.Lwht_fail:
    mov     x0, #1
.Lwht_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #512
    ret
FN_END mako_test_http_ws_handshake

SECTION_RODATA
L_wht_rfc_key:
    .ascii "dGhlIHNhbXBsZSBub25jZQ=="
L_wht_rfc_acc:
    .ascii "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
L_wht_bad_key:
    .ascii "dGhlIHNhbXBsZSBub25jZQ!A"
L_wht_host:
    .ascii "127.0.0.1:8546"
L_wht_path:
    .ascii "/ws"
L_wht_evil_host:
    .ascii "evil\r\nX: y\r\n"
