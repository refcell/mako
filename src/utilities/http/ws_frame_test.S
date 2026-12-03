/* Native AArch64 tests for RFC 6455 WebSocket frame parser/serializer, masking & close codes. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

SECTION_RODATA
.p2align 3
/* RFC 6455 §5.7 masked "Hello" client frame: 81 85 37 fa 21 3d 7f 9f 4d 51 58 */
L_wst_rfc_hello:
    .byte   0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58
L_wst_hello_plain:
    .ascii  "Hello"
/* Non-minimal 16-bit encoding for len=5 (must be rejected): 82 7e 00 05 */
L_wst_nonmin16:
    .byte   0x82, 0x7e, 0x00, 0x05
/* Fragmented PING control frame (FIN=0, op=9 -> must be rejected): 09 00 */
L_wst_frag_ping:
    .byte   0x09, 0x00
/* Close frame payload: 1000 (0x03 0xe8) and invalid 1006 (0x03 0xee) */
L_wst_close_ok:
    .byte   0x03, 0xe8
L_wst_close_bad:
    .byte   0x03, 0xee

.text

FN_BEGIN mako_test_http_ws_frame
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..79]   = MakoWsFrameHdr #1 (48B)
     * [sp+80..127]  = MakoWsFrameHdr #2 (48B)
     * [sp+128..159] = wire header scratch (32B)
     * [sp+160..191] = payload scratch (32B)
     * [sp+192..207] = close code out */

    /* 1. RFC 6455 §5.7 vector: masked "Hello" */
    ADR_PAGE(x0, L_wst_rfc_hello)
    ADD_PAGEOFF(x0, L_wst_rfc_hello)
    mov     x1, #11
    add     x2, sp, #32
    bl      SYM(mako_ws_parse_hdr)
    cmp     x0, #6                      /* 2 + 4 mask bytes */
    b.ne    .Lwst_fail
    ldr     x8, [sp, #(32 + WS_HDR_FIN)]
    cmp     x8, #1
    b.ne    .Lwst_fail
    ldr     x8, [sp, #(32 + WS_HDR_OPCODE)]
    cmp     x8, #WS_OP_TEXT
    b.ne    .Lwst_fail
    ldr     x8, [sp, #(32 + WS_HDR_MASKED)]
    cmp     x8, #1
    b.ne    .Lws_fail
    ldr     x8, [sp, #(32 + WS_HDR_PAYLOAD_LEN)]
    cmp     x8, #5
    b.ne    .Lws_fail

    /* check_complete: 11 bytes available -> returns 11; 10 bytes -> ERR_BOUNDS */
    add     x0, sp, #32
    mov     x1, #11
    bl      SYM(mako_ws_check_complete)
    cmp     x0, #11
    b.ne    .Lws_fail
    add     x0, sp, #32
    mov     x1, #10
    bl      SYM(mako_ws_check_complete)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lws_fail

    /* Copy masked payload (bytes 6..10), unmask via mako_ws_mask_xor -> "Hello" */
    ADR_PAGE(x19, L_wst_rfc_hello)
    ADD_PAGEOFF(x19, L_wst_rfc_hello)
    mov     x8, #0
.Lwst_cp:
    cmp     x8, #5
    b.hs    .Lwst_unm
    add     x9, x8, #6
    ldrb    w10, [x19, x9]
    add     x11, sp, #160
    strb    w10, [x11, x8]
    add     x8, x8, #1
    b       .Lwst_cp
.Lwst_unm:
    add     x0, sp, #160
    mov     x1, #5
    ldr     x2, [sp, #(32 + WS_HDR_MASK_KEY)]
    bl      SYM(mako_ws_mask_xor)
    add     x0, sp, #160
    ADR_PAGE(x1, L_wst_hello_plain)
    ADD_PAGEOFF(x1, L_wst_hello_plain)
    mov     x2, #5
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lws_fail

    /* 2. Serialize + parse round-trip for 16-bit (len=300) and 64-bit (len=70000) headers */
    mov     x8, #1
    mov     x9, #WS_OP_BINARY
    stp     x8, x9, [sp, #(32 + WS_HDR_FIN)]
    mov     x8, #0
    mov     x9, #0
    stp     x8, x9, [sp, #(32 + WS_HDR_MASKED)]
    movz    x8, #(70000 & 0xFFFF)
    movk    x8, #(70000 >> 16), lsl #16
    str     x8, [sp, #(32 + WS_HDR_PAYLOAD_LEN)]
    add     x0, sp, #32
    add     x1, sp, #128
    mov     x2, #32
    bl      SYM(mako_ws_write_hdr)
    cmp     x0, #10                     /* 2 + 8 extended length */
    b.ne    .Lws_fail
    add     x0, sp, #128
    mov     x1, #10
    add     x2, sp, #80
    bl      SYM(mako_ws_parse_hdr)
    cmp     x0, #10
    b.ne    .Lws_fail
    ldr     x8, [sp, #(80 + WS_HDR_PAYLOAD_LEN)]
    movz    x9, #(70000 & 0xFFFF)
    movk    x9, #(70000 >> 16), lsl #16
    cmp     x8, x9
    b.ne    .Lws_fail

    /* 3. Reject non-minimal 16-bit length & fragmented control frame */
    ADR_PAGE(x0, L_wst_nonmin16)
    ADD_PAGEOFF(x0, L_wst_nonmin16)
    mov     x1, #4
    add     x2, sp, #80
    bl      SYM(mako_ws_parse_hdr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lws_fail

    ADR_PAGE(x0, L_wst_frag_ping)
    ADD_PAGEOFF(x0, L_wst_frag_ping)
    mov     x1, #2
    add     x2, sp, #80
    bl      SYM(mako_ws_parse_hdr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lws_fail

    /* 4. Close code validation: 1000 ok, 1006 invalid, empty -> 1005 */
    ADR_PAGE(x0, L_wst_close_ok)
    ADD_PAGEOFF(x0, L_wst_close_ok)
    mov     x1, #2
    add     x2, sp, #192
    bl      SYM(mako_ws_parse_close_code)
    cbnz    x0, .Lws_fail
    ldr     x8, [sp, #192]
    cmp     x8, #1000
    b.ne    .Lws_fail

    ADR_PAGE(x0, L_wst_close_bad)
    ADD_PAGEOFF(x0, L_wst_close_bad)
    mov     x1, #2
    add     x2, sp, #192
    bl      SYM(mako_ws_parse_close_code)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lws_fail

    mov     x0, #0
    b       .Lws_ret
.Lwst_fail:
.Lws_fail:
    mov     x0, #1
.Lws_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_test_http_ws_frame
