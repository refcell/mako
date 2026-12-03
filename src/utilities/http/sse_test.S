/* Native AArch64 tests for WHATWG HTML §9.2 Server-Sent Events encoder & parser. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"
#include "../json/json_defs.inc"

SECTION_RODATA
L_st_ev:      .ascii "l1_head"
L_st_id:      .ascii "42"
L_st_data:    .ascii "{\"block\":123}"
L_st_ka:      .ascii "ping"
L_st_bad:     .ascii "ok\nbad"
L_st_exp:     .ascii ": ping\n"
              .ascii "retry: 2000\n"
              .ascii "event: l1_head\n"
              .ascii "id: 42\n"
              .ascii "data: {\"block\":123}\n\n"
L_st_exp_end:
L_st_crlf:    .ascii "data:hello\r\n\r\n"
L_st_part:    .ascii "data: partial"

.text

/* i64 mako_test_http_sse_codec(void) -> 0 on pass, -1 on failure. */
FN_BEGIN mako_test_http_sse_codec
    sub     sp, sp, #512
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout:
     *   [sp, #48..79]:   MakoJsonWriter (32B)
     *   [sp, #80..111]:  MakoSseField (32B)
     *   [sp, #112..239]: resp hdr buf (128B)
     *   [sp, #240..495]: SSE stream buf (256B) */

    /* 1. HTTP/1.1 200 text/event-stream response headers */
    add     x0, sp, #112
    mov     x1, #128
    bl      SYM(mako_sse_write_resp_hdr)
    cmp     x0, #SSE_RESP_HDR_LEN
    b.ne    .Lst_fail
    add     x0, sp, #112
    mov     x1, #100                        /* 1 byte too small -> BOUNDS */
    bl      SYM(mako_sse_write_resp_hdr)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lst_fail

    /* 2. Reject CRLF injection in data/comment */
    add     x0, sp, #48
    add     x1, sp, #240
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    ADR_PAGE(x1, L_st_bad)
    ADD_PAGEOFF(x1, L_st_bad)
    mov     x2, #6
    bl      SYM(mako_sse_write_comment)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lst_fail

    /* 3. Encode full SSE stream: keepalive comment + retry + event(ev, id, data) */
    add     x0, sp, #48
    ADR_PAGE(x1, L_st_ka)
    ADD_PAGEOFF(x1, L_st_ka)
    mov     x2, #4
    bl      SYM(mako_sse_write_comment)
    cbnz    x0, .Lst_fail

    add     x0, sp, #48
    mov     x1, #2000
    bl      SYM(mako_sse_write_retry)
    cbnz    x0, .Lst_fail

    add     x0, sp, #48
    ADR_PAGE(x1, L_st_ev)
    ADD_PAGEOFF(x1, L_st_ev)
    mov     x2, #7
    ADR_PAGE(x3, L_st_id)
    ADD_PAGEOFF(x3, L_st_id)
    mov     x4, #2
    ADR_PAGE(x5, L_st_data)
    ADD_PAGEOFF(x5, L_st_data)
    mov     x6, #13
    bl      SYM(mako_sse_write_event)
    cbnz    x0, .Lst_fail

    /* Exact byte-for-byte match against L_st_exp */
    ldr     x19, [sp, #(48 + JSON_W_LEN)]
    ADR_PAGE(x20, L_st_exp)
    ADD_PAGEOFF(x20, L_st_exp)
    ADR_PAGE(x21, L_st_exp_end)
    ADD_PAGEOFF(x21, L_st_exp_end)
    sub     x21, x21, x20
    cmp     x19, x21
    b.ne    .Lst_fail
    mov     x22, #0
.Lst_cmp:
    cmp     x22, x19
    b.hs    .Lst_parse
    add     x8, sp, #240
    ldrb    w9, [x8, x22]
    ldrb    w10, [x20, x22]
    cmp     w9, w10
    b.ne    .Lst_fail
    add     x22, x22, #1
    b       .Lst_cmp

    /* 4. Incrementally parse all 6 lines back out of the encoded stream! */
.Lst_parse:
    add     x20, sp, #240                   /* cursor ptr */
    mov     x21, x19                        /* rem len */
    /* Line 1: ": ping\n" -> COMMENT, len=4 */
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_sse_parse_line)
    cmp     x0, #7
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_KIND)]
    cmp     x8, #SSE_FLD_COMMENT
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_VAL_LEN)]
    cmp     x8, #4
    b.ne    .Lst_fail
    add     x20, x20, x0
    sub     x21, x21, x0

    /* Line 2: "retry: 2000\n" -> RETRY, retry_ms=2000 */
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_sse_parse_line)
    cmp     x0, #12
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_KIND)]
    cmp     x8, #SSE_FLD_RETRY
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_RETRY_MS)]
    cmp     x8, #2000
    b.ne    .Lst_fail
    add     x20, x20, x0
    sub     x21, x21, x0

    /* Line 3: "event: l1_head\n" -> EVENT, len=7 */
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_sse_parse_line)
    cmp     x0, #15
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_KIND)]
    cmp     x8, #SSE_FLD_EVENT
    b.ne    .Lst_fail
    add     x20, x20, x0
    sub     x21, x21, x0

    /* Line 4: "id: 42\n" -> ID, len=2 */
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_sse_parse_line)
    cmp     x0, #7
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_KIND)]
    cmp     x8, #SSE_FLD_ID
    b.ne    .Lst_fail
    add     x20, x20, x0
    sub     x21, x21, x0

    /* Line 5: "data: {\"block\":123}\n" -> DATA, len=13 */
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_sse_parse_line)
    cmp     x0, #20
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_KIND)]
    cmp     x8, #SSE_FLD_DATA
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_VAL_LEN)]
    cmp     x8, #13
    b.ne    .Lst_fail
    add     x20, x20, x0
    sub     x21, x21, x0

    /* Line 6: "\n" -> DISPATCH */
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_sse_parse_line)
    cmp     x0, #1
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_KIND)]
    cmp     x8, #SSE_FLD_DISPATCH
    b.ne    .Lst_fail

    /* 5. CRLF + no-space value ("data:hello\r\n\r\n") and incomplete line -> BOUNDS */
    ADR_PAGE(x0, L_st_crlf)
    ADD_PAGEOFF(x0, L_st_crlf)
    mov     x1, #14
    add     x2, sp, #80
    bl      SYM(mako_sse_parse_line)
    cmp     x0, #12
    b.ne    .Lst_fail
    ldr     x8, [sp, #(80 + SSE_F_VAL_LEN)]
    cmp     x8, #5
    b.ne    .Lst_fail

    ADR_PAGE(x0, L_st_part)
    ADD_PAGEOFF(x0, L_st_part)
    mov     x1, #13
    add     x2, sp, #80
    bl      SYM(mako_sse_parse_line)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lst_fail

    mov     x0, #0
    b       .Lst_ret
.Lst_fail:
    mov     x0, #-1
.Lst_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #512
    ret
FN_END mako_test_http_sse_codec
