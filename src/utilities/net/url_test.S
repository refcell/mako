/* Native AArch64 tests for zero-alloc RFC 3986 URL parser. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

SECTION_RODATA
.p2align 3
L_ut_1:
    .ascii "http://127.0.0.1:8551/v1?x=1"
L_ut_2:
    .ascii "https://mainnet.base.org/rpc"
L_ut_3:
    .ascii "wss://ws.base.org:443"
L_ut_4:
    .ascii "ws://localhost"
L_ut_bad_scheme:
    .ascii "ftp://example.com"
L_ut_bad_userinfo:
    .ascii "http://user@127.0.0.1:8545"
L_ut_bad_port0:
    .ascii "http://localhost:0/rpc"
L_ut_bad_port_hi:
    .ascii "http://localhost:70000/rpc"
L_ut_bad_crlf:
    .ascii "http://localhost:8545/a\r\nb"

.text

FN_BEGIN mako_test_net_url_parser
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    /* [sp+32..95] = MakoUrl (64B) */

    /* 1. http://127.0.0.1:8551/v1?x=1 (28B) */
    ADR_PAGE(x0, L_ut_1)
    ADD_PAGEOFF(x0, L_ut_1)
    mov     x1, #28
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cbnz    x0, .Lut_fail
    ldr     x8, [sp, #(32 + URL_SCHEME)]
    cmp     x8, #URL_SCHEME_HTTP
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_PORT)]
    mov     x9, #8551
    cmp     x8, x9
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_HOST_OFF)]
    cmp     x8, #7
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_HOST_LEN)]
    cmp     x8, #9
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_PATH_OFF)]
    cmp     x8, #21
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_PATH_LEN)]
    cmp     x8, #3
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_QUERY_OFF)]
    cmp     x8, #25
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_QUERY_LEN)]
    cmp     x8, #3
    b.ne    .Lut_fail
    add     x0, sp, #32
    bl      SYM(mako_url_is_tls)
    cbnz    x0, .Lut_fail

    /* 2. https://mainnet.base.org/rpc (28B) -> default port 443, TLS=1 */
    ADR_PAGE(x0, L_ut_2)
    ADD_PAGEOFF(x0, L_ut_2)
    mov     x1, #28
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cbnz    x0, .Lut_fail
    ldr     x8, [sp, #(32 + URL_SCHEME)]
    cmp     x8, #URL_SCHEME_HTTPS
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_PORT)]
    cmp     x8, #443
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_HOST_LEN)]
    cmp     x8, #16
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_PATH_LEN)]
    cmp     x8, #4
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_QUERY_LEN)]
    cbnz    x8, .Lut_fail
    add     x0, sp, #32
    bl      SYM(mako_url_is_tls)
    cmp     x0, #1
    b.ne    .Lut_fail

    /* 3. wss://ws.base.org:443 (21B) -> TLS=1, empty path */
    ADR_PAGE(x0, L_ut_3)
    ADD_PAGEOFF(x0, L_ut_3)
    mov     x1, #21
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cbnz    x0, .Lut_fail
    ldr     x8, [sp, #(32 + URL_SCHEME)]
    cmp     x8, #URL_SCHEME_WSS
    b.ne    .Lut_fail
    ldr     x8, [sp, #(32 + URL_PORT)]
    cmp     x8, #443
    b.ne    .Lut_fail
    add     x0, sp, #32
    bl      SYM(mako_url_is_tls)
    cmp     x0, #1
    b.ne    .Lut_fail

    /* 4. ws://localhost (14B) -> default port 80, TLS=0 */
    ADR_PAGE(x0, L_ut_4)
    ADD_PAGEOFF(x0, L_ut_4)
    mov     x1, #14
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cbnz    x0, .Lut_fail
    ldr     x8, [sp, #(32 + URL_PORT)]
    cmp     x8, #80
    b.ne    .Lut_fail

    /* 5. Security & malformed rejections: ftp, userinfo '@', port 0, port 70000, CRLF */
    ADR_PAGE(x0, L_ut_bad_scheme)
    ADD_PAGEOFF(x0, L_ut_bad_scheme)
    mov     x1, #17
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lut_fail

    ADR_PAGE(x0, L_ut_bad_userinfo)
    ADD_PAGEOFF(x0, L_ut_bad_userinfo)
    mov     x1, #26
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lut_fail

    ADR_PAGE(x0, L_ut_bad_port0)
    ADD_PAGEOFF(x0, L_ut_bad_port0)
    mov     x1, #22
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lut_fail

    ADR_PAGE(x0, L_ut_bad_port_hi)
    ADD_PAGEOFF(x0, L_ut_bad_port_hi)
    mov     x1, #26
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lut_fail

    ADR_PAGE(x0, L_ut_bad_crlf)
    ADD_PAGEOFF(x0, L_ut_bad_crlf)
    mov     x1, #26
    add     x2, sp, #32
    bl      SYM(mako_url_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lut_fail

    mov     x0, #0
    b       .Lut_ret
.Lut_fail:
    mov     x0, #1
.Lut_ret:
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_net_url_parser
