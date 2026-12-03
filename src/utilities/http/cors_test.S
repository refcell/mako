/* Native AArch64 tests for Fetch CORS Origin allowlist & OPTIONS preflight middleware. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "http_defs.inc"

.text

FN_BEGIN mako_test_http_cors_middleware
    sub     sp, sp, #448
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [sp+16..47]=MakoCorsDecision(32B), [sp+48..431]=resp_buf(384B) */

    /* 1. Exact allowlist hit with credentials: "https://app.base.org" */
    ADR_PAGE(x0, L_ct_orig1)
    ADD_PAGEOFF(x0, L_ct_orig1)
    mov     x1, #20
    ADR_PAGE(x2, L_ct_list)
    ADD_PAGEOFF(x2, L_ct_list)
    mov     x3, #(L_ct_list_end - L_ct_list)
    mov     x4, #CORS_FLAG_CRED
    add     x5, sp, #16
    bl      SYM(mako_cors_match_allowlist)
    cbnz    x0, .Lct_fail
    ldr     x8, [sp, #(16 + CORS_DEC_ALLOWED)]
    cmp     x8, #1
    b.ne    .Lct_fail
    ldr     x8, [sp, #(16 + CORS_DEC_ECHO_LEN)]
    cmp     x8, #20
    b.ne    .Lct_fail
    ldr     x8, [sp, #(16 + CORS_DEC_VARY_ORIGIN)]
    cmp     x8, #1
    b.ne    .Lct_fail

    /* 2. Build 204 preflight response: 25 + (29+20+2+40+14=105) + 157 = 287 bytes */
    add     x0, sp, #16
    mov     x1, #CORS_FLAG_CRED
    add     x2, sp, #48
    mov     x3, #384
    bl      SYM(mako_cors_write_preflight)
    cmp     x0, #287
    b.ne    .Lct_fail
    /* Check "HTTP/1.1 204" byte 9 == '2' */
    ldrb    w8, [sp, #(48 + 9)]
    cmp     w8, #'2'
    b.ne    .Lct_fail

    /* 3. Wildcard "*" WITHOUT credentials -> allowed=1, echo="*", vary=0 */
    ADR_PAGE(x0, L_ct_orig2)
    ADD_PAGEOFF(x0, L_ct_orig2)
    mov     x1, #19
    ADR_PAGE(x2, L_ct_star)
    ADD_PAGEOFF(x2, L_ct_star)
    mov     x3, #1
    mov     x4, #0
    add     x5, sp, #16
    bl      SYM(mako_cors_match_allowlist)
    cbnz    x0, .Lct_fail
    ldr     x8, [sp, #(16 + CORS_DEC_ALLOWED)]
    cmp     x8, #1
    b.ne    .Lct_fail
    ldr     x8, [sp, #(16 + CORS_DEC_ECHO_LEN)]
    cmp     x8, #1
    b.ne    .Lct_fail
    ldr     x8, [sp, #(16 + CORS_DEC_VARY_ORIGIN)]
    cbnz    x8, .Lct_fail

    /* 4. Fetch security guard: wildcard "*" WITH credentials -> MUST DENY (allowed=0) */
    ADR_PAGE(x0, L_ct_orig2)
    ADD_PAGEOFF(x0, L_ct_orig2)
    mov     x1, #19
    ADR_PAGE(x2, L_ct_star)
    ADD_PAGEOFF(x2, L_ct_star)
    mov     x3, #1
    mov     x4, #CORS_FLAG_CRED
    add     x5, sp, #16
    bl      SYM(mako_cors_match_allowlist)
    cbnz    x0, .Lct_fail
    ldr     x8, [sp, #(16 + CORS_DEC_ALLOWED)]
    cbnz    x8, .Lct_fail
    /* Disallowed preflight -> 59-byte 403 Forbidden */
    add     x0, sp, #16
    mov     x1, #CORS_FLAG_CRED
    add     x2, sp, #48
    mov     x3, #384
    bl      SYM(mako_cors_write_preflight)
    cmp     x0, #59
    b.ne    .Lct_fail
    ldrb    w8, [sp, #(48 + 9)]
    cmp     w8, #'4'
    b.ne    .Lct_fail

    /* 5. Reject CRLF injection attempt in Origin -> MAKO_ERR_INVALID */
    ADR_PAGE(x0, L_ct_evil)
    ADD_PAGEOFF(x0, L_ct_evil)
    mov     x1, #(L_ct_evil_end - L_ct_evil)
    ADR_PAGE(x2, L_ct_star)
    ADD_PAGEOFF(x2, L_ct_star)
    mov     x3, #1
    mov     x4, #0
    add     x5, sp, #16
    bl      SYM(mako_cors_match_allowlist)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lct_fail

    mov     x0, #0
    b       .Lct_ret
.Lct_fail:
    mov     x0, #1
.Lct_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #448
    ret
FN_END mako_test_http_cors_middleware

SECTION_RODATA
L_ct_orig1: .ascii "https://app.base.org"
L_ct_orig2: .ascii "http://evil.example"
L_ct_star:  .ascii "*"
L_ct_list:  .ascii "http://localhost:3000, https://app.base.org , https://base.org"
L_ct_list_end:
L_ct_evil:  .ascii "https://a.com\r\nX-Injected: 1"
L_ct_evil_end:
