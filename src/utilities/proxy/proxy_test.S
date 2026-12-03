/* Native AArch64 tests mirroring base/base/crates/utilities/trusted-proxy tests. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "proxy_defs.inc"

SECTION_RODATA
.p2align 3
L_pt_cidr_lo:
    .ascii "127.0.0.0/8"
L_pt_cidr_10:
    .ascii "10.0.0.0/8"
L_pt_cidr_cf:
    .ascii "104.16.0.0/13"
L_pt_xff_basic:
    .ascii "129.1.1.1, 130.1.1.1"
L_pt_xff_nonsense:
    .ascii "nonsense"
L_pt_xff_chain:
    .ascii "203.0.113.9, 10.0.0.2, 10.0.0.3"
L_pt_xff_spoofed:
    .ascii "10.9.9.9, 203.0.113.9, 10.0.0.2, 10.0.0.3"
L_pt_xff_all_trusted:
    .ascii "10.0.0.1, 10.0.0.2, 10.0.0.3"
L_pt_xff_multi_cidr:
    .ascii "invalid, 203.0.113.10, 104.16.1.1"
L_pt_bad_oct_lead0:
    .ascii "10.01.0.1"
L_pt_bad_oct_256:
    .ascii "10.0.0.256"
L_pt_bad_cidr_33:
    .ascii "10.0.0.0/33"

.text

FN_BEGIN mako_test_trusted_proxy_vectors
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..303]  = MakoTrustedProxy (272B)
     * [sp+304..319] = MakoIpv4Cidr (16B)
     * [sp+320..327] = out_ip (8B) */

    /* 1. Strict IPv4 & CIDR rejection checks (leading zero, >255, /33) */
    ADR_PAGE(x0, L_pt_bad_oct_lead0)
    ADD_PAGEOFF(x0, L_pt_bad_oct_lead0)
    mov     x1, #9
    add     x2, sp, #320
    bl      SYM(mako_proxy_parse_ipv4)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpt_fail

    ADR_PAGE(x0, L_pt_bad_oct_256)
    ADD_PAGEOFF(x0, L_pt_bad_oct_256)
    mov     x1, #10
    add     x2, sp, #320
    bl      SYM(mako_proxy_parse_ipv4)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpt_fail

    ADR_PAGE(x0, L_pt_bad_cidr_33)
    ADD_PAGEOFF(x0, L_pt_bad_cidr_33)
    mov     x1, #11
    add     x2, sp, #304
    bl      SYM(mako_proxy_parse_cidr)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpt_fail

    /* 2. Empty trusted CIDRs -> always returns peer address */
    add     x0, sp, #32
    bl      SYM(mako_proxy_init)
    add     x0, sp, #32
    movz    x1, #0x0001
    movk    x1, #0x7f00, lsl #16        /* 127.0.0.1 */
    ADR_PAGE(x2, L_pt_xff_basic)
    ADD_PAGEOFF(x2, L_pt_xff_basic)
    mov     x3, #20
    bl      SYM(mako_proxy_client_ip)
    movz    x8, #0x0001
    movk    x8, #0x7f00, lsl #16
    cmp     x0, x8
    b.ne    .Lpt_fail

    /* 3. Config with 127.0.0.0/8: basic resolve, untrusted peer, nonsense & empty fallback */
    ADR_PAGE(x0, L_pt_cidr_lo)
    ADD_PAGEOFF(x0, L_pt_cidr_lo)
    mov     x1, #11
    add     x2, sp, #304
    bl      SYM(mako_proxy_parse_cidr)
    cbnz    x0, .Lpt_fail
    add     x0, sp, #32
    ldr     x1, [sp, #(304 + PROXY_CIDR_NET)]
    ldr     x2, [sp, #(304 + PROXY_CIDR_MASK)]
    bl      SYM(mako_proxy_add_cidr)
    cbnz    x0, .Lpt_fail

    /* Trusted 127.0.0.1 with "129.1.1.1, 130.1.1.1" -> 130.1.1.1 (0x82010101) */
    add     x0, sp, #32
    movz    x1, #0x0001
    movk    x1, #0x7f00, lsl #16
    ADR_PAGE(x2, L_pt_xff_basic)
    ADD_PAGEOFF(x2, L_pt_xff_basic)
    mov     x3, #20
    bl      SYM(mako_proxy_client_ip)
    movz    x8, #0x0101
    movk    x8, #0x8201, lsl #16
    cmp     x0, x8
    b.ne    .Lpt_fail

    /* Untrusted peer 192.0.2.1 (0xc0000201) ignores XFF -> 192.0.2.1 */
    add     x0, sp, #32
    movz    x1, #0x0201
    movk    x1, #0xc000, lsl #16
    ADR_PAGE(x2, L_pt_xff_basic)
    ADD_PAGEOFF(x2, L_pt_xff_basic)
    mov     x3, #20
    bl      SYM(mako_proxy_client_ip)
    movz    x8, #0x0201
    movk    x8, #0xc000, lsl #16
    cmp     x0, x8
    b.ne    .Lpt_fail

    /* Nonsense header: try_client_ip -> MAKO_ERR_INVALID, client_ip -> 127.0.0.1 */
    add     x0, sp, #32
    movz    x1, #0x0001
    movk    x1, #0x7f00, lsl #16
    ADR_PAGE(x2, L_pt_xff_nonsense)
    ADD_PAGEOFF(x2, L_pt_xff_nonsense)
    mov     x3, #8
    add     x4, sp, #320
    bl      SYM(mako_proxy_try_client_ip)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lpt_fail

    add     x0, sp, #32
    movz    x1, #0x0001
    movk    x1, #0x7f00, lsl #16
    ADR_PAGE(x2, L_pt_xff_nonsense)
    ADD_PAGEOFF(x2, L_pt_xff_nonsense)
    mov     x3, #8
    bl      SYM(mako_proxy_client_ip)
    movz    x8, #0x0001
    movk    x8, #0x7f00, lsl #16
    cmp     x0, x8
    b.ne    .Lpt_fail

    /* Empty header: try_client_ip -> MAKO_ERR_NOT_FOUND */
    add     x0, sp, #32
    movz    x1, #0x0001
    movk    x1, #0x7f00, lsl #16
    ADR_PAGE(x2, L_pt_xff_basic)
    ADD_PAGEOFF(x2, L_pt_xff_basic)
    mov     x3, #0
    add     x4, sp, #320
    bl      SYM(mako_proxy_try_client_ip)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lpt_fail

    /* 4. Multi-hop peeling with 10.0.0.0/8 + 104.16.0.0/13 */
    add     x0, sp, #32
    bl      SYM(mako_proxy_init)
    ADR_PAGE(x0, L_pt_cidr_10)
    ADD_PAGEOFF(x0, L_pt_cidr_10)
    mov     x1, #10
    add     x2, sp, #304
    bl      SYM(mako_proxy_parse_cidr)
    cbnz    x0, .Lpt_fail
    add     x0, sp, #32
    ldr     x1, [sp, #(304 + PROXY_CIDR_NET)]
    ldr     x2, [sp, #(304 + PROXY_CIDR_MASK)]
    bl      SYM(mako_proxy_add_cidr)
    cbnz    x0, .Lpt_fail
    ADR_PAGE(x0, L_pt_cidr_cf)
    ADD_PAGEOFF(x0, L_pt_cidr_cf)
    mov     x1, #13
    add     x2, sp, #304
    bl      SYM(mako_proxy_parse_cidr)
    cbnz    x0, .Lpt_fail
    add     x0, sp, #32
    ldr     x1, [sp, #(304 + PROXY_CIDR_NET)]
    ldr     x2, [sp, #(304 + PROXY_CIDR_MASK)]
    bl      SYM(mako_proxy_add_cidr)
    cbnz    x0, .Lpt_fail

    /* "203.0.113.9, 10.0.0.2, 10.0.0.3" -> 203.0.113.9 (0xcb007109) */
    add     x0, sp, #32
    ADR_PAGE(x1, L_pt_xff_chain)
    ADD_PAGEOFF(x1, L_pt_xff_chain)
    mov     x2, #31
    add     x3, sp, #320
    bl      SYM(mako_proxy_forwarded_ip)
    cbnz    x0, .Lpt_fail
    ldr     x8, [sp, #320]
    movz    x9, #0x7109
    movk    x9, #0xcb00, lsl #16
    cmp     x8, x9
    b.ne    .Lpt_fail

    /* Spoofed leftmost: "10.9.9.9, 203.0.113.9, 10.0.0.2, 10.0.0.3" -> still 203.0.113.9 */
    add     x0, sp, #32
    ADR_PAGE(x1, L_pt_xff_spoofed)
    ADD_PAGEOFF(x1, L_pt_xff_spoofed)
    mov     x2, #41
    add     x3, sp, #320
    bl      SYM(mako_proxy_forwarded_ip)
    cbnz    x0, .Lpt_fail
    ldr     x8, [sp, #320]
    movz    x9, #0x7109
    movk    x9, #0xcb00, lsl #16
    cmp     x8, x9
    b.ne    .Lpt_fail

    /* Multi-CIDR stops before "invalid": "invalid, 203.0.113.10, 104.16.1.1" -> 203.0.113.10 */
    add     x0, sp, #32
    movz    x1, #0x0001
    movk    x1, #0x0a00, lsl #16        /* 10.0.0.1 */
    ADR_PAGE(x2, L_pt_xff_multi_cidr)
    ADD_PAGEOFF(x2, L_pt_xff_multi_cidr)
    mov     x3, #33
    bl      SYM(mako_proxy_client_ip)
    movz    x8, #0x710a
    movk    x8, #0xcb00, lsl #16
    cmp     x0, x8
    b.ne    .Lpt_fail

    /* All trusted hops: forwarded_ip -> outermost 10.0.0.1; try_client_ip -> peer 10.0.0.4 */
    add     x0, sp, #32
    ADR_PAGE(x1, L_pt_xff_all_trusted)
    ADD_PAGEOFF(x1, L_pt_xff_all_trusted)
    mov     x2, #28
    add     x3, sp, #320
    bl      SYM(mako_proxy_forwarded_ip)
    cbnz    x0, .Lpt_fail
    ldr     x8, [sp, #320]
    movz    x9, #0x0001
    movk    x9, #0x0a00, lsl #16
    cmp     x8, x9
    b.ne    .Lpt_fail

    add     x0, sp, #32
    movz    x1, #0x0004
    movk    x1, #0x0a00, lsl #16        /* peer = 10.0.0.4 */
    ADR_PAGE(x2, L_pt_xff_all_trusted)
    ADD_PAGEOFF(x2, L_pt_xff_all_trusted)
    mov     x3, #28
    add     x4, sp, #320
    bl      SYM(mako_proxy_try_client_ip)
    cbnz    x0, .Lpt_fail
    ldr     x8, [sp, #320]
    movz    x9, #0x0004
    movk    x9, #0x0a00, lsl #16
    cmp     x8, x9
    b.ne    .Lpt_fail

    mov     x0, #0
    b       .Lpt_ret
.Lpt_fail:
    mov     x0, #1
.Lpt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_test_trusted_proxy_vectors
