/* Native AArch64 tests for RFC 1035 DNS wire query encoder & A-record response parser. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

FN_BEGIN mako_test_net_dns_codec
    sub     sp, sp, #192
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [sp+16..143] = 128B query output
     * [sp+144..175] = MakoDnsResp (32B) */

    /* 1. Build RFC 1035 A-record query for "mainnet.base.org" (16B) with tx_id=0x1234 -> 34B */
    add     x0, sp, #16
    mov     x1, #128
    movz    x2, #0x1234
    ADR_PAGE(x3, L_dnt_host)
    ADD_PAGEOFF(x3, L_dnt_host)
    mov     x4, #16
    mov     x5, #DNS_TYPE_A
    bl      SYM(mako_dns_build_query)
    cmp     x0, #34
    b.ne    .Ldnt_fail
    /* Check wire bytes: ID=0x12,0x34; RD=0x01; label0=7 ('m'); label1=4 ('b'); tail=0,1,0,1 */
    ldrb    w8, [sp, #16]
    cmp     w8, #0x12
    b.ne    .Ldnt_fail
    ldrb    w8, [sp, #28]               /* offset 12: label len 7 */
    cmp     w8, #7
    b.ne    .Ldnt_fail
    ldrb    w8, [sp, #36]               /* offset 20: label len 4 ("base") */
    cmp     w8, #4
    b.ne    .Ldnt_fail
    ldrb    w8, [sp, #49]               /* offset 33: QCLASS lo = 1 */
    cmp     w8, #1
    b.ne    .Ldnt_fail

    /* 2. Reject invalid hostname with double dot ("a..b") */
    add     x0, sp, #16
    mov     x1, #128
    movz    x2, #0x1234
    ADR_PAGE(x3, L_dnt_bad_host)
    ADD_PAGEOFF(x3, L_dnt_bad_host)
    mov     x4, #4
    mov     x5, #DNS_TYPE_A
    bl      SYM(mako_dns_build_query)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldnt_fail

    /* 3. Parse RFC 1035 response with CNAME + compressed pointer (0xC0 0x0C) A record:
     *    IPv4 = 104.18.6.192 (0x681206C0), TTL = 300 (0x012C), tx_id = 0x1234 */
    ADR_PAGE(x0, L_dnt_resp_ok)
    ADD_PAGEOFF(x0, L_dnt_resp_ok)
    mov     x1, #(L_dnt_resp_ok_end - L_dnt_resp_ok)
    movz    x2, #0x1234
    add     x3, sp, #144
    bl      SYM(mako_dns_parse_response)
    cbnz    x0, .Ldnt_fail
    ldr     x8, [sp, #(144 + DNS_RESP_IPV4)]
    movz    x9, #0x06C0
    movk    x9, #0x6812, lsl #16
    cmp     x8, x9
    b.ne    .Ldnt_fail
    ldr     x8, [sp, #(144 + DNS_RESP_TTL)]
    cmp     x8, #300
    b.ne    .Ldnt_fail

    /* 4. Reject transaction ID mismatch (spoofed DNS reply) */
    ADR_PAGE(x0, L_dnt_resp_ok)
    ADD_PAGEOFF(x0, L_dnt_resp_ok)
    mov     x1, #(L_dnt_resp_ok_end - L_dnt_resp_ok)
    movz    x2, #0x9999
    add     x3, sp, #144
    bl      SYM(mako_dns_parse_response)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldnt_fail

    /* 5. Reject self-referential compression pointer loop bomb (0xC0 0x0C at offset 12!) */
    ADR_PAGE(x0, L_dnt_resp_loop)
    ADD_PAGEOFF(x0, L_dnt_resp_loop)
    mov     x1, #(L_dnt_resp_loop_end - L_dnt_resp_loop)
    movz    x2, #0x1234
    add     x3, sp, #144
    bl      SYM(mako_dns_parse_response)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldnt_fail

    /* 6. NXDOMAIN (RCODE=3) -> MAKO_ERR_NOT_FOUND with rcode=3 */
    ADR_PAGE(x0, L_dnt_resp_nx)
    ADD_PAGEOFF(x0, L_dnt_resp_nx)
    mov     x1, #(L_dnt_resp_nx_end - L_dnt_resp_nx)
    movz    x2, #0x1234
    add     x3, sp, #144
    bl      SYM(mako_dns_parse_response)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ldnt_fail
    ldr     x8, [sp, #(144 + DNS_RESP_RCODE)]
    cmp     x8, #3
    b.ne    .Ldnt_fail

    mov     x0, #0
    b       .Ldnt_ret
.Ldnt_fail:
    mov     x0, #1
.Ldnt_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #192
    ret
FN_END mako_test_net_dns_codec

SECTION_RODATA
L_dnt_host:
    .ascii "mainnet.base.org"
L_dnt_bad_host:
    .ascii "a..b"
/* Valid DNS response: ID=0x1234, FLAGS=0x8180, QD=1, AN=2 (CNAME + A 104.18.6.192 TTL 300) */
L_dnt_resp_ok:
    .byte 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00
    /* QNAME: 4,"base",3,"org",0 (offset 12..21) + QTYPE=1, QCLASS=1 */
    .byte 4, 'b', 'a', 's', 'e', 3, 'o', 'r', 'g', 0, 0x00, 0x01, 0x00, 0x01
    /* Answer 1: ptr 0xC00C, TYPE=5 (CNAME), CLASS=1, TTL=60, RDLEN=2, RDATA=0xC00C */
    .byte 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, 0xC0, 0x0C
    /* Answer 2: ptr 0xC00C, TYPE=1 (A), CLASS=1, TTL=300 (0x012C), RDLEN=4, 104.18.6.192 */
    .byte 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04
    .byte 104, 18, 6, 192
L_dnt_resp_ok_end:
/* Malicious self-pointing compression bomb at offset 12 -> 0xC00C */
L_dnt_resp_loop:
    .byte 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
L_dnt_resp_loop_end:
/* NXDOMAIN response (RCODE=3) */
L_dnt_resp_nx:
    .byte 0x12, 0x34, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 4, 'n', 'o', 'p', 'e', 0, 0x00, 0x01, 0x00, 0x01
L_dnt_resp_nx_end:
