/* Native AArch64 tests for RFC 4291/5952 IPv6 parser, canonical formatter, and /0..128 CIDR. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "net_defs.inc"

.text

FN_BEGIN mako_test_net_ipv6_codec
    sub     sp, sp, #160
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [sp+16..31]=addr16, [sp+32..79]=fmtbuf(48B), [sp+80..103]=MakoIpv6Cidr(24B),
     * [sp+104]=ipv4_out */

    /* 1. Parse "::1" -> 15 zero bytes + 0x01, canonical format -> "::1" (3 bytes) */
    ADR_PAGE(x0, L_v6t_lo)
    ADD_PAGEOFF(x0, L_v6t_lo)
    mov     x1, #3
    add     x2, sp, #16
    bl      SYM(mako_ipv6_parse)
    cbnz    x0, .Lv6t_fail
    ldr     x8, [sp, #16]
    cbnz    x8, .Lv6t_fail
    ldrb    w8, [sp, #31]
    cmp     w8, #1
    b.ne    .Lv6t_fail
    add     x0, sp, #16
    add     x1, sp, #32
    mov     x2, #48
    bl      SYM(mako_ipv6_format)
    cmp     x0, #3
    b.ne    .Lv6t_fail
    ldrb    w8, [sp, #32]
    cmp     w8, #':'
    b.ne    .Lv6t_fail
    ldrb    w8, [sp, #34]
    cmp     w8, #'1'
    b.ne    .Lv6t_fail

    /* 2. Non-canonical "2001:0DB8:0000:...:0001" -> canonical "2001:db8::1" (11B) */
    ADR_PAGE(x0, L_v6t_doc)
    ADD_PAGEOFF(x0, L_v6t_doc)
    mov     x1, #39
    add     x2, sp, #16
    bl      SYM(mako_ipv6_parse)
    cbnz    x0, .Lv6t_fail
    add     x0, sp, #16
    add     x1, sp, #32
    mov     x2, #48
    bl      SYM(mako_ipv6_format)
    cmp     x0, #11
    b.ne    .Lv6t_fail
    /* Check bytes 9..10 == ":1" and byte 5 == 'd' */
    ldrb    w8, [sp, #37]
    cmp     w8, #'d'
    b.ne    .Lv6t_fail
    ldrb    w8, [sp, #41]
    cmp     w8, #':'
    b.ne    .Lv6t_fail
    ldrb    w8, [sp, #42]
    cmp     w8, #'1'
    b.ne    .Lv6t_fail

    /* 3. CIDR match: 2001:db8::1 in 2001:db8::/32 (YES) and in 2001:db9::/32 (NO) */
    ADR_PAGE(x0, L_v6t_net32)
    ADD_PAGEOFF(x0, L_v6t_net32)
    mov     x1, #10
    add     x2, sp, #80
    bl      SYM(mako_ipv6_parse)
    cbnz    x0, .Lv6t_fail
    mov     x8, #32
    str     x8, [sp, #(80 + IPV6_CIDR_PREFIX)]
    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_ipv6_cidr_match)
    cmp     x0, #1
    b.ne    .Lv6t_fail
    /* Flip bit 31 in network (byte 3 ^= 1 -> 2001:db9::/32) -> must NOT match */
    ldrb    w8, [sp, #83]
    eor     w8, w8, #1
    strb    w8, [sp, #83]
    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_ipv6_cidr_match)
    cbnz    x0, .Lv6t_fail
    /* /128 exact match vs /127 */
    ADR_PAGE(x0, L_v6t_doc)
    ADD_PAGEOFF(x0, L_v6t_doc)
    mov     x1, #39
    add     x2, sp, #80
    bl      SYM(mako_ipv6_parse)
    cbnz    x0, .Lv6t_fail
    mov     x8, #128
    str     x8, [sp, #(80 + IPV6_CIDR_PREFIX)]
    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_ipv6_cidr_match)
    cmp     x0, #1
    b.ne    .Lv6t_fail
    ldrb    w8, [sp, #95]
    eor     w8, w8, #1
    strb    w8, [sp, #95]               /* 2001:db8::0 != ::1 under /128 */
    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_ipv6_cidr_match)
    cbnz    x0, .Lv6t_fail
    mov     x8, #127
    str     x8, [sp, #(80 + IPV6_CIDR_PREFIX)]
    add     x0, sp, #16
    add     x1, sp, #80
    bl      SYM(mako_ipv6_cidr_match)
    cmp     x0, #1                      /* ::0 and ::1 share /127! */
    b.ne    .Lv6t_fail

    /* 4. IPv4-mapped "::ffff:7f00:1" -> 127.0.0.1 (0x7F000001) */
    ADR_PAGE(x0, L_v6t_v4m)
    ADD_PAGEOFF(x0, L_v6t_v4m)
    mov     x1, #13
    add     x2, sp, #16
    bl      SYM(mako_ipv6_parse)
    cbnz    x0, .Lv6t_fail
    add     x0, sp, #16
    add     x1, sp, #104
    bl      SYM(mako_ipv6_is_v4_mapped)
    cmp     x0, #1
    b.ne    .Lv6t_fail
    ldr     x8, [sp, #104]
    movz    x9, #0x0001
    movk    x9, #0x7F00, lsl #16
    cmp     x8, x9
    b.ne    .Lv6t_fail

    /* 5. Reject malformed: double "::" ("2001::db8::1") */
    ADR_PAGE(x0, L_v6t_bad)
    ADD_PAGEOFF(x0, L_v6t_bad)
    mov     x1, #12
    add     x2, sp, #16
    bl      SYM(mako_ipv6_parse)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lv6t_fail

    mov     x0, #0
    b       .Lv6t_ret
.Lv6t_fail:
    mov     x0, #1
.Lv6t_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #160
    ret
FN_END mako_test_net_ipv6_codec

SECTION_RODATA
L_v6t_lo:    .ascii "::1"
L_v6t_doc:   .ascii "2001:0DB8:0000:0000:0000:0000:0000:0001"
L_v6t_net32: .ascii "2001:db8::"
L_v6t_v4m:   .ascii "::ffff:7f00:1"
L_v6t_bad:   .ascii "2001::db8::1"
