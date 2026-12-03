/* Native AArch64 unit, state-machine, loopback IoVtable, and fuzz tests for utilities/net. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "net_defs.inc"

SECTION_RODATA
L_net_payload: .ascii "mako-p2p-udp-datagram"

/* Clean mock send: (ctx=MakoRing*, handle=max_chunk, buf=x2, len=x3) */
FN_LOCAL L_loopback_send
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x2                      /* buf */
    cbz     x1, .Llbs_all
    cmp     x3, x1
    csel    x3, x3, x1, lo              /* simulate partial write <= handle */
.Llbs_all:
    mov     x1, x4                      /* src */
    mov     x2, x3                      /* len */
    bl      SYM(mako_ring_push)
    ldp     x29, x30, [sp], #16
    ret

/* Clean mock recv: (ctx=MakoRing*, handle=unused, buf=x2, len=x3) */
FN_LOCAL L_loopback_recv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x2                      /* dst */
    mov     x2, x3                      /* len */
    bl      SYM(mako_ring_pop)
    ldp     x29, x30, [sp], #16
    ret

/* Test 1: TCP state machine transitions, partial-write flush_tx, poll_rx, and EOF -> CLOSING. */
FN_BEGIN mako_test_net_tcp_state_and_io
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    /* Layout on stack:
     * vt=[sp,#16..79], wire_ring=[sp,#80..111], wire_buf=[sp,#112..175] (64)
     * conn=[sp,#176..271] (96), rx_buf=[sp,#272..303] (32), tx_buf=[sp,#304..335] (32)
     * scratch=[sp,#336..367] (32) */

    add     x0, sp, #80
    add     x1, sp, #112
    mov     x2, #64
    bl      SYM(mako_ring_init)
    cbnz    x0, .Lnt_fail

    /* Setup loopback IoVtable */
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #80
    str     x0, [sp, #16 + IO_VT_CTX]
    ADR_PAGE(x1, L_loopback_send)
    ADD_PAGEOFF(x1, L_loopback_send)
    str     x1, [sp, #16 + IO_VT_NET_SEND]
    ADR_PAGE(x1, L_loopback_recv)
    ADD_PAGEOFF(x1, L_loopback_recv)
    str     x1, [sp, #16 + IO_VT_NET_RECV]

    /* Init conn with handle=5 (forces 5-byte partial TCP writes!) */
    add     x0, sp, #176
    add     x1, sp, #16
    mov     x2, #5
    add     x3, sp, #272
    mov     x4, #32
    add     x5, sp, #304
    mov     x6, #32
    bl      SYM(mako_tcp_conn_init)
    cbnz    x0, .Lnt_fail

    /* Reject forbidden transition CLOSED -> CLOSING */
    add     x0, sp, #176
    mov     x1, #TCP_STATE_CLOSING
    bl      SYM(mako_tcp_transition)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lnt_fail

    /* Valid transitions: CLOSED -> CONNECTING -> ESTABLISHED */
    add     x0, sp, #176
    mov     x1, #TCP_STATE_CONNECTING
    bl      SYM(mako_tcp_transition)
    cbnz    x0, .Lnt_fail
    add     x0, sp, #176
    mov     x1, #TCP_STATE_ESTABLISHED
    bl      SYM(mako_tcp_transition)
    cbnz    x0, .Lnt_fail

    /* Enqueue 12 bytes into tx_ring and flush in 5-byte partial writes! */
    add     x0, sp, #176 + TCP_TX_RING
    ADR_PAGE(x1, L_net_payload)
    ADD_PAGEOFF(x1, L_net_payload)
    mov     x2, #12
    bl      SYM(mako_ring_push)
    cmp     x0, #12
    b.ne    .Lnt_fail

    add     x0, sp, #176
    add     x1, sp, #336
    mov     x2, #32
    bl      SYM(mako_tcp_flush_tx)
    cmp     x0, #5
    b.ne    .Lnt_fail

    add     x0, sp, #176
    add     x1, sp, #336
    mov     x2, #32
    bl      SYM(mako_tcp_flush_tx)
    cmp     x0, #5
    b.ne    .Lnt_fail

    add     x0, sp, #176
    add     x1, sp, #336
    mov     x2, #32
    bl      SYM(mako_tcp_flush_tx)
    cmp     x0, #2
    b.ne    .Lnt_fail

    /* Now poll_rx reads all 12 bytes back from loopback wire into rx_ring */
    add     x0, sp, #176
    add     x1, sp, #336
    mov     x2, #32
    bl      SYM(mako_tcp_poll_rx)
    cmp     x0, #12
    b.ne    .Lnt_fail

    /* Pop 12 bytes from rx_ring and verify exact match against L_net_payload */
    add     x0, sp, #176 + TCP_RX_RING
    add     x1, sp, #336
    mov     x2, #12
    bl      SYM(mako_ring_pop)
    cmp     x0, #12
    b.ne    .Lnt_fail
    ADR_PAGE(x2, L_net_payload)
    ADD_PAGEOFF(x2, L_net_payload)
    ldr     x3, [sp, #336]
    ldr     x4, [x2]
    cmp     x3, x4
    b.ne    .Lnt_fail
    ldr     w3, [sp, #344]
    ldr     w4, [x2, #8]
    cmp     w3, w4
    b.ne    .Lnt_fail

    /* Next poll_rx hits empty loopback (returns 0 = EOF) -> state transitions to CLOSING! */
    add     x0, sp, #176
    add     x1, sp, #336
    mov     x2, #32
    bl      SYM(mako_tcp_poll_rx)
    cbnz    x0, .Lnt_fail
    ldr     x1, [sp, #176 + TCP_STATE]
    cmp     x1, #TCP_STATE_CLOSING
    b.ne    .Lnt_fail

    /* Transition CLOSING -> CLOSED */
    add     x0, sp, #176
    mov     x1, #TCP_STATE_CLOSED
    bl      SYM(mako_tcp_transition)
    cbnz    x0, .Lnt_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #368
    ret
.Lnt_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_net_tcp_state_and_io

/* Test 2: IPv4 sockaddr + UDP datagram framing round-trip, bounds checks, and seeded fuzz. */
FN_BEGIN mako_test_net_udp_and_fuzz
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* prng=[sp,#48..79], sa=[sp,#80..95], out_ip=[sp,#96], out_port=[sp,#100], out_len=[sp,#104]
     * frame=[sp,#112..191] (80 bytes), pay=[sp,#192..239] (48 bytes) */

    /* Reject oversized UDP payload (> 1280) */
    add     x0, sp, #112
    mov     x1, #2048
    mov     w2, #0x0100
    mov     w3, #8545
    add     x4, sp, #192
    mov     x5, #1281
    bl      SYM(mako_udp_frame_encode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lnu_fail

    /* Reject small dst_cap */
    add     x0, sp, #112
    mov     x1, #10
    mov     w2, #0x0100
    mov     w3, #8545
    add     x4, sp, #192
    mov     x5, #4
    bl      SYM(mako_udp_frame_encode)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lnu_fail

    /* Seeded 1024-iteration fuzz for sockaddr + UDP frame encode/decode round-trip */
    add     x0, sp, #48
    movz    x1, #0x8545
    movk    x1, #0x3030, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #1024
.Lnu_loop:
    cbz     x19, .Lnu_ok
    sub     x19, x19, #1

    add     x0, sp, #48
    bl      SYM(mako_prng_next)
    mov     x20, x0                     /* w20 = random ip_be */
    lsr     x21, x0, #32
    and     x21, x21, #0xffff           /* w21 = random port */
    lsr     x22, x0, #48
    and     x22, x22, #31               /* len in 0..31 */

    /* Sockaddr round-trip */
    add     x0, sp, #80
    mov     w1, w20
    mov     w2, w21
    bl      SYM(mako_net_sockaddr_ipv4)
    cmp     x0, #16
    b.ne    .Lnu_fail

    add     x0, sp, #80
    add     x1, sp, #96
    add     x2, sp, #100
    bl      SYM(mako_net_sockaddr_parse)
    cbnz    x0, .Lnu_fail
    ldr     w3, [sp, #96]
    cmp     w3, w20
    b.ne    .Lnu_fail
    ldrh    w4, [sp, #100]
    cmp     w4, w21
    b.ne    .Lnu_fail

    /* Fill random payload bytes */
    stp     x20, x21, [sp, #192]
    stp     x21, x20, [sp, #208]

    /* UDP frame encode -> decode round-trip */
    add     x0, sp, #112
    mov     x1, #80
    mov     w2, w20
    mov     w3, w21
    add     x4, sp, #192
    mov     x5, x22
    bl      SYM(mako_udp_frame_encode)
    add     x6, x22, #8
    cmp     x0, x6
    b.ne    .Lnu_fail

    add     x0, sp, #112
    mov     x1, x6
    add     x2, sp, #96
    add     x3, sp, #100
    add     x4, sp, #104
    bl      SYM(mako_udp_frame_decode)
    cmp     x0, #8
    b.ne    .Lnu_fail

    ldr     w3, [sp, #96]
    cmp     w3, w20
    b.ne    .Lnu_fail
    ldrh    w4, [sp, #100]
    cmp     w4, w21
    b.ne    .Lnu_fail
    ldr     x5, [sp, #104]
    cmp     x5, x22
    b.ne    .Lnu_fail

    /* Truncated frame must fail */
    add     x0, sp, #112
    sub     x1, x6, #1
    add     x2, sp, #96
    add     x3, sp, #100
    add     x4, sp, #104
    bl      SYM(mako_udp_frame_decode)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lnu_fail

    b       .Lnu_loop

.Lnu_ok:
    mov     x0, #0
    b       .Lnu_done
.Lnu_fail:
    mov     x0, #1
.Lnu_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_test_net_udp_and_fuzz
