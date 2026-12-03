/* Live Darwin kqueue/kevent + non-blocking TCP loopback socket integration test. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../net/net_defs.inc"
#include "io_defs.inc"

SECTION_RODATA
L_kqt_ping: .ascii "PING"

.text
/* i64 mako_test_kqueue_tcp_loopback(void) -> 0 on pass.
 * Stack: [0..63] saves, [64..79] sockaddr (16B), [80..87] port/scratch,
 *        [88..103] rx_buf (16B), [104..199] MakoReactorEvent[4] (96B). */
FN_BEGIN mako_test_kqueue_tcp_loopback
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #208

    /* Sentinel invalid fds for safe cleanup on failure. */
    mov     x19, #-1                    /* kq_fd */
    mov     x20, #-1                    /* listen_fd */
    mov     x21, #-1                    /* client_fd */
    mov     x22, #-1                    /* peer_fd */
    mov     x24, #1                     /* default rc = fail */

    /* 1. Open kqueue */
    bl      SYM(mako_kqueue_open)
    cmp     x0, #0
    b.lt    .Lkqt_cleanup
    mov     x19, x0

    /* 2. Bind & listen on 127.0.0.1:0 (ip_be = 0x0100007f) with ephemeral port */
    movz    w0, #0x007f
    movk    w0, #0x0100, lsl #16
    mov     x1, #0
    mov     x2, #8
    add     x3, sp, #80                 /* &bound_port (u16) */
    bl      SYM(mako_net_tcp_listen_os)
    cmp     x0, #0
    b.lt    .Lkqt_cleanup
    mov     x20, x0
    ldrh    w23, [sp, #80]              /* bound_port */
    cbz     w23, .Lkqt_cleanup

    /* 3. Arm listen_fd for read readiness with udata = 0xCAFE */
    mov     x0, x19
    mov     x1, x20
    movz    x2, #0xcafe
    bl      SYM(mako_kqueue_arm_read)
    cbnz    x0, .Lkqt_cleanup

    /* 4. Immediate 0ms poll before any client connects -> must return 0 events */
    mov     x0, x19
    add     x1, sp, #104
    mov     x2, #4
    mov     x3, #0
    bl      SYM(mako_kqueue_poll)
    cbnz    x0, .Lkqt_cleanup

    /* 5. Open client TCP socket and connect to 127.0.0.1:<bound_port> */
    mov     x0, #MAKO_AF_INET
    mov     x1, #MAKO_SOCK_STREAM
    mov     x2, #0
    bl      SYM(mako_os_socket)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lkqt_cleanup
    mov     x21, x0

    add     x0, sp, #64
    movz    w1, #0x007f
    movk    w1, #0x0100, lsl #16
    mov     x2, x23
    bl      SYM(mako_net_sockaddr_ipv4)

    mov     x0, x21
    add     x1, sp, #64
    mov     x2, #MAKO_SOCKADDR_SIZE
    bl      SYM(mako_os_connect)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lkqt_cleanup

    /* Send "PING" (4 bytes) from client */
    mov     x0, x21
    ADR_PAGE(x1, L_kqt_ping)
    ADD_PAGEOFF(x1, L_kqt_ping)
    mov     x2, #4
    bl      SYM(mako_os_write)
    cmp     x0, #4
    b.ne    .Lkqt_cleanup

    /* 6. Poll kqueue (500ms timeout) -> listen_fd ready with udata=0xCAFE & READ flag */
    mov     x0, x19
    add     x1, sp, #104
    mov     x2, #4
    mov     x3, #500
    bl      SYM(mako_kqueue_poll)
    cmp     x0, #1
    b.lt    .Lkqt_cleanup
    ldr     x1, [sp, #104 + REV_FD]
    cmp     x1, x20
    b.ne    .Lkqt_cleanup
    ldr     x1, [sp, #104 + REV_UDATA]
    movz    x2, #0xcafe
    cmp     x1, x2
    b.ne    .Lkqt_cleanup
    ldr     x1, [sp, #104 + REV_FLAGS]
    tst     x1, #MAKO_EV_READY_READ
    b.eq    .Lkqt_cleanup

    /* 7. Accept connection, arm peer_fd with udata=0xBEEF, poll, read "PING" */
    mov     x0, x20
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_os_accept)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lkqt_cleanup
    mov     x22, x0

    mov     x0, x19
    mov     x1, x22
    movz    x2, #0xbeef
    bl      SYM(mako_kqueue_arm_read)
    cbnz    x0, .Lkqt_cleanup

    mov     x0, x19
    add     x1, sp, #104
    mov     x2, #4
    mov     x3, #500
    bl      SYM(mako_kqueue_poll)
    cmp     x0, #1
    b.lt    .Lkqt_cleanup
    ldr     x1, [sp, #104 + REV_FD]
    cmp     x1, x22
    b.ne    .Lkqt_cleanup
    ldr     x1, [sp, #104 + REV_UDATA]
    movz    x2, #0xbeef
    cmp     x1, x2
    b.ne    .Lkqt_cleanup

    mov     x0, x22
    add     x1, sp, #88
    mov     x2, #16
    bl      SYM(mako_os_read)
    cmp     x0, #4
    b.ne    .Lkqt_cleanup
    ldr     w1, [sp, #88]
    /* "PING" -> 0x474e4950 LE32 */
    movz    w2, #0x4950
    movk    w2, #0x474e, lsl #16
    cmp     w1, w2
    b.ne    .Lkqt_cleanup

    mov     x24, #0                     /* PASS! */

.Lkqt_cleanup:
    cmp     x22, #0
    b.lt    .Lkqt_c1
    mov     x0, x22
    bl      SYM(mako_os_close)
.Lkqt_c1:
    cmp     x21, #0
    b.lt    .Lkqt_c2
    mov     x0, x21
    bl      SYM(mako_os_close)
.Lkqt_c2:
    cmp     x20, #0
    b.lt    .Lkqt_c3
    mov     x0, x20
    bl      SYM(mako_os_close)
.Lkqt_c3:
    cmp     x19, #0
    b.lt    .Lkqt_done
    mov     x0, x19
    bl      SYM(mako_os_close)
.Lkqt_done:
    mov     x0, x24
    add     sp, sp, #208
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_kqueue_tcp_loopback
