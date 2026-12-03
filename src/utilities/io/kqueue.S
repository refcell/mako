/* Darwin kqueue/kevent non-blocking TCP reactor & OS listener in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../net/net_defs.inc"
#include "io_defs.inc"

.text

/* 1. i64 mako_kqueue_open(void) -> kq_fd (>= 0) or MAKO_ERR_IO. */
FN_BEGIN mako_kqueue_open
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_os_kqueue)
    sxtw    x0, w0
    cmp     x0, #0
    b.ge    .Lkqo_ret
    mov     x0, #MAKO_ERR_IO
.Lkqo_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_kqueue_open

/* 2. i64 mako_kqueue_set_nonblock(i64 fd) -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_IO. */
FN_BEGIN mako_kqueue_set_nonblock
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    cmp     x0, #0
    b.lt    .Lkqnb_inv
    mov     x19, x0
    mov     x1, #MAKO_F_GETFL
    mov     x2, #0
    bl      SYM(mako_os_fcntl)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lkqnb_io
    orr     x2, x0, #MAKO_O_NONBLOCK
    mov     x0, x19
    mov     x1, #MAKO_F_SETFL
    bl      SYM(mako_os_fcntl)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lkqnb_io
    mov     x0, #MAKO_OK
    b       .Lkqnb_ret
.Lkqnb_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lkqnb_ret
.Lkqnb_io:
    mov     x0, #MAKO_ERR_IO
.Lkqnb_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_kqueue_set_nonblock

/* 3. i64 mako_kqueue_arm_fd(i64 kq, i64 fd, i16 filter, u16 flags, u64 udata)
 *      -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_IO. */
FN_BEGIN mako_kqueue_arm_fd
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    cmp     x0, #0
    b.lt    .Lkqa_inv
    cmp     x1, #0
    b.lt    .Lkqa_inv
    /* Populate 32-byte Darwin struct kevent at [sp+16..47] */
    str     x1, [sp, #16 + KEV_IDENT]
    strh    w2, [sp, #16 + KEV_FILTER]
    strh    w3, [sp, #16 + KEV_FLAGS]
    str     wzr, [sp, #16 + KEV_FFLAGS]
    str     xzr, [sp, #16 + KEV_DATA]
    str     x4, [sp, #16 + KEV_UDATA]
    /* kevent(kq, &ch, 1, NULL, 0, NULL) */
    add     x1, sp, #16
    mov     x2, #1
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    bl      SYM(mako_os_kevent)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Lkqa_io
    mov     x0, #MAKO_OK
    b       .Lkqa_ret
.Lkqa_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lkqa_ret
.Lkqa_io:
    mov     x0, #MAKO_ERR_IO
.Lkqa_ret:
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kqueue_arm_fd

/* 4. i64 mako_kqueue_arm_read(i64 kq, i64 fd, u64 udata) -> MAKO_OK / ERR. */
FN_BEGIN mako_kqueue_arm_read
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x2                      /* udata */
    movn    w2, #0                      /* EVFILT_READ = -1 */
    mov     w3, #(MAKO_EV_ADD | MAKO_EV_ENABLE)
    bl      SYM(mako_kqueue_arm_fd)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_kqueue_arm_read

/* 5. void mako_kqueue_decode_event(const u8 kev[32], MakoReactorEvent *out).
 * Decodes Darwin struct kevent into OS-neutral MakoReactorEvent. */
FN_BEGIN mako_kqueue_decode_event
    ldr     x2, [x0, #KEV_IDENT]
    ldr     x3, [x0, #KEV_UDATA]
    ldrsh   w4, [x0, #KEV_FILTER]
    ldrh    w5, [x0, #KEV_FLAGS]
    mov     x6, #0
    cmn     w4, #1                      /* filter == EVFILT_READ (-1)? */
    b.ne    .Lkqd_w
    orr     x6, x6, #MAKO_EV_READY_READ
.Lkqd_w:
    cmn     w4, #2                      /* filter == EVFILT_WRITE (-2)? */
    b.ne    .Lkqd_eof
    orr     x6, x6, #MAKO_EV_READY_WRITE
.Lkqd_eof:
    tst     w5, #MAKO_EV_EOF
    b.eq    .Lkqd_err
    orr     x6, x6, #MAKO_EV_READY_EOF
.Lkqd_err:
    tst     w5, #MAKO_EV_ERROR
    b.eq    .Lkqd_store
    orr     x6, x6, #MAKO_EV_READY_ERR
.Lkqd_store:
    stp     x2, x3, [x1, #REV_FD]
    str     x6, [x1, #REV_FLAGS]
    ret
FN_END mako_kqueue_decode_event

/* 6. i64 mako_kqueue_poll(i64 kq, MakoReactorEvent *out, u64 max_events, u64 timeout_ms)
 *      -> event count in [0, min(max_events, 16)], MAKO_ERR_INVALID, or MAKO_ERR_IO.
 * Frame (608B): [0..63] saves, [64..79] timespec, [80..591] kevent[16] (512B). */
FN_BEGIN mako_kqueue_poll
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #544
    cmp     x0, #0
    b.lt    .Lkqp_inv
    cbz     x2, .Lkqp_inv
    mov     x19, x1                     /* out */
    mov     x20, #MAKO_REACTOR_BATCH
    cmp     x2, x20
    csel    x20, x2, x20, ls            /* nev = min(max_events, 16) */
    /* timespec at [sp+0..15]: tv_sec = ms / 1000, tv_nsec = (ms % 1000) * 1_000_000 */
    mov     x8, #1000
    udiv    x9, x3, x8
    msub    x10, x9, x8, x3
    movz    x11, #0x4240
    movk    x11, #0x000f, lsl #16       /* 1_000_000 */
    mul     x10, x10, x11
    stp     x9, x10, [sp, #0]
    /* kevent(kq, NULL, 0, &evs[0], nev, &ts) */
    mov     x1, #0
    mov     x2, #0
    add     x3, sp, #16
    mov     x4, x20
    mov     x5, sp
    bl      SYM(mako_os_kevent)
    sxtw    x21, w0                     /* nready */
    cmp     x21, #0
    b.lt    .Lkqp_io
    cmp     x21, x20
    csel    x21, x21, x20, ls           /* defensive clamp nready <= nev */
    mov     x22, #0                     /* i = 0 */
.Lkqp_loop:
    cmp     x22, x21
    b.hs    .Lkqp_done
    add     x0, sp, #16
    add     x0, x0, x22, lsl #5         /* &evs[i] (32B stride) */
    add     x1, x22, x22, lsl #1        /* i * 3 */
    add     x1, x19, x1, lsl #3         /* &out[i] (24B stride) */
    bl      SYM(mako_kqueue_decode_event)
    add     x22, x22, #1
    b       .Lkqp_loop
.Lkqp_done:
    mov     x0, x21
    b       .Lkqp_ret
.Lkqp_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lkqp_ret
.Lkqp_io:
    mov     x0, #MAKO_ERR_IO
.Lkqp_ret:
    add     sp, sp, #544
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_kqueue_poll

/* 7. i64 mako_net_tcp_listen_os(u32 ip_be, u16 port_host, u64 backlog, u16 *bound_port_out)
 *      -> listen_fd (>= 0), MAKO_ERR_INVALID, or MAKO_ERR_IO.
 * Opens non-blocking AF_INET SOCK_STREAM socket with SO_REUSEADDR, binds, listens.
 * Frame (96B): [0..47] saves, [48..63] sockaddr_in (16B), [64..67] opt/salen, [68..71] ip_tmp. */
FN_BEGIN mako_net_tcp_listen_os
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x2, .Ltl_inv
    mov     x19, x0                     /* ip_be */
    mov     x20, x1                     /* port_host */
    mov     x21, x2                     /* backlog */
    mov     x22, x3                     /* bound_port_out (nullable) */
    mov     x0, #MAKO_AF_INET
    mov     x1, #MAKO_SOCK_STREAM
    mov     x2, #0
    bl      SYM(mako_os_socket)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Ltl_io
    /* Encode sockaddr into [sp+48..63] using x19/x20 before reusing x19 for fd. */
    mov     x1, x19
    mov     x2, x20
    mov     x19, x0                     /* x19 = fd */
    add     x0, sp, #48
    bl      SYM(mako_net_sockaddr_ipv4)
    /* setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, 4) */
    mov     w1, #1
    str     w1, [sp, #64]
    mov     x0, x19
    movz    x1, #MAKO_SOL_SOCKET
    mov     x2, #MAKO_SO_REUSEADDR
    add     x3, sp, #64
    mov     x4, #4
    bl      SYM(mako_os_setsockopt)
    /* Set non-blocking */
    mov     x0, x19
    bl      SYM(mako_kqueue_set_nonblock)
    cbnz    x0, .Ltl_close_io
    /* bind(fd, sa, 16) */
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #MAKO_SOCKADDR_SIZE
    bl      SYM(mako_os_bind)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Ltl_close_io
    /* listen(fd, backlog) */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_os_listen)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Ltl_close_io
    cbz     x22, .Ltl_ok
    /* Query bound ephemeral port via getsockname(fd, sa, &salen) */
    mov     w1, #MAKO_SOCKADDR_SIZE
    str     w1, [sp, #64]
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #64
    bl      SYM(mako_os_getsockname)
    sxtw    x0, w0
    cmp     x0, #0
    b.lt    .Ltl_close_io
    add     x0, sp, #48
    add     x1, sp, #68                 /* tmp ip_be */
    mov     x2, x22                     /* bound_port_out */
    bl      SYM(mako_net_sockaddr_parse)
    cbnz    x0, .Ltl_close_io
.Ltl_ok:
    mov     x0, x19
    b       .Ltl_ret
.Ltl_close_io:
    mov     x0, x19
    bl      SYM(mako_os_close)
.Ltl_io:
    mov     x0, #MAKO_ERR_IO
    b       .Ltl_ret
.Ltl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_net_tcp_listen_os
