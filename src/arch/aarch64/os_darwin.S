/* Thin Darwin ARM64 OS syscall boundary (minimal TCB, zero business logic). */
#include "mako/abi.inc"

/* Darwin clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW = 4). */
#define DARWIN_CLOCK_MONOTONIC_RAW 4

FN_BEGIN mako_os_write
    b       SYM(write)
FN_END mako_os_write

FN_BEGIN mako_os_read
    b       SYM(read)
FN_END mako_os_read

FN_BEGIN mako_os_exit
    b       SYM(exit)
FN_END mako_os_exit

FN_BEGIN mako_os_clock_ns
    mov     w0, #DARWIN_CLOCK_MONOTONIC_RAW
    b       SYM(clock_gettime_nsec_np)
FN_END mako_os_clock_ns

FN_BEGIN mako_os_mmap
    b       SYM(mmap)
FN_END mako_os_mmap

FN_BEGIN mako_os_munmap
    b       SYM(munmap)
FN_END mako_os_munmap

FN_BEGIN mako_os_socket
    b       SYM(socket)
FN_END mako_os_socket

FN_BEGIN mako_os_bind
    b       SYM(bind)
FN_END mako_os_bind

FN_BEGIN mako_os_listen
    b       SYM(listen)
FN_END mako_os_listen

FN_BEGIN mako_os_accept
    b       SYM(accept)
FN_END mako_os_accept

FN_BEGIN mako_os_connect
    b       SYM(connect)
FN_END mako_os_connect

FN_BEGIN mako_os_setsockopt
    b       SYM(setsockopt)
FN_END mako_os_setsockopt

FN_BEGIN mako_os_fcntl
    b       SYM(fcntl)
FN_END mako_os_fcntl

FN_BEGIN mako_os_close
    b       SYM(close)
FN_END mako_os_close

FN_BEGIN mako_os_kqueue
    b       SYM(kqueue)
FN_END mako_os_kqueue

FN_BEGIN mako_os_kevent
    b       SYM(kevent)
FN_END mako_os_kevent

FN_BEGIN mako_os_sendto
    b       SYM(sendto)
FN_END mako_os_sendto

FN_BEGIN mako_os_recvfrom
    b       SYM(recvfrom)
FN_END mako_os_recvfrom

FN_BEGIN mako_os_getsockname
    b       SYM(getsockname)
FN_END mako_os_getsockname

FN_BEGIN mako_os_unlink
    b       SYM(unlink)
FN_END mako_os_unlink
