/* Thin Linux AArch64 direct svc #0 syscall boundary (zero libc dependency). */
#include "mako/abi.inc"

#define SYS_read          63
#define SYS_write         64
#define SYS_exit_group    94
#define SYS_clock_gettime 113
#define SYS_munmap        215
#define SYS_mmap          222
#define CLOCK_MONOTONIC   1
#define SYS_epoll_create1 20
#define SYS_epoll_pwait   22
#define SYS_fcntl         25
#define SYS_close         57
#define SYS_socket        198
#define SYS_bind          200
#define SYS_listen        201
#define SYS_accept        202
#define SYS_connect       203
#define SYS_sendto        206
#define SYS_recvfrom      207
#define SYS_setsockopt    208
#define SYS_getsockname   204
#define SYS_unlinkat      35
#define AT_FDCWD          -100

FN_BEGIN mako_os_write
    mov     x8, #SYS_write
    svc     #0
    ret
FN_END mako_os_write

FN_BEGIN mako_os_read
    mov     x8, #SYS_read
    svc     #0
    ret
FN_END mako_os_read

FN_BEGIN mako_os_exit
    mov     x8, #SYS_exit_group
    svc     #0
    brk     #0x1
FN_END mako_os_exit

FN_BEGIN mako_os_clock_ns
    sub     sp, sp, #16
    mov     x0, #CLOCK_MONOTONIC
    mov     x1, sp
    mov     x8, #SYS_clock_gettime
    svc     #0
    ldr     x0, [sp, #0]
    ldr     x1, [sp, #8]
    movz    x2, #0xca00
    movk    x2, #0x3b9a, lsl #16
    madd    x0, x0, x2, x1
    add     sp, sp, #16
    ret
FN_END mako_os_clock_ns

FN_BEGIN mako_os_mmap
    mov     x8, #SYS_mmap
    svc     #0
    ret
FN_END mako_os_mmap

FN_BEGIN mako_os_munmap
    mov     x8, #SYS_munmap
    svc     #0
    ret
FN_END mako_os_munmap

FN_BEGIN mako_os_socket
    mov     x8, #SYS_socket
    svc     #0
    ret
FN_END mako_os_socket

FN_BEGIN mako_os_bind
    mov     x8, #SYS_bind
    svc     #0
    ret
FN_END mako_os_bind

FN_BEGIN mako_os_listen
    mov     x8, #SYS_listen
    svc     #0
    ret
FN_END mako_os_listen

FN_BEGIN mako_os_accept
    mov     x8, #SYS_accept
    svc     #0
    ret
FN_END mako_os_accept

FN_BEGIN mako_os_connect
    mov     x8, #SYS_connect
    svc     #0
    ret
FN_END mako_os_connect

FN_BEGIN mako_os_setsockopt
    mov     x8, #SYS_setsockopt
    svc     #0
    ret
FN_END mako_os_setsockopt

FN_BEGIN mako_os_fcntl
    mov     x8, #SYS_fcntl
    svc     #0
    ret
FN_END mako_os_fcntl

FN_BEGIN mako_os_close
    mov     x8, #SYS_close
    svc     #0
    ret
FN_END mako_os_close

FN_BEGIN mako_os_kqueue
    mov     x8, #SYS_epoll_create1
    svc     #0
    ret
FN_END mako_os_kqueue

FN_BEGIN mako_os_kevent
    mov     x8, #SYS_epoll_pwait
    svc     #0
    ret
FN_END mako_os_kevent

FN_BEGIN mako_os_sendto
    mov     x8, #SYS_sendto
    svc     #0
    ret
FN_END mako_os_sendto

FN_BEGIN mako_os_recvfrom
    mov     x8, #SYS_recvfrom
    svc     #0
    ret
FN_END mako_os_recvfrom

FN_BEGIN mako_os_getsockname
    mov     x8, #SYS_getsockname
    svc     #0
    ret
FN_END mako_os_getsockname

FN_BEGIN mako_os_unlink
    mov     x2, #0
    mov     x1, x0
    mov     x0, #AT_FDCWD
    mov     x8, #SYS_unlinkat
    svc     #0
    ret
FN_END mako_os_unlink
