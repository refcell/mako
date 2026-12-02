/* Thin Linux AArch64 direct svc #0 syscall boundary (zero libc dependency). */
#include "mako/abi.inc"

#define SYS_read          63
#define SYS_write         64
#define SYS_exit_group    94
#define SYS_clock_gettime 113
#define SYS_munmap        215
#define SYS_mmap          222
#define CLOCK_MONOTONIC   1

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
