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
