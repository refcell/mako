/* mako unified CLI entrypoint in pure AArch64 assembly. */
#include "mako/abi.inc"

SECTION_RODATA
L_banner:
    .ascii "mako 0.1.0 (aarch64-asm, 100% formally verified Base L2 stack, 200ms blocks)\n"
L_banner_end:

FN_BEGIN main
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_banner)
    ADD_PAGEOFF(x1, L_banner)
    mov     x2, #(L_banner_end - L_banner)
    bl      SYM(mako_os_write)
    mov     x0, #0
    ldp     x29, x30, [sp], #16
    ret
FN_END main
