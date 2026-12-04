/* mako unified CLI entrypoint in pure AArch64 assembly.
 * Initializes OS IoVtable on stdout and dispatches subcommands via mako_cli_run. */
#include "mako/abi.inc"
#include "mako/layout.inc"

.text

FN_BEGIN main
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#0..63] = IoVtable (64B) */
    sub     sp, sp, #64
    mov     x19, x0                         /* argc */
    mov     x20, x1                         /* argv */
    mov     x0, sp
    mov     x1, #MAKO_FD_STDOUT
    bl      SYM(mako_io_vtable_init_os)
    mov     x0, x19
    mov     x1, x20
    mov     x2, sp
    bl      SYM(mako_cli_run)
    add     sp, sp, #64
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END main
