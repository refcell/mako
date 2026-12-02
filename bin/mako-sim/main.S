/* Deterministic simulation runner binary (expanded by proof-dst-bench lane). */
#include "mako/abi.inc"

SECTION_RODATA
L_sim_pfx: .ascii "mako-sim: seed_digest=0x"
L_sim_end:
L_sim_nl:  .ascii " ok\n"

FN_BEGIN main
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32..63], hex=[sp,#64..79] */
    add     x0, sp, #32
    mov     x1, #1
    bl      SYM(mako_prng_seed)

    mov     x19, #1024
    mov     x20, #0
.Lsim_step:
    cbz     x19, .Lsim_done
    sub     x19, x19, #1
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    eor     x20, x20, x0
    b       .Lsim_step

.Lsim_done:
    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_hex_encode_u64)

    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_sim_pfx)
    ADD_PAGEOFF(x1, L_sim_pfx)
    mov     x2, #(L_sim_end - L_sim_pfx)
    bl      SYM(mako_os_write)

    mov     x0, #MAKO_FD_STDOUT
    add     x1, sp, #64
    mov     x2, #16
    bl      SYM(mako_os_write)

    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_sim_nl)
    ADD_PAGEOFF(x1, L_sim_nl)
    mov     x2, #4
    bl      SYM(mako_os_write)

    mov     x0, #0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END main
