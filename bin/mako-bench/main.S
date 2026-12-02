/* Native AArch64 microbenchmark binary measuring real monotonic ns. */
#include "mako/abi.inc"

SECTION_RODATA
L_bench_pfx: .ascii "mako-bench: u256_add x1048576 elapsed_ns_hex=0x"
L_bench_end:
L_bench_nl:  .ascii "\n"

FN_BEGIN main
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* a=[sp,#32], b=[sp,#64], dst=[sp,#96], hex=[sp,#128] */
    mov     x0, #0x1234
    stp     x0, x0, [sp, #32]
    stp     x0, x0, [sp, #48]
    mov     x1, #0x5678
    stp     x1, x1, [sp, #64]
    stp     x1, x1, [sp, #80]

    bl      SYM(mako_os_clock_ns)
    mov     x19, x0
    mov     x20, #1048576
.Lbench_loop:
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_add)
    subs    x20, x20, #1
    b.ne    .Lbench_loop

    bl      SYM(mako_os_clock_ns)
    sub     x0, x0, x19
    add     x1, sp, #128
    bl      SYM(mako_hex_encode_u64)

    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_bench_pfx)
    ADD_PAGEOFF(x1, L_bench_pfx)
    mov     x2, #(L_bench_end - L_bench_pfx)
    bl      SYM(mako_os_write)

    mov     x0, #MAKO_FD_STDOUT
    add     x1, sp, #128
    mov     x2, #16
    bl      SYM(mako_os_write)

    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_bench_nl)
    ADD_PAGEOFF(x1, L_bench_nl)
    mov     x2, #1
    bl      SYM(mako_os_write)

    mov     x0, #0
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END main
