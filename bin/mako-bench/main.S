/* Native AArch64 microbenchmark suite binary (U256, Crypto, RLP, MPT, EVM, DST). */
#include "mako/abi.inc"

FN_BEGIN main
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_bench_run_all)
    mov     x0, #0
    ldp     x29, x30, [sp], #16
    ret
FN_END main
