/* Deterministic simulation CLI: `mako-sim <seed> | swarm <first> <count> | minimize <seed>`. */
#include "mako/abi.inc"

FN_BEGIN main
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=digest_or_min, [sp,#72]=v1, [sp,#80]=v2 */
    mov     x19, x0             /* argc */
    mov     x20, x1             /* argv */
    mov     x21, #0             /* mode: 0=seed, 1=swarm, 2=minimize */
    mov     x22, #1             /* v1: seed or first_seed */
    mov     x23, #16            /* v2: count or min_steps */
    str     xzr, [sp, #64]
    cmp     w19, #2
    b.lt    .Lsim_run_single
    ldr     x24, [x20, #8]      /* argv[1] */
    ldrb    w2, [x24]
    cmp     w2, #115            /* 's' -> swarm */
    b.eq    .Lsim_mode_swarm
    cmp     w2, #109            /* 'm' -> minimize */
    b.eq    .Lsim_mode_min
    mov     x0, x24
    mov     x1, #1
    bl      SYM(mako_sim_parse_u64_cstr)
    mov     x22, x0
.Lsim_run_single:
    mov     x0, x22
    mov     x1, #128
    add     x2, sp, #64
    bl      SYM(mako_sim_run_seed)
    b       .Lsim_finish
.Lsim_mode_swarm:
    mov     x21, #1
    cmp     w19, #3
    b.lt    .Lsim_sw_run
    ldr     x0, [x20, #16]
    mov     x1, #1
    bl      SYM(mako_sim_parse_u64_cstr)
    mov     x22, x0
    cmp     w19, #4
    b.lt    .Lsim_sw_run
    ldr     x0, [x20, #24]
    mov     x1, #16
    bl      SYM(mako_sim_parse_u64_cstr)
    mov     x23, x0
.Lsim_sw_run:
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #64
    bl      SYM(mako_sim_run_swarm)
    b       .Lsim_finish
.Lsim_mode_min:
    mov     x21, #2
    cmp     w19, #3
    b.lt    .Lsim_mn_run
    ldr     x0, [x20, #16]
    mov     x1, #1
    bl      SYM(mako_sim_parse_u64_cstr)
    mov     x22, x0
.Lsim_mn_run:
    mov     x0, x22
    mov     x1, #256
    add     x2, sp, #64
    bl      SYM(mako_sim_minimize_seed)
    ldr     x23, [sp, #64]
.Lsim_finish:
    cmp     x0, #0
    cset    x24, ne             /* failed = 0 or 1 */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    ldr     x3, [sp, #64]
    mov     x4, x24
    bl      SYM(mako_sim_print_summary)
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END main
