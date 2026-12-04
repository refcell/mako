/* Deterministic simulation CLI:
 * `mako-sim <seed> | swarm | minimize | dispute | reorg | partition <f> [n]`. */
#include "mako/abi.inc"

FN_BEGIN main
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=digest_or_min, [sp,#72]=v2_def */
    mov     x19, x0             /* argc */
    mov     x20, x1             /* argv */
    mov     x21, #0             /* mode: 0=seed..5=partition */
    mov     x22, #1             /* v1: seed or first_seed */
    mov     x23, #16            /* v2: count or min_steps */
    stp     xzr, xzr, [sp, #64]
    cmp     w19, #2
    b.lt    .Lsim_run_single
    ldr     x24, [x20, #8]      /* argv[1] */
    ldrb    w0, [x24]
    mov     w2, #0
    mov     w3, #0
    cbz     w0, .Lsim_pm
    ldrb    w2, [x24, #1]
    cbz     w2, .Lsim_pm
    ldrb    w3, [x24, #2]
.Lsim_pm:
    add     x1, sp, #72
    bl      SYM(mako_sim_parse_mode)
    cbnz    x0, .Lsim_mode_pair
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
.Lsim_mode_pair:
    mov     x21, x0
    ldr     x23, [sp, #72]
.Lsim_parse_pair:
    cmp     w19, #3
    b.lt    .Lsim_dispatch_pair
    ldr     x0, [x20, #16]
    mov     x1, #1
    bl      SYM(mako_sim_parse_u64_cstr)
    mov     x22, x0
    cmp     w19, #4
    b.lt    .Lsim_dispatch_pair
    ldr     x0, [x20, #24]
    mov     x1, x23
    bl      SYM(mako_sim_parse_u64_cstr)
    mov     x23, x0
.Lsim_dispatch_pair:
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    add     x3, sp, #64
    bl      SYM(mako_sim_dispatch_pair)
    b       .Lsim_finish
.Lsim_finish:
    cmp     x0, #0
    cset    x24, ne             /* failed = 0 or 1 */
    cmp     x21, #2
    ldr     x3, [sp, #64]
    csel    x23, x3, x23, eq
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
