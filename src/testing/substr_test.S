/* Native AArch64 tests for substring filter and mako-sim CLI helpers. */
#include "mako/abi.inc"
#include "mako/errno.inc"

SECTION_RODATA
L_sub_hay:  .ascii "mako_test_preimage_fuzz"
L_sub_n1:   .ascii "preimage"
L_sub_n2:   .ascii "fuzz"
L_sub_n3:   .ascii "keccak"
L_num_ok:   .asciz "12345"
L_num_bad:  .asciz "abc"

FN_BEGIN mako_test_testing_cli_helpers
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    /* [sp,#16]=d1, [sp,#24]=d2, [sp,#32]=min_steps */

    /* 1. Substring matching: empty, middle, suffix, miss, needle > haystack. */
    ADR_PAGE(x0, L_sub_hay)
    ADD_PAGEOFF(x0, L_sub_hay)
    mov     x1, #23
    ADR_PAGE(x2, L_sub_n1)
    ADD_PAGEOFF(x2, L_sub_n1)
    mov     x3, #0
    bl      SYM(mako_cstr_contains)
    cmp     x0, #1
    b.ne    .Lttch_fail

    ADR_PAGE(x0, L_sub_hay)
    ADD_PAGEOFF(x0, L_sub_hay)
    mov     x1, #23
    ADR_PAGE(x2, L_sub_n1)
    ADD_PAGEOFF(x2, L_sub_n1)
    mov     x3, #8
    bl      SYM(mako_cstr_contains)
    cmp     x0, #1
    b.ne    .Lttch_fail

    ADR_PAGE(x0, L_sub_hay)
    ADD_PAGEOFF(x0, L_sub_hay)
    mov     x1, #23
    ADR_PAGE(x2, L_sub_n2)
    ADD_PAGEOFF(x2, L_sub_n2)
    mov     x3, #4
    bl      SYM(mako_cstr_contains)
    cmp     x0, #1
    b.ne    .Lttch_fail

    ADR_PAGE(x0, L_sub_hay)
    ADD_PAGEOFF(x0, L_sub_hay)
    mov     x1, #23
    ADR_PAGE(x2, L_sub_n3)
    ADD_PAGEOFF(x2, L_sub_n3)
    mov     x3, #6
    bl      SYM(mako_cstr_contains)
    cbnz    x0, .Lttch_fail

    /* 2. Seed parser: valid decimal -> 12345, invalid -> default 77. */
    ADR_PAGE(x0, L_num_ok)
    ADD_PAGEOFF(x0, L_num_ok)
    mov     x1, #77
    bl      SYM(mako_sim_parse_u64_cstr)
    mov     x1, #12345
    cmp     x0, x1
    b.ne    .Lttch_fail

    ADR_PAGE(x0, L_num_bad)
    ADD_PAGEOFF(x0, L_num_bad)
    mov     x1, #77
    bl      SYM(mako_sim_parse_u64_cstr)
    cmp     x0, #77
    b.ne    .Lttch_fail

    /* 3. mako_sim_run_seed determinism + mako_sim_run_swarm + mako_sim_minimize_seed. */
    mov     x0, #99
    mov     x1, #16
    add     x2, sp, #16
    bl      SYM(mako_sim_run_seed)
    cbnz    x0, .Lttch_fail

    mov     x0, #99
    mov     x1, #16
    add     x2, sp, #24
    bl      SYM(mako_sim_run_seed)
    cbnz    x0, .Lttch_fail
    ldr     x0, [sp, #16]
    ldr     x1, [sp, #24]
    cmp     x0, x1
    b.ne    .Lttch_fail

    mov     x0, #1
    mov     x1, #4
    add     x2, sp, #16
    bl      SYM(mako_sim_run_swarm)
    cbnz    x0, .Lttch_fail

    mov     x0, #1
    mov     x1, #16
    add     x2, sp, #32
    bl      SYM(mako_sim_minimize_seed)
    cbnz    x0, .Lttch_fail
    ldr     x0, [sp, #32]
    cbnz    x0, .Lttch_fail

    mov     x0, #0
    b       .Lttch_done
.Lttch_fail:
    mov     x0, #1
.Lttch_done:
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_testing_cli_helpers
