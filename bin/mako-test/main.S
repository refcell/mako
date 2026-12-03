/* Native AArch64 test runner with substring filter (`just test <filter>`) and us timing. */
#include "mako/abi.inc"

SECTION_RODATA
L_all_ok:   .ascii "mako-test: all tests passed\n"
L_all_ok_end:
L_any_fail: .ascii "mako-test: FAILED\n"
L_any_fail_end:

FN_BEGIN main
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* x19=table_ptr, x20=fail_cnt, x21=fn, x22=name,
     * x23=filter_ptr, x24=filter_len, x25=name_len, x26=t0_ns */
    mov     x23, #0
    mov     x24, #0
    cmp     w0, #2
    b.lt    .Lmt_init
    ldr     x23, [x1, #8]
    mov     x0, x23
    mov     x1, #256
    bl      SYM(mako_cstr_len_bounded)
    mov     x24, x0
.Lmt_init:
    ADR_PAGE(x19, SYM(mako_test_table))
    ADD_PAGEOFF(x19, SYM(mako_test_table))
    mov     x20, #0
.Lrun_next:
    ldp     x21, x22, [x19], #16
    cbz     x21, .Lrun_done
    mov     x0, x22
    mov     x1, #256
    bl      SYM(mako_cstr_len_bounded)
    mov     x25, x0
    cbz     x24, .Lrun_exec
    mov     x0, x22
    mov     x1, x25
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_cstr_contains)
    cbz     x0, .Lrun_next
.Lrun_exec:
    bl      SYM(mako_os_clock_ns)
    mov     x26, x0
    blr     x21
    mov     x21, x0             /* save test status */
    bl      SYM(mako_os_clock_ns)
    sub     x3, x0, x26         /* elapsed ns */
    mov     x4, #1000
    udiv    x3, x3, x4          /* elapsed us */
    cmp     x21, #0
    cinc    x20, x20, ne        /* fail_cnt += (status != 0) */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x25
    bl      SYM(mako_test_print_line)
    b       .Lrun_next
.Lrun_done:
    cbnz    x20, .Lexit_fail
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_all_ok)
    ADD_PAGEOFF(x1, L_all_ok)
    mov     x2, #(L_all_ok_end - L_all_ok)
    bl      SYM(mako_os_write)
    mov     x0, #0
    b       .Lexit_ret
.Lexit_fail:
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_any_fail)
    ADD_PAGEOFF(x1, L_any_fail)
    mov     x2, #(L_any_fail_end - L_any_fail)
    bl      SYM(mako_os_write)
    mov     x0, #1
.Lexit_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END main
