/* Native AArch64 test runner binary iterating build-generated mako_test_table. */
#include "mako/abi.inc"

SECTION_RODATA
L_pass_pfx: .ascii "PASS "
L_fail_pfx: .ascii "FAIL "
L_nl:       .ascii "\n"
L_all_ok:   .ascii "mako-test: all tests passed\n"
L_all_ok_end:
L_any_fail: .ascii "mako-test: FAILED\n"
L_any_fail_end:

FN_BEGIN main
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, SYM(mako_test_table))
    ADD_PAGEOFF(x19, SYM(mako_test_table))
    mov     x20, #0                    /* failure count */

.Lrun_next:
    ldp     x21, x22, [x19], #16       /* x21=fn, x22=name */
    cbz     x21, .Lrun_done

    blr     x21
    cbnz    x0, .Ltest_failed

    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_pass_pfx)
    ADD_PAGEOFF(x1, L_pass_pfx)
    mov     x2, #5
    bl      SYM(mako_os_write)
    b       .Lprint_name

.Ltest_failed:
    add     x20, x20, #1
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_fail_pfx)
    ADD_PAGEOFF(x1, L_fail_pfx)
    mov     x2, #5
    bl      SYM(mako_os_write)

.Lprint_name:
    mov     x0, x22
    mov     x1, #256
    bl      SYM(mako_cstr_len_bounded)
    mov     x2, x0
    mov     x0, #MAKO_FD_STDOUT
    mov     x1, x22
    bl      SYM(mako_os_write)

    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_nl)
    ADD_PAGEOFF(x1, L_nl)
    mov     x2, #1
    bl      SYM(mako_os_write)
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
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END main
