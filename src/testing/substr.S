/* Verified substring filter and microsecond test-result formatter for bin/mako-test. */
#include "mako/abi.inc"

SECTION_RODATA
L_tp_pass:  .ascii "PASS "
L_tp_fail:  .ascii "FAIL "
L_tp_lp:    .ascii " ("
L_tp_us:    .ascii " us)\n"

/* u64 mako_mem_eq_at(const u8 *a, const u8 *b, u64 len) -> 1 if equal else 0. */
FN_BEGIN mako_mem_eq_at
    mov     x3, #0
.Lmea_loop:
    cmp     x3, x2
    b.hs    .Lmea_eq
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lmea_ne
    add     x3, x3, #1
    b       .Lmea_loop
.Lmea_eq:
    mov     x0, #1
    ret
.Lmea_ne:
    mov     x0, #0
    ret
FN_END mako_mem_eq_at

/* u64 mako_cstr_contains(haystack, hay_len, needle, needle_len) -> 1 if match else 0. */
FN_BEGIN mako_cstr_contains
    cbz     x3, .Lcc_hit0
    cmp     x3, x1
    b.hi    .Lcc_miss0
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0             /* haystack */
    sub     x20, x1, x3         /* max start index */
    mov     x21, x2             /* needle */
    mov     x22, x3             /* needle_len */
    mov     x23, #0             /* pos */
.Lcc_loop:
    cmp     x23, x20
    b.hi    .Lcc_miss
    add     x0, x19, x23
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_mem_eq_at)
    cbnz    x0, .Lcc_hit
    add     x23, x23, #1
    b       .Lcc_loop
.Lcc_hit:
    mov     x0, #1
    b       .Lcc_ret
.Lcc_miss:
    mov     x0, #0
.Lcc_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lcc_hit0:
    mov     x0, #1
    ret
.Lcc_miss0:
    mov     x0, #0
    ret
FN_END mako_cstr_contains

/* void mako_test_print_line(u64 failed, const char *name, u64 name_len, u64 elapsed_us).
 * Prints "PASS <name> (<us> us)\n" or "FAIL <name> (<us> us)\n" to stdout. */
FN_BEGIN mako_test_print_line
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp,#48..79] = decimal buffer (32B) */
    mov     x19, x1             /* name */
    mov     x20, x2             /* name_len */
    mov     x21, x3             /* elapsed_us */
    cbnz    x0, .Ltpl_fail
    ADR_PAGE(x1, L_tp_pass)
    ADD_PAGEOFF(x1, L_tp_pass)
    b       .Ltpl_pfx
.Ltpl_fail:
    ADR_PAGE(x1, L_tp_fail)
    ADD_PAGEOFF(x1, L_tp_fail)
.Ltpl_pfx:
    mov     x0, #MAKO_FD_STDOUT
    mov     x2, #5
    bl      SYM(mako_os_write)
    mov     x0, #MAKO_FD_STDOUT
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_os_write)
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_tp_lp)
    ADD_PAGEOFF(x1, L_tp_lp)
    mov     x2, #2
    bl      SYM(mako_os_write)
    mov     x0, x21
    add     x1, sp, #48
    bl      SYM(mako_u64_to_dec)
    mov     x2, x0
    mov     x0, #MAKO_FD_STDOUT
    add     x1, sp, #48
    bl      SYM(mako_os_write)
    mov     x0, #MAKO_FD_STDOUT
    ADR_PAGE(x1, L_tp_us)
    ADD_PAGEOFF(x1, L_tp_us)
    mov     x2, #5
    bl      SYM(mako_os_write)
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_print_line
