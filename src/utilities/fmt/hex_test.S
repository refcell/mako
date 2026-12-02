/* Native AArch64 tests for hex encoding and bounded string length. */
#include "mako/abi.inc"

SECTION_RODATA
L_hex_expected: .ascii "0123456789abcdef"
L_hello_str:    .asciz "mako"

FN_BEGIN mako_test_hex_encode_u64
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp

    movz    x0, #0xcdef
    movk    x0, #0x89ab, lsl #16
    movk    x0, #0x4567, lsl #32
    movk    x0, #0x0123, lsl #48
    add     x1, sp, #16
    bl      SYM(mako_hex_encode_u64)
    cmp     x0, #16
    b.ne    .Lhex_fail

    ADR_PAGE(x1, L_hex_expected)
    ADD_PAGEOFF(x1, L_hex_expected)
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [x1]
    cmp     x2, x4
    b.ne    .Lhex_fail
    cmp     x3, x5
    b.ne    .Lhex_fail

    ADR_PAGE(x0, L_hello_str)
    ADD_PAGEOFF(x0, L_hello_str)
    mov     x1, #32
    bl      SYM(mako_cstr_len_bounded)
    cmp     x0, #4
    b.ne    .Lhex_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #48
    ret
.Lhex_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_hex_encode_u64
