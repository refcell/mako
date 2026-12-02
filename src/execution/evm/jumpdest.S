/* EVM bytecode JUMPDEST bitmap analyzer and validity query (Yellow Paper 9.4.3). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "evm_layout.inc"

/* i64 mako_evm_analyze_jumpdests(
 *     const u8 *code, u64 code_len, u8 *bitmap, u64 bitmap_cap) -> MAKO_OK / BOUNDS.
 * Sets bit i in bitmap iff pc=i is a valid JUMPDEST (0x5B) opcode outside PUSH1..PUSH32
 * immediate data (0x60..0x7F). PUSH0 (0x5F) has 0 immediate bytes. */
FN_BEGIN mako_evm_analyze_jumpdests
    cbz     x1, .Ljd_ok
    adds    x4, x1, #7
    b.cs    .Ljd_bounds
    lsr     x4, x4, #3
    cmp     x3, x4
    b.lo    .Ljd_bounds

    mov     x5, #0
.Ljd_zero_loop:
    cmp     x5, x4
    b.hs    .Ljd_scan_init
    strb    wzr, [x2, x5]
    add     x5, x5, #1
    b       .Ljd_zero_loop

.Ljd_scan_init:
    mov     x5, #0
.Ljd_scan_loop:
    ldrb    w6, [x0, x5]
    cmp     w6, #0x5B
    b.ne    .Ljd_check_push
    lsr     x7, x5, #3
    ldrb    w8, [x2, x7]
    and     x9, x5, #7
    mov     w10, #1
    lsl     w10, w10, w9
    orr     w8, w8, w10
    strb    w8, [x2, x7]
    mov     x6, #1
    b       .Ljd_advance
.Ljd_check_push:
    sub     x7, x6, #0x60
    cmp     x7, #32
    b.hs    .Ljd_step1
    add     x6, x7, #2
    b       .Ljd_advance
.Ljd_step1:
    mov     x6, #1
.Ljd_advance:
    adds    x5, x5, x6
    b.cs    .Ljd_ok
    cmp     x5, x1
    b.lo    .Ljd_scan_loop
.Ljd_ok:
    mov     x0, #MAKO_OK
    ret
.Ljd_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_evm_analyze_jumpdests

/* u64 mako_evm_is_valid_jumpdest(const u8 *bitmap, u64 code_len, u64 target_pc) -> 0/1.
 * Returns 1 iff target_pc < code_len and bit target_pc is set in bitmap. */
FN_BEGIN mako_evm_is_valid_jumpdest
    cmp     x2, x1
    b.hs    .Ljd_invalid
    lsr     x3, x2, #3
    ldrb    w4, [x0, x3]
    and     x5, x2, #7
    lsr     x4, x4, x5
    and     x0, x4, #1
    ret
.Ljd_invalid:
    mov     x0, #0
    ret
FN_END mako_evm_is_valid_jumpdest
