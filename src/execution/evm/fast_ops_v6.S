/* Pure-leaf & in-bounds fast-path opcode handlers v6 (STOP, RETURN, REVERT, KECCAK256).
 * Completes hot-path dispatch for contract exits (0x00, 0xF3, 0xFD) and KECCAK256 (0x20):
 *   - mako_evm_fast_stop_op:      0x00 STOP & implicit pc >= code_len (pure leaf, 5 insns)
 *   - mako_evm_fast_halt_mem_op:  0xF3 RETURN, 0xFD REVERT when sz==0 or off+sz<=mem_len (leaf)
 *   - mako_evm_fast_keccak_op:    0x20 KECCAK256 (zero-call leaf for sz==0; in-bounds direct hash)
 *   - mako_evm_fast_keccak_run:   helper executing mako_keccak256 + BE->U256 commit to stack
 * Edge cases (memory expansion, OOG, underflow, >= 16 MiB) return 0 with zero mutations. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "evm_layout.inc"

.text

/* u64 mako_evm_fast_stop_op(EvmFrame *frame) -> 1 (always handled).
 * Fast pure-leaf execution for STOP (0x00) and implicit end-of-code halt. */
FN_BEGIN mako_evm_fast_stop_op
    stp     xzr, xzr, [x0, #EVM_F_OUT_OFF]
    mov     x1, #EVM_STATUS_STOP
    str     x1, [x0, #EVM_F_STATUS]
    mov     x0, #1
    ret
FN_END mako_evm_fast_stop_op

/* u64 mako_evm_fast_halt_mem_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for RETURN (0xF3) and REVERT (0xFD) when sz == 0 or
 * off + sz <= mem_len (with off, sz < 16 MiB). */
FN_BEGIN mako_evm_fast_halt_mem_op
    mov     x12, #EVM_STATUS_RETURN
    cmp     x1, #0xF3
    b.eq    .Lfhm_go
    mov     x12, #EVM_STATUS_REVERT
    cmp     x1, #0xFD
    b.ne    .Lfhm_miss
.Lfhm_go:
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]   // x4=stack_ptr, x3=stack_len
    cmp     x3, #2
    b.lo    .Lfhm_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfhm_miss
    sub     x3, x3, #2                       // new stack_len
    add     x5, x4, x3, lsl #5               // &sz (second from top)
    add     x6, x5, #32                      // &off (top)
    ldp     x8, x9, [x5]                     // sz.w0, sz.w1
    ldp     x10, x11, [x5, #16]              // sz.w2, sz.w3
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfhm_miss
    cbz     x8, .Lfhm_zero
    ldp     x7, x9, [x6]                     // off.w0, off.w1
    ldp     x10, x11, [x6, #16]              // off.w2, off.w3
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfhm_miss
    orr     x9, x7, x8
    lsr     x9, x9, #24
    cbnz    x9, .Lfhm_miss
    ldr     x11, [x0, #EVM_F_MEM_LEN]
    add     x10, x7, x8
    cmp     x10, x11
    b.hi    .Lfhm_miss
    stp     x7, x8, [x0, #EVM_F_OUT_OFF]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x12, [x0, #EVM_F_STATUS]
    mov     x0, #1
    ret
.Lfhm_zero:
    stp     xzr, xzr, [x0, #EVM_F_OUT_OFF]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x12, [x0, #EVM_F_STATUS]
    mov     x0, #1
    ret
.Lfhm_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_halt_mem_op

/* u64 mako_evm_fast_keccak_run(EvmFrame *frame, u8 *dst, const u8 *src, u64 sz,
 *                              u64 new_gas, u64 new_sl, u64 new_pc) -> 1.
 * Computes keccak256(src[0..sz)), converts BE hash to U256 LE directly into dst, and commits
 * frame->gas_rem, frame->stack_len, frame->pc. */
FN_BEGIN mako_evm_fast_keccak_run
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // frame
    mov     x20, x1                          // dst
    mov     x21, x4                          // new_gas
    mov     x22, x5                          // new_sl
    mov     x23, x6                          // new_pc
    add     x0, sp, #64                      // hash32[32]
    mov     x1, x2                           // src
    mov     x2, x3                           // sz
    bl      SYM(mako_keccak256)
    ldp     x10, x11, [sp, #64]              // h0 (BE MS), h1
    ldp     x12, x13, [sp, #80]              // h2, h3 (BE LS)
    rev     x10, x10                         // w3
    rev     x11, x11                         // w2
    rev     x12, x12                         // w1
    rev     x13, x13                         // w0
    mov     x4, x19
    mov     x5, x20
    mov     x6, x21
    mov     x7, x22
    mov     x8, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x13, x12, [x5]
    stp     x11, x10, [x5, #16]
    str     x6, [x4, #EVM_F_GAS_REM]
    str     x7, [x4, #EVM_F_STACK_LEN]
    str     x8, [x4, #EVM_F_PC]
    mov     x0, #1
    ret
FN_END mako_evm_fast_keccak_run

/* u64 mako_evm_fast_keccak_op(EvmFrame *frame) -> 1 (handled) or 0 (fallback).
 * Fast execution for KECCAK256 (0x20):
 *   - sz == 0: pure-leaf zero-call constant KECCAK256("") push (exact 30 gas)
 *   - sz > 0, off+sz <= mem_len (< 16 MiB): direct mako_keccak256 without mem_expand/pop/push. */
FN_BEGIN mako_evm_fast_keccak_op
    ldp     x4, x3, [x0, #EVM_F_STACK_PTR]   // x4=stack_ptr, x3=stack_len
    cmp     x3, #2
    b.lo    .Lfk_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfk_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #1                       // new stack_len
    add     x6, x4, x3, lsl #5               // &off (top)
    sub     x5, x6, #32                      // &sz (second, destination)
    ldp     x8, x9, [x5]                     // sz.w0, sz.w1
    ldp     x10, x11, [x5, #16]              // sz.w2, sz.w3
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfk_miss
    cbz     x8, .Lfk_zero
    ldp     x12, x9, [x6]                    // off.w0, off.w1
    ldp     x10, x11, [x6, #16]              // off.w2, off.w3
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfk_miss
    orr     x9, x12, x8
    lsr     x9, x9, #24
    cbnz    x9, .Lfk_miss
    ldp     x13, x14, [x0, #EVM_F_MEM_PTR]   // x13=mem_ptr, x14=mem_len
    add     x15, x12, x8
    cmp     x15, x14
    b.hi    .Lfk_miss
    add     x9, x8, #31
    lsr     x9, x9, #5                       // words
    add     x10, x9, x9, lsl #1              // 3 * words
    lsl     x10, x10, #1                     // 6 * words
    add     x10, x10, #EVM_GAS_KECCAK_BASE   // total gas
    cmp     x2, x10
    b.lo    .Lfk_miss
    sub     x4, x2, x10                      // new_gas
    mov     x1, x5                           // dst
    add     x2, x13, x12                     // src = mem_ptr + off
    mov     x5, x3                           // new_sl
    mov     x3, x8                           // sz
    add     x6, x7, #1                       // new_pc
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_evm_fast_keccak_run)
    ldp     x29, x30, [sp], #16
    ret
.Lfk_zero:
    cmp     x2, #EVM_GAS_KECCAK_BASE
    b.lo    .Lfk_miss
    /* KECCAK256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470 */
    movz    x8,  #0xA470, lsl #0
    movk    x8,  #0x5D85, lsl #16
    movk    x8,  #0xD804, lsl #32
    movk    x8,  #0x7BFA, lsl #48
    movz    x9,  #0x273B, lsl #0
    movk    x9,  #0xCA82, lsl #16
    movk    x9,  #0xB653, lsl #32
    movk    x9,  #0xE500, lsl #48
    movz    x10, #0x03C0, lsl #0
    movk    x10, #0xDCC7, lsl #16
    movk    x10, #0x7DB2, lsl #32
    movk    x10, #0x927E, lsl #48
    movz    x11, #0x233C, lsl #0
    movk    x11, #0x86F7, lsl #16
    movk    x11, #0x4601, lsl #32
    movk    x11, #0xC5D2, lsl #48
    stp     x8, x9, [x5]
    stp     x10, x11, [x5, #16]
    sub     x2, x2, #EVM_GAS_KECCAK_BASE
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfk_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_keccak_op
