/* Pure-leaf hot-path EVM fast dispatch v3 handlers (MUL, SAR, MSTORE8, PUSH17..32, info ops).
 * Every handler executes directly on frame->stack_ptr without spilling callee-saved registers,
 * and returns 1 if handled or 0 (with zero memory mutation) to fall back to mako_evm_step. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* u64 mako_evm_fast_mul_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf 64x64->128 MUL (0x02) when both operands < 2^64; falls back on wide operands. */
FN_BEGIN mako_evm_fast_mul_op
    cmp     x1, #0x02
    b.ne    .Lfmul_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_LOW
    b.lo    .Lfmul_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lfmul_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfmul_miss
    sub     x3, x3, #1
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    ldr     x1, [x0, #EVM_F_PC]
    add     x5, x4, x3, lsl #5
    sub     x6, x5, #32
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    ldp     x12, x13, [x6]
    ldp     x14, x15, [x6, #16]
    orr     x7, x9, x10
    orr     x7, x7, x11
    orr     x7, x7, x13
    orr     x7, x7, x14
    orr     x7, x7, x15
    cbnz    x7, .Lfmul_miss
    mul     x9, x8, x12
    umulh   x10, x8, x12
    stp     x9, x10, [x6]
    stp     xzr, xzr, [x6, #16]
    sub     x2, x2, #EVM_GAS_LOW
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x1, x1, #1
    str     x1, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfmul_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_mul_op

/* u64 mako_evm_fast_sar_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf branchless 256-bit arithmetic right shift for SAR (0x1D). */
FN_BEGIN mako_evm_fast_sar_op
    cmp     x1, #0x1D
    b.ne    .Lfsar_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfsar_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lfsar_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfsar_miss
    sub     x3, x3, #1
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    ldr     x1, [x0, #EVM_F_PC]
    add     x5, x4, x3, lsl #5
    sub     x6, x5, #32
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    orr     x7, x9, x10
    orr     x7, x7, x11
    ldp     x12, x13, [x6]
    ldp     x14, x15, [x6, #16]
    asr     x9, x15, #63
    tst     x8, #128
    csel    x12, x14, x12, ne
    csel    x13, x15, x13, ne
    csel    x14, x9, x14, ne
    csel    x15, x9, x15, ne
    tst     x8, #64
    csel    x12, x13, x12, ne
    csel    x13, x14, x13, ne
    csel    x14, x15, x14, ne
    csel    x15, x9, x15, ne
    ands    x10, x8, #63
    neg     x11, x10
    lsr     x12, x12, x10
    lsl     x5, x13, x11
    csel    x5, xzr, x5, eq
    orr     x12, x12, x5
    lsr     x13, x13, x10
    lsl     x5, x14, x11
    csel    x5, xzr, x5, eq
    orr     x13, x13, x5
    lsr     x14, x14, x10
    lsl     x5, x15, x11
    csel    x5, xzr, x5, eq
    orr     x14, x14, x5
    asr     x15, x15, x10
    lsr     x5, x8, #8
    orr     x7, x7, x5
    cmp     x7, #0
    csel    x12, x9, x12, ne
    csel    x13, x9, x13, ne
    csel    x14, x9, x14, ne
    csel    x15, x9, x15, ne
    stp     x12, x13, [x6]
    stp     x14, x15, [x6, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x1, x1, #1
    str     x1, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfsar_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_sar_op

/* u64 mako_evm_fast_mstore8_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf in-bounds MSTORE8 (0x53) when offset < mem_len (< 16 MiB); falls back on expansion. */
FN_BEGIN mako_evm_fast_mstore8_op
    cmp     x1, #0x53
    b.ne    .Lfm8_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfm8_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lfm8_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfm8_miss
    ldr     x4, [x0, #EVM_F_MEM_PTR]
    cbz     x4, .Lfm8_miss
    ldr     x5, [x0, #EVM_F_MEM_LEN]
    lsr     x6, x5, #24
    cbnz    x6, .Lfm8_miss
    ldr     x6, [x0, #EVM_F_STACK_PTR]
    ldr     x1, [x0, #EVM_F_PC]
    sub     x7, x3, #1
    add     x8, x6, x7, lsl #5
    sub     x9, x8, #32
    ldp     x10, x11, [x8]
    ldp     x12, x13, [x8, #16]
    orr     x11, x11, x12
    orr     x11, x11, x13
    cbnz    x11, .Lfm8_miss
    lsr     x11, x10, #24
    cbnz    x11, .Lfm8_miss
    cmp     x10, x5
    b.hs    .Lfm8_miss
    ldrb    w14, [x9]
    strb    w14, [x4, x10]
    sub     x2, x2, #EVM_GAS_VERYLOW
    str     x2, [x0, #EVM_F_GAS_REM]
    sub     x3, x3, #2
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x1, x1, #1
    str     x1, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfm8_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_mstore8_op

/* u64 mako_evm_fast_push17_32_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf branchless PUSH17..PUSH32 (0x70..0x7F) when >= 32 bytes remain after opcode. */
FN_BEGIN mako_evm_fast_push17_32_op
    sub     x6, x1, #0x70
    cmp     x6, #16
    b.hs    .Lfp32_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfp32_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfp32_miss
    ldr     x4, [x0, #EVM_F_CODE_PTR]
    cbz     x4, .Lfp32_miss
    ldr     x5, [x0, #EVM_F_CODE_LEN]
    lsr     x7, x5, #24
    cbnz    x7, .Lfp32_miss
    ldr     x7, [x0, #EVM_F_PC]
    cmp     x7, x5
    b.hs    .Lfp32_miss
    sub     x8, x5, x7
    cmp     x8, #33
    b.lo    .Lfp32_miss
    add     x9, x7, #1
    add     x9, x4, x9
    ldp     x10, x11, [x9]
    ldp     x8, x9, [x9, #16]
    rev     x15, x10
    rev     x14, x11
    rev     x13, x8
    rev     x12, x9
    mov     x8, #0x7F
    sub     x8, x8, x1
    lsl     x8, x8, #3
    tst     x8, #64
    csel    x12, x13, x12, ne
    csel    x13, x14, x13, ne
    csel    x14, x15, x14, ne
    csel    x15, xzr, x15, ne
    ands    x10, x8, #63
    neg     x11, x10
    lsr     x12, x12, x10
    lsl     x9, x13, x11
    csel    x9, xzr, x9, eq
    orr     x12, x12, x9
    lsr     x13, x13, x10
    lsl     x9, x14, x11
    csel    x9, xzr, x9, eq
    orr     x13, x13, x9
    lsr     x14, x14, x10
    lsl     x9, x15, x11
    csel    x9, xzr, x9, eq
    orr     x14, x14, x9
    lsr     x15, x15, x10
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    add     x9, x4, x3, lsl #5
    stp     x12, x13, [x9]
    stp     x14, x15, [x9, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    str     x2, [x0, #EVM_F_GAS_REM]
    add     x3, x3, #1
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x6, x6, #18
    add     x7, x7, x6
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfp32_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_push17_32_op

/* u64 mako_evm_fast_info_lo_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf scalar push for CALLDATASIZE (0x36), CODESIZE (0x38), RETURNDATASIZE (0x3D). */
FN_BEGIN mako_evm_fast_info_lo_op
    cmp     x1, #0x36
    b.eq    .Lfil_cd
    cmp     x1, #0x38
    b.eq    .Lfil_code
    cmp     x1, #0x3D
    b.ne    .Lfil_miss
    ldr     x5, [x0, #EVM_F_RD_LEN]
    b       .Lfil_push
.Lfil_cd:
    ldr     x5, [x0, #EVM_F_CD_LEN]
    b       .Lfil_push
.Lfil_code:
    ldr     x5, [x0, #EVM_F_CODE_LEN]
.Lfil_push:
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_BASE
    b.lo    .Lfil_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfil_miss
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    add     x6, x4, x3, lsl #5
    stp     x5, xzr, [x6]
    stp     xzr, xzr, [x6, #16]
    sub     x2, x2, #EVM_GAS_BASE
    str     x2, [x0, #EVM_F_GAS_REM]
    add     x3, x3, #1
    str     x3, [x0, #EVM_F_STACK_LEN]
    ldr     x7, [x0, #EVM_F_PC]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfil_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_info_lo_op

/* u64 mako_evm_fast_info_hi_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Pure-leaf scalar push for PC (0x58), MSIZE (0x59), GAS (0x5A). */
FN_BEGIN mako_evm_fast_info_hi_op
    sub     x6, x1, #0x58
    cmp     x6, #3
    b.hs    .Lfih_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_BASE
    b.lo    .Lfih_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfih_miss
    sub     x2, x2, #EVM_GAS_BASE
    ldr     x7, [x0, #EVM_F_PC]
    cbz     x6, .Lfih_pc
    cmp     x6, #1
    b.eq    .Lfih_msize
    mov     x5, x2
    b       .Lfih_push
.Lfih_pc:
    mov     x5, x7
    b       .Lfih_push
.Lfih_msize:
    ldr     x5, [x0, #EVM_F_MEM_LEN]
.Lfih_push:
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    add     x8, x4, x3, lsl #5
    stp     x5, xzr, [x8]
    stp     xzr, xzr, [x8, #16]
    str     x2, [x0, #EVM_F_GAS_REM]
    add     x3, x3, #1
    str     x3, [x0, #EVM_F_STACK_LEN]
    add     x7, x7, #1
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfih_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_info_hi_op
