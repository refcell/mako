/* Pure-leaf zero-spill hot-path fast opcode executors for mako_evm_run.
 * Each helper returns 1 when the opcode executed completely (updating gas_rem, stack,
 * stack_len, and pc), or 0 to fall through to canonical mako_evm_step (handling OOG,
 * stack bounds, pre-Canyon PUSH0, truncated PUSH at EOF, invalid JUMP, or cold ops). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* u64 mako_evm_fast_push_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for PUSH0 (0x5F, Canyon+) and PUSH1..PUSH8 (0x60..0x67). */
FN_BEGIN mako_evm_fast_push_op
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfp_miss
    ldr     x4, [x0, #EVM_F_GAS_REM]
    ldr     x5, [x0, #EVM_F_PC]
    ldr     x6, [x0, #EVM_F_STACK_PTR]
    cmp     x1, #0x5F
    b.eq    .Lfp_push0
    sub     x2, x1, #0x5F                    // n = 1..8
    sub     x7, x2, #1
    cmp     x7, #8
    b.hs    .Lfp_miss
    cmp     x4, #EVM_GAS_VERYLOW
    b.lo    .Lfp_miss
    ldr     x9, [x0, #EVM_F_CODE_PTR]
    ldr     x10, [x0, #EVM_F_CODE_LEN]
    cmp     x5, x10
    b.hs    .Lfp_miss
    sub     x11, x10, x5                     // rem = code_len - pc >= 1
    cmp     x2, #1
    b.eq    .Lfp_push1
    cmp     x11, #9
    b.lo    .Lfp_miss
    add     x12, x5, #1
    ldr     x8, [x9, x12]
    rev     x8, x8
    mov     x12, #64
    sub     x12, x12, x2, lsl #3
    lsr     x8, x8, x12
    b       .Lfp_store_n
.Lfp_push1:
    cmp     x11, #2
    b.lo    .Lfp_miss
    add     x12, x5, #1
    ldrb    w8, [x9, x12]
.Lfp_store_n:
    add     x7, x6, x3, lsl #5
    stp     x8, xzr, [x7]
    stp     xzr, xzr, [x7, #16]
    sub     x4, x4, #EVM_GAS_VERYLOW
    add     x3, x3, #1
    add     x5, x5, x2
    add     x5, x5, #1
    str     x4, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x5, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfp_push0:
    ldr     x9, [x0, #EVM_F_SPEC_ID]
    cmp     x9, #EVM_SPEC_CANYON
    b.lo    .Lfp_miss
    cmp     x4, #EVM_GAS_BASE
    b.lo    .Lfp_miss
    add     x7, x6, x3, lsl #5
    stp     xzr, xzr, [x7]
    stp     xzr, xzr, [x7, #16]
    sub     x4, x4, #EVM_GAS_BASE
    add     x3, x3, #1
    add     x5, x5, #1
    str     x4, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x5, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfp_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_push_op

/* u64 mako_evm_fast_stack_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for POP (0x50), JUMPDEST (0x5B), DUP1..16, and SWAP1..16. */
FN_BEGIN mako_evm_fast_stack_op
    ldr     x4, [x0, #EVM_F_GAS_REM]
    ldr     x5, [x0, #EVM_F_PC]
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x1, #0x5B                        // JUMPDEST
    b.eq    .Lfs_jd
    ldr     x6, [x0, #EVM_F_STACK_PTR]
    cmp     x1, #0x50                        // POP
    b.eq    .Lfs_pop
    sub     x2, x1, #0x80                    // DUP1..DUP16
    cmp     x2, #16
    b.lo    .Lfs_dup
    sub     x2, x1, #0x90                    // SWAP1..SWAP16
    cmp     x2, #16
    b.hs    .Lfs_miss
    add     x2, x2, #1                       // n = 1..16
    cmp     x4, #EVM_GAS_VERYLOW
    b.lo    .Lfs_miss
    cmp     x3, x2
    b.ls    .Lfs_miss                        // need stack_len >= n + 1
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfs_miss
    sub     x7, x3, #1
    sub     x1, x7, x2
    add     x7, x6, x7, lsl #5               // top
    add     x1, x6, x1, lsl #5               // oth
    ldp     x8, x9, [x7]
    ldp     x10, x11, [x7, #16]
    ldp     x12, x13, [x1]
    ldp     x14, x15, [x1, #16]
    stp     x12, x13, [x7]
    stp     x14, x15, [x7, #16]
    stp     x8, x9, [x1]
    stp     x10, x11, [x1, #16]
    sub     x4, x4, #EVM_GAS_VERYLOW
    b       .Lfs_commit
.Lfs_jd:
    cmp     x4, #EVM_GAS_JUMPDEST
    b.lo    .Lfs_miss
    sub     x4, x4, #EVM_GAS_JUMPDEST
    b       .Lfs_commit
.Lfs_pop:
    cmp     x4, #EVM_GAS_BASE
    b.lo    .Lfs_miss
    cbz     x3, .Lfs_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfs_miss
    sub     x4, x4, #EVM_GAS_BASE
    sub     x3, x3, #1
    b       .Lfs_commit
.Lfs_dup:
    add     x2, x2, #1                       // n = 1..16
    cmp     x4, #EVM_GAS_VERYLOW
    b.lo    .Lfs_miss
    cmp     x3, x2
    b.lo    .Lfs_miss
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfs_miss
    sub     x7, x3, x2
    add     x7, x6, x7, lsl #5               // src
    add     x12, x6, x3, lsl #5              // dst
    ldp     x8, x9, [x7]
    ldp     x10, x11, [x7, #16]
    stp     x8, x9, [x12]
    stp     x10, x11, [x12, #16]
    sub     x4, x4, #EVM_GAS_VERYLOW
    add     x3, x3, #1
.Lfs_commit:
    add     x5, x5, #1
    str     x4, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x5, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfs_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_stack_op

/* u64 mako_evm_fast_alu_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf binary 256-bit stack ALU for ADD (0x01), SUB (0x03), EQ (0x14),
 * AND (0x16), OR (0x17), and XOR (0x18). */
FN_BEGIN mako_evm_fast_alu_op
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfa_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lfa_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfa_miss
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #1                       // new stack_len
    add     x6, x4, x3, lsl #5               // &a (top)
    sub     x4, x6, #32                      // &b (second, destination)
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    ldp     x12, x13, [x4]
    ldp     x14, x15, [x4, #16]
    cmp     x1, #0x01
    b.eq    .Lfa_add
    cmp     x1, #0x03
    b.eq    .Lfa_sub
    cmp     x1, #0x14
    b.eq    .Lfa_eq
    cmp     x1, #0x16
    b.eq    .Lfa_and
    cmp     x1, #0x17
    b.eq    .Lfa_or
    cmp     x1, #0x18
    b.ne    .Lfa_miss
    eor     x12, x8, x12
    eor     x13, x9, x13
    eor     x14, x10, x14
    eor     x15, x11, x15
    b       .Lfa_store
.Lfa_add:
    adds    x12, x8, x12
    adcs    x13, x9, x13
    adcs    x14, x10, x14
    adc     x15, x11, x15
    b       .Lfa_store
.Lfa_sub:
    subs    x12, x8, x12
    sbcs    x13, x9, x13
    sbcs    x14, x10, x14
    sbc     x15, x11, x15
    b       .Lfa_store
.Lfa_eq:
    eor     x8, x8, x12
    eor     x9, x9, x13
    eor     x10, x10, x14
    eor     x11, x11, x15
    orr     x8, x8, x9
    orr     x10, x10, x11
    orr     x8, x8, x10
    cmp     x8, #0
    cset    x12, eq
    mov     x13, #0
    mov     x14, #0
    mov     x15, #0
    b       .Lfa_store
.Lfa_and:
    and     x12, x8, x12
    and     x13, x9, x13
    and     x14, x10, x14
    and     x15, x11, x15
    b       .Lfa_store
.Lfa_or:
    orr     x12, x8, x12
    orr     x13, x9, x13
    orr     x14, x10, x14
    orr     x15, x11, x15
.Lfa_store:
    stp     x12, x13, [x4]
    stp     x14, x15, [x4, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfa_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_alu_op

/* u64 mako_evm_fast_unary_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf unary 256-bit stack ALU for ISZERO (0x15) and NOT (0x19). */
FN_BEGIN mako_evm_fast_unary_op
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfu_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cbz     x3, .Lfu_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfu_miss
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    ldr     x7, [x0, #EVM_F_PC]
    sub     x5, x3, #1
    add     x4, x4, x5, lsl #5
    ldp     x8, x9, [x4]
    ldp     x10, x11, [x4, #16]
    cmp     x1, #0x15
    b.eq    .Lfu_iszero
    cmp     x1, #0x19
    b.ne    .Lfu_miss
    mvn     x12, x8
    mvn     x13, x9
    mvn     x14, x10
    mvn     x15, x11
    b       .Lfu_store
.Lfu_iszero:
    orr     x8, x8, x9
    orr     x10, x10, x11
    orr     x8, x8, x10
    cmp     x8, #0
    cset    x12, eq
    mov     x13, #0
    mov     x14, #0
    mov     x15, #0
.Lfu_store:
    stp     x12, x13, [x4]
    stp     x14, x15, [x4, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfu_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_unary_op

/* u64 mako_evm_fast_jump_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for JUMP (0x56) and JUMPI (0x57). */
FN_BEGIN mako_evm_fast_jump_op
    ldr     x2, [x0, #EVM_F_GAS_REM]
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfj_miss
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    cbz     x3, .Lfj_miss
    sub     x5, x3, #1
    add     x5, x4, x5, lsl #5               // &dest (stack[len-1])
    cmp     x1, #0x56
    b.eq    .Lfj_jump
    cmp     x1, #0x57
    b.ne    .Lfj_miss
    cmp     x2, #EVM_GAS_HIGH
    b.lo    .Lfj_miss
    cmp     x3, #2
    b.lo    .Lfj_miss
    sub     x3, x3, #2
    sub     x6, x5, #32                      // &cond (stack[len-2])
    ldp     x12, x13, [x6]
    ldp     x14, x15, [x6, #16]
    orr     x12, x12, x13
    orr     x14, x14, x15
    orr     x12, x12, x14
    sub     x2, x2, #EVM_GAS_HIGH
    cbnz    x12, .Lfj_take
    ldr     x8, [x0, #EVM_F_PC]
    add     x8, x8, #1
    b       .Lfj_commit
.Lfj_jump:
    cmp     x2, #EVM_GAS_MID
    b.lo    .Lfj_miss
    sub     x3, x3, #1
    sub     x2, x2, #EVM_GAS_MID
.Lfj_take:
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfj_miss
    ldr     x6, [x0, #EVM_F_CODE_LEN]
    cmp     x8, x6
    b.hs    .Lfj_miss
    ldr     x7, [x0, #EVM_F_JUMPDEST]
    cbz     x7, .Lfj_miss
    lsr     x9, x8, #3
    ldrb    w10, [x7, x9]
    and     x11, x8, #7
    lsr     x10, x10, x11
    tbz     x10, #0, .Lfj_miss
.Lfj_commit:
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x8, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfj_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_jump_op
