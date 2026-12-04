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
    lsr     x11, x10, #24                    // fast path handles code_len < 16 MiB
    cbnz    x11, .Lfp_miss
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
    lsr     x9, x6, #24                      // fast path handles code_len < 16 MiB
    cbnz    x9, .Lfj_miss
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

/* u64 mako_evm_fast_push9_16_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for PUSH9..PUSH16 (0x68..0x6F) via two unaligned 64-bit loads. */
FN_BEGIN mako_evm_fast_push9_16_op
    sub     x7, x1, #0x68                    // 0..7 for PUSH9..PUSH16
    cmp     x7, #8
    b.hs    .Lfp16_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #EVM_STACK_MAX
    b.hs    .Lfp16_miss
    ldr     x4, [x0, #EVM_F_GAS_REM]
    cmp     x4, #EVM_GAS_VERYLOW
    b.lo    .Lfp16_miss
    ldr     x5, [x0, #EVM_F_PC]
    ldr     x9, [x0, #EVM_F_CODE_PTR]
    ldr     x10, [x0, #EVM_F_CODE_LEN]
    lsr     x11, x10, #24                    // fast path handles code_len < 16 MiB
    cbnz    x11, .Lfp16_miss
    cmp     x5, x10
    b.hs    .Lfp16_miss
    sub     x11, x10, x5                     // rem = code_len - pc >= 1
    cmp     x11, #17
    b.lo    .Lfp16_miss
    ldr     x6, [x0, #EVM_F_STACK_PTR]
    sub     x2, x1, #0x5F                    // n = 9..16
    add     x12, x5, #1
    add     x13, x9, x12                     // &code[pc + 1]
    ldp     x8, x9, [x13]                    // raw_hi, raw_lo
    rev     x8, x8                           // H = BE u64 of bytes 0..7
    rev     x9, x9                           // L = BE u64 of bytes 8..15
    mov     x12, #128
    subs    x12, x12, x2, lsl #3             // s = 128 - 8*n in {0,8,..,56}, Z=1 iff s==0
    neg     x13, x12                         // 64 - s mod 64 (for lsl)
    lsr     x9, x9, x12
    lsl     x10, x8, x13
    csel    x10, xzr, x10, eq                // zero carry when s == 0 (n == 16)
    orr     x9, x9, x10                      // lo = (H << (64-s)) | (L >> s)
    lsr     x8, x8, x12                      // hi = H >> s
    add     x7, x6, x3, lsl #5
    stp     x9, x8, [x7]                     // w0 = lo, w1 = hi
    stp     xzr, xzr, [x7, #16]              // w2 = 0, w3 = 0
    sub     x4, x4, #EVM_GAS_VERYLOW
    add     x3, x3, #1
    add     x5, x5, x2
    add     x5, x5, #1
    str     x4, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x5, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfp16_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_push9_16_op

/* u64 mako_evm_fast_cmp_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf 256-bit comparisons: LT (0x10), GT (0x11), SLT (0x12), SGT (0x13). */
FN_BEGIN mako_evm_fast_cmp_op
    sub     x5, x1, #0x10
    cmp     x5, #4
    b.hs    .Lfc_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfc_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lfc_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfc_miss
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #1                       // new stack_len
    add     x6, x4, x3, lsl #5               // &a (top)
    sub     x4, x6, #32                      // &b (second, destination)
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    ldp     x12, x13, [x4]
    ldp     x14, x15, [x4, #16]
    cmp     x1, #0x10
    b.eq    .Lfc_lt
    cmp     x1, #0x11
    b.eq    .Lfc_gt
    cmp     x1, #0x12
    b.eq    .Lfc_slt
    subs    x8, x12, x8                      // SGT: b <s a
    sbcs    x9, x13, x9
    sbcs    x10, x14, x10
    sbcs    x11, x15, x11
    cset    x12, lt
    b       .Lfc_store
.Lfc_lt:
    subs    x8, x8, x12                      // LT: a <u b
    sbcs    x9, x9, x13
    sbcs    x10, x10, x14
    sbcs    x11, x11, x15
    cset    x12, lo
    b       .Lfc_store
.Lfc_gt:
    subs    x8, x12, x8                      // GT: b <u a
    sbcs    x9, x13, x9
    sbcs    x10, x14, x10
    sbcs    x11, x15, x11
    cset    x12, lo
    b       .Lfc_store
.Lfc_slt:
    subs    x8, x8, x12                      // SLT: a <s b
    sbcs    x9, x9, x13
    sbcs    x10, x10, x14
    sbcs    x11, x11, x15
    cset    x12, lt
.Lfc_store:
    stp     x12, xzr, [x4]
    stp     xzr, xzr, [x4, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfc_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_cmp_op

/* u64 mako_evm_fast_byte_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for BYTE (0x1A). */
FN_BEGIN mako_evm_fast_byte_op
    cmp     x1, #0x1A
    b.ne    .Lfb_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfb_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lfb_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfb_miss
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #1                       // new stack_len
    add     x6, x4, x3, lsl #5               // &idx (top)
    sub     x4, x6, #32                      // &val (second, destination)
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfb_zero
    cmp     x8, #32
    b.hs    .Lfb_zero
    mov     x9, #31
    sub     x9, x9, x8                       // LE byte offset = 31 - idx
    ldrb    w12, [x4, x9]
    b       .Lfb_store
.Lfb_zero:
    mov     x12, #0
.Lfb_store:
    stp     x12, xzr, [x4]
    stp     xzr, xzr, [x4, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfb_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_byte_op

/* u64 mako_evm_fast_shl_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for SHL (0x1B). */
FN_BEGIN mako_evm_fast_shl_op
    cmp     x1, #0x1B
    b.ne    .Lfsl_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfsl_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lfsl_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfsl_miss
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #1                       // new stack_len
    add     x6, x4, x3, lsl #5               // &shift (top)
    sub     x4, x6, #32                      // &val (second, destination)
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    orr     x9, x9, x10
    orr     x11, x9, x11                     // s_hi = s1 | s2 | s3
    ldp     x12, x13, [x4]
    ldp     x14, x15, [x4, #16]
    tst     x8, #128                         // shift left by 2 limbs if bit 7 set
    csel    x15, x13, x15, ne
    csel    x14, x12, x14, ne
    csel    x13, xzr, x13, ne
    csel    x12, xzr, x12, ne
    tst     x8, #64                          // shift left by 1 limb if bit 6 set
    csel    x15, x14, x15, ne
    csel    x14, x13, x14, ne
    csel    x13, x12, x13, ne
    csel    x12, xzr, x12, ne
    ands    x9, x8, #63                      // b = s0 & 63, Z=1 iff b == 0
    neg     x10, x9                          // (64 - b) mod 64
    lsl     x15, x15, x9
    lsr     x6, x14, x10
    csel    x6, xzr, x6, eq
    orr     x15, x15, x6
    lsl     x14, x14, x9
    lsr     x6, x13, x10
    csel    x6, xzr, x6, eq
    orr     x14, x14, x6
    lsl     x13, x13, x9
    lsr     x6, x12, x10
    csel    x6, xzr, x6, eq
    orr     x13, x13, x6
    lsl     x12, x12, x9
    cmp     x8, #256                         // zero if s0 >= 256 or s_hi != 0
    cset    x9, hs
    orr     x11, x11, x9
    cmp     x11, #0
    csel    x12, xzr, x12, ne
    csel    x13, xzr, x13, ne
    csel    x14, xzr, x14, ne
    csel    x15, xzr, x15, ne
    stp     x12, x13, [x4]
    stp     x14, x15, [x4, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfsl_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_shl_op

/* u64 mako_evm_fast_shr_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for SHR (0x1C). */
FN_BEGIN mako_evm_fast_shr_op
    cmp     x1, #0x1C
    b.ne    .Lfsr_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfsr_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lfsr_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfsr_miss
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    ldr     x7, [x0, #EVM_F_PC]
    sub     x3, x3, #1                       // new stack_len
    add     x6, x4, x3, lsl #5               // &shift (top)
    sub     x4, x6, #32                      // &val (second, destination)
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    orr     x9, x9, x10
    orr     x11, x9, x11                     // s_hi = s1 | s2 | s3
    ldp     x12, x13, [x4]
    ldp     x14, x15, [x4, #16]
    tst     x8, #128                         // shift right by 2 limbs if bit 7 set
    csel    x12, x14, x12, ne
    csel    x13, x15, x13, ne
    csel    x14, xzr, x14, ne
    csel    x15, xzr, x15, ne
    tst     x8, #64                          // shift right by 1 limb if bit 6 set
    csel    x12, x13, x12, ne
    csel    x13, x14, x13, ne
    csel    x14, x15, x14, ne
    csel    x15, xzr, x15, ne
    ands    x9, x8, #63                      // b = s0 & 63, Z=1 iff b == 0
    neg     x10, x9                          // (64 - b) mod 64
    lsr     x12, x12, x9
    lsl     x6, x13, x10
    csel    x6, xzr, x6, eq
    orr     x12, x12, x6
    lsr     x13, x13, x9
    lsl     x6, x14, x10
    csel    x6, xzr, x6, eq
    orr     x13, x13, x6
    lsr     x14, x14, x9
    lsl     x6, x15, x10
    csel    x6, xzr, x6, eq
    orr     x14, x14, x6
    lsr     x15, x15, x9
    cmp     x8, #256                         // zero if s0 >= 256 or s_hi != 0
    cset    x9, hs
    orr     x11, x11, x9
    cmp     x11, #0
    csel    x12, xzr, x12, ne
    csel    x13, xzr, x13, ne
    csel    x14, xzr, x14, ne
    csel    x15, xzr, x15, ne
    stp     x12, x13, [x4]
    stp     x14, x15, [x4, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfsr_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_shr_op

/* u64 mako_evm_fast_mem_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf in-bounds execution for MLOAD (0x51) and MSTORE (0x52) without expansion. */
FN_BEGIN mako_evm_fast_mem_op
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfm_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cbz     x3, .Lfm_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfm_miss
    ldr     x4, [x0, #EVM_F_MEM_PTR]
    cbz     x4, .Lfm_miss
    ldr     x5, [x0, #EVM_F_MEM_LEN]
    lsr     x7, x5, #24                      // fast path handles mem_len < 16 MiB
    cbnz    x7, .Lfm_miss
    cmp     x5, #32
    b.lo    .Lfm_miss
    ldr     x6, [x0, #EVM_F_STACK_PTR]
    sub     x7, x3, #1
    add     x6, x6, x7, lsl #5               // &off (top)
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfm_miss
    lsr     x7, x8, #24                      // fast path handles off < 16 MiB
    cbnz    x7, .Lfm_miss
    sub     x5, x5, #32                      // max_off = mem_len - 32
    cmp     x8, x5
    b.hi    .Lfm_miss
    add     x9, x4, x8                       // &mem[off]
    cmp     x1, #0x51
    b.eq    .Lfm_mload
    cmp     x1, #0x52
    b.ne    .Lfm_miss
    cmp     x3, #2
    b.lo    .Lfm_miss
    ldr     x1, [x0, #EVM_F_PC]
    sub     x7, x6, #32                      // &val (second)
    ldp     x12, x13, [x7]
    ldp     x14, x15, [x7, #16]
    rev     x12, x12
    rev     x13, x13
    rev     x14, x14
    rev     x15, x15
    stp     x15, x14, [x9]
    stp     x13, x12, [x9, #16]
    sub     x3, x3, #2
    str     x3, [x0, #EVM_F_STACK_LEN]
    b       .Lfm_commit
.Lfm_mload:
    ldr     x1, [x0, #EVM_F_PC]
    ldp     x12, x13, [x9]
    ldp     x14, x15, [x9, #16]
    rev     x12, x12
    rev     x13, x13
    rev     x14, x14
    rev     x15, x15
    stp     x15, x14, [x6]
    stp     x13, x12, [x6, #16]
.Lfm_commit:
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x1, x1, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x1, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfm_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_mem_op

/* u64 mako_evm_fast_calldataload_op(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast pure-leaf execution for CALLDATALOAD (0x35) when full-32B in-bounds or past EOF. */
FN_BEGIN mako_evm_fast_calldataload_op
    cmp     x1, #0x35
    b.ne    .Lfcd_miss
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lfcd_miss
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cbz     x3, .Lfcd_miss
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lfcd_miss
    ldr     x6, [x0, #EVM_F_STACK_PTR]
    ldr     x7, [x0, #EVM_F_PC]
    sub     x1, x3, #1
    add     x6, x6, x1, lsl #5               // &off (top, destination)
    ldp     x8, x9, [x6]
    ldp     x10, x11, [x6, #16]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .Lfcd_zero
    ldr     x4, [x0, #EVM_F_CD_PTR]
    ldr     x5, [x0, #EVM_F_CD_LEN]
    cmp     x8, x5
    b.hs    .Lfcd_zero
    lsr     x9, x5, #24                      // fast path handles cd_len < 16 MiB
    cbnz    x9, .Lfcd_miss
    lsr     x9, x8, #24                      // fast path handles off < 16 MiB
    cbnz    x9, .Lfcd_miss
    cmp     x5, #32
    b.lo    .Lfcd_miss
    sub     x5, x5, #32                      // max_off = cd_len - 32
    cmp     x8, x5
    b.hi    .Lfcd_miss
    cbz     x4, .Lfcd_miss
    add     x9, x4, x8                       // &cd[off]
    ldp     x12, x13, [x9]
    ldp     x14, x15, [x9, #16]
    rev     x12, x12
    rev     x13, x13
    rev     x14, x14
    rev     x15, x15
    stp     x15, x14, [x6]
    stp     x13, x12, [x6, #16]
    b       .Lfcd_commit
.Lfcd_zero:
    stp     xzr, xzr, [x6]
    stp     xzr, xzr, [x6, #16]
.Lfcd_commit:
    sub     x2, x2, #EVM_GAS_VERYLOW
    add     x7, x7, #1
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x7, [x0, #EVM_F_PC]
    mov     x0, #1
    ret
.Lfcd_miss:
    mov     x0, #0
    ret
FN_END mako_evm_fast_calldataload_op

/* u64 mako_evm_fast_lo(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast-path dispatcher for low opcodes (0x01..0x4A). */
FN_BEGIN mako_evm_fast_lo
    cmp     x1, #0x4A
    b.hi    .Lflo_miss_leaf
    cmp     x1, #0x30
    b.hs    .Lflo_env_call
    cmp     x1, #0x20
    b.eq    .Lflo_keccak
    cmp     x1, #0x1E
    b.hi    .Lflo_miss_leaf
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #0x19
    b.hi    .Lflo_gt19
    cmp     x1, #0x02
    b.eq    .Lflo_mul
    cmp     x1, #0x04
    b.eq    .Lflo_divmod
    cmp     x1, #0x06
    b.eq    .Lflo_divmod
    sub     x2, x1, #0x05
    cmp     x2, #6
    b.ls    .Lflo_arith5
    cmp     x1, #0x15
    b.eq    .Lflo_un
    cmp     x1, #0x19
    b.eq    .Lflo_un
    sub     x2, x1, #0x10
    cmp     x2, #4
    b.lo    .Lflo_cmp
    bl      SYM(mako_evm_fast_alu_op)
    b       .Lflo_ret
.Lflo_mul:
    bl      SYM(mako_evm_fast_mul_op)
    b       .Lflo_ret
.Lflo_divmod:
    bl      SYM(mako_evm_fast_divmod_op)
    b       .Lflo_ret
.Lflo_arith5:
    bl      SYM(mako_evm_fast_arith_hi)
    b       .Lflo_ret
.Lflo_un:
    bl      SYM(mako_evm_fast_unary_op)
    b       .Lflo_ret
.Lflo_cmp:
    bl      SYM(mako_evm_fast_cmp_op)
    b       .Lflo_ret
.Lflo_gt19:
    cmp     x1, #0x1A
    b.eq    .Lflo_byte
    cmp     x1, #0x1B
    b.eq    .Lflo_shl
    cmp     x1, #0x1C
    b.eq    .Lflo_shr
    cmp     x1, #0x1D
    b.eq    .Lflo_sar
    bl      SYM(mako_evm_fast_clz_op)
    b       .Lflo_ret
.Lflo_byte:
    bl      SYM(mako_evm_fast_byte_op)
    b       .Lflo_ret
.Lflo_shl:
    bl      SYM(mako_evm_fast_shl_op)
    b       .Lflo_ret
.Lflo_shr:
    bl      SYM(mako_evm_fast_shr_op)
    b       .Lflo_ret
.Lflo_sar:
    bl      SYM(mako_evm_fast_sar_op)
    b       .Lflo_ret
.Lflo_env_call:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_evm_fast_env)
    b       .Lflo_ret
.Lflo_keccak:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_evm_fast_keccak_op)
.Lflo_ret:
    ldp     x29, x30, [sp], #16
    ret
.Lflo_miss_leaf:
    mov     x0, #0
    ret
FN_END mako_evm_fast_lo

/* u64 mako_evm_fast_hi(EvmFrame *frame, u64 op) -> 1 (handled) or 0 (fallback).
 * Fast-path dispatcher for high opcodes (0x50..0x9F). */
FN_BEGIN mako_evm_fast_hi
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #0x50
    b.eq    .Lfhi_stk
    cmp     x1, #0x52
    b.ls    .Lfhi_mem
    cmp     x1, #0x53
    b.eq    .Lfhi_mstore8
    cmp     x1, #0x56
    b.lo    .Lfhi_miss
    cmp     x1, #0x57
    b.ls    .Lfhi_jmp
    cmp     x1, #0x5A
    b.ls    .Lfhi_info
    cmp     x1, #0x5B
    b.eq    .Lfhi_stk
    cmp     x1, #0x5E
    b.eq    .Lfhi_mcopy
    cmp     x1, #0x5F
    b.lo    .Lfhi_miss
    cmp     x1, #0x67
    b.ls    .Lfhi_push
    cmp     x1, #0x6F
    b.ls    .Lfhi_push16
    cmp     x1, #0x7F
    b.ls    .Lfhi_push32
    cmp     x1, #0x9F
    b.hi    .Lfhi_miss
.Lfhi_stk:
    bl      SYM(mako_evm_fast_stack_op)
    b       .Lfhi_ret
.Lfhi_mem:
    bl      SYM(mako_evm_fast_mem_op)
    b       .Lfhi_ret
.Lfhi_mstore8:
    bl      SYM(mako_evm_fast_mstore8_op)
    b       .Lfhi_ret
.Lfhi_jmp:
    bl      SYM(mako_evm_fast_jump_op)
    b       .Lfhi_ret
.Lfhi_info:
    bl      SYM(mako_evm_fast_info_hi_op)
    b       .Lfhi_ret
.Lfhi_push:
    bl      SYM(mako_evm_fast_push_op)
    b       .Lfhi_ret
.Lfhi_push16:
    bl      SYM(mako_evm_fast_push9_16_op)
    b       .Lfhi_ret
.Lfhi_push32:
    bl      SYM(mako_evm_fast_push17_32_op)
    b       .Lfhi_ret
.Lfhi_mcopy:
    bl      SYM(mako_evm_fast_mcopy_op)
    b       .Lfhi_ret
.Lfhi_miss:
    mov     x0, #0
.Lfhi_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_fast_hi
