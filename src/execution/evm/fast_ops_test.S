#include "mako/abi.inc"
#include "mako/errno.inc"
#include "evm_layout.inc"

/* ============================================================================
 * Differential & edge-case tests for src/execution/evm/fast_ops.S:
 *   1. Deterministic edge cases (PUSH0 pre/post-Canyon, PUSH1..PUSH8 normal &
 *      EOF-truncated, POP, JUMPDEST, DUP1..16, SWAP1..16, ADD/SUB/EQ/ISZERO/
 *      AND/OR/XOR/NOT, JUMP/JUMPI valid & invalid, OOG, stack underflow).
 *   2. 128 seeded random hot-opcode programs executed differentially through
 *      both mako_evm_run (fast dispatch) and canonical mako_evm_step loop.
 *   3. 10,000-iteration tight countdown loop verifying exact gas & result.
 * ============================================================================ */

    .bss
    .p2align 4
L_fo_frame_fast: .space EVM_FRAME_SIZE
L_fo_frame_slow: .space EVM_FRAME_SIZE
L_fo_stack_fast: .space EVM_STACK_BYTES
L_fo_stack_slow: .space EVM_STACK_BYTES
L_fo_mem_fast:   .space 1024
L_fo_mem_slow:   .space 1024
L_fo_jd:         .space 64
L_fo_code:       .space 64

    SECTION_RODATA
    .p2align 3
/* Table of 32 hot opcodes for seeded differential fuzzing. */
L_fo_hot_ops:
    .byte 0x5F, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    .byte 0x67, 0x50, 0x5B, 0x80, 0x81, 0x82, 0x8F, 0x90
    .byte 0x91, 0x92, 0x9F, 0x01, 0x03, 0x14, 0x15, 0x16
    .byte 0x17, 0x18, 0x19, 0x56, 0x57, 0x5B, 0x60, 0x00

/* Edge case 1: PUSH0 + PUSH1..PUSH8 + ADD/SUB/XOR/OR/AND/EQ/ISZERO/NOT + DUP/SWAP/POP. */
L_fo_edge_ops:
    .byte 0x5F                               // PUSH0
    .byte 0x60, 0xAA                         // PUSH1 0xAA
    .byte 0x61, 0x12, 0x34                   // PUSH2 0x1234
    .byte 0x63, 0xDE, 0xAD, 0xBE, 0xEF       // PUSH4 0xDEADBEEF
    .byte 0x67, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    .byte 0x80, 0x91, 0x01, 0x03, 0x16, 0x17, 0x18, 0x19, 0x15, 0x14
    .byte 0x5B, 0x50, 0x00
L_fo_edge_ops_end:

/* Edge case 2: Truncated PUSH8 at EOF (4 bytes total -> 5 zero-padded trailing bytes). */
L_fo_edge_trunc:
    .byte 0x67, 0xAB, 0xCD, 0xEF
L_fo_edge_trunc_end:

/* Edge case 3: Pre-Canyon PUSH0 must halt with INVALID_OP and zero remaining gas. */
L_fo_edge_push0:
    .byte 0x5F, 0x00
L_fo_edge_push0_end:

/* Edge case 4: Invalid JUMP into PUSH immediate must halt with BAD_JUMP. */
L_fo_edge_badjmp:
    .byte 0x60, 0x04, 0x56, 0x60, 0x5B, 0x00
L_fo_edge_badjmp_end:

/* Edge case 5: Stack underflow on fast ALU ADD must halt with STACK_UNDERFLOW. */
L_fo_edge_uflow:
    .byte 0x60, 0x01, 0x01, 0x00
L_fo_edge_uflow_end:

/* 10,000-iteration countdown loop (18 bytes, exact gas = 400,024). */
L_fo_loop10k:
    .byte 0x61, 0x27, 0x10                   // 0x00: PUSH2 10000
    .byte 0x5B                               // 0x03: JUMPDEST (loop)
    .byte 0x80                               // 0x04: DUP1
    .byte 0x15                               // 0x05: ISZERO
    .byte 0x60, 0x10                         // 0x06: PUSH1 0x10 (done)
    .byte 0x57                               // 0x08: JUMPI
    .byte 0x60, 0x01                         // 0x09: PUSH1 1
    .byte 0x90                               // 0x0B: SWAP1
    .byte 0x03                               // 0x0C: SUB
    .byte 0x60, 0x03                         // 0x0D: PUSH1 0x03 (loop)
    .byte 0x56                               // 0x0F: JUMP
    .byte 0x5B                               // 0x10: JUMPDEST (done)
    .byte 0x00                               // 0x11: STOP
L_fo_loop10k_end:

    .text

/* Helper: L_fo_init_frame(frame=x0, stack=x1, mem=x2, code=x3, clen=x4, gas=x5, spec=x6) */
L_fo_init_frame:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x22, x5
    mov     x23, x6
    mov     x3, #1024
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_evm_frame_init)
    str     x20, [x19, #EVM_F_CODE_PTR]
    str     x21, [x19, #EVM_F_CODE_LEN]
    ADR_PAGE(x0, L_fo_jd)
    ADD_PAGEOFF(x0, L_fo_jd)
    str     x0, [x19, #EVM_F_JUMPDEST]
    str     x23, [x19, #EVM_F_SPEC_ID]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Helper: L_fo_diff_run(code=x0, clen=x1, gas=x2, spec=x3) -> 0 if fast==slow else 1. */
L_fo_diff_run:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    /* Analyze jumpdest bitmap once for both frames. */
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_fo_jd)
    ADD_PAGEOFF(x2, L_fo_jd)
    bl      SYM(mako_evm_analyze_jumpdests)

    /* Init fast frame & run via mako_evm_run. */
    ADR_PAGE(x23, L_fo_frame_fast)
    ADD_PAGEOFF(x23, L_fo_frame_fast)
    mov     x0, x23
    ADR_PAGE(x1, L_fo_stack_fast)
    ADD_PAGEOFF(x1, L_fo_stack_fast)
    ADR_PAGE(x2, L_fo_mem_fast)
    ADD_PAGEOFF(x2, L_fo_mem_fast)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    mov     x6, x22
    bl      L_fo_init_frame
    mov     x0, x23
    mov     x1, #2048
    bl      SYM(mako_evm_run)
    mov     x25, x0                          // fast_ret

    /* Init slow frame & run via canonical step-by-step mako_evm_step loop. */
    ADR_PAGE(x24, L_fo_frame_slow)
    ADD_PAGEOFF(x24, L_fo_frame_slow)
    mov     x0, x24
    ADR_PAGE(x1, L_fo_stack_slow)
    ADD_PAGEOFF(x1, L_fo_stack_slow)
    ADR_PAGE(x2, L_fo_mem_slow)
    ADD_PAGEOFF(x2, L_fo_mem_slow)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    mov     x6, x22
    bl      L_fo_init_frame
    mov     x26, #2048
.Lfdr_slow:
    ldr     x0, [x24, #EVM_F_STATUS]
    cbnz    x0, .Lfdr_slow_done
    cbz     x26, .Lfdr_slow_oob
    sub     x26, x26, #1
    mov     x0, x24
    bl      SYM(mako_evm_step)
    cbz     x0, .Lfdr_slow
    mov     x26, x0
    b       .Lfdr_cmp
.Lfdr_slow_done:
    mov     x26, #0
    b       .Lfdr_cmp
.Lfdr_slow_oob:
    mov     x0, x24
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
    mov     x26, x0

.Lfdr_cmp:
    cmp     x25, x26
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_STATUS]
    ldr     x1, [x24, #EVM_F_STATUS]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_GAS_REM]
    ldr     x1, [x24, #EVM_F_GAS_REM]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_PC]
    ldr     x1, [x24, #EVM_F_PC]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    ldr     x0, [x23, #EVM_F_STACK_LEN]
    ldr     x1, [x24, #EVM_F_STACK_LEN]
    cmp     x0, x1
    b.ne    .Lfdr_fail
    cbz     x0, .Lfdr_ok
    lsl     x2, x0, #5
    ADR_PAGE(x0, L_fo_stack_fast)
    ADD_PAGEOFF(x0, L_fo_stack_fast)
    ADR_PAGE(x1, L_fo_stack_slow)
    ADD_PAGEOFF(x1, L_fo_stack_slow)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Lfdr_fail
.Lfdr_ok:
    mov     x0, #0
    b       .Lfdr_done
.Lfdr_fail:
    mov     x0, #1
.Lfdr_done:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test: differential fast vs slow dispatch + edge cases + 10k-iteration tight loop. */
FN_BEGIN mako_test_evm_fast_path_differential
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]

    /* 1. Targeted edge cases (fast vs slow bit-for-bit differential). */
    ADR_PAGE(x0, L_fo_edge_ops)
    ADD_PAGEOFF(x0, L_fo_edge_ops)
    mov     x1, #(L_fo_edge_ops_end - L_fo_edge_ops)
    mov     x2, #10000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 1b. Same program with tight OOG budget (gas=15 -> OOG mid fast-op). */
    ADR_PAGE(x0, L_fo_edge_ops)
    ADD_PAGEOFF(x0, L_fo_edge_ops)
    mov     x1, #(L_fo_edge_ops_end - L_fo_edge_ops)
    mov     x2, #15
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 2. Truncated PUSH8 at EOF. */
    ADR_PAGE(x0, L_fo_edge_trunc)
    ADD_PAGEOFF(x0, L_fo_edge_trunc)
    mov     x1, #(L_fo_edge_trunc_end - L_fo_edge_trunc)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 3. Pre-Canyon PUSH0 must fall back and halt with INVALID_OP. */
    ADR_PAGE(x0, L_fo_edge_push0)
    ADD_PAGEOFF(x0, L_fo_edge_push0)
    mov     x1, #(L_fo_edge_push0_end - L_fo_edge_push0)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_REGOLITH
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 4. Invalid JUMP into PUSH immediate. */
    ADR_PAGE(x0, L_fo_edge_badjmp)
    ADD_PAGEOFF(x0, L_fo_edge_badjmp)
    mov     x1, #(L_fo_edge_badjmp_end - L_fo_edge_badjmp)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 5. Stack underflow on fast ADD. */
    ADR_PAGE(x0, L_fo_edge_uflow)
    ADD_PAGEOFF(x0, L_fo_edge_uflow)
    mov     x1, #(L_fo_edge_uflow_end - L_fo_edge_uflow)
    mov     x2, #1000
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail

    /* 6. 128 seeded random hot-opcode programs (fast vs slow differential). */
    add     x0, sp, #64
    movz    x1, #0xCAFE
    movk    x1, #0x1337, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x20, #128
    ADR_PAGE(x21, L_fo_code)
    ADD_PAGEOFF(x21, L_fo_code)
    ADR_PAGE(x22, L_fo_hot_ops)
    ADD_PAGEOFF(x22, L_fo_hot_ops)
.Lft_fuzz:
    mov     x23, #0
.Lft_gen:
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x1, x0, #31
    ldrb    w2, [x22, x1]
    strb    w2, [x21, x23]
    add     x23, x23, #1
    cmp     x23, #24
    b.lo    .Lft_gen
    add     x0, sp, #64
    bl      SYM(mako_prng_next)
    and     x2, x0, #127
    add     x2, x2, #8                       // gas in [8..135] to trigger OOG too
    mov     x0, x21
    mov     x1, #24
    mov     x3, #EVM_SPEC_ISTHMUS
    bl      L_fo_diff_run
    cbnz    x0, .Lft_fail
    subs    x20, x20, #1
    b.ne    .Lft_fuzz

    /* 7. 10,000-iteration tight countdown loop: exact gas = 400,024, stack=[0]. */
    ADR_PAGE(x19, L_fo_loop10k)
    ADD_PAGEOFF(x19, L_fo_loop10k)
    mov     x0, x19
    mov     x1, #(L_fo_loop10k_end - L_fo_loop10k)
    ADR_PAGE(x2, L_fo_jd)
    ADD_PAGEOFF(x2, L_fo_jd)
    bl      SYM(mako_evm_analyze_jumpdests)
    ADR_PAGE(x20, L_fo_frame_fast)
    ADD_PAGEOFF(x20, L_fo_frame_fast)
    mov     x0, x20
    ADR_PAGE(x1, L_fo_stack_fast)
    ADD_PAGEOFF(x1, L_fo_stack_fast)
    ADR_PAGE(x2, L_fo_mem_fast)
    ADD_PAGEOFF(x2, L_fo_mem_fast)
    mov     x3, x19
    mov     x4, #(L_fo_loop10k_end - L_fo_loop10k)
    movz    x5, #0xA120
    movk    x5, #0x0007, lsl #16             // 500,000 gas
    mov     x6, #EVM_SPEC_ISTHMUS
    bl      L_fo_init_frame
    mov     x0, x20
    movz    x1, #0x0003, lsl #16             // 196,608 step budget (> 100,008 steps)
    bl      SYM(mako_evm_run)
    cbnz    x0, .Lft_fail
    ldr     x0, [x20, #EVM_F_STATUS]
    cmp     x0, #EVM_STATUS_STOP
    b.ne    .Lft_fail
    ldr     x0, [x20, #EVM_F_GAS_REM]
    movz    x1, #0x8688
    movk    x1, #0x0001, lsl #16             // 500,000 - 400,024 = 99,976
    cmp     x0, x1
    b.ne    .Lft_fail
    ldr     x0, [x20, #EVM_F_STACK_LEN]
    cmp     x0, #1
    b.ne    .Lft_fail
    ADR_PAGE(x0, L_fo_stack_fast)
    ADD_PAGEOFF(x0, L_fo_stack_fast)
    ldp     x1, x2, [x0]
    ldp     x3, x4, [x0, #16]
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cbnz    x1, .Lft_fail

    mov     x0, #0
    b       .Lft_done
.Lft_fail:
    mov     x0, #1
.Lft_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_evm_fast_path_differential
