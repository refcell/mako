#include "mako/abi.inc"
#include "mako/errno.inc"
#include "evm_layout.inc"

/* ============================================================================
 * EVM Hot-Loop Microbenchmarks & Fast-vs-Slow Equivalence Suite:
 *   1. ALU + DIV/MOD + CLZ tight loop (2,000 iterations).
 *   2. Memory + MCOPY + CALLDATACOPY + CODECOPY + RETURNDATACOPY loop (500 iters).
 *   3. Solidity 4-byte selector dispatch + all 13 env/block getters loop (500 iters).
 *   4. Fast-Path v5 math + BLOBHASH loop (SDIV/SMOD/ADDMOD/MULMOD/SIGNEXTEND/EXP, 500 iters).
 *
 * Each workload executes end-to-end on both mako_evm_run (Fast-Path v1..v5) and
 * canonical step-by-step mako_evm_step, asserting bit-for-bit identical status,
 * gas_rem, pc, stack, and memory plus valid monotonic mako_os_clock_ns timing.
 * ============================================================================ */

    .bss
    .p2align 4
L_eb_frame_fast: .space EVM_FRAME_SIZE
L_eb_frame_slow: .space EVM_FRAME_SIZE
L_eb_stack_fast: .space EVM_STACK_BYTES
L_eb_stack_slow: .space EVM_STACK_BYTES
L_eb_mem_fast:   .space 1024
L_eb_mem_slow:   .space 1024
L_eb_jd:         .space 64
L_eb_env_mut:    .space EVM_ENV_SIZE

    SECTION_RODATA
    .p2align 3
L_eb_calldata:
    .byte 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    .byte 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
    .byte 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    .byte 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00
    .byte 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE
    .byte 0x13, 0x37, 0xC0, 0xDE, 0x42, 0x42, 0x99, 0x88
L_eb_calldata_end:

L_eb_retdata:
    .byte 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18
    .byte 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90
    .byte 0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87
    .byte 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F
    .byte 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC
    .byte 0xDD, 0xEE, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x77
L_eb_retdata_end:

    .p2align 3
L_eb_env:
    .byte 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22
    .byte 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00
    .byte 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00, 0x00
    .byte 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    .byte 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00
    .quad 0x000000003B9ACA00, 0, 0, 0
    .quad 0x0000000000989680, 0, 0, 0
    .quad 0x0000000000000001, 0, 0, 0
    .quad 0x0123456789ABCDEF, 0xFEDCBA9876543210, 0, 0
    .quad 1735689600, 25000000, 30000000, 8453
    .quad 0, 0
L_eb_blobs:
    .byte 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11
    .byte 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99
    .byte 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80
    .byte 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x42

/* Workload 1: 2,000-iter ALU + MUL + DIV + MOD + CLZ accumulator loop. */
L_eb_alu_loop:
    .byte 0x60, 0x01                         // 0x00: PUSH1 1 (acc)
    .byte 0x61, 0x07, 0xD0                   // 0x02: PUSH2 2000 (i)
    .byte 0x5B                               // 0x05: JUMPDEST (loop)
    .byte 0x80, 0x15, 0x60, 0x26, 0x57       // 0x06: DUP1, ISZERO, PUSH1 0x26, JUMPI
    .byte 0x81, 0x60, 0x03, 0x02             // 0x0B: DUP2, PUSH1 3, MUL
    .byte 0x81, 0x01                         // 0x0F: DUP2, ADD
    .byte 0x61, 0x03, 0xE5, 0x90, 0x06       // 0x11: PUSH2 997, SWAP1, MOD
    .byte 0x80, 0x1E, 0x01                   // 0x16: DUP1, CLZ, ADD
    .byte 0x60, 0x07, 0x90, 0x04             // 0x19: PUSH1 7, SWAP1, DIV
    .byte 0x91, 0x50                         // 0x1D: SWAP2, POP
    .byte 0x60, 0x01, 0x90, 0x03             // 0x1F: PUSH1 1, SWAP1, SUB
    .byte 0x60, 0x05, 0x56                   // 0x23: PUSH1 0x05, JUMP
    .byte 0x5B, 0x50, 0x00                   // 0x26: JUMPDEST (done), POP, STOP
L_eb_alu_loop_end:

/* Workload 2: 500-iter Memory + MCOPY (32B & 48B overlap) + CALLDATA/CODE/RD copy loop. */
L_eb_mem_loop:
    .byte 0x60, 0x5A, 0x60, 0x60, 0x52       // 0x00: MSTORE(96, 0x5A) -> 128B mem
    .byte 0x61, 0x01, 0xF4                   // 0x05: PUSH2 500 (i)
    .byte 0x5B                               // 0x08: JUMPDEST (loop)
    .byte 0x80, 0x15, 0x60, 0x3E, 0x57       // 0x09: DUP1, ISZERO, PUSH1 0x3E, JUMPI
    .byte 0x60, 0x20, 0x60, 0x08, 0x60, 0x00, 0x37 // 0x0E: CALLDATACOPY(0, 8, 32)
    .byte 0x60, 0x20, 0x60, 0x00, 0x60, 0x10, 0x5E // 0x15: MCOPY(16, 0, 32)
    .byte 0x60, 0x30, 0x60, 0x10, 0x60, 0x00, 0x5E // 0x1C: MCOPY(0, 16, 48)
    .byte 0x60, 0x10, 0x60, 0x00, 0x60, 0x40, 0x39 // 0x23: CODECOPY(64, 0, 16)
    .byte 0x60, 0x20, 0x60, 0x10, 0x60, 0x50, 0x3E // 0x2A: RETURNDATACOPY(80, 16, 32)
    .byte 0x60, 0x00, 0x51, 0x60, 0x20, 0x52       // 0x31: MLOAD(0), MSTORE(32, v)
    .byte 0x60, 0x01, 0x90, 0x03             // 0x37: PUSH1 1, SWAP1, SUB
    .byte 0x60, 0x08, 0x56                   // 0x3B: PUSH1 0x08, JUMP
    .byte 0x5B, 0x00                         // 0x3E: JUMPDEST (done), STOP
L_eb_mem_loop_end:

/* Workload 3: 500-iter Solidity selector dispatch + all 13 env/block + PC/MSIZE/GAS loop. */
L_eb_env_loop:
    .byte 0x5F                               // 0x00: PUSH0 (acc)
    .byte 0x61, 0x01, 0xF4                   // 0x01: PUSH2 500 (i)
    .byte 0x5B                               // 0x04: JUMPDEST (loop)
    .byte 0x80, 0x15, 0x60, 0x44, 0x57       // 0x05: DUP1, ISZERO, PUSH1 0x44, JUMPI
    .byte 0x5F, 0x35                         // 0x0A: CALLDATALOAD(0)
    .byte 0x60, 0xE0, 0x1C                   // 0x0C: SHR 224 -> 4-byte selector
    .byte 0x63, 0x01, 0x23, 0x45, 0x67       // 0x0F: PUSH4 0x01234567
    .byte 0x14, 0x60, 0x19, 0x57, 0xFE       // 0x14: EQ, PUSH1 0x19, JUMPI, INVALID
    .byte 0x5B                               // 0x19: JUMPDEST (selector_ok)
    .byte 0x30, 0x32, 0x18, 0x33, 0x18, 0x41, 0x18 // 0x1A: ADDRESS^ORIGIN^CALLER^COINBASE
    .byte 0x34, 0x18, 0x3A, 0x18, 0x44, 0x18, 0x48, 0x18, 0x4A, 0x18 // 0x21..0x2A
    .byte 0x42, 0x18, 0x43, 0x18, 0x45, 0x18, 0x46, 0x18             // 0x2B..0x32
    .byte 0x58, 0x18, 0x59, 0x18, 0x5A, 0x18                         // 0x33..0x38
    .byte 0x90, 0x91, 0x18, 0x90             // 0x39: acc ^= mix, keep [acc', i]
    .byte 0x60, 0x01, 0x90, 0x03             // 0x3D: PUSH1 1, SWAP1, SUB
    .byte 0x60, 0x04, 0x56                   // 0x41: PUSH1 0x04, JUMP
    .byte 0x5B, 0x50, 0x00                   // 0x44: JUMPDEST (done), POP, STOP
L_eb_env_loop_end:

/* Workload 4: 500-iter v5 math + BLOBHASH loop (SDIV/SMOD/ADDMOD/MULMOD/SEXT/EXP/BLOBHASH). */
L_eb_v5_loop:
    .byte 0x60, 0x01                         // 0x00: PUSH1 1 (acc)
    .byte 0x61, 0x01, 0xF4                   // 0x02: PUSH2 500 (i)
    .byte 0x5B                               // 0x05: JUMPDEST (loop)
    .byte 0x80, 0x15, 0x60, 0x37, 0x57       // 0x06: DUP1, ISZERO, PUSH1 0x37, JUMPI
    .byte 0x81, 0x60, 0x00, 0x0B             // 0x0B: DUP2, PUSH1 0, SIGNEXTEND
    .byte 0x60, 0x07, 0x90, 0x05             // 0x0F: PUSH1 7, SWAP1, SDIV
    .byte 0x60, 0x05, 0x90, 0x07             // 0x13: PUSH1 5, SWAP1, SMOD
    .byte 0x60, 0x61, 0x82, 0x60, 0x03, 0x08 // 0x17: PUSH1 97, DUP3, PUSH1 3, ADDMOD
    .byte 0x60, 0x61, 0x83, 0x82, 0x09       // 0x1D: PUSH1 97, DUP4, DUP3, MULMOD
    .byte 0x60, 0x02, 0x81, 0x0A             // 0x22: PUSH1 2, DUP2, EXP (base^2)
    .byte 0x5F, 0x49                         // 0x26: PUSH0, BLOBHASH
    .byte 0x18, 0x18, 0x18, 0x18             // 0x28: fold mix via XORx4
    .byte 0x90, 0x91, 0x18, 0x90             // 0x2C: acc ^= mix, keep [acc', i]
    .byte 0x60, 0x01, 0x90, 0x03             // 0x30: PUSH1 1, SWAP1, SUB
    .byte 0x60, 0x05, 0x56                   // 0x34: PUSH1 0x05, JUMP
    .byte 0x5B, 0x50, 0x00                   // 0x37: JUMPDEST (done), POP, STOP
L_eb_v5_loop_end:

/* Workload 5: 500-iter KECCAK256 (64B + empty) mapping-slot loop ending in in-bounds RETURN. */
L_eb_v6_loop:
    .byte 0x60, 0x01                         // 0x00: PUSH1 1 (acc)
    .byte 0x61, 0x01, 0xF4                   // 0x02: PUSH2 500 (i)
    .byte 0x5B                               // 0x05: JUMPDEST (loop)
    .byte 0x80, 0x15, 0x60, 0x25, 0x57       // 0x06: DUP1, ISZERO, PUSH1 0x25, JUMPI
    .byte 0x80, 0x5F, 0x52                   // 0x0B: DUP1, PUSH0, MSTORE (mem[0..32]=i)
    .byte 0x81, 0x60, 0x20, 0x52             // 0x0E: DUP2, PUSH1 32, MSTORE (mem[32..64]=acc)
    .byte 0x60, 0x40, 0x5F, 0x20             // 0x12: PUSH1 64, PUSH0, KECCAK256
    .byte 0x5F, 0x5F, 0x20, 0x18             // 0x16: PUSH0, PUSH0, KECCAK256, XOR
    .byte 0x90, 0x91, 0x18, 0x90             // 0x1A: acc ^= mix, keep [acc', i]
    .byte 0x60, 0x01, 0x90, 0x03             // 0x1E: PUSH1 1, SWAP1, SUB
    .byte 0x60, 0x05, 0x56                   // 0x22: PUSH1 0x05, JUMP
    .byte 0x5B, 0x50, 0x5F, 0x52             // 0x25: JUMPDEST (done), POP, PUSH0, MSTORE
    .byte 0x60, 0x20, 0x5F, 0xF3             // 0x29: PUSH1 32, PUSH0, RETURN
L_eb_v6_loop_end:

    .text

/* Helper: L_eb_init_frame(frame=x0, stack=x1, mem=x2, code=x3, clen=x4, gas=x5) */
L_eb_init_frame:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    mov     x22, x5
    mov     x3, #1024
    mov     x4, x22
    mov     x5, #EVM_SPEC_AZUL
    bl      SYM(mako_evm_frame_init)
    str     x20, [x19, #EVM_F_CODE_PTR]
    str     x21, [x19, #EVM_F_CODE_LEN]
    ADR_PAGE(x0, L_eb_jd)
    ADD_PAGEOFF(x0, L_eb_jd)
    str     x0, [x19, #EVM_F_JUMPDEST]
    ADR_PAGE(x0, L_eb_calldata)
    ADD_PAGEOFF(x0, L_eb_calldata)
    str     x0, [x19, #EVM_F_CD_PTR]
    mov     x0, #(L_eb_calldata_end - L_eb_calldata)
    str     x0, [x19, #EVM_F_CD_LEN]
    ADR_PAGE(x0, L_eb_retdata)
    ADD_PAGEOFF(x0, L_eb_retdata)
    str     x0, [x19, #EVM_F_RD_PTR]
    mov     x0, #(L_eb_retdata_end - L_eb_retdata)
    str     x0, [x19, #EVM_F_RD_LEN]
    ADR_PAGE(x0, L_eb_env_mut)
    ADD_PAGEOFF(x0, L_eb_env_mut)
    ADR_PAGE(x1, L_eb_env)
    ADD_PAGEOFF(x1, L_eb_env)
    mov     x2, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, L_eb_env_mut)
    ADD_PAGEOFF(x0, L_eb_env_mut)
    ADR_PAGE(x1, L_eb_blobs)
    ADD_PAGEOFF(x1, L_eb_blobs)
    str     x1, [x0, #EVM_ENV_BLOBS_PTR]
    mov     x1, #1
    str     x1, [x0, #EVM_ENV_BLOBS_LEN]
    str     x0, [x19, #EVM_F_ENV_PTR]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: L_eb_run_pair(code=x0, clen=x1, gas=x2, max_steps=x3) -> 0 on exact match else 1. */
L_eb_run_pair:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    ADR_PAGE(x2, L_eb_jd)
    ADD_PAGEOFF(x2, L_eb_jd)
    mov     x3, #64
    bl      SYM(mako_evm_analyze_jumpdests)

    /* Run fast path & time with mako_os_clock_ns. */
    ADR_PAGE(x23, L_eb_frame_fast)
    ADD_PAGEOFF(x23, L_eb_frame_fast)
    mov     x0, x23
    ADR_PAGE(x1, L_eb_stack_fast)
    ADD_PAGEOFF(x1, L_eb_stack_fast)
    ADR_PAGE(x2, L_eb_mem_fast)
    ADD_PAGEOFF(x2, L_eb_mem_fast)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    bl      L_eb_init_frame
    bl      SYM(mako_os_clock_ns)
    mov     x27, x0
    mov     x0, x23
    mov     x1, x22
    bl      SYM(mako_evm_run)
    mov     x25, x0
    bl      SYM(mako_os_clock_ns)
    cmp     x0, x27
    b.lo    .Leb_fail

    /* Run slow path & time with mako_os_clock_ns. */
    ADR_PAGE(x24, L_eb_frame_slow)
    ADD_PAGEOFF(x24, L_eb_frame_slow)
    mov     x0, x24
    ADR_PAGE(x1, L_eb_stack_slow)
    ADD_PAGEOFF(x1, L_eb_stack_slow)
    ADR_PAGE(x2, L_eb_mem_slow)
    ADD_PAGEOFF(x2, L_eb_mem_slow)
    mov     x3, x19
    mov     x4, x20
    mov     x5, x21
    bl      L_eb_init_frame
    bl      SYM(mako_os_clock_ns)
    mov     x28, x0
    mov     x26, x22
.Leb_slow:
    ldr     x0, [x24, #EVM_F_STATUS]
    cbnz    x0, .Leb_slow_done
    cbz     x26, .Leb_fail
    sub     x26, x26, #1
    mov     x0, x24
    bl      SYM(mako_evm_step)
    cbz     x0, .Leb_slow
    mov     x26, x0
    b       .Leb_cmp
.Leb_slow_done:
    mov     x26, #0
.Leb_cmp:
    bl      SYM(mako_os_clock_ns)
    cmp     x0, x28
    b.lo    .Leb_fail
    cbnz    x25, .Leb_fail
    cmp     x25, x26
    b.ne    .Leb_fail
    ldr     x0, [x23, #EVM_F_STATUS]
    cmp     x0, #EVM_STATUS_STOP
    b.eq    .Leb_st_ok
    cmp     x0, #EVM_STATUS_RETURN
    b.ne    .Leb_fail
.Leb_st_ok:
    ldr     x1, [x24, #EVM_F_STATUS]
    cmp     x0, x1
    b.ne    .Leb_fail
    ldr     x0, [x23, #EVM_F_OUT_OFF]
    ldr     x1, [x24, #EVM_F_OUT_OFF]
    cmp     x0, x1
    b.ne    .Leb_fail
    ldr     x0, [x23, #EVM_F_OUT_LEN]
    ldr     x1, [x24, #EVM_F_OUT_LEN]
    cmp     x0, x1
    b.ne    .Leb_fail
    ldr     x0, [x23, #EVM_F_GAS_REM]
    ldr     x1, [x24, #EVM_F_GAS_REM]
    cmp     x0, x1
    b.ne    .Leb_fail
    ldr     x0, [x23, #EVM_F_PC]
    ldr     x1, [x24, #EVM_F_PC]
    cmp     x0, x1
    b.ne    .Leb_fail
    ldr     x0, [x23, #EVM_F_STACK_LEN]
    ldr     x1, [x24, #EVM_F_STACK_LEN]
    cmp     x0, x1
    b.ne    .Leb_fail
    cbz     x0, .Leb_mem
    lsl     x2, x0, #5
    ADR_PAGE(x0, L_eb_stack_fast)
    ADD_PAGEOFF(x0, L_eb_stack_fast)
    ADR_PAGE(x1, L_eb_stack_slow)
    ADD_PAGEOFF(x1, L_eb_stack_slow)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Leb_fail
.Leb_mem:
    ldr     x0, [x23, #EVM_F_MEM_LEN]
    ldr     x1, [x24, #EVM_F_MEM_LEN]
    cmp     x0, x1
    b.ne    .Leb_fail
    cbz     x0, .Leb_ok
    mov     x2, x0
    ADR_PAGE(x0, L_eb_mem_fast)
    ADD_PAGEOFF(x0, L_eb_mem_fast)
    ADR_PAGE(x1, L_eb_mem_slow)
    ADD_PAGEOFF(x1, L_eb_mem_slow)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Leb_fail
.Leb_ok:
    mov     x0, #0
    b       .Leb_done
.Leb_fail:
    mov     x0, #1
.Leb_done:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

/* Test: EVM microbenchmarks (ALU/DIV/MOD/CLZ, Memory/MCOPY/copy, Env/selector dispatch). */
FN_BEGIN mako_test_evm_bench_micro
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    /* 1. 2,000-iter ALU + MUL + DIV + MOD + CLZ loop (budget 2,000,000 gas, 100k steps). */
    ADR_PAGE(x0, L_eb_alu_loop)
    ADD_PAGEOFF(x0, L_eb_alu_loop)
    mov     x1, #(L_eb_alu_loop_end - L_eb_alu_loop)
    movz    x2, #0x8480
    movk    x2, #0x001E, lsl #16             // 2,000,000 gas
    movz    x3, #0x86A0
    movk    x3, #0x0001, lsl #16             // 100,000 max steps
    bl      L_eb_run_pair
    cbnz    x0, .Lbm_fail

    /* 2. 500-iter Memory + MCOPY + CALLDATACOPY + CODECOPY + RETURNDATACOPY loop. */
    ADR_PAGE(x0, L_eb_mem_loop)
    ADD_PAGEOFF(x0, L_eb_mem_loop)
    mov     x1, #(L_eb_mem_loop_end - L_eb_mem_loop)
    movz    x2, #0x8480
    movk    x2, #0x001E, lsl #16             // 2,000,000 gas
    movz    x3, #0x86A0
    movk    x3, #0x0001, lsl #16
    bl      L_eb_run_pair
    cbnz    x0, .Lbm_fail

    /* 3. 500-iter Solidity 4B selector dispatch + all 13 env/block + PC/MSIZE/GAS loop. */
    ADR_PAGE(x0, L_eb_env_loop)
    ADD_PAGEOFF(x0, L_eb_env_loop)
    mov     x1, #(L_eb_env_loop_end - L_eb_env_loop)
    movz    x2, #0x8480
    movk    x2, #0x001E, lsl #16             // 2,000,000 gas
    movz    x3, #0x86A0
    movk    x3, #0x0001, lsl #16
    bl      L_eb_run_pair
    cbnz    x0, .Lbm_fail

    /* 4. 500-iter v5 math + BLOBHASH loop (SDIV/SMOD/ADDMOD/MULMOD/SIGNEXTEND/EXP/BLOBHASH). */
    ADR_PAGE(x0, L_eb_v5_loop)
    ADD_PAGEOFF(x0, L_eb_v5_loop)
    mov     x1, #(L_eb_v5_loop_end - L_eb_v5_loop)
    movz    x2, #0x8480
    movk    x2, #0x001E, lsl #16             // 2,000,000 gas
    movz    x3, #0x86A0
    movk    x3, #0x0001, lsl #16
    bl      L_eb_run_pair
    cbnz    x0, .Lbm_fail

    /* 5. 500-iter v6 KECCAK256 (64B + empty) mapping-slot hash loop + in-bounds RETURN. */
    ADR_PAGE(x0, L_eb_v6_loop)
    ADD_PAGEOFF(x0, L_eb_v6_loop)
    mov     x1, #(L_eb_v6_loop_end - L_eb_v6_loop)
    movz    x2, #0x8480
    movk    x2, #0x001E, lsl #16             // 2,000,000 gas
    movz    x3, #0x86A0
    movk    x3, #0x0001, lsl #16
    bl      L_eb_run_pair
    cbnz    x0, .Lbm_fail

    mov     x0, #0
    b       .Lbm_done
.Lbm_fail:
    mov     x0, #1
.Lbm_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_evm_bench_micro
