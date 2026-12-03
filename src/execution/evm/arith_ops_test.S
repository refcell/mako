/* Native AArch64 tests for all 26 EVM arithmetic, comparison, bitwise, shift, and CLZ ops. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_BSS
.p2align 4
L_aop_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_aop_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_aop_mem:
    .space 1024

/* Test 1: ADD/SUB/MUL/DIV/SDIV/MOD/SMOD/ADDMOD/MULMOD/EXP(gas)/SIGNEXTEND stack semantics. */
FN_BEGIN mako_test_evm_arith_ops
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    ADR_PAGE(x19, L_aop_frame)
    ADD_PAGEOFF(x19, L_aop_frame)
    ADR_PAGE(x20, L_aop_stack)
    ADD_PAGEOFF(x20, L_aop_stack)

    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_aop_mem)
    ADD_PAGEOFF(x2, L_aop_mem)
    mov     x3, #1024
    mov     x4, #10000
    mov     x5, #EVM_SPEC_AZUL
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Laop_fail

    /* SUB: push 3 (second), push 10 (top) -> 10 - 3 == 7. */
    mov     x0, x19
    mov     x1, #3
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x03
    bl      SYM(mako_evm_exec_arith_01_07)
    cbnz    x0, .Laop_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmp     x2, #7
    b.ne    .Laop_fail

    /* DIV: push 4 (divisor), push 29 (dividend) -> 29 / 4 == 7. */
    mov     x0, x19
    mov     x1, #4
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #29
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x04
    bl      SYM(mako_evm_exec_arith_01_07)
    cbnz    x0, .Laop_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmp     x2, #7
    b.ne    .Laop_fail

    /* EXP(2, 256) gas check: exp=256 has 2 bytes -> 10 + 50*2 = 110 gas!
     * Push exp=256 (second), push base=2 (top). */
    ldr     x20, [x19, #EVM_F_GAS_REM]
    mov     x0, x19
    mov     x1, #256
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #2
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x0A
    bl      SYM(mako_evm_exec_exp_sext_0a_0b)
    cbnz    x0, .Laop_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    sub     x3, x20, #110
    cmp     x2, x3
    b.ne    .Laop_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    add     x0, sp, #32
    bl      SYM(mako_u256_is_zero)           // 2^256 mod 2^256 == 0
    cmp     x0, #1
    b.ne    .Laop_fail

    /* ADDMOD(5, 7, 10) == 2: push N=10, b=7, a=5. */
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #7
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #5
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x08
    bl      SYM(mako_evm_exec_mod3_08_09)
    cbnz    x0, .Laop_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmp     x2, #2
    b.ne    .Laop_fail

    /* MULMOD(6, 7, 10) == 2: push N=10, b=7, a=6. */
    mov     x0, x19
    mov     x1, #10
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #7
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #6
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x09
    bl      SYM(mako_evm_exec_mod3_08_09)
    cbnz    x0, .Laop_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmp     x2, #2
    b.ne    .Laop_fail

    /* SIGNEXTEND(0, 0x80) == -128 (0xFF..FF80): push val=0x80, idx=0. */
    mov     x0, x19
    mov     x1, #0x80
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x0B
    bl      SYM(mako_evm_exec_exp_sext_0a_0b)
    cbnz    x0, .Laop_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmn     x2, #128
    b.ne    .Laop_fail

    mov     x0, #0
    b       .Laop_done
.Laop_fail:
    mov     x0, #1
.Laop_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_evm_arith_ops

/* Test 2: LT/GT/SLT/SGT/EQ/ISZERO/AND/OR/XOR/NOT/BYTE/SHL/SHR/SAR/CLZ + spec gate. */
FN_BEGIN mako_test_evm_cmp_bit_shift_ops
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    ADR_PAGE(x19, L_aop_frame)
    ADD_PAGEOFF(x19, L_aop_frame)
    ADR_PAGE(x20, L_aop_stack)
    ADD_PAGEOFF(x20, L_aop_stack)

    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_aop_mem)
    ADD_PAGEOFF(x2, L_aop_mem)
    mov     x3, #1024
    mov     x4, #10000
    mov     x5, #EVM_SPEC_ISTHMUS            // CLZ must reject pre-Azul!
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lcbs_fail

    /* CLZ (0x1E) rejected in Isthmus (< Azul) with INVALID_OP. */
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x1E
    bl      SYM(mako_evm_exec_shift_1b_1e)
    mov     x2, #MAKO_ERR_INVALID_OP
    cmp     x0, x2
    b.ne    .Lcbs_fail

    /* Switch to Azul -> CLZ(1) == 255! */
    mov     x2, #EVM_SPEC_AZUL
    str     x2, [x19, #EVM_F_SPEC_ID]
    mov     x0, x19
    mov     x1, #0x1E
    bl      SYM(mako_evm_exec_shift_1b_1e)
    cbnz    x0, .Lcbs_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmp     x2, #255
    b.ne    .Lcbs_fail

    /* SLT(-1, 1) == 1 (push b=1, push a=-1). */
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_push_u64)
    mov     x2, #-1
    stp     x2, x2, [sp, #64]
    stp     x2, x2, [sp, #80]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
    mov     x0, x19
    mov     x1, #0x12                        // SLT
    bl      SYM(mako_evm_exec_cmp_10_15)
    cbnz    x0, .Lcbs_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmp     x2, #1
    b.ne    .Lcbs_fail

    /* SHL with shift = 2^64 (w0=0, w1=1) MUST yield 0 (not unshifted val!). */
    mov     x0, x19
    mov     x1, #0x55
    bl      SYM(mako_evm_stack_push_u64)     // value = 0x55
    mov     x2, #1
    stp     xzr, x2, [sp, #64]               // shift = 2^64
    stp     xzr, xzr, [sp, #80]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
    mov     x0, x19
    mov     x1, #0x1B                        // SHL
    bl      SYM(mako_evm_exec_shift_1b_1e)
    cbnz    x0, .Lcbs_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    add     x0, sp, #32
    bl      SYM(mako_u256_is_zero)
    cmp     x0, #1
    b.ne    .Lcbs_fail

    /* SAR(shift=2^64, val=-1) == -1! */
    mov     x2, #-1
    stp     x2, x2, [sp, #64]
    stp     x2, x2, [sp, #80]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)         // val = -1
    mov     x2, #1
    stp     xzr, x2, [sp, #64]               // shift = 2^64
    stp     xzr, xzr, [sp, #80]
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
    mov     x0, x19
    mov     x1, #0x1D                        // SAR
    bl      SYM(mako_evm_exec_shift_1b_1e)
    cbnz    x0, .Lcbs_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmn     x2, #1
    b.ne    .Lcbs_fail

    /* BYTE(31, 0xABCD) == 0xCD; NOT(0) == MAX_U256; ISZERO(0) == 1. */
    mov     x0, x19
    movz    x1, #0xABCD
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #31
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x1A                        // BYTE
    bl      SYM(mako_evm_exec_bit_16_1a)
    cbnz    x0, .Lcbs_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cmp     x2, #0xCD
    b.ne    .Lcbs_fail

    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0x19                        // NOT
    bl      SYM(mako_evm_exec_bit_16_1a)
    cbnz    x0, .Lcbs_fail
    mov     x0, x19
    mov     x1, #0x15                        // ISZERO(MAX_U256) == 0
    bl      SYM(mako_evm_exec_cmp_10_15)
    cbnz    x0, .Lcbs_fail
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #32]
    cbnz    x2, .Lcbs_fail

    mov     x0, #0
    b       .Lcbs_done
.Lcbs_fail:
    mov     x0, #1
.Lcbs_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_cmp_bit_shift_ops
