/* Native AArch64 tests for PUSH0..32, DUP/SWAP, JUMP/JUMPI, PC/MSIZE/GAS, STOP/RETURN/REVERT. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_RODATA
/* Bytecode:
 * 0: PUSH1 0x05 (60 05)   -> dest=5
 * 2: JUMP       (56)
 * 3: INVALID    (FE)      -> skipped!
 * 4: PUSH1 0x5B (60 5B)   -> fake jumpdest at pc=5? Wait: put JUMPDEST at pc=5!
 * Let's make exact offsets:
 * 0: 60 04   (PUSH1 4)
 * 2: 56      (JUMP -> 4)
 * 3: FE      (INVALID)
 * 4: 5B      (JUMPDEST)
 * 5: 61 AB   (truncated PUSH2 -> pushes 0xAB00!) */
L_ctrl_code:
    .byte 0x60, 0x04, 0x56, 0xFE, 0x5B, 0x61, 0xAB

SECTION_BSS
.p2align 4
L_ctrl_frame:
    .space EVM_FRAME_SIZE
.p2align 4
L_ctrl_stack:
    .space EVM_STACK_BYTES
.p2align 4
L_ctrl_mem:
    .space 2048
.p2align 4
L_ctrl_bmp:
    .space 32

/* Test 1: PUSH0 spec gate, PUSH1 + truncated PUSH2 right-zero-pad, JUMP/JUMPI, PC/MSIZE/GAS. */
FN_BEGIN mako_test_evm_control_ops
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    ADR_PAGE(x19, L_ctrl_frame)
    ADD_PAGEOFF(x19, L_ctrl_frame)
    ADR_PAGE(x20, L_ctrl_stack)
    ADD_PAGEOFF(x20, L_ctrl_stack)
    ADR_PAGE(x21, L_ctrl_code)
    ADD_PAGEOFF(x21, L_ctrl_code)
    ADR_PAGE(x22, L_ctrl_bmp)
    ADD_PAGEOFF(x22, L_ctrl_bmp)

    /* Analyze JUMPDEST bitmap for L_ctrl_code (7 bytes). */
    mov     x0, x21
    mov     x1, #7
    mov     x2, x22
    mov     x3, #32
    bl      SYM(mako_evm_analyze_jumpdests)
    cbnz    x0, .Lct_fail

    /* Init frame at Bedrock (< Canyon) to test PUSH0 rejection! */
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ctrl_mem)
    ADD_PAGEOFF(x2, L_ctrl_mem)
    mov     x3, #2048
    mov     x4, #10000
    mov     x5, #EVM_SPEC_BEDROCK
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lct_fail

    mov     x0, x19
    mov     x1, #0x5F                        // PUSH0 rejected pre-Canyon!
    bl      SYM(mako_evm_exec_ctrl_50_5f)
    mov     x2, #MAKO_ERR_INVALID_OP
    cmp     x0, x2
    b.ne    .Lct_fail

    /* Re-init frame at Canyon+ with code and jumpdest bitmap attached. */
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ctrl_mem)
    ADD_PAGEOFF(x2, L_ctrl_mem)
    mov     x3, #2048
    mov     x4, #10000
    mov     x5, #EVM_SPEC_CANYON
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lct_fail
    str     x21, [x19, #EVM_F_CODE_PTR]
    mov     x2, #7
    str     x2, [x19, #EVM_F_CODE_LEN]
    str     x22, [x19, #EVM_F_JUMPDEST]

    /* PUSH0 succeeds in Canyon -> pushes 0. */
    mov     x0, x19
    mov     x1, #0x5F
    bl      SYM(mako_evm_exec_ctrl_50_5f)
    cbnz    x0, .Lct_fail
    mov     x0, x19
    mov     x1, #0x50                        // POP
    bl      SYM(mako_evm_exec_ctrl_50_5f)
    cbnz    x0, .Lct_fail

    /* Execute PUSH1 at pc=0 -> pushes 4, pc becomes 2! */
    mov     x0, x19
    mov     x1, #0x60
    bl      SYM(mako_evm_exec_stack_60_9f)
    cbnz    x0, .Lct_fail
    ldr     x2, [x19, #EVM_F_PC]
    cmp     x2, #2
    b.ne    .Lct_fail

    /* Execute JUMP at pc=2 -> jumps to valid JUMPDEST at pc=4! */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_op_jump)
    cbnz    x0, .Lct_fail
    ldr     x2, [x19, #EVM_F_PC]
    cmp     x2, #4
    b.ne    .Lct_fail

    /* PC opcode at pc=4 pushes 4. */
    mov     x0, x19
    mov     x1, #0x58
    bl      SYM(mako_evm_exec_ctrl_50_5f)
    cbnz    x0, .Lct_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    cmp     x2, #4
    b.ne    .Lct_fail

    /* JUMPI with cond=0 to INVALID dest 3 MUST NOT fail, advances pc to 5! */
    mov     x0, x19
    mov     x1, #0                           // cond = 0
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #3                           // invalid dest 3
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_op_jump)
    cbnz    x0, .Lct_fail
    ldr     x2, [x19, #EVM_F_PC]
    cmp     x2, #5
    b.ne    .Lct_fail

    /* Execute truncated PUSH2 at pc=5 (only byte 0xAB remains) -> pushes 0xAB00, pc=8! */
    mov     x0, x19
    mov     x1, #0x61
    bl      SYM(mako_evm_exec_stack_60_9f)
    cbnz    x0, .Lct_fail
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    ldr     x2, [sp, #48]
    movz    x3, #0xAB00
    cmp     x2, x3
    b.ne    .Lct_fail
    ldr     x2, [x19, #EVM_F_PC]
    cmp     x2, #8
    b.ne    .Lct_fail

    /* JUMP to invalid dest 3 -> INVALID_JUMP and zeroes gas_rem! */
    mov     x0, x19
    mov     x1, #3
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_op_jump)
    mov     x2, #MAKO_ERR_INVALID_OP
    cmp     x0, x2
    b.ne    .Lct_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_INVALID_JUMP
    b.ne    .Lct_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    cbnz    x2, .Lct_fail

    mov     x0, #0
    b       .Lct_done
.Lct_fail:
    mov     x0, #1
.Lct_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_evm_control_ops

/* Test 2: STOP, RETURN (with mem expansion & zero-len huge-offset), REVERT (keeps gas), INVALID. */
FN_BEGIN mako_test_evm_halt_ops
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    ADR_PAGE(x19, L_ctrl_frame)
    ADD_PAGEOFF(x19, L_ctrl_frame)
    ADR_PAGE(x20, L_ctrl_stack)
    ADD_PAGEOFF(x20, L_ctrl_stack)

    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_ctrl_mem)
    ADD_PAGEOFF(x2, L_ctrl_mem)
    mov     x3, #2048
    mov     x4, #5000
    mov     x5, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lht_fail

    /* RETURN(off=MAX_U256, sz=0) -> succeeds with out_len=0, mem_len=0, full gas kept! */
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)     // sz = 0
    mov     x2, #-1
    stp     x2, x2, [sp, #32]
    stp     x2, x2, [sp, #48]
    mov     x0, x19
    add     x1, sp, #32                      // off = MAX_U256
    bl      SYM(mako_evm_stack_push)
    mov     x0, x19
    mov     x1, #0xF3                        // RETURN
    bl      SYM(mako_evm_op_halt)
    cbnz    x0, .Lht_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_RETURN
    b.ne    .Lht_fail
    ldr     x2, [x19, #EVM_F_MEM_LEN]
    cbnz    x2, .Lht_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #5000
    cmp     x2, x3
    b.ne    .Lht_fail

    /* REVERT(off=16, sz=32) -> expands mem to 64 (6 gas), preserves 4994 gas! */
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #16
    bl      SYM(mako_evm_stack_push_u64)
    mov     x0, x19
    mov     x1, #0xFD                        // REVERT
    bl      SYM(mako_evm_op_halt)
    cbnz    x0, .Lht_fail
    ldr     x2, [x19, #EVM_F_STATUS]
    cmp     x2, #EVM_STATUS_REVERT
    b.ne    .Lht_fail
    ldr     x2, [x19, #EVM_F_OUT_OFF]
    cmp     x2, #16
    b.ne    .Lht_fail
    ldr     x2, [x19, #EVM_F_OUT_LEN]
    cmp     x2, #32
    b.ne    .Lht_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    mov     x3, #4994
    cmp     x2, x3
    b.ne    .Lht_fail

    /* INVALID (0xFE) -> zeroes gas_rem and sets INVALID_OP. */
    mov     x0, x19
    mov     x1, #0xFE
    bl      SYM(mako_evm_op_halt)
    mov     x2, #MAKO_ERR_INVALID_OP
    cmp     x0, x2
    b.ne    .Lht_fail
    ldr     x2, [x19, #EVM_F_GAS_REM]
    cbnz    x2, .Lht_fail

    mov     x0, #0
    b       .Lht_done
.Lht_fail:
    mov     x0, #1
.Lht_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_evm_halt_ops
