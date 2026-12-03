/* Complete Cancun/Prague/Base EVM bytecode interpreter loop and opcode dispatcher. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* void mako_evm_frame_halt_on_err(EvmFrame *frame).
 * Per Yellow Paper 9.4.2: every exceptional halt consumes all remaining gas. */
FN_BEGIN mako_evm_frame_halt_on_err
    str     xzr, [x0, #EVM_F_GAS_REM]
    ldr     x1, [x0, #EVM_F_STATUS]
    cbnz    x1, .Lfhe_done
    mov     x2, #EVM_STATUS_INVALID_OP
    str     x2, [x0, #EVM_F_STATUS]
.Lfhe_done:
    ret
FN_END mako_evm_frame_halt_on_err

/* u64 mako_evm_fetch_op(const u8 *code, u64 pc) -> code[pc] (0..255). */
FN_BEGIN mako_evm_fetch_op
    ldrb    w0, [x0, x1]
    ret
FN_END mako_evm_fetch_op

/* i64 mako_evm_step_op_env(EvmFrame *frame, u64 op) -> MAKO_OK or error (0x30..0x4A). */
FN_BEGIN mako_evm_step_op_env
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #0x31
    b.eq    .Lse_ext
    cmp     x1, #0x3B
    b.eq    .Lse_ext
    cmp     x1, #0x3F
    b.eq    .Lse_ext
    cmp     x1, #0x47
    b.eq    .Lse_ext
    cmp     x1, #0x35
    b.eq    .Lse_cdl
    cmp     x1, #0x37
    b.eq    .Lse_cdc
    cmp     x1, #0x39
    b.eq    .Lse_codecopy
    cmp     x1, #0x3C
    b.eq    .Lse_ecc
    cmp     x1, #0x3E
    b.eq    .Lse_rdc
    cmp     x1, #0x40
    b.eq    .Lse_bhash
    cmp     x1, #0x49
    b.eq    .Lse_blob
    cmp     x1, #0x4A
    b.eq    .Lse_blob
    cmp     x1, #0x40
    b.hi    .Lse_blk
    bl      SYM(mako_evm_exec_env_meta)
    b       .Lse_ret
.Lse_ext:
    bl      SYM(mako_evm_exec_ext_acct)
    b       .Lse_ret
.Lse_cdl:
    bl      SYM(mako_evm_op_calldataload)
    b       .Lse_ret
.Lse_cdc:
    mov     x1, #0
    bl      SYM(mako_evm_op_data_copy)
    b       .Lse_ret
.Lse_codecopy:
    mov     x1, #1
    bl      SYM(mako_evm_op_data_copy)
    b       .Lse_ret
.Lse_ecc:
    bl      SYM(mako_evm_op_extcodecopy)
    b       .Lse_ret
.Lse_rdc:
    bl      SYM(mako_evm_op_returndatacopy)
    b       .Lse_ret
.Lse_bhash:
    bl      SYM(mako_evm_op_blockhash)
    b       .Lse_ret
.Lse_blob:
    bl      SYM(mako_evm_exec_blob_49_4a)
    b       .Lse_ret
.Lse_blk:
    bl      SYM(mako_evm_exec_block_41_48)
.Lse_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_step_op_env

/* i64 mako_evm_step_op_lo(EvmFrame *frame, u64 op) -> MAKO_OK or error (0x00..0x4F). */
FN_BEGIN mako_evm_step_op_lo
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x1, .Lsl_stop
    cmp     x1, #0x07
    b.ls    .Lsl_a1
    cmp     x1, #0x09
    b.ls    .Lsl_m3
    cmp     x1, #0x0B
    b.ls    .Lsl_es
    cmp     x1, #0x10
    b.lo    .Lsl_inv
    cmp     x1, #0x15
    b.ls    .Lsl_cmp
    cmp     x1, #0x1A
    b.ls    .Lsl_bit
    cmp     x1, #0x1E
    b.ls    .Lsl_sh
    cmp     x1, #0x20
    b.eq    .Lsl_keccak
    cmp     x1, #0x30
    b.lo    .Lsl_inv
    cmp     x1, #0x4A
    b.ls    .Lsl_env
.Lsl_inv:
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lsl_ret
.Lsl_stop:
    bl      SYM(mako_evm_op_halt)
    b       .Lsl_ret
.Lsl_a1:
    bl      SYM(mako_evm_exec_arith_01_07)
    b       .Lsl_ret
.Lsl_m3:
    bl      SYM(mako_evm_exec_mod3_08_09)
    b       .Lsl_ret
.Lsl_es:
    bl      SYM(mako_evm_exec_exp_sext_0a_0b)
    b       .Lsl_ret
.Lsl_cmp:
    bl      SYM(mako_evm_exec_cmp_10_15)
    b       .Lsl_ret
.Lsl_bit:
    bl      SYM(mako_evm_exec_bit_16_1a)
    b       .Lsl_ret
.Lsl_sh:
    bl      SYM(mako_evm_exec_shift_1b_1e)
    b       .Lsl_ret
.Lsl_keccak:
    bl      SYM(mako_evm_op_keccak256)
    b       .Lsl_ret
.Lsl_env:
    bl      SYM(mako_evm_step_op_env)
.Lsl_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_step_op_lo

/* i64 mako_evm_step_op_50_5f(EvmFrame *frame, u64 op) -> MAKO_OK or error (0x50..0x5F). */
FN_BEGIN mako_evm_step_op_50_5f
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #0x51
    b.eq    .Ls5_mload
    cmp     x1, #0x52
    b.eq    .Ls5_mstore
    cmp     x1, #0x53
    b.eq    .Ls5_mstore8
    cmp     x1, #0x54
    b.eq    .Ls5_sload
    cmp     x1, #0x55
    b.eq    .Ls5_sstore
    cmp     x1, #0x56
    b.eq    .Ls5_jump
    cmp     x1, #0x57
    b.eq    .Ls5_jumpi
    cmp     x1, #0x5C
    b.eq    .Ls5_tr
    cmp     x1, #0x5D
    b.eq    .Ls5_tr
    cmp     x1, #0x5E
    b.eq    .Ls5_mcopy
    bl      SYM(mako_evm_exec_ctrl_50_5f)
    b       .Ls5_ret
.Ls5_mload:
    bl      SYM(mako_evm_op_mload)
    b       .Ls5_ret
.Ls5_mstore:
    bl      SYM(mako_evm_op_mstore)
    b       .Ls5_ret
.Ls5_mstore8:
    bl      SYM(mako_evm_op_mstore8)
    b       .Ls5_ret
.Ls5_sload:
    bl      SYM(mako_evm_op_sload)
    b       .Ls5_ret
.Ls5_sstore:
    bl      SYM(mako_evm_op_sstore)
    b       .Ls5_ret
.Ls5_jump:
    mov     x1, #0
    bl      SYM(mako_evm_op_jump)
    b       .Ls5_ret
.Ls5_jumpi:
    mov     x1, #1
    bl      SYM(mako_evm_op_jump)
    b       .Ls5_ret
.Ls5_tr:
    bl      SYM(mako_evm_exec_transient)
    b       .Ls5_ret
.Ls5_mcopy:
    ldr     x2, [x0, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_ECOTONE
    b.lo    .Ls5_inv
    bl      SYM(mako_evm_op_mcopy)
    b       .Ls5_ret
.Ls5_inv:
    mov     x0, #MAKO_ERR_INVALID_OP
.Ls5_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_step_op_50_5f

/* i64 mako_evm_step_op_hi(EvmFrame *frame, u64 op) -> MAKO_OK or error (0x50..0xFF). */
FN_BEGIN mako_evm_step_op_hi
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #0x5F
    b.ls    .Lsh_50
    cmp     x1, #0x9F
    b.ls    .Lsh_60
    sub     x2, x1, #0xA0
    cmp     x2, #5
    b.lo    .Lsh_log
    cmp     x1, #0xF0
    b.eq    .Lsh_create
    cmp     x1, #0xF1
    b.eq    .Lsh_call
    cmp     x1, #0xF2
    b.eq    .Lsh_callcode
    cmp     x1, #0xF3
    b.eq    .Lsh_halt
    cmp     x1, #0xF4
    b.eq    .Lsh_delegate
    cmp     x1, #0xF5
    b.eq    .Lsh_create2
    cmp     x1, #0xFA
    b.eq    .Lsh_static
    cmp     x1, #0xFD
    b.eq    .Lsh_halt
    cmp     x1, #0xFE
    b.eq    .Lsh_halt
    cmp     x1, #0xFF
    b.eq    .Lsh_selfdestruct
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lsh_ret
.Lsh_50:
    bl      SYM(mako_evm_step_op_50_5f)
    b       .Lsh_ret
.Lsh_60:
    bl      SYM(mako_evm_exec_stack_60_9f)
    b       .Lsh_ret
.Lsh_log:
    mov     x1, x2
    bl      SYM(mako_evm_op_log)
    b       .Lsh_ret
.Lsh_create:
    mov     x1, #0
    bl      SYM(mako_evm_op_create)
    b       .Lsh_ret
.Lsh_create2:
    mov     x1, #1
    bl      SYM(mako_evm_op_create)
    b       .Lsh_ret
.Lsh_call:
    mov     x1, #EVM_CALL_KIND_CALL
    bl      SYM(mako_evm_op_call)
    b       .Lsh_ret
.Lsh_callcode:
    mov     x1, #EVM_CALL_KIND_CALLCODE
    bl      SYM(mako_evm_op_call)
    b       .Lsh_ret
.Lsh_delegate:
    mov     x1, #EVM_CALL_KIND_DELEGATE
    bl      SYM(mako_evm_op_call)
    b       .Lsh_ret
.Lsh_static:
    mov     x1, #EVM_CALL_KIND_STATIC
    bl      SYM(mako_evm_op_call)
    b       .Lsh_ret
.Lsh_halt:
    bl      SYM(mako_evm_op_halt)
    b       .Lsh_ret
.Lsh_selfdestruct:
    bl      SYM(mako_evm_op_selfdestruct)
.Lsh_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_step_op_hi

/* i64 mako_evm_step(EvmFrame *frame) -> MAKO_OK or error.
 * Executes a single EVM instruction at frame->pc, handling implicit STOP past code_len,
 * Yellow Paper exceptional-halt gas zeroing, and PC advancement for non-branch opcodes. */
FN_BEGIN mako_evm_step
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0

    ldr     x2, [x19, #EVM_F_STATUS]
    cbnz    x2, .Lst_ok

    ldr     x3, [x19, #EVM_F_PC]
    ldr     x4, [x19, #EVM_F_CODE_LEN]
    cmp     x3, x4
    b.hs    .Lst_implicit_stop

    ldr     x0, [x19, #EVM_F_CODE_PTR]
    mov     x1, x3
    bl      SYM(mako_evm_fetch_op)
    mov     x20, x0                          // op = code[pc]

    mov     x0, x19
    mov     x1, x20
    cmp     x20, #0x50
    b.hs    .Lst_hi
    bl      SYM(mako_evm_step_op_lo)
    b       .Lst_after
.Lst_hi:
    bl      SYM(mako_evm_step_op_hi)

.Lst_after:
    cbnz    x0, .Lst_err

    /* Only advance PC by 1 if frame still running and opcode did not update PC itself. */
    ldr     x2, [x19, #EVM_F_STATUS]
    cbnz    x2, .Lst_ok
    cmp     x20, #0x56                       // JUMP
    b.eq    .Lst_ok
    cmp     x20, #0x57                       // JUMPI
    b.eq    .Lst_ok
    sub     x3, x20, #0x60                   // PUSH1..PUSH32 (0x60..0x7F)
    cmp     x3, #32
    b.lo    .Lst_ok

    ldr     x1, [x19, #EVM_F_PC]
    add     x1, x1, #1
    mov     x0, x19
    bl      SYM(mako_evm_frame_set_pc)
.Lst_ok:
    mov     x0, #MAKO_OK
    b       .Lst_done

.Lst_implicit_stop:
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    mov     x3, #EVM_STATUS_STOP
    bl      SYM(mako_evm_frame_set_halt)
    mov     x0, #MAKO_OK
    b       .Lst_done

.Lst_err:
    mov     x21, x0
    mov     x0, x19
    bl      SYM(mako_evm_frame_halt_on_err)
    mov     x0, x21

.Lst_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_step

/* i64 mako_evm_run(EvmFrame *frame, u64 max_steps) -> MAKO_OK or error.
 * Runs the interpreter until frame->status != EVM_STATUS_CONTINUE or max_steps elapses. */
FN_BEGIN mako_evm_run
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // frame
    mov     x20, x1                          // remaining steps
    ldr     x21, [x19, #EVM_F_CODE_PTR]      // invariant code_ptr
    ldr     x22, [x19, #EVM_F_CODE_LEN]      // invariant code_len

.Lrun_loop:
    ldr     x2, [x19, #EVM_F_STATUS]
    cbnz    x2, .Lrun_ok
    cbz     x20, .Lrun_limit
    sub     x20, x20, #1
    ldr     x3, [x19, #EVM_F_PC]
    cmp     x3, x22
    b.hs    .Lrun_slow
    mov     x0, x21
    mov     x1, x3
    bl      SYM(mako_evm_fetch_op)
    cbz     x0, .Lrun_slow                   // STOP (0x00)
    mov     x1, x0
    mov     x0, x19
    cmp     x1, #0x19
    b.ls    .Lrun_f_alu
    cmp     x1, #0x50
    b.lo    .Lrun_slow
    b.eq    .Lrun_f_stk                      // POP (0x50)
    cmp     x1, #0x56
    b.lo    .Lrun_slow
    cmp     x1, #0x57
    b.ls    .Lrun_f_jmp                      // JUMP / JUMPI
    cmp     x1, #0x5B
    b.eq    .Lrun_f_stk                      // JUMPDEST (0x5B)
    cmp     x1, #0x5F
    b.lo    .Lrun_slow
    cmp     x1, #0x67
    b.ls    .Lrun_f_push                     // PUSH0..PUSH8
    cmp     x1, #0x80
    b.lo    .Lrun_slow
    cmp     x1, #0x9F
    b.hi    .Lrun_slow
.Lrun_f_stk:
    bl      SYM(mako_evm_fast_stack_op)
    cbnz    x0, .Lrun_loop
    b       .Lrun_slow
.Lrun_f_alu:
    cmp     x1, #0x15
    b.eq    .Lrun_f_un
    cmp     x1, #0x19
    b.eq    .Lrun_f_un
    bl      SYM(mako_evm_fast_alu_op)
    cbnz    x0, .Lrun_loop
    b       .Lrun_slow
.Lrun_f_un:
    bl      SYM(mako_evm_fast_unary_op)
    cbnz    x0, .Lrun_loop
    b       .Lrun_slow
.Lrun_f_jmp:
    bl      SYM(mako_evm_fast_jump_op)
    cbnz    x0, .Lrun_loop
    b       .Lrun_slow
.Lrun_f_push:
    bl      SYM(mako_evm_fast_push_op)
    cbnz    x0, .Lrun_loop
.Lrun_slow:
    mov     x0, x19
    bl      SYM(mako_evm_step)
    cbnz    x0, .Lrun_done
    b       .Lrun_loop

.Lrun_limit:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
    b       .Lrun_done

.Lrun_ok:
    mov     x0, #MAKO_OK
.Lrun_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_run
