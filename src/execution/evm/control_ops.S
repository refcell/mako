/* EVM stack, PUSH0..PUSH32, DUP/SWAP, JUMP/JUMPI, PC/MSIZE/GAS, and STOP/RETURN/REVERT ops. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* i64 mako_evm_frame_fail(EvmFrame *frame, u64 status, i64 err) -> err.
 * Exceptional halt helper: consumes all remaining gas, records status, returns err. */
FN_BEGIN mako_evm_frame_fail
    str     xzr, [x0, #EVM_F_GAS_REM]
    str     x1, [x0, #EVM_F_STATUS]
    mov     x0, x2
    ret
FN_END mako_evm_frame_fail

/* void mako_evm_frame_set_pc(EvmFrame *frame, u64 new_pc). */
FN_BEGIN mako_evm_frame_set_pc
    str     x1, [x0, #EVM_F_PC]
    ret
FN_END mako_evm_frame_set_pc

/* void mako_evm_frame_set_halt(EvmFrame *frame, u64 out_off, u64 out_len, u64 status). */
FN_BEGIN mako_evm_frame_set_halt
    stp     x1, x2, [x0, #EVM_F_OUT_OFF]
    str     x3, [x0, #EVM_F_STATUS]
    ret
FN_END mako_evm_frame_set_halt

/* void mako_evm_copy_padded(u8 *dst, const u8 *src, u64 src_len, u64 src_off, u64 copy_len).
 * Copies copy_len bytes from src[src_off..] into dst, zero-padding any bytes past src_len.
 * Overflow-safe for arbitrary 64-bit src_off (used by PUSH, CALLDATALOAD/COPY, CODECOPY). */
FN_BEGIN mako_evm_copy_padded
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x4
    subs    x21, x2, x3
    csel    x21, xzr, x21, lo
    cmp     x21, x20
    csel    x21, x21, x20, lo
    cbz     x21, .Lcpad_zero
    mov     x0, x19
    add     x1, x1, x3
    mov     x2, x21
    bl      SYM(mako_bytes_copy)
.Lcpad_zero:
    sub     x1, x20, x21
    cbz     x1, .Lcpad_done
    add     x0, x19, x21
    bl      SYM(mako_bytes_zero)
.Lcpad_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_copy_padded

/* i64 mako_evm_op_push_n(EvmFrame *frame, u64 n) -> MAKO_OK or error (PUSH1..PUSH32). */
FN_BEGIN mako_evm_op_push_n
    sub     x2, x1, #1
    cmp     x2, #32
    b.hs    .Lpushn_invalid

    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lpushn_done

    stp     xzr, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]

    ldr     x1, [x19, #EVM_F_CODE_PTR]
    ldr     x2, [x19, #EVM_F_CODE_LEN]
    ldr     x21, [x19, #EVM_F_PC]
    adds    x3, x21, #1
    csel    x3, x2, x3, cs
    mov     x5, #32
    sub     x5, x5, x20
    add     x0, sp, #48
    add     x0, x0, x5
    mov     x4, x20
    bl      SYM(mako_evm_copy_padded)

    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_u256_from_be)

    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_push)
    cbnz    x0, .Lpushn_done

    add     x1, x21, x20
    add     x1, x1, #1
    mov     x0, x19
    bl      SYM(mako_evm_frame_set_pc)
    mov     x0, #MAKO_OK
.Lpushn_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lpushn_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_op_push_n

/* i64 mako_evm_op_jump(EvmFrame *frame, u64 is_jumpi) -> MAKO_OK or error. */
FN_BEGIN mako_evm_op_jump
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    mov     x2, #EVM_GAS_MID
    mov     x3, #EVM_GAS_HIGH
    cmp     x20, #0
    csel    x1, x3, x2, ne
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Ljmp_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Ljmp_done

    cbz     x20, .Ljmp_take
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Ljmp_done

    add     x0, sp, #64
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Ljmp_take

    ldr     x1, [x19, #EVM_F_PC]
    add     x1, x1, #1
    mov     x0, x19
    bl      SYM(mako_evm_frame_set_pc)
    mov     x0, #MAKO_OK
    b       .Ljmp_done

.Ljmp_take:
    ldp     x20, x2, [sp, #32]
    ldp     x3, x4, [sp, #48]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Ljmp_bad

    ldr     x0, [x19, #EVM_F_JUMPDEST]
    ldr     x1, [x19, #EVM_F_CODE_LEN]
    mov     x2, x20
    bl      SYM(mako_evm_is_valid_jumpdest)
    cbz     x0, .Ljmp_bad

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_frame_set_pc)
    mov     x0, #MAKO_OK
    b       .Ljmp_done

.Ljmp_bad:
    mov     x0, x19
    mov     x1, #EVM_STATUS_INVALID_JUMP
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
.Ljmp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_op_jump

/* i64 mako_evm_exec_ctrl_50_5f(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes POP (0x50), PC (0x58), MSIZE (0x59), GAS (0x5A), JUMPDEST (0x5B), PUSH0 (0x5F). */
FN_BEGIN mako_evm_exec_ctrl_50_5f
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    cmp     x20, #0x5B
    b.eq    .Lc5_jumpdest
    cmp     x20, #0x5F
    b.eq    .Lc5_push0_chk
    cmp     x20, #0x50
    b.eq    .Lc5_base
    cmp     x20, #0x58
    b.eq    .Lc5_base
    cmp     x20, #0x59
    b.eq    .Lc5_base
    cmp     x20, #0x5A
    b.eq    .Lc5_base
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lc5_done

.Lc5_push0_chk:
    ldr     x2, [x19, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_CANYON
    b.lo    .Lc5_invalid
.Lc5_base:
    mov     x0, x19
    mov     x1, #EVM_GAS_BASE
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lc5_done

    cmp     x20, #0x50
    b.eq    .Lc5_pop
    cmp     x20, #0x58
    b.eq    .Lc5_pc
    cmp     x20, #0x59
    b.eq    .Lc5_msize
    cmp     x20, #0x5A
    b.eq    .Lc5_gas
    mov     x1, #0
    b       .Lc5_push64
.Lc5_pop:
    mov     x0, x19
    bl      SYM(mako_evm_stack_discard)
    b       .Lc5_done
.Lc5_pc:
    ldr     x1, [x19, #EVM_F_PC]
    b       .Lc5_push64
.Lc5_msize:
    ldr     x1, [x19, #EVM_F_MEM_LEN]
    b       .Lc5_push64
.Lc5_gas:
    ldr     x1, [x19, #EVM_F_GAS_REM]
.Lc5_push64:
    mov     x0, x19
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lc5_done

.Lc5_jumpdest:
    mov     x0, x19
    mov     x1, #EVM_GAS_JUMPDEST
    bl      SYM(mako_evm_gas_charge)
    b       .Lc5_done

.Lc5_invalid:
    mov     x0, x19
    mov     x1, #EVM_STATUS_INVALID_OP
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
.Lc5_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_exec_ctrl_50_5f

/* i64 mako_evm_exec_stack_60_9f(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes PUSH1..PUSH32 (0x60..0x7F), DUP1..DUP16 (0x80..0x8F), SWAP1..SWAP16 (0x90..0x9F). */
FN_BEGIN mako_evm_exec_stack_60_9f
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    sub     x2, x20, #0x60
    cmp     x2, #32
    b.lo    .Ls6_push
    sub     x2, x20, #0x80
    cmp     x2, #16
    b.lo    .Ls6_dup
    sub     x2, x20, #0x90
    cmp     x2, #16
    b.lo    .Ls6_swap
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Ls6_done

.Ls6_push:
    add     x1, x2, #1
    mov     x0, x19
    bl      SYM(mako_evm_op_push_n)
    b       .Ls6_done

.Ls6_dup:
    mov     x0, x19
    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Ls6_done
    mov     x0, x19
    sub     x1, x20, #0x7F
    bl      SYM(mako_evm_stack_dup)
    b       .Ls6_done

.Ls6_swap:
    mov     x0, x19
    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Ls6_done
    mov     x0, x19
    sub     x1, x20, #0x8F
    bl      SYM(mako_evm_stack_swap)

.Ls6_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_exec_stack_60_9f

/* i64 mako_evm_op_halt(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes STOP (0x00), RETURN (0xF3), REVERT (0xFD), INVALID (0xFE). */
FN_BEGIN mako_evm_op_halt
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1

    cbz     x20, .Lhalt_stop
    cmp     x20, #0xFE
    b.eq    .Lhalt_invalid
    cmp     x20, #0xF3
    b.eq    .Lhalt_retrev
    cmp     x20, #0xFD
    b.eq    .Lhalt_retrev
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lhalt_done

.Lhalt_stop:
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    mov     x3, #EVM_STATUS_STOP
    bl      SYM(mako_evm_frame_set_halt)
    mov     x0, #MAKO_OK
    b       .Lhalt_done

.Lhalt_invalid:
    mov     x0, x19
    mov     x1, #EVM_STATUS_INVALID_OP
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
    b       .Lhalt_done

.Lhalt_retrev:
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lhalt_done

    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lhalt_done

    ldp     x22, x2, [sp, #80]
    ldp     x3, x4, [sp, #96]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lhalt_oog
    cbz     x22, .Lhalt_empty_out

    ldp     x21, x2, [sp, #48]
    ldp     x3, x4, [sp, #64]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lhalt_oog

    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lhalt_done

    mov     x1, x21
    mov     x2, x22
    b       .Lhalt_set_status

.Lhalt_empty_out:
    mov     x1, #0
    mov     x2, #0
.Lhalt_set_status:
    mov     x3, #EVM_STATUS_RETURN
    mov     x4, #EVM_STATUS_REVERT
    cmp     x20, #0xF3
    csel    x3, x3, x4, eq
    mov     x0, x19
    bl      SYM(mako_evm_frame_set_halt)
    mov     x0, #MAKO_OK
    b       .Lhalt_done

.Lhalt_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Lhalt_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_op_halt
