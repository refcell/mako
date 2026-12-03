/* EVM arithmetic, comparison, bitwise, shift, and CLZ (EIP-7939) opcode handlers. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* i64 mako_evm_exec_add_sub_inplace(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Pure-leaf zero-copy in-place stack ALU for ADD (0x01) and SUB (0x03). */
FN_BEGIN mako_evm_exec_add_sub_inplace
    sub     x7, x1, #0x01
    tst     x7, #~2
    b.ne    .Las_inv
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Las_oog
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Las_udf
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Las_udf
    sub     x3, x3, #1
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    add     x5, x4, x3, lsl #5
    sub     x6, x5, #32
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    ldp     x12, x13, [x6]
    ldp     x14, x15, [x6, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    cmp     x1, #0x03
    b.eq    .Las_sub
    adds    x12, x8, x12
    adcs    x13, x9, x13
    adcs    x14, x10, x14
    adc     x15, x11, x15
    b       .Las_st
.Las_sub:
    subs    x12, x8, x12
    sbcs    x13, x9, x13
    sbcs    x14, x10, x14
    sbc     x15, x11, x15
.Las_st:
    stp     x12, x13, [x6]
    stp     x14, x15, [x6, #16]
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    mov     x0, #MAKO_OK
    ret
.Las_inv:
    mov     x0, #MAKO_ERR_INVALID_OP
    ret
.Las_oog:
    mov     x2, #EVM_STATUS_OUT_OF_GAS
    str     x2, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
.Las_udf:
    mov     x2, #EVM_STATUS_STACK_UDF
    str     x2, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_UDF
    ret
FN_END mako_evm_exec_add_sub_inplace

/* i64 mako_evm_exec_bit_eq_inplace(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Pure-leaf zero-copy in-place stack ALU for EQ (0x14), AND (0x16), OR (0x17), XOR (0x18). */
FN_BEGIN mako_evm_exec_bit_eq_inplace
    sub     x7, x1, #0x14
    cmp     x7, #4
    b.hi    .Lbe_inv
    cmp     x7, #1
    b.eq    .Lbe_inv
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lbe_oog
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cmp     x3, #2
    b.lo    .Lbe_udf
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lbe_udf
    sub     x3, x3, #1
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    add     x5, x4, x3, lsl #5
    sub     x6, x5, #32
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    ldp     x12, x13, [x6]
    ldp     x14, x15, [x6, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    cmp     x1, #0x14
    b.eq    .Lbe_eq
    cmp     x1, #0x16
    b.eq    .Lbe_and
    cmp     x1, #0x17
    b.eq    .Lbe_or
    eor     x12, x8, x12
    eor     x13, x9, x13
    eor     x14, x10, x14
    eor     x15, x11, x15
    b       .Lbe_st
.Lbe_and:
    and     x12, x8, x12
    and     x13, x9, x13
    and     x14, x10, x14
    and     x15, x11, x15
    b       .Lbe_st
.Lbe_or:
    orr     x12, x8, x12
    orr     x13, x9, x13
    orr     x14, x10, x14
    orr     x15, x11, x15
.Lbe_st:
    stp     x12, x13, [x6]
    stp     x14, x15, [x6, #16]
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    mov     x0, #MAKO_OK
    ret
.Lbe_eq:
    eor     x8, x8, x12
    eor     x9, x9, x13
    eor     x10, x10, x14
    eor     x11, x11, x15
    orr     x8, x8, x9
    orr     x10, x10, x11
    orr     x8, x8, x10
    cmp     x8, #0
    cset    x12, eq
    stp     x12, xzr, [x6]
    stp     xzr, xzr, [x6, #16]
    str     x2, [x0, #EVM_F_GAS_REM]
    str     x3, [x0, #EVM_F_STACK_LEN]
    mov     x0, #MAKO_OK
    ret
.Lbe_inv:
    mov     x0, #MAKO_ERR_INVALID_OP
    ret
.Lbe_oog:
    mov     x2, #EVM_STATUS_OUT_OF_GAS
    str     x2, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
.Lbe_udf:
    mov     x2, #EVM_STATUS_STACK_UDF
    str     x2, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_UDF
    ret
FN_END mako_evm_exec_bit_eq_inplace

/* i64 mako_evm_exec_un_inplace(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Pure-leaf zero-copy in-place stack ALU for ISZERO (0x15) and NOT (0x19). */
FN_BEGIN mako_evm_exec_un_inplace
    sub     x7, x1, #0x15
    tst     x7, #~4
    b.ne    .Lun_inv
    ldr     x2, [x0, #EVM_F_GAS_REM]
    cmp     x2, #EVM_GAS_VERYLOW
    b.lo    .Lun_oog
    ldr     x3, [x0, #EVM_F_STACK_LEN]
    cbz     x3, .Lun_udf
    cmp     x3, #EVM_STACK_MAX
    b.hi    .Lun_udf
    sub     x3, x3, #1
    ldr     x4, [x0, #EVM_F_STACK_PTR]
    add     x5, x4, x3, lsl #5
    ldp     x8, x9, [x5]
    ldp     x10, x11, [x5, #16]
    sub     x2, x2, #EVM_GAS_VERYLOW
    cmp     x1, #0x19
    b.eq    .Lun_not
    orr     x8, x8, x9
    orr     x10, x10, x11
    orr     x8, x8, x10
    cmp     x8, #0
    cset    x8, eq
    stp     x8, xzr, [x5]
    stp     xzr, xzr, [x5, #16]
    str     x2, [x0, #EVM_F_GAS_REM]
    mov     x0, #MAKO_OK
    ret
.Lun_not:
    mvn     x8, x8
    mvn     x9, x9
    mvn     x10, x10
    mvn     x11, x11
    stp     x8, x9, [x5]
    stp     x10, x11, [x5, #16]
    str     x2, [x0, #EVM_F_GAS_REM]
    mov     x0, #MAKO_OK
    ret
.Lun_inv:
    mov     x0, #MAKO_ERR_INVALID_OP
    ret
.Lun_oog:
    mov     x2, #EVM_STATUS_OUT_OF_GAS
    str     x2, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
.Lun_udf:
    mov     x2, #EVM_STATUS_STACK_UDF
    str     x2, [x0, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_STACK_UDF
    ret
FN_END mako_evm_exec_un_inplace

/* i64 mako_evm_exec_arith_01_07(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes ADD (0x01), MUL (0x02), SUB (0x03), DIV (0x04), SDIV (0x05),
 * MOD (0x06), SMOD (0x07). */
FN_BEGIN mako_evm_exec_arith_01_07
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* a=[sp,#32], b=[sp,#64], q/out=[sp,#96], r=[sp,#128] */

    cmp     x20, #0x01
    b.eq    .La1_inplace
    cmp     x20, #0x03
    b.eq    .La1_inplace
    mov     x0, x19
    mov     x1, #EVM_GAS_LOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .La1_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .La1_done

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .La1_done

    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    cmp     x20, #0x02
    b.eq    .La1_mul
    cmp     x20, #0x04
    b.eq    .La1_div
    cmp     x20, #0x05
    b.eq    .La1_sdiv
    cmp     x20, #0x06
    b.eq    .La1_mod
    cmp     x20, #0x07
    b.eq    .La1_smod
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .La1_done
.La1_inplace:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_exec_add_sub_inplace)
    b       .La1_done
.La1_mul:
    bl      SYM(mako_u256_mul)
    b       .La1_push_q
.La1_div:
    add     x1, sp, #128
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_evm_u256_divmod)
    b       .La1_push_q
.La1_sdiv:
    add     x1, sp, #128
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_evm_u256_sdivmod)
    b       .La1_push_q
.La1_mod:
    add     x1, sp, #128
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_evm_u256_divmod)
    b       .La1_push_r
.La1_smod:
    add     x1, sp, #128
    add     x2, sp, #32
    add     x3, sp, #64
    bl      SYM(mako_evm_u256_sdivmod)
.La1_push_r:
    mov     x0, x19
    add     x1, sp, #128
    bl      SYM(mako_evm_stack_push)
    b       .La1_done
.La1_push_q:
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_evm_stack_push)
.La1_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_evm_exec_arith_01_07

/* i64 mako_evm_exec_mod3_08_09(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes ADDMOD (0x08) and MULMOD (0x09). */
FN_BEGIN mako_evm_exec_mod3_08_09
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    cmp     x20, #0x08
    b.eq    .Lm3_go
    cmp     x20, #0x09
    b.eq    .Lm3_go
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lm3_done
.Lm3_go:
    mov     x0, x19
    mov     x1, #EVM_GAS_MID
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lm3_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lm3_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lm3_done
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lm3_done
    add     x0, sp, #128
    add     x1, sp, #32
    add     x2, sp, #64
    add     x3, sp, #96
    cmp     x20, #0x08
    b.eq    .Lm3_addmod
    bl      SYM(mako_evm_u256_mulmod)
    b       .Lm3_push
.Lm3_addmod:
    bl      SYM(mako_evm_u256_addmod)
.Lm3_push:
    mov     x0, x19
    add     x1, sp, #128
    bl      SYM(mako_evm_stack_push)
.Lm3_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_evm_exec_mod3_08_09

/* i64 mako_evm_exec_exp_sext_0a_0b(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes EXP (0x0A, EIP-160 dynamic gas) and SIGNEXTEND (0x0B). */
FN_BEGIN mako_evm_exec_exp_sext_0a_0b
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    cmp     x20, #0x0A
    b.eq    .Les_exp
    cmp     x20, #0x0B
    b.eq    .Les_sext
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Les_done
.Les_exp:
    mov     x0, x19
    mov     x1, #EVM_GAS_EXP_BASE
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Les_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Les_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Les_done
    add     x0, sp, #64
    bl      SYM(mako_evm_u256_clz)
    mov     x2, #256
    sub     x2, x2, x0
    add     x2, x2, #7
    lsr     x2, x2, #3
    mov     x3, #EVM_GAS_EXP_BYTE
    mul     x1, x2, x3
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Les_done
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_evm_u256_exp)
    b       .Les_push
.Les_sext:
    mov     x0, x19
    mov     x1, #EVM_GAS_LOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Les_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Les_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Les_done
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    orr     x3, x3, x4
    orr     x3, x3, x5
    mov     x6, #31
    cmp     x3, #0
    csel    x2, x6, x2, ne
    add     x0, sp, #96
    add     x1, sp, #64
    bl      SYM(mako_evm_u256_signextend)
.Les_push:
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_evm_stack_push)
.Les_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_evm_exec_exp_sext_0a_0b

/* i64 mako_evm_exec_cmp_10_15(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes LT (0x10), GT (0x11), SLT (0x12), SGT (0x13), EQ (0x14), ISZERO (0x15). */
FN_BEGIN mako_evm_exec_cmp_10_15
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* a=[sp,#32], b=[sp,#64] */

    cmp     x20, #0x14
    b.eq    .Lcmp_eq_in
    cmp     x20, #0x15
    b.eq    .Lcmp_iz_in
    mov     x0, x19
    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lcmp_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcmp_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcmp_done

    add     x0, sp, #32
    add     x1, sp, #64
    cmp     x20, #0x10
    b.eq    .Lcmp_lt
    cmp     x20, #0x11
    b.eq    .Lcmp_gt
    cmp     x20, #0x12
    b.eq    .Lcmp_slt
    cmp     x20, #0x13
    b.eq    .Lcmp_sgt
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lcmp_done
.Lcmp_eq_in:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_exec_bit_eq_inplace)
    b       .Lcmp_done
.Lcmp_iz_in:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_exec_un_inplace)
    b       .Lcmp_done
.Lcmp_lt:
    bl      SYM(mako_u256_cmp)
    cmn     x0, #1
    cset    x1, eq
    b       .Lcmp_push
.Lcmp_gt:
    bl      SYM(mako_u256_cmp)
    cmp     x0, #1
    cset    x1, eq
    b       .Lcmp_push
.Lcmp_slt:
    bl      SYM(mako_u256_slt)
    mov     x1, x0
    b       .Lcmp_push
.Lcmp_sgt:
    bl      SYM(mako_u256_sgt)
    mov     x1, x0
    b       .Lcmp_push
.Lcmp_push:
    mov     x0, x19
    bl      SYM(mako_evm_stack_push_u64)
.Lcmp_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_exec_cmp_10_15

/* i64 mako_evm_exec_bit_16_1a(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes AND (0x16), OR (0x17), XOR (0x18), NOT (0x19), BYTE (0x1A). */
FN_BEGIN mako_evm_exec_bit_16_1a
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* a=[sp,#32], b=[sp,#64], out=[sp,#96] */

    cmp     x20, #0x19
    b.eq    .Lbit_not_in
    cmp     x20, #0x16
    b.lo    .Lbit_inv
    cmp     x20, #0x18
    b.ls    .Lbit_bin_in
    cmp     x20, #0x1A
    b.ne    .Lbit_inv
    mov     x0, x19
    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lbit_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lbit_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lbit_done
    b       .Lbit_byte
.Lbit_inv:
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lbit_done
.Lbit_bin_in:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_exec_bit_eq_inplace)
    b       .Lbit_done
.Lbit_not_in:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_exec_un_inplace)
    b       .Lbit_done
.Lbit_byte:
    ldp     x1, x2, [sp, #32]
    ldp     x3, x4, [sp, #48]
    orr     x2, x2, x3
    orr     x2, x2, x4
    mov     x5, #32
    cmp     x2, #0
    csel    x1, x5, x1, ne
    add     x0, sp, #64
    bl      SYM(mako_evm_u256_byte)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_evm_stack_push_u64)
.Lbit_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_evm_exec_bit_16_1a

/* i64 mako_evm_exec_shift_1b_1e(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes SHL (0x1B), SHR (0x1C), SAR (0x1D), and CLZ (0x1E, EIP-7939 Azul+). */
FN_BEGIN mako_evm_exec_shift_1b_1e
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* a(shift/x)=[sp,#32], b(val)=[sp,#64], out=[sp,#96] */

    cmp     x20, #0x1E
    b.eq    .Lsh_clz

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lsh_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsh_done

    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsh_done

    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    orr     x3, x3, x4
    orr     x3, x3, x5
    mov     x6, #256
    cmp     x3, #0
    csel    x2, x6, x2, ne

    add     x0, sp, #96
    add     x1, sp, #64
    cmp     x20, #0x1B
    b.eq    .Lsh_shl
    cmp     x20, #0x1C
    b.eq    .Lsh_shr
    cmp     x20, #0x1D
    b.eq    .Lsh_sar
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lsh_done
.Lsh_shl:
    bl      SYM(mako_u256_shl)
    b       .Lsh_push
.Lsh_shr:
    bl      SYM(mako_u256_shr)
    b       .Lsh_push
.Lsh_sar:
    bl      SYM(mako_u256_sar)
.Lsh_push:
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_evm_stack_push)
    b       .Lsh_done

.Lsh_clz:
    ldr     x2, [x19, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_AZUL
    b.lo    .Lsh_invalid
    mov     x0, x19
    mov     x1, #EVM_GAS_LOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lsh_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lsh_done
    add     x0, sp, #32
    bl      SYM(mako_evm_u256_clz)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lsh_done

.Lsh_invalid:
    mov     x2, #EVM_STATUS_INVALID_OP
    str     x2, [x19, #EVM_F_STATUS]
    mov     x0, #MAKO_ERR_INVALID_OP
.Lsh_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_evm_exec_shift_1b_1e
