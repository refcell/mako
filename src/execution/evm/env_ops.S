/* EVM environment, calldata, code, returndata, extcode, and block context opcodes. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* i64 mako_evm_push_addr20(EvmFrame *frame, const u8 addr[20]) -> MAKO_OK / STACK_OVF. */
FN_BEGIN mako_evm_push_addr20
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* b256=[sp,#32..63], u256=[sp,#64..95] */
    add     x0, sp, #32
    bl      SYM(mako_addr_to_b256)
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_push_addr20

/* i64 mako_evm_pop_addr20(EvmFrame *frame, u8 addr_out[20]) -> MAKO_OK / STACK_UDF. */
FN_BEGIN mako_evm_pop_addr20
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1                          // addr_out
    /* u256=[sp,#32..63], b256=[sp,#64..95] */
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lpopa_done
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_u256_to_be)
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_addr_from_b256)
    mov     x0, #MAKO_OK
.Lpopa_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_pop_addr20

/* i64 mako_evm_exec_env_meta(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes ADDRESS (0x30), ORIGIN (0x32), CALLER (0x33), CALLVALUE (0x34),
 * CALLDATASIZE (0x36), CODESIZE (0x38), GASPRICE (0x3A), RETURNDATASIZE (0x3D). */
FN_BEGIN mako_evm_exec_env_meta
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    mov     x1, #EVM_GAS_BASE
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lem_done

    mov     x0, x19
    cmp     x20, #0x30
    b.eq    .Lem_address
    cmp     x20, #0x32
    b.eq    .Lem_origin
    cmp     x20, #0x33
    b.eq    .Lem_caller
    cmp     x20, #0x34
    b.eq    .Lem_callvalue
    cmp     x20, #0x36
    b.eq    .Lem_cdsize
    cmp     x20, #0x38
    b.eq    .Lem_codesize
    cmp     x20, #0x3A
    b.eq    .Lem_gasprice
    cmp     x20, #0x3D
    b.eq    .Lem_rdsize
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lem_done

.Lem_address:
    add     x1, x19, #EVM_F_ADDRESS
    bl      SYM(mako_evm_push_addr20)
    b       .Lem_done
.Lem_origin:
    ldr     x1, [x19, #EVM_F_ENV_PTR]
    add     x1, x1, #EVM_ENV_ORIGIN
    bl      SYM(mako_evm_push_addr20)
    b       .Lem_done
.Lem_caller:
    add     x1, x19, #EVM_F_CALLER
    bl      SYM(mako_evm_push_addr20)
    b       .Lem_done
.Lem_callvalue:
    add     x1, x19, #EVM_F_CALLVALUE
    bl      SYM(mako_evm_stack_push)
    b       .Lem_done
.Lem_cdsize:
    ldr     x1, [x19, #EVM_F_CD_LEN]
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lem_done
.Lem_codesize:
    ldr     x1, [x19, #EVM_F_CODE_LEN]
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lem_done
.Lem_gasprice:
    ldr     x1, [x19, #EVM_F_ENV_PTR]
    add     x1, x1, #EVM_ENV_GASPRICE
    bl      SYM(mako_evm_stack_push)
    b       .Lem_done
.Lem_rdsize:
    ldr     x1, [x19, #EVM_F_RD_LEN]
    bl      SYM(mako_evm_stack_push_u64)
.Lem_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_exec_env_meta

/* i64 mako_evm_op_calldataload(EvmFrame *frame) -> MAKO_OK or error (0x35). */
FN_BEGIN mako_evm_op_calldataload
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* off=[sp,#32..63], be=[sp,#64..95], out reuse [sp,#32..63] */

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lcdl_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcdl_done

    ldp     x3, x2, [sp, #32]
    ldp     x4, x5, [sp, #48]
    orr     x2, x2, x4
    orr     x2, x2, x5
    cbnz    x2, .Lcdl_zero

    ldr     x1, [x19, #EVM_F_CD_PTR]
    ldr     x2, [x19, #EVM_F_CD_LEN]
    add     x0, sp, #64
    mov     x4, #32
    bl      SYM(mako_evm_copy_padded)

    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_u256_from_be)

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_push)
    b       .Lcdl_done

.Lcdl_zero:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
.Lcdl_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_op_calldataload

/* i64 mako_evm_op_data_copy(EvmFrame *frame, u64 is_code) -> MAKO_OK or error.
 * Executes CALLDATACOPY (is_code=0, 0x37) and CODECOPY (is_code=1, 0x39). */
FN_BEGIN mako_evm_op_data_copy
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1                          // is_code
    /* dst=[sp,#48], src_off=[sp,#80], sz=[sp,#112] */

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Ldc_done

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Ldc_done
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Ldc_done
    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Ldc_done

    ldp     x22, x2, [sp, #112]              // x22 = sz
    ldp     x3, x4, [sp, #128]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Ldc_oog
    cbz     x22, .Ldc_ok

    ldp     x21, x2, [sp, #48]               // x21 = dst_off
    ldp     x3, x4, [sp, #64]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Ldc_oog

    adds    x1, x22, #31
    b.cs    .Ldc_oog
    lsr     x1, x1, #5
    add     x1, x1, x1, lsl #1
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Ldc_done

    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Ldc_done

    cbnz    x20, .Ldc_use_code
    ldr     x1, [x19, #EVM_F_CD_PTR]
    ldr     x2, [x19, #EVM_F_CD_LEN]
    b       .Ldc_do_copy
.Ldc_use_code:
    ldr     x1, [x19, #EVM_F_CODE_PTR]
    ldr     x2, [x19, #EVM_F_CODE_LEN]
.Ldc_do_copy:
    ldp     x3, x5, [sp, #80]                // src_off
    ldp     x6, x7, [sp, #96]
    orr     x5, x5, x6
    orr     x5, x5, x7
    cmp     x5, #0
    csel    x3, x2, x3, ne                   // huge src_off -> clamp to src_len (all zeros)
    ldr     x0, [x19, #EVM_F_MEM_PTR]
    add     x0, x0, x21
    mov     x4, x22
    bl      SYM(mako_evm_copy_padded)
.Ldc_ok:
    mov     x0, #MAKO_OK
    b       .Ldc_done
.Ldc_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Ldc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_op_data_copy

/* i64 mako_evm_op_returndatacopy(EvmFrame *frame) -> MAKO_OK or error (EIP-211, 0x3E).
 * Enforces strict EIP-211 bounds: src_off + sz > rd_len -> OOG even when sz == 0! */
FN_BEGIN mako_evm_op_returndatacopy
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0

    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lrdc_done

    mov     x0, x19
    add     x1, sp, #48                      // dst_off
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lrdc_done
    mov     x0, x19
    add     x1, sp, #80                      // src_off
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lrdc_done
    mov     x0, x19
    add     x1, sp, #112                     // sz
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lrdc_done

    /* EIP-211: src_off and sz must fit in u64 AND src_off + sz <= rd_len (even if sz == 0). */
    ldp     x21, x2, [sp, #80]               // src_off
    ldp     x3, x4, [sp, #96]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lrdc_oog

    ldp     x22, x2, [sp, #112]              // sz
    ldp     x3, x4, [sp, #128]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lrdc_oog

    adds    x5, x21, x22
    b.cs    .Lrdc_oog
    ldr     x6, [x19, #EVM_F_RD_LEN]
    cmp     x5, x6
    b.hi    .Lrdc_oog
    cbz     x22, .Lrdc_ok

    ldp     x20, x2, [sp, #48]               // dst_off
    ldp     x3, x4, [sp, #64]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lrdc_oog

    adds    x1, x22, #31
    b.cs    .Lrdc_oog
    lsr     x1, x1, #5
    add     x1, x1, x1, lsl #1
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lrdc_done

    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lrdc_done

    ldr     x0, [x19, #EVM_F_MEM_PTR]
    add     x0, x0, x20
    ldr     x1, [x19, #EVM_F_RD_PTR]
    add     x1, x1, x21
    mov     x2, x22
    bl      SYM(mako_bytes_copy)
.Lrdc_ok:
    mov     x0, #MAKO_OK
    b       .Lrdc_done
.Lrdc_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Lrdc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_op_returndatacopy

/* i64 mako_evm_exec_ext_acct(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes BALANCE (0x31), EXTCODESIZE (0x3B), EXTCODEHASH (0x3F) with EIP-2929
 * warm(100)/cold(2600) gas, and SELFBALANCE (0x47, 5 gas). */
FN_BEGIN mako_evm_exec_ext_acct
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    /* addr=[sp,#32..51], is_cold=[sp,#56], out=[sp,#64..95], tmp=[sp,#96..127] */

    cmp     x20, #0x47
    b.eq    .Lea_selfbal

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_pop_addr20)
    cbnz    x0, .Lea_done

    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, sp, #32
    cmp     x20, #0x31
    b.eq    .Lea_balance
    cmp     x20, #0x3B
    b.eq    .Lea_codesize
    cmp     x20, #0x3F
    b.eq    .Lea_codehash
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lea_done

.Lea_balance:
    add     x2, sp, #64
    add     x3, sp, #56
    ldr     x10, [x9, #EVM_HVT_BALANCE]
    blr     x10
    cbnz    x0, .Lea_done
    b       .Lea_charge_push_u256

.Lea_codesize:
    add     x2, sp, #64
    add     x3, sp, #56
    ldr     x10, [x9, #EVM_HVT_EXTCODESIZE]
    blr     x10
    cbnz    x0, .Lea_done
    ldr     x2, [sp, #56]
    mov     x3, #EVM_GAS_WARM_ACCESS
    mov     x4, #EVM_GAS_COLD_ACCOUNT
    cmp     x2, #0
    csel    x1, x4, x3, ne
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lea_done
    mov     x0, x19
    ldr     x1, [sp, #64]
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lea_done

.Lea_codehash:
    add     x2, sp, #96
    add     x3, sp, #56
    ldr     x10, [x9, #EVM_HVT_EXTCODEHASH]
    blr     x10
    cbnz    x0, .Lea_done
    add     x0, sp, #64
    add     x1, sp, #96
    bl      SYM(mako_u256_from_be)

.Lea_charge_push_u256:
    ldr     x2, [sp, #56]
    mov     x3, #EVM_GAS_WARM_ACCESS
    mov     x4, #EVM_GAS_COLD_ACCOUNT
    cmp     x2, #0
    csel    x1, x4, x3, ne
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lea_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
    b       .Lea_done

.Lea_selfbal:
    mov     x0, x19
    mov     x1, #EVM_GAS_LOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lea_done
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, x19, #EVM_F_ADDRESS
    add     x2, sp, #64
    add     x3, sp, #56
    ldr     x10, [x9, #EVM_HVT_BALANCE]
    blr     x10
    cbnz    x0, .Lea_done
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
.Lea_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_evm_exec_ext_acct

/* i64 mako_evm_op_extcodecopy(EvmFrame *frame) -> MAKO_OK or error (0x3C, EIP-2929). */
FN_BEGIN mako_evm_op_extcodecopy
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    /* addr=[sp,#48..67], is_cold=[sp,#72], dst=[sp,#80], off=[sp,#112], sz=[sp,#144] */

    add     x1, sp, #48
    bl      SYM(mako_evm_pop_addr20)
    cbnz    x0, .Lecc_done
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lecc_done
    mov     x0, x19
    add     x1, sp, #112
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lecc_done
    mov     x0, x19
    add     x1, sp, #144
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lecc_done

    /* Warm target address first and charge warm(100) / cold(2600) access gas. */
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, sp, #48
    add     x2, sp, #72
    ldr     x10, [x9, #EVM_HVT_WARM_ACCOUNT]
    blr     x10
    cbnz    x0, .Lecc_done

    ldr     x2, [sp, #72]
    mov     x3, #EVM_GAS_WARM_ACCESS
    mov     x4, #EVM_GAS_COLD_ACCOUNT
    cmp     x2, #0
    csel    x1, x4, x3, ne
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lecc_done

    ldp     x22, x2, [sp, #144]              // sz
    ldp     x3, x4, [sp, #160]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lecc_oog
    cbz     x22, .Lecc_ok

    ldp     x20, x2, [sp, #80]               // dst_off
    ldp     x3, x4, [sp, #96]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lecc_oog

    adds    x1, x22, #31
    b.cs    .Lecc_oog
    lsr     x1, x1, #5
    add     x1, x1, x1, lsl #1
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lecc_done

    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lecc_done

    ldp     x3, x5, [sp, #112]               // code_off
    ldp     x6, x7, [sp, #128]
    orr     x5, x5, x6
    orr     x5, x5, x7
    mov     x8, #-1
    cmp     x5, #0
    csel    x3, x8, x3, ne                   // huge code_off -> UINT64_MAX (zero-padded)

    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, sp, #48
    ldr     x2, [x19, #EVM_F_MEM_PTR]
    add     x2, x2, x20
    mov     x4, x22
    add     x5, sp, #72
    ldr     x10, [x9, #EVM_HVT_EXTCODECOPY]
    blr     x10
    b       .Lecc_done

.Lecc_ok:
    mov     x0, #MAKO_OK
    b       .Lecc_done
.Lecc_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Lecc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_evm_op_extcodecopy

/* i64 mako_evm_op_blockhash(EvmFrame *frame) -> MAKO_OK or error (0x40). */
FN_BEGIN mako_evm_op_blockhash
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* bnum=[sp,#32..63], hash32=[sp,#64..95] */

    mov     x1, #EVM_GAS_BLOCKHASH
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lbh_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lbh_done

    ldp     x1, x2, [sp, #32]                // x1 = bnum
    ldp     x3, x4, [sp, #48]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lbh_zero

    ldr     x5, [x19, #EVM_F_ENV_PTR]
    ldr     x6, [x5, #EVM_ENV_NUMBER]
    cmp     x1, x6
    b.hs    .Lbh_zero                        // bnum >= current block number -> 0
    sub     x7, x6, x1
    cmp     x7, #256
    b.hi    .Lbh_zero                        // older than 256 blocks -> 0

    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x2, sp, #64
    ldr     x10, [x9, #EVM_HVT_BLOCKHASH]
    blr     x10
    cbnz    x0, .Lbh_done

    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_push)
    b       .Lbh_done

.Lbh_zero:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
.Lbh_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_op_blockhash

/* i64 mako_evm_exec_block_41_48(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes COINBASE (0x41), TIMESTAMP (0x42), NUMBER (0x43), PREVRANDAO (0x44),
 * GASLIMIT (0x45), CHAINID (0x46), BASEFEE (0x48). */
FN_BEGIN mako_evm_exec_block_41_48
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #EVM_GAS_BASE
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lb4_done
    ldr     x2, [x19, #EVM_F_ENV_PTR]
    mov     x0, x19
    cmp     x20, #0x41
    b.eq    .Lb4_coinbase
    cmp     x20, #0x42
    b.eq    .Lb4_timestamp
    cmp     x20, #0x43
    b.eq    .Lb4_number
    cmp     x20, #0x44
    b.eq    .Lb4_prevrandao
    cmp     x20, #0x45
    b.eq    .Lb4_gaslimit
    cmp     x20, #0x46
    b.eq    .Lb4_chainid
    cmp     x20, #0x48
    b.eq    .Lb4_basefee
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lb4_done
.Lb4_coinbase:
    add     x1, x2, #EVM_ENV_COINBASE
    bl      SYM(mako_evm_push_addr20)
    b       .Lb4_done
.Lb4_timestamp:
    ldr     x1, [x2, #EVM_ENV_TIMESTAMP]
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lb4_done
.Lb4_number:
    ldr     x1, [x2, #EVM_ENV_NUMBER]
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lb4_done
.Lb4_prevrandao:
    add     x1, x2, #EVM_ENV_PREVRANDAO
    bl      SYM(mako_evm_stack_push)
    b       .Lb4_done
.Lb4_gaslimit:
    ldr     x1, [x2, #EVM_ENV_GASLIMIT]
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lb4_done
.Lb4_chainid:
    ldr     x1, [x2, #EVM_ENV_CHAINID]
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lb4_done
.Lb4_basefee:
    add     x1, x2, #EVM_ENV_BASEFEE
    bl      SYM(mako_evm_stack_push)
.Lb4_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_exec_block_41_48

/* i64 mako_evm_exec_blob_49_4a(EvmFrame *frame, u64 op) -> MAKO_OK or error.
 * Executes BLOBHASH (0x49, EIP-4844) and BLOBBASEFEE (0x4A, EIP-7516), Ecotone+. */
FN_BEGIN mako_evm_exec_blob_49_4a
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldr     x2, [x19, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_ECOTONE
    b.lo    .Lbl_invalid
    cmp     x20, #0x49
    b.eq    .Lbl_hash
    cmp     x20, #0x4A
    b.eq    .Lbl_basefee
    mov     x0, #MAKO_ERR_INVALID_OP
    b       .Lbl_done
.Lbl_basefee:
    mov     x0, x19
    mov     x1, #EVM_GAS_BASE
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lbl_done
    ldr     x2, [x19, #EVM_F_ENV_PTR]
    mov     x0, x19
    add     x1, x2, #EVM_ENV_BLOBBASEFEE
    bl      SYM(mako_evm_stack_push)
    b       .Lbl_done
.Lbl_hash:
    mov     x0, x19
    mov     x1, #EVM_GAS_VERYLOW
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lbl_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lbl_done
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cbnz    x3, .Lbl_zero
    ldr     x6, [x19, #EVM_F_ENV_PTR]
    ldr     x7, [x6, #EVM_ENV_BLOBS_LEN]
    cmp     x2, x7
    b.hs    .Lbl_zero
    ldr     x8, [x6, #EVM_ENV_BLOBS_PTR]
    add     x1, x8, x2, lsl #5
    add     x0, sp, #64
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_stack_push)
    b       .Lbl_done
.Lbl_zero:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lbl_done
.Lbl_invalid:
    mov     x0, x19
    mov     x1, #EVM_STATUS_INVALID_OP
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
.Lbl_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_exec_blob_49_4a
