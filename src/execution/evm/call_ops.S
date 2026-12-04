/* EVM CALL/CALLCODE/DELEGATECALL/STATICCALL, CREATE/CREATE2, SELFDESTRUCT (EIP-6780),
 * EIP-150 63/64 gas, EIP-3860 initcode limit, EIP-170/3541 code validation, and address hash. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* void mako_evm_frame_add_gas(EvmFrame *frame, u64 gas_return). */
FN_BEGIN mako_evm_frame_add_gas
    ldr     x2, [x0, #EVM_F_GAS_REM]
    add     x2, x2, x1
    str     x2, [x0, #EVM_F_GAS_REM]
    ret
FN_END mako_evm_frame_add_gas

/* void mako_evm_frame_set_rd_len(EvmFrame *frame, u64 rd_len). */
FN_BEGIN mako_evm_frame_set_rd_len
    str     x1, [x0, #EVM_F_RD_LEN]
    ret
FN_END mako_evm_frame_set_rd_len

/* i64 mako_evm_validate_deployed_code(const u8 *code, u64 len) -> MAKO_OK / BOUNDS / INVALID.
 * EIP-170: len <= 24576; EIP-3541: non-empty deployed code must not begin with 0xEF. */
FN_BEGIN mako_evm_validate_deployed_code
    mov     x2, #EVM_MAX_CODE_SIZE
    cmp     x1, x2
    b.hi    .Lvdc_bounds
    cbz     x1, .Lvdc_ok
    ldrb    w3, [x0]
    cmp     w3, #0xEF
    b.eq    .Lvdc_invalid
.Lvdc_ok:
    mov     x0, #MAKO_OK
    ret
.Lvdc_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lvdc_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_validate_deployed_code

/* void mako_evm_create_addr(const u8 sender[20], u64 nonce, u8 addr_out[20]).
 * Yellow Paper CREATE address: keccak256(RLP([sender, nonce]))[12..31]. */
FN_BEGIN mako_evm_create_addr
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                          // nonce
    mov     x20, x2                          // addr_out
    /* rlp_buf=[sp,#32..63], hash32=[sp,#64..95] */

    mov     x2, x0                           // sender
    add     x0, sp, #33                      // rlp_buf + 1 (reserve 1 byte list header)
    mov     x1, #31
    bl      SYM(mako_rlp_encode_addr)        // writes 21 bytes at [sp,#33..53]

    add     x0, sp, #54                      // rlp_buf + 22
    mov     x1, #10
    mov     x2, x19
    bl      SYM(mako_rlp_encode_u64)         // returns nlen in 1..9

    add     x2, x0, #21                      // payload_len in 22..30
    add     w3, w2, #0xC0                    // single-byte RLP list header
    strb    w3, [sp, #32]
    add     x2, x2, #1                       // total RLP length in 23..31
    add     x0, sp, #64
    add     x1, sp, #32
    bl      SYM(mako_keccak256)

    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_addr_from_b256)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_create_addr

/* void mako_evm_create2_addr(
 *     const u8 sender[20], const u8 salt[32], const u8 init_hash[32], u8 addr_out[20]).
 * EIP-1014: keccak256(0xFF || sender[20] || salt[32] || init_hash[32])[12..31]. */
FN_BEGIN mako_evm_create2_addr
    stp     x29, x30, [sp, #-176]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                          // salt
    mov     x20, x2                          // init_hash
    mov     x21, x3                          // addr_out
    /* preimage[85]=[sp,#48..132], hash32=[sp,#144..175] */

    mov     w4, #0xFF
    strb    w4, [sp, #48]
    mov     x1, x0
    add     x0, sp, #49
    mov     x2, #20
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #69
    mov     x1, x19
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #101
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bytes_copy)

    add     x0, sp, #144
    add     x1, sp, #48
    mov     x2, #85
    bl      SYM(mako_keccak256)

    mov     x0, x21
    add     x1, sp, #144
    bl      SYM(mako_addr_from_b256)

    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #176
    ret
FN_END mako_evm_create2_addr

/* u64 mako_evm_call_gas_extra(u64 kind, u64 is_cold, u64 has_val, u64 target_empty).
 * Computes exact EIP-2929 + EIP-161 extra gas for CALL/CALLCODE/DELEGATECALL/STATICCALL. */
FN_BEGIN mako_evm_call_gas_extra
    mov     x4, #EVM_GAS_WARM_ACCESS
    mov     x5, #EVM_GAS_COLD_ACCOUNT
    cmp     x1, #0
    csel    x4, x5, x4, ne                   // access_cost

    cmp     x0, #EVM_CALL_KIND_CALLCODE
    b.hi    .Lcge_done                       // DELEGATECALL / STATICCALL: no value/new_acct
    cbz     x2, .Lcge_done                   // value == 0: no value/new_acct

    mov     x5, #EVM_GAS_CALL_VALUE
    add     x4, x4, x5                       // +9000 for value transfer
    cbnz    x0, .Lcge_done                   // CALLCODE never pays NEW_ACCOUNT!
    cbz     x3, .Lcge_done                   // target non-empty -> no NEW_ACCOUNT
    mov     x5, #EVM_GAS_NEW_ACCOUNT
    add     x4, x4, x5                       // +25000 for creating new account via CALL
.Lcge_done:
    mov     x0, x4
    ret
FN_END mako_evm_call_gas_extra

/* i64 mako_evm_call_finish(
 *     EvmFrame *frame, const EvmCallResult *res, u64 child_gas, u64 ret_off, u64 ret_sz).
 * Applies child return gas, refund (on success only), returndata copy, and pushes 1/0. */
FN_BEGIN mako_evm_call_finish
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // frame
    mov     x20, x1                          // res
    mov     x21, x3                          // ret_off
    mov     x22, x4                          // ret_sz

    /* Return unused child gas to parent. */
    ldr     x5, [x20, #EVM_CRES_GAS_USED]
    subs    x1, x2, x5
    csel    x1, xzr, x1, lo
    mov     x0, x19
    bl      SYM(mako_evm_frame_add_gas)

    /* Record returndata length (capped to rd_cap). */
    ldr     x23, [x20, #EVM_CRES_OUT_LEN]
    ldr     x5, [x19, #EVM_F_RD_CAP]
    cmp     x23, x5
    csel    x23, x5, x23, hi
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_evm_frame_set_rd_len)

    /* Copy min(ret_sz, rd_len) bytes into parent memory at ret_off. */
    cmp     x22, x23
    csel    x2, x22, x23, lo
    cbz     x2, .Lcf_status
    ldr     x0, [x19, #EVM_F_MEM_PTR]
    add     x0, x0, x21
    ldr     x1, [x19, #EVM_F_RD_PTR]
    bl      SYM(mako_bytes_copy)

.Lcf_status:
    ldr     x5, [x20, #EVM_CRES_STATUS]
    cmp     x5, #EVM_STATUS_STOP
    b.eq    .Lcf_ok
    cmp     x5, #EVM_STATUS_RETURN
    b.eq    .Lcf_ok
    cmp     x5, #EVM_STATUS_SELFDESTRUCT
    b.eq    .Lcf_ok
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lcf_done

.Lcf_ok:
    mov     x0, x19
    ldr     x1, [x20, #EVM_CRES_GAS_REFUND]
    bl      SYM(mako_evm_gas_refund)
    cbnz    x0, .Lcf_done
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_evm_stack_push_u64)

.Lcf_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_call_finish

/* i64 mako_evm_pop_mem_slice(EvmFrame *frame, u64 *off_out, u64 *sz_out) -> MAKO_OK or err.
 * Pops (offset, size) U256 pair, validates u64 bounds (no-op if size==0), expands memory. */
FN_BEGIN mako_evm_pop_mem_slice
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1                          // off_out
    mov     x21, x2                          // sz_out
    /* off=[sp,#48..79], sz=[sp,#80..111] */

    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lpms_done
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lpms_done

    ldp     x22, x2, [sp, #80]               // sz.w0
    ldp     x3, x4, [sp, #96]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lpms_oog
    cbz     x22, .Lpms_zero

    ldp     x1, x2, [sp, #48]                // off.w0
    ldp     x3, x4, [sp, #64]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cbnz    x2, .Lpms_oog

    stp     x1, xzr, [sp, #48]               // save off.w0
    mov     x0, x19
    mov     x2, x22
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lpms_done

    ldr     x1, [sp, #48]
    mov     x2, x22
    b       .Lpms_write_out

.Lpms_zero:
    mov     x1, #0
    mov     x2, #0
.Lpms_write_out:
    mov     x3, x20
    mov     x4, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x1, [x3]
    str     x2, [x4]
    mov     x0, #MAKO_OK
    ret

.Lpms_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Lpms_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_pop_mem_slice

/* i64 mako_evm_call_prepare(
 *     EvmFrame *frame, u64 kind, EvmCallParams *params, u64 out_meta[5]) -> MAKO_OK or err.
 * Pops call stack args, enforces EIP-214 static value guard, expands input/output memory.
 * out_meta = {req_gas_sat, has_value, in_off, ret_off, ret_sz}. */
FN_BEGIN mako_evm_call_prepare
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    /* gas_u256=[sp,#64..95], tmp_in_sz=[sp,#96] */

    add     x1, sp, #64
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcp_done
    mov     x0, x19
    add     x1, x21, #EVM_CP_TARGET
    bl      SYM(mako_evm_pop_addr20)
    cbnz    x0, .Lcp_done

    cmp     x20, #EVM_CALL_KIND_CALLCODE
    b.hi    .Lcp_zero_val
    mov     x0, x19
    add     x1, x21, #EVM_CP_VALUE
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcp_done
    add     x0, x21, #EVM_CP_VALUE
    bl      SYM(mako_u256_is_zero)
    eor     x23, x0, #1
    b       .Lcp_static_chk
.Lcp_zero_val:
    stp     xzr, xzr, [x21, #EVM_CP_VALUE]
    stp     xzr, xzr, [x21, #(EVM_CP_VALUE + 16)]
    mov     x23, #0

.Lcp_static_chk:
    cbnz    x20, .Lcp_mem
    cbz     x23, .Lcp_mem
    ldr     x2, [x19, #EVM_F_FLAGS]
    tst     x2, #EVM_FLAG_STATIC
    b.ne    .Lcp_static

.Lcp_mem:
    mov     x0, x19
    add     x1, x22, #16                     // out_meta[2] = in_off
    add     x2, x21, #EVM_CP_IN_LEN
    bl      SYM(mako_evm_pop_mem_slice)
    cbnz    x0, .Lcp_done
    mov     x0, x19
    add     x1, x22, #24                     // out_meta[3] = ret_off
    add     x2, x22, #32                     // out_meta[4] = ret_sz
    bl      SYM(mako_evm_pop_mem_slice)
    cbnz    x0, .Lcp_done

    ldp     x2, x3, [sp, #64]
    ldp     x4, x5, [sp, #80]
    orr     x3, x3, x4
    orr     x3, x3, x5
    mov     x6, #-1
    cmp     x3, #0
    csel    x2, x6, x2, ne
    mov     x3, x23
    mov     x4, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x2, x3, [x4, #0]
    mov     x0, #MAKO_OK
    ret

.Lcp_static:
    mov     x0, x19
    mov     x1, #EVM_STATUS_STATIC_WRITE
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
.Lcp_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_call_prepare

/* void mako_evm_call_fill_params(
 *     EvmFrame *frame, EvmCallParams *params, u64 kind, u64 gas, u64 in_off). */
FN_BEGIN mako_evm_call_fill_params
    str     x2, [x1, #EVM_CP_KIND]
    str     x3, [x1, #EVM_CP_GAS]
    ldr     x5, [x0, #EVM_F_MEM_PTR]
    add     x5, x5, x4
    str     x5, [x1, #EVM_CP_IN_PTR]
    ldr     x5, [x0, #EVM_F_RD_PTR]
    ldr     x6, [x0, #EVM_F_RD_CAP]
    stp     x5, x6, [x1, #EVM_CP_OUT_PTR]
    ldr     x5, [x0, #EVM_F_DEPTH]
    add     x5, x5, #1
    str     x5, [x1, #EVM_CP_DEPTH]
    ldr     x5, [x0, #EVM_F_FLAGS]
    and     x5, x5, #EVM_FLAG_STATIC
    cmp     x2, #EVM_CALL_KIND_STATIC
    cset    x6, eq
    orr     x5, x5, x6
    str     x5, [x1, #EVM_CP_IS_STATIC]
    ldr     x5, [x0, #EVM_F_SPEC_ID]
    str     x5, [x1, #EVM_CP_SPEC_ID]
    ret
FN_END mako_evm_call_fill_params

/* i64 mako_evm_call_charge_target(
 *     EvmFrame *frame, u64 kind, const u8 target[20], u64 has_value) -> MAKO_OK or error.
 * Loads target, charges EIP-2929/161 extra gas, and on Isthmus+ warms/charges EIP-7702 delegate. */
FN_BEGIN mako_evm_call_charge_target
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // frame
    mov     x20, x1                          // kind
    mov     x21, x3                          // has_value
    /* acct(80B)=[sp,#48..127], del_addr(20B)=[sp,#128..147], del_cold=[sp,#152] */
    stp     xzr, xzr, [sp, #(48 + EVM_AI_CODE_PTR)]
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    mov     x1, x2                           // target
    add     x2, sp, #48                      // acct_out
    ldr     x10, [x9, #EVM_HVT_ACCOUNT_LOAD]
    blr     x10
    cbnz    x0, .Lcct_done
    mov     x0, x20
    ldr     x1, [sp, #(48 + EVM_AI_IS_COLD)]
    mov     x2, x21
    ldr     x3, [sp, #(48 + EVM_AI_IS_EMPTY)]
    bl      SYM(mako_evm_call_gas_extra)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lcct_done
    ldr     x2, [x19, #EVM_F_SPEC_ID]
    cmp     x2, #EVM_SPEC_ISTHMUS
    b.lo    .Lcct_ok
    ldp     x0, x1, [sp, #(48 + EVM_AI_CODE_PTR)]
    add     x2, sp, #128                     // del_addr
    bl      SYM(mako_evm_eip7702_parse)
    cbz     x0, .Lcct_ok
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, sp, #128                     // del_addr
    add     x2, sp, #152                     // del_cold_out
    ldr     x10, [x9, #EVM_HVT_WARM_ACCOUNT]
    blr     x10
    cbnz    x0, .Lcct_done
    ldr     x2, [sp, #152]
    mov     x1, #EVM_GAS_WARM_ACCESS
    mov     x3, #EVM_GAS_COLD_ACCOUNT
    cmp     x2, #0
    csel    x1, x3, x1, ne
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    b       .Lcct_done
.Lcct_ok:
    mov     x0, #MAKO_OK
.Lcct_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_evm_call_charge_target

/* i64 mako_evm_op_call(EvmFrame *frame, u64 kind) -> MAKO_OK or error.
 * Executes CALL (0), CALLCODE (1), DELEGATECALL (2), STATICCALL (3). */
FN_BEGIN mako_evm_op_call
    cmp     x1, #EVM_CALL_KIND_STATIC
    b.hi    .Lcl_bad_kind

    stp     x29, x30, [sp, #-304]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    /* params=[sp,#64..191], res=[sp,#192..255], meta[5]=[sp,#256..295] */

    add     x2, sp, #64
    add     x3, sp, #256
    bl      SYM(mako_evm_call_prepare)
    cbnz    x0, .Lcl_done

    ldr     x21, [sp, #264]                  // has_value
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #(64 + EVM_CP_TARGET)
    mov     x3, x21
    bl      SYM(mako_evm_call_charge_target)
    cbnz    x0, .Lcl_done

    ldr     x0, [x19, #EVM_F_GAS_REM]
    bl      SYM(mako_evm_gas_call_cap)
    ldr     x2, [sp, #256]                   // req_gas_sat
    cmp     x2, x0
    csel    x22, x2, x0, lo

    ldr     x2, [x19, #EVM_F_DEPTH]
    cmp     x2, #EVM_CALL_DEPTH_MAX
    b.hs    .Lcl_depth_fail

    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lcl_done

    mov     x23, x22
    cbz     x21, .Lcl_populate
    mov     x2, #EVM_GAS_CALL_STIPEND
    add     x23, x23, x2

.Lcl_populate:
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x20
    mov     x3, x23
    ldr     x4, [sp, #272]
    bl      SYM(mako_evm_call_fill_params)

    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, sp, #64
    add     x2, sp, #192
    ldr     x10, [x9, #EVM_HVT_CALL]
    blr     x10
    cbnz    x0, .Lcl_done

    mov     x0, x19
    add     x1, sp, #192
    mov     x2, x23
    ldr     x3, [sp, #280]                   // ret_off
    ldr     x4, [sp, #288]                   // ret_sz
    bl      SYM(mako_evm_call_finish)
    b       .Lcl_done

.Lcl_depth_fail:
    cbz     x21, .Lcl_df_clr
    mov     x0, x19
    mov     x1, #EVM_GAS_CALL_STIPEND
    bl      SYM(mako_evm_frame_add_gas)
.Lcl_df_clr:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_frame_set_rd_len)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
.Lcl_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #304
    ret
.Lcl_bad_kind:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_op_call

/* i64 mako_evm_create_finish(EvmFrame *frame, const EvmCallResult *res, u64 child_gas). */
FN_BEGIN mako_evm_create_finish
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1

    ldr     x5, [x20, #EVM_CRES_GAS_USED]
    subs    x1, x2, x5
    csel    x1, xzr, x1, lo
    mov     x0, x19
    bl      SYM(mako_evm_frame_add_gas)

    ldr     x5, [x20, #EVM_CRES_STATUS]
    cmp     x5, #EVM_STATUS_STOP
    b.eq    .Lcrf_ok
    cmp     x5, #EVM_STATUS_RETURN
    b.eq    .Lcrf_ok
    cmp     x5, #EVM_STATUS_SELFDESTRUCT
    b.eq    .Lcrf_ok

    /* Failed / reverted CREATE: preserve returndata, push 0. */
    ldr     x1, [x20, #EVM_CRES_OUT_LEN]
    ldr     x5, [x19, #EVM_F_RD_CAP]
    cmp     x1, x5
    csel    x1, x5, x1, hi
    mov     x0, x19
    bl      SYM(mako_evm_frame_set_rd_len)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lcrf_done

.Lcrf_ok:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_frame_set_rd_len)
    mov     x0, x19
    ldr     x1, [x20, #EVM_CRES_GAS_REFUND]
    bl      SYM(mako_evm_gas_refund)
    cbnz    x0, .Lcrf_done
    mov     x0, x19
    add     x1, x20, #EVM_CRES_CREATED_ADDR
    bl      SYM(mako_evm_push_addr20)

.Lcrf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_create_finish

/* i64 mako_evm_create_charge_init(EvmFrame *frame, u64 is_create2, u64 init_len).
 * Enforces EIP-3860 initcode size limit (49152, Canyon+) and charges word gas. */
FN_BEGIN mako_evm_create_charge_init
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    ldr     x3, [x19, #EVM_F_SPEC_ID]
    cmp     x3, #EVM_SPEC_CANYON
    b.lo    .Lci_pre_canyon
    mov     x4, #EVM_MAX_INITCODE_SIZE
    cmp     x2, x4
    b.hi    .Lci_too_big
    adds    x4, x2, #31
    b.cs    .Lci_too_big
    lsr     x4, x4, #5
    mov     x5, #EVM_GAS_INITCODE_WORD
    mov     x6, #(EVM_GAS_INITCODE_WORD + EVM_GAS_KECCAK_WORD)
    cmp     x1, #0
    csel    x5, x6, x5, ne
    mul     x1, x4, x5
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    b       .Lci_done
.Lci_pre_canyon:
    cbz     x1, .Lci_ok
    adds    x4, x2, #31
    b.cs    .Lci_too_big
    lsr     x4, x4, #5
    mov     x5, #EVM_GAS_KECCAK_WORD
    mul     x1, x4, x5
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    b       .Lci_done
.Lci_ok:
    mov     x0, #MAKO_OK
    b       .Lci_done
.Lci_too_big:
    mov     x0, x19
    mov     x1, #EVM_STATUS_INITCODE_SIZE
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Lci_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_create_charge_init

/* i64 mako_evm_op_create(EvmFrame *frame, u64 is_create2) -> MAKO_OK or error.
 * Executes CREATE (0xF0, is_create2=0) and CREATE2 (0xF5, is_create2=1). */
/* i64 mako_evm_create_pop_args(
 *     EvmFrame *frame, u64 is_create2, EvmCreateParams *params, u64 out_slice[2]).
 * Pops value, offset, size, [salt], checks EIP-3860 BEFORE expanding memory. */
FN_BEGIN mako_evm_create_pop_args
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1                          // is_create2
    mov     x21, x2                          // params
    mov     x22, x3                          // out_slice[2] = {off, sz}
    /* off_u256=[sp,#48..79], sz_u256=[sp,#80..111] */
    add     x1, x21, #EVM_CR_VALUE
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcpa_done
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcpa_done
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcpa_done
    cbz     x20, .Lcpa_zsalt
    mov     x0, x19
    add     x1, x21, #EVM_CR_SALT
    bl      SYM(mako_evm_stack_pop)
    cbnz    x0, .Lcpa_done
    b       .Lcpa_sz
.Lcpa_zsalt:
    stp     xzr, xzr, [x21, #EVM_CR_SALT]
    stp     xzr, xzr, [x21, #(EVM_CR_SALT + 16)]
.Lcpa_sz:
    ldp     x2, x3, [sp, #80]
    ldp     x4, x5, [sp, #96]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cbnz    x3, .Lcpa_too_big
    mov     x21, x2                          // reuse x21 = init_len
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_create_charge_init)
    cbnz    x0, .Lcpa_done
    cbz     x21, .Lcpa_zero_sz
    ldp     x1, x3, [sp, #48]
    ldp     x4, x5, [sp, #64]
    orr     x3, x3, x4
    orr     x3, x3, x5
    cbnz    x3, .Lcpa_oog
    str     x1, [sp, #48]
    mov     x0, x19
    mov     x2, x21
    bl      SYM(mako_evm_mem_expand)
    cbnz    x0, .Lcpa_done
    ldr     x1, [sp, #48]
    b       .Lcpa_ret_ok
.Lcpa_zero_sz:
    mov     x1, #0
.Lcpa_ret_ok:
    mov     x2, x21
    mov     x3, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x1, x2, [x3, #0]
    mov     x0, #MAKO_OK
    ret
.Lcpa_too_big:
    mov     x0, x19
    mov     x1, #EVM_STATUS_INITCODE_SIZE
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
    b       .Lcpa_done
.Lcpa_oog:
    mov     x0, x19
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, #MAKO_ERR_OUT_OF_GAS
    bl      SYM(mako_evm_frame_fail)
.Lcpa_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_create_pop_args

FN_BEGIN mako_evm_op_create
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ldr     x2, [x19, #EVM_F_FLAGS]
    tst     x2, #EVM_FLAG_STATIC
    b.ne    .Lcr_static
    mov     x0, x19
    mov     x1, #EVM_GAS_CREATE
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lcr_done
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #240
    bl      SYM(mako_evm_create_pop_args)
    cbnz    x0, .Lcr_done
    ldr     x2, [x19, #EVM_F_DEPTH]
    cmp     x2, #EVM_CALL_DEPTH_MAX
    b.hs    .Lcr_depth_fail
    ldr     x0, [x19, #EVM_F_GAS_REM]
    bl      SYM(mako_evm_gas_call_cap)
    mov     x22, x0
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lcr_done
    str     x20, [sp, #(48 + EVM_CR_IS_CREATE2)]
    str     x22, [sp, #(48 + EVM_CR_GAS)]
    ldr     x2, [x19, #EVM_F_MEM_PTR]
    ldp     x3, x21, [sp, #240]
    add     x2, x2, x3
    stp     x2, x21, [sp, #(48 + EVM_CR_INIT_PTR)]
    ldr     x2, [x19, #EVM_F_DEPTH]
    add     x2, x2, #1
    ldr     x3, [x19, #EVM_F_SPEC_ID]
    stp     x2, x3, [sp, #(48 + EVM_CR_DEPTH)]
    ldr     x2, [x19, #EVM_F_RD_PTR]
    ldr     x3, [x19, #EVM_F_RD_CAP]
    stp     x2, x3, [sp, #(48 + EVM_CR_OUT_PTR)]
    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, sp, #48
    add     x2, sp, #176
    ldr     x10, [x9, #EVM_HVT_CREATE]
    blr     x10
    cbnz    x0, .Lcr_done
    mov     x0, x19
    add     x1, sp, #176
    mov     x2, x22
    bl      SYM(mako_evm_create_finish)
    b       .Lcr_done
.Lcr_depth_fail:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_frame_set_rd_len)
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_evm_stack_push_u64)
    b       .Lcr_done
.Lcr_static:
    mov     x0, x19
    mov     x1, #EVM_STATUS_STATIC_WRITE
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
.Lcr_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_evm_op_create

/* i64 mako_evm_op_selfdestruct(EvmFrame *frame) -> MAKO_OK or error (0xFF, EIP-6780). */
FN_BEGIN mako_evm_op_selfdestruct
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* benef=[sp,#32..51], sd_info=[sp,#64..95] */

    ldr     x2, [x19, #EVM_F_FLAGS]
    tst     x2, #EVM_FLAG_STATIC
    b.ne    .Lsd_static

    mov     x0, x19
    mov     x1, #EVM_GAS_SELFDESTRUCT
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lsd_done

    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_evm_pop_addr20)
    cbnz    x0, .Lsd_done

    ldr     x9, [x19, #EVM_F_HOST_VT]
    ldr     x0, [x19, #EVM_F_HOST_CTX]
    add     x1, x19, #EVM_F_ADDRESS
    add     x2, sp, #32
    add     x3, sp, #64
    ldr     x10, [x9, #EVM_HVT_SELFDESTRUCT]
    blr     x10
    cbnz    x0, .Lsd_done

    /* EIP-2929 cold + EIP-161 new-account surcharge (zero refund per EIP-3529). */
    mov     x1, #0
    ldr     x2, [sp, #(64 + EVM_SD_IS_COLD)]
    mov     x3, #EVM_GAS_COLD_ACCOUNT
    cmp     x2, #0
    csel    x1, x3, x1, ne

    ldr     x4, [sp, #(64 + EVM_SD_HAS_BALANCE)]
    ldr     x5, [sp, #(64 + EVM_SD_BENEF_EMPTY)]
    cbz     x4, .Lsd_charge_dyn
    cbz     x5, .Lsd_charge_dyn
    mov     x3, #EVM_GAS_NEW_ACCOUNT
    add     x1, x1, x3
.Lsd_charge_dyn:
    mov     x0, x19
    bl      SYM(mako_evm_gas_charge)
    cbnz    x0, .Lsd_done

    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    mov     x3, #EVM_STATUS_SELFDESTRUCT
    bl      SYM(mako_evm_frame_set_halt)
    mov     x0, #MAKO_OK
    b       .Lsd_done

.Lsd_static:
    mov     x0, x19
    mov     x1, #EVM_STATUS_STATIC_WRITE
    mov     x2, #MAKO_ERR_INVALID_OP
    bl      SYM(mako_evm_frame_fail)
.Lsd_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_op_selfdestruct
