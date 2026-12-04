/* Concrete multi-frame EVM execution host backed by static-arena EvmState & EvmJournal.
 * Implements all 16 EvmHostVtable callbacks, bump-arena child frames, live nested CALL /
 * DELEGATECALL / STATICCALL / CREATE / CREATE2, EIP-6780 selfdestruct, EIP-7702 & precompiles. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* void mako_evm_host_init(
 *     EvmHost *host, EvmHostVtable *vt, EvmState *st, EvmEnv *env,
 *     void *arena, u64 arena_cap). Populates EvmHost and all 16 EvmHostVtable slots. */
FN_BEGIN mako_evm_host_init
    stp     x2, x1,  [x0, #EVM_H_STATE_PTR]
    stp     x3, x4,  [x0, #EVM_H_ENV_PTR]
    stp     xzr, x5, [x0, #EVM_H_ARENA_OFF]
    stp     xzr, xzr, [x0, #EVM_H_CODE_ARENA]
    movz    x6, #0x4240
    movk    x6, #0x000F, lsl #16             // default max_steps = 1_000_000
    stp     xzr, x6, [x0, #EVM_H_CODE_CAP]
    stp     xzr, xzr, [x0, #EVM_H_CUR_CALLER]
    stp     xzr, xzr, [x0, #EVM_H_CUR_VAL]
    stp     xzr, xzr, [x0, #(EVM_H_CUR_VAL + 16)]

    ADR_PAGE(x7, SYM(mako_evm_host_sload))
    ADD_PAGEOFF(x7, SYM(mako_evm_host_sload))
    ADR_PAGE(x8, SYM(mako_evm_host_sstore))
    ADD_PAGEOFF(x8, SYM(mako_evm_host_sstore))
    stp     x7, x8, [x1, #EVM_HVT_SLOAD]
    ADR_PAGE(x7, SYM(mako_evm_host_tload))
    ADD_PAGEOFF(x7, SYM(mako_evm_host_tload))
    ADR_PAGE(x8, SYM(mako_evm_host_tstore))
    ADD_PAGEOFF(x8, SYM(mako_evm_host_tstore))
    stp     x7, x8, [x1, #EVM_HVT_TLOAD]
    ADR_PAGE(x7, SYM(mako_evm_host_balance))
    ADD_PAGEOFF(x7, SYM(mako_evm_host_balance))
    ADR_PAGE(x8, SYM(mako_evm_host_extcodesize))
    ADD_PAGEOFF(x8, SYM(mako_evm_host_extcodesize))
    stp     x7, x8, [x1, #EVM_HVT_BALANCE]
    ADR_PAGE(x7, SYM(mako_evm_host_extcodehash))
    ADD_PAGEOFF(x7, SYM(mako_evm_host_extcodehash))
    ADR_PAGE(x8, SYM(mako_evm_host_extcodecopy))
    ADD_PAGEOFF(x8, SYM(mako_evm_host_extcodecopy))
    stp     x7, x8, [x1, #EVM_HVT_EXTCODEHASH]
    ADR_PAGE(x7, SYM(mako_evm_host_blockhash))
    ADD_PAGEOFF(x7, SYM(mako_evm_host_blockhash))
    ADR_PAGE(x8, SYM(mako_evm_host_log))
    ADD_PAGEOFF(x8, SYM(mako_evm_host_log))
    stp     x7, x8, [x1, #EVM_HVT_BLOCKHASH]
    ADR_PAGE(x7, SYM(mako_evm_host_selfdestruct))
    ADD_PAGEOFF(x7, SYM(mako_evm_host_selfdestruct))
    ADR_PAGE(x8, SYM(mako_evm_host_call))
    ADD_PAGEOFF(x8, SYM(mako_evm_host_call))
    stp     x7, x8, [x1, #EVM_HVT_SELFDESTRUCT]
    ADR_PAGE(x7, SYM(mako_evm_host_create))
    ADD_PAGEOFF(x7, SYM(mako_evm_host_create))
    ADR_PAGE(x8, SYM(mako_evm_host_warm_acct))
    ADD_PAGEOFF(x8, SYM(mako_evm_host_warm_acct))
    stp     x7, x8, [x1, #EVM_HVT_CREATE]
    ADR_PAGE(x7, SYM(mako_evm_host_keccak))
    ADD_PAGEOFF(x7, SYM(mako_evm_host_keccak))
    ADR_PAGE(x8, SYM(mako_evm_host_account_load))
    ADD_PAGEOFF(x8, SYM(mako_evm_host_account_load))
    stp     x7, x8, [x1, #EVM_HVT_KECCAK256]
    ret
FN_END mako_evm_host_init

/* void mako_evm_host_bind_code_arena(EvmHost *host, void *code_arena, u64 code_cap). */
FN_BEGIN mako_evm_host_bind_code_arena
    stp     x1, xzr, [x0, #EVM_H_CODE_ARENA]
    str     x2, [x0, #EVM_H_CODE_CAP]
    ret
FN_END mako_evm_host_bind_code_arena

/* void mako_evm_log_set_meta(EvmLogEntry *e, u64 ntopics, const u8 *data, u64 dlen). */
FN_BEGIN mako_evm_log_set_meta
    str     x1, [x0, #EVM_LE_NTOPICS]
    stp     x2, x3, [x0, #EVM_LE_DATA_PTR]
    ret
FN_END mako_evm_log_set_meta

/* void mako_evm_host_set_arena_ctx(EvmHost *h, const u8 *caller, const u8 *addr, u64 off). */
FN_BEGIN mako_evm_host_set_arena_ctx
    stp     x1, x2, [x0, #EVM_H_CUR_CALLER]
    str     x3, [x0, #EVM_H_ARENA_OFF]
    ret
FN_END mako_evm_host_set_arena_ctx

/* void mako_evm_call_res_fail(EvmCallResult *res, u64 status, u64 gas_used). */
FN_BEGIN mako_evm_call_res_fail
    stp     x1, x2, [x0, #EVM_CRES_STATUS]
    stp     xzr, xzr, [x0, #EVM_CRES_GAS_REFUND]
    ret
FN_END mako_evm_call_res_fail

/* void mako_evm_call_res_clear_out(EvmCallResult *res). */
FN_BEGIN mako_evm_call_res_clear_out
    str     xzr, [x0, #EVM_CRES_OUT_LEN]
    ret
FN_END mako_evm_call_res_clear_out

/* void mako_evm_child_read_result(
 *     const EvmFrame *child, u64 child_gas, u8 *out_ptr, u64 out_cap, EvmCallResult *res). */
FN_BEGIN mako_evm_child_read_result
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // child frame
    mov     x20, x1                          // child_gas
    mov     x21, x4                          // res_out
    ldr     x22, [x19, #EVM_F_OUT_LEN]
    cmp     x22, x3
    csel    x5, x22, x3, lo                  // copy_len = min(out_len, out_cap)
    cbz     x5, .Lcrr_store
    mov     x0, x2                           // out_ptr
    ldr     x1, [x19, #EVM_F_MEM_PTR]
    ldr     x6, [x19, #EVM_F_OUT_OFF]
    add     x1, x1, x6
    mov     x2, x5
    bl      SYM(mako_bytes_copy)
.Lcrr_store:
    ldr     x1, [x19, #EVM_F_STATUS]
    ldr     x3, [x19, #EVM_F_GAS_REM]
    subs    x2, x20, x3
    csel    x2, xzr, x2, lo                  // gas_used
    ldr     x3, [x19, #EVM_F_GAS_REFUND]
    cmp     x1, #EVM_STATUS_REVERT
    csel    x3, xzr, x3, hs                  // reverted/failed child contributes 0 refund
    mov     x4, x22                          // out_len
    mov     x5, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x1, x2, [x5, #EVM_CRES_STATUS]
    stp     x3, x4, [x5, #EVM_CRES_GAS_REFUND]
    ret
FN_END mako_evm_child_read_result

/* i64 mako_evm_host_resolve_code(
 *     EvmHost *host, const u8 target[20], u64 spec_id, EvmAccountInfo *acct_out).
 * Loads target account and resolves single-hop EIP-7702 delegation on Isthmus+. */
FN_BEGIN mako_evm_host_resolve_code
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x2                          // spec_id
    mov     x21, x3                          // acct_out
    mov     x2, x21
    bl      SYM(mako_evm_host_account_load)
    cbnz    x0, .Lhrc2_done
    cmp     x20, #EVM_SPEC_ISTHMUS
    b.lo    .Lhrc2_ok
    ldp     x0, x1, [x21, #EVM_AI_CODE_PTR]
    add     x2, sp, #48                      // del_addr[20]
    bl      SYM(mako_evm_eip7702_parse)
    cbz     x0, .Lhrc2_ok
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x21
    bl      SYM(mako_evm_host_account_load)
    b       .Lhrc2_done
.Lhrc2_ok:
    mov     x0, #MAKO_OK
.Lhrc2_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_host_resolve_code

/* u64 mako_evm_state_has_nonzero_storage(const EvmState *st, const u8 addr[20]) -> 0 or 1.
 * EIP-7610: returns 1 iff addr has any storage slot with non-zero current value. */
FN_BEGIN mako_evm_state_has_nonzero_storage
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    ldr     x19, [x0, #EVM_ST_SLOTS_PTR]
    ldr     x20, [x0, #EVM_ST_SLOTS_LEN]
    mov     x21, x1                          // addr
    mov     x22, #0                          // i
    mov     x23, #0                          // found
.Lhnz_loop:
    cmp     x22, x20
    b.hs    .Lhnz_done
    add     x0, x19, x22, lsl #7
    mov     x1, x21
    bl      SYM(mako_addr_eq)
    cbz     x0, .Lhnz_next
    add     x0, x19, x22, lsl #7
    add     x0, x0, #EVM_SE_CURRENT
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lhnz_next
    mov     x23, #1
    b       .Lhnz_done
.Lhnz_next:
    add     x22, x22, #1
    b       .Lhnz_loop
.Lhnz_done:
    mov     x0, x23
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_has_nonzero_storage

/* i64 mako_evm_acct_can_create(const EvmAcctEntry *ae, u64 *old_flags_out) -> OK | INVALID. */
FN_BEGIN mako_evm_acct_can_create
    ldr     x2, [x0, #EVM_AE_NONCE]
    ldr     x3, [x0, #EVM_AE_CODE_LEN]
    orr     x2, x2, x3
    cbnz    x2, .Lacc_collide
    ldr     x4, [x0, #EVM_AE_FLAGS]
    str     x4, [x1]
    mov     x0, #MAKO_OK
    ret
.Lacc_collide:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_acct_can_create

/* i64 mako_evm_state_prepare_create(
 *     EvmState *st, const u8 caller[20], const U256 *val, u64 *old_nonce_out).
 * Yellow Paper CREATE pre-check: verifies nonce < UINT64_MAX & balance >= val, then bumps
 * caller nonce (journaled) and returns old_nonce. */
FN_BEGIN mako_evm_state_prepare_create
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                          // st
    mov     x20, x2                          // val
    mov     x21, x3                          // old_nonce_out
    add     x2, sp, #56
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lspc_done
    ldr     x22, [sp, #56]
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x4, x3, x22, lsl #7
    ldr     x23, [x4, #EVM_AE_NONCE]
    cmp     x23, #-1
    b.eq    .Lspc_inv
    add     x0, x4, #EVM_AE_BALANCE
    mov     x1, x20
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.lt    .Lspc_inv
    mov     x0, x19
    mov     x1, #EVM_JK_NONCE
    mov     x2, x22
    mov     x3, x23
    mov     x4, #0
    bl      SYM(mako_evm_journal_push_u64)
    cbnz    x0, .Lspc_done
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x3, x22, lsl #7
    bl      SYM(mako_evm_acct_bump_nonce)
    mov     x1, x23
    mov     x2, x21
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lspc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lspc_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_state_prepare_create

/* i64 mako_evm_state_claim_created(EvmState *st, const u8 addr[20], u64 *idx_out).
 * Enforces EIP-684 (nonce/code) + EIP-7610 (non-empty storage) collision, journals
 * old nonce & flags before mutating ae so REVERT restores pre-existing accounts. */
FN_BEGIN mako_evm_state_claim_created
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // st
    mov     x20, x2                          // idx_out
    mov     x22, x1                          // addr
    /* [sp,#48]=idx, [sp,#56]=old_flags. */
    bl      SYM(mako_evm_state_has_nonzero_storage)
    cbnz    x0, .Lscc_collide
    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #48
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lscc_done
    ldr     x21, [sp, #48]
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x3, x21, lsl #7
    add     x1, sp, #56
    bl      SYM(mako_evm_acct_can_create)
    cbnz    x0, .Lscc_done
    mov     x0, x19
    mov     x1, #EVM_JK_NONCE
    mov     x2, x21
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_evm_journal_push_u64)
    cbnz    x0, .Lscc_done
    mov     x0, x19
    mov     x1, #EVM_JK_ACCT_FLAGS
    mov     x2, x21
    ldr     x3, [sp, #56]
    mov     x4, #0
    bl      SYM(mako_evm_journal_push_u64)
    cbnz    x0, .Lscc_done
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x3, x21, lsl #7
    bl      SYM(mako_evm_acct_init_created)
    cbnz    x0, .Lscc_done
    mov     x1, x21
    mov     x2, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lscc_collide:
    mov     x0, #MAKO_ERR_INVALID
.Lscc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_state_claim_created

/* Thin forwarding adapters from EvmHost *ctx -> EvmState *st. */
FN_BEGIN mako_evm_host_sload
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #EVM_H_STATE_PTR]
    bl      SYM(mako_evm_state_sload)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_host_sload

FN_BEGIN mako_evm_host_sstore
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #EVM_H_STATE_PTR]
    bl      SYM(mako_evm_state_sstore)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_host_sstore

FN_BEGIN mako_evm_host_tload
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #EVM_H_STATE_PTR]
    bl      SYM(mako_evm_state_tload)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_host_tload

FN_BEGIN mako_evm_host_tstore
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #EVM_H_STATE_PTR]
    bl      SYM(mako_evm_state_tstore)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_host_tstore

FN_BEGIN mako_evm_host_warm_acct
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x0, [x0, #EVM_H_STATE_PTR]
    bl      SYM(mako_evm_state_warm_acct)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_host_warm_acct

FN_BEGIN mako_evm_host_keccak
    /* void (ctx, const u8 *data, u64 len, u8 hash_out[32]) */
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x3
    bl      SYM(mako_keccak256)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_host_keccak

FN_BEGIN mako_evm_host_blockhash
    /* i64 (ctx, u64 bnum, u8 hash_out[32]) */
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_host_blockhash

/* void mako_evm_host_read_acct_info(const EvmAcctEntry *ae, u64 is_cold, EvmAccountInfo *out). */
FN_BEGIN mako_evm_host_read_acct_info
    ldp     x3, x4, [x0, #EVM_AE_BALANCE]
    ldp     x5, x6, [x0, #(EVM_AE_BALANCE + 16)]
    stp     x3, x4, [x2, #EVM_AI_BALANCE]
    stp     x5, x6, [x2, #(EVM_AI_BALANCE + 16)]
    orr     x7, x3, x4
    orr     x7, x7, x5
    orr     x7, x7, x6
    ldr     x8, [x0, #EVM_AE_NONCE]
    ldp     x9, x10, [x0, #EVM_AE_CODE_PTR]
    str     x8, [x2, #EVM_AI_NONCE]
    stp     x9, x10, [x2, #EVM_AI_CODE_PTR]
    str     x1, [x2, #EVM_AI_IS_COLD]
    orr     x7, x7, x8
    orr     x7, x7, x10                      // empty iff bal==0 && nonce==0 && code_len==0
    cmp     x7, #0
    cset    x11, eq
    ldr     x12, [x0, #EVM_AE_FLAGS]
    stp     x11, x12, [x2, #EVM_AI_IS_EMPTY]
    ret
FN_END mako_evm_host_read_acct_info

/* i64 mako_evm_host_account_load(EvmHost *host, const u8 addr[20], EvmAccountInfo *out). */
FN_BEGIN mako_evm_host_account_load
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    ldr     x19, [x0, #EVM_H_STATE_PTR]
    mov     x20, x1                          // addr
    mov     x21, x2                          // out
    /* is_cold=[sp,#48] */
    mov     x0, x19
    add     x2, sp, #48
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Lhal_done
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_state_find_acct)
    cmp     x0, #0
    b.lt    .Lhal_done
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x3, x0, lsl #7
    ldr     x1, [sp, #48]
    mov     x2, x21
    bl      SYM(mako_evm_host_read_acct_info)
    mov     x0, #MAKO_OK
.Lhal_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_host_account_load

/* i64 mako_evm_host_balance(EvmHost *host, const u8 addr[20], U256 *bal_out, u64 *cold_out). */
FN_BEGIN mako_evm_host_balance
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                          // bal_out
    mov     x20, x3                          // cold_out
    /* info=[sp,#32..111] */
    add     x2, sp, #32
    bl      SYM(mako_evm_host_account_load)
    cbnz    x0, .Lhb_done
    mov     x0, x19
    add     x1, sp, #(32 + EVM_AI_BALANCE)
    bl      SYM(mako_evm_u256_copy)
    ldr     x1, [sp, #(32 + EVM_AI_IS_COLD)]
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lhb_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_evm_host_balance

/* i64 mako_evm_host_extcodesize(EvmHost *host, const u8 addr[20], u64 *sz, u64 *cold). */
FN_BEGIN mako_evm_host_extcodesize
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2
    mov     x20, x3
    add     x2, sp, #32
    bl      SYM(mako_evm_host_account_load)
    cbnz    x0, .Lhes_done
    ldr     x1, [sp, #(32 + EVM_AI_CODE_LEN)]
    ldr     x2, [sp, #(32 + EVM_AI_IS_COLD)]
    mov     x3, x19
    mov     x4, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    str     x1, [x3]
    str     x2, [x4]
    mov     x0, #MAKO_OK
    ret
.Lhes_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_evm_host_extcodesize

/* i64 mako_evm_host_extcodehash(EvmHost *host, const u8 addr[20], u8 h[32], u64 *cold). */
FN_BEGIN mako_evm_host_extcodehash
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2                          // hash_out
    mov     x20, x3                          // cold_out
    add     x2, sp, #32
    bl      SYM(mako_evm_host_account_load)
    cbnz    x0, .Lheh_done
    ldr     x3, [sp, #(32 + EVM_AI_IS_EMPTY)]
    cbnz    x3, .Lheh_empty
    mov     x0, x19
    ldr     x1, [sp, #(32 + EVM_AI_CODE_PTR)]
    ldr     x2, [sp, #(32 + EVM_AI_CODE_LEN)]
    bl      SYM(mako_keccak256)
    b       .Lheh_ok
.Lheh_empty:
    mov     x0, x19
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
.Lheh_ok:
    ldr     x1, [sp, #(32 + EVM_AI_IS_COLD)]
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lheh_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_evm_host_extcodehash

/* i64 mako_evm_host_extcodecopy(
 *     EvmHost *host, const u8 addr[20], u8 *dst, u64 off, u64 len, u64 *cold). */
FN_BEGIN mako_evm_host_extcodecopy
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x2                          // dst
    mov     x20, x3                          // off
    mov     x21, x4                          // len
    mov     x22, x5                          // cold
    add     x2, sp, #48
    bl      SYM(mako_evm_host_account_load)
    cbnz    x0, .Lhec_done
    mov     x0, x19
    ldr     x1, [sp, #(48 + EVM_AI_CODE_PTR)]
    ldr     x2, [sp, #(48 + EVM_AI_CODE_LEN)]
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_evm_copy_padded)
    ldr     x1, [sp, #(48 + EVM_AI_IS_COLD)]
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lhec_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_evm_host_extcodecopy

/* i64 mako_evm_host_log(
 *     EvmHost *host, const u8 addr[20], const u8 *topics, u64 ntopics,
 *     const u8 *data, u64 dlen). Records journal undo entry and appends EvmLogEntry. */
FN_BEGIN mako_evm_host_log
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    ldr     x19, [x0, #EVM_H_STATE_PTR]
    mov     x20, x1                          // addr
    mov     x21, x2                          // topics
    mov     x22, x3                          // ntopics
    mov     x23, x4                          // data
    mov     x24, x5                          // dlen

    ldr     x3, [x19, #EVM_ST_LOGS_LEN]
    ldr     x4, [x19, #EVM_ST_LOGS_CAP]
    cmp     x3, x4
    b.hs    .Lhl_full

    mov     x0, x19
    mov     x1, #EVM_JK_LOG_LEN
    mov     x2, #0
    mov     x4, #0
    bl      SYM(mako_evm_journal_push_u64)
    cbnz    x0, .Lhl_done

    ldr     x2, [x19, #EVM_ST_LOGS_LEN]
    ldr     x4, [x19, #EVM_ST_LOGS_PTR]
    add     x0, x4, x2, lsl #8               // entry = logs_ptr + logs_len * 256
    str     x0, [sp, #64]
    mov     x1, x20
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)

    ldr     x0, [sp, #64]
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_evm_log_set_meta)
    cbz     x22, .Lhl_inc
    cmp     x22, #4
    mov     x3, #4
    csel    x22, x3, x22, hi
    ldr     x0, [sp, #64]
    add     x0, x0, #EVM_LE_TOPICS
    mov     x1, x21
    lsl     x2, x22, #5
    bl      SYM(mako_bytes_copy)

.Lhl_inc:
    ldr     x2, [x19, #EVM_ST_LOGS_LEN]
    add     x2, x2, #1
    mov     x3, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x3, #EVM_ST_LOGS_LEN]
    mov     x0, #MAKO_OK
    ret
.Lhl_full:
    mov     x0, #MAKO_ERR_FULL
.Lhl_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_host_log

/* i64 mako_evm_host_transfer(
 *     EvmHost *host, const u8 from[20], const u8 to[20], const U256 *val).
 * Atomic journaled ETH transfer (returns MAKO_ERR_UNDERFLOW if balance < val). */
FN_BEGIN mako_evm_host_transfer
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    ldr     x19, [x0, #EVM_H_STATE_PTR]
    mov     x20, x1                          // from
    mov     x21, x2                          // to
    mov     x22, x3                          // val

    mov     x0, x22
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lht_ok

    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64                      // from_idx
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lht_done
    ldr     x23, [sp, #64]

    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #72                      // to_idx
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lht_done
    ldr     x24, [sp, #72]

    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x3, x23, lsl #7
    add     x0, x0, #EVM_AE_BALANCE
    mov     x1, x22
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.lt    .Lht_udf
    cmp     x23, x24
    b.eq    .Lht_ok                          // self-transfer or CALLCODE balance check: no-op

    /* Journal old balances before mutating. */
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x3, x4, x23, lsl #7
    add     x3, x3, #EVM_AE_BALANCE
    mov     x0, x19
    mov     x1, #EVM_JK_BALANCE
    mov     x2, x23
    bl      SYM(mako_evm_journal_push)
    cbnz    x0, .Lht_done

    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x3, x4, x24, lsl #7
    add     x3, x3, #EVM_AE_BALANCE
    mov     x0, x19
    mov     x1, #EVM_JK_BALANCE
    mov     x2, x24
    bl      SYM(mako_evm_journal_push)
    cbnz    x0, .Lht_done

    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x4, x23, lsl #7
    add     x0, x0, #EVM_AE_BALANCE
    mov     x1, x0
    mov     x2, x22
    bl      SYM(mako_u256_sub)

    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x4, x24, lsl #7
    add     x0, x0, #EVM_AE_BALANCE
    mov     x1, x0
    mov     x2, x22
    bl      SYM(mako_u256_add)

.Lht_ok:
    mov     x0, #MAKO_OK
    b       .Lht_done
.Lht_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lht_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_host_transfer

/* i64 mako_evm_state_mark_selfdestruct(EvmState *st, const u8 addr[20]) -> MAKO_OK or err.
 * Per EIP-6780: if acct has EVM_AF_CREATED set, journal old flags and set EVM_AF_SELFDESTRUCT. */
FN_BEGIN mako_evm_state_mark_selfdestruct
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          // st
    add     x2, sp, #32                      // idx_out
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lsms_done
    ldr     x20, [sp, #32]                   // idx
    ldr     x2, [x19, #EVM_ST_ACCTS_PTR]
    add     x3, x2, x20, lsl #7
    ldr     x4, [x3, #EVM_AE_FLAGS]
    tst     x4, #EVM_AF_CREATED
    b.eq    .Lsms_ok
    tst     x4, #EVM_AF_SELFDESTRUCT
    b.ne    .Lsms_ok
    str     x4, [sp, #40]                    // save old_flags
    mov     x0, x19
    mov     x1, #EVM_JK_ACCT_FLAGS
    mov     x2, x20
    mov     x3, x4
    bl      SYM(mako_evm_journal_push_u64)
    cbnz    x0, .Lsms_done
    ldr     x2, [x19, #EVM_ST_ACCTS_PTR]
    add     x3, x2, x20, lsl #7
    ldr     x4, [sp, #40]
    orr     x4, x4, #EVM_AF_SELFDESTRUCT
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x4, [x3, #EVM_AE_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lsms_ok:
    mov     x0, #MAKO_OK
.Lsms_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_state_mark_selfdestruct

/* i64 mako_evm_host_burn_balance(EvmHost *host, const u8 addr[20]) -> MAKO_OK | FULL.
 * EIP-6780: journals old balance and zeroes addr's balance when same-tx created contract
 * self-destructs with beneficiary == self. */
FN_BEGIN mako_evm_host_burn_balance
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ldr     x19, [x0, #EVM_H_STATE_PTR]      // st
    mov     x0, x19
    add     x2, sp, #32                      // idx_out
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lhbb_done
    ldr     x20, [sp, #32]                   // idx
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x3, x4, x20, lsl #7
    add     x3, x3, #EVM_AE_BALANCE
    mov     x0, x19
    mov     x1, #EVM_JK_BALANCE
    mov     x2, x20
    bl      SYM(mako_evm_journal_push)
    cbnz    x0, .Lhbb_done
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x3, x4, x20, lsl #7
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     xzr, xzr, [x3, #EVM_AE_BALANCE]
    stp     xzr, xzr, [x3, #(EVM_AE_BALANCE + 16)]
    mov     x0, #MAKO_OK
    ret
.Lhbb_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_host_burn_balance

/* i64 mako_evm_host_selfdestruct(
 *     EvmHost *host, const u8 addr[20], const u8 benef[20], EvmSelfdestructInfo *sd_out). */
FN_BEGIN mako_evm_host_selfdestruct
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x1                          // addr
    mov     x21, x2                          // benef
    mov     x22, x3                          // sd_out
    /* self_info=[sp,#48..127], ben_info=[sp,#128..207] */

    add     x2, sp, #48
    bl      SYM(mako_evm_host_account_load)
    cbnz    x0, .Lhsd_done
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #128
    bl      SYM(mako_evm_host_account_load)
    cbnz    x0, .Lhsd_done

    add     x0, sp, #(48 + EVM_AI_BALANCE)
    bl      SYM(mako_u256_is_zero)
    eor     x4, x0, #1                       // has_balance
    str     x4, [sp, #208]

    /* EIP-6780: same-tx created contract with benef == self burns balance immediately. */
    ldr     x5, [sp, #(48 + EVM_AI_FLAGS)]
    tst     x5, #EVM_AF_CREATED
    b.eq    .Lhsd_xfer
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_addr_eq)
    cbz     x0, .Lhsd_xfer
    ldr     x4, [sp, #208]
    cbz     x4, .Lhsd_mark
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_host_burn_balance)
    cbnz    x0, .Lhsd_done
    b       .Lhsd_mark
.Lhsd_xfer:
    /* Transfer full balance from addr -> benef (journaled). */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #(48 + EVM_AI_BALANCE)
    bl      SYM(mako_evm_host_transfer)
    cbnz    x0, .Lhsd_done
.Lhsd_mark:
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    mov     x1, x20
    bl      SYM(mako_evm_state_mark_selfdestruct)
    cbnz    x0, .Lhsd_done

    ldr     x2, [sp, #(128 + EVM_AI_IS_COLD)]
    ldr     x3, [sp, #(128 + EVM_AI_IS_EMPTY)]
    ldr     x4, [sp, #208]
    ldr     x5, [sp, #(48 + EVM_AI_FLAGS)]
    tst     x5, #EVM_AF_CREATED
    cset    x5, ne
    mov     x6, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    stp     x2, x3, [x6, #EVM_SD_IS_COLD]
    stp     x4, x5, [x6, #EVM_SD_HAS_BALANCE]
    mov     x0, #MAKO_OK
    ret
.Lhsd_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_evm_host_selfdestruct

/* void mako_evm_host_attach_child(
 *     EvmFrame *frame, EvmHost *host, const EvmChildSpec *cs, u8 *base).
 * Wires code, jumpdest, rd, host_vt, host_ctx, env, depth onto an initialized child frame. */
FN_BEGIN mako_evm_host_attach_child
    ldp     x4, x5, [x2, #EVM_CS_CODE_PTR]
    stp     x4, x5, [x0, #EVM_F_CODE_PTR]
    movz    x6, #EVM_CHILD_OFF_JD
    add     x6, x3, x6
    str     x6, [x0, #EVM_F_JUMPDEST]
    movz    x6, #EVM_CHILD_OFF_RD
    add     x6, x3, x6
    str     x6, [x0, #EVM_F_RD_PTR]
    mov     x6, #EVM_CHILD_RD_CAP
    str     x6, [x0, #EVM_F_RD_CAP]
    ldr     x6, [x1, #EVM_H_VT_PTR]
    stp     x6, x1, [x0, #EVM_F_HOST_VT]
    ldr     x6, [x1, #EVM_H_ENV_PTR]
    str     x6, [x0, #EVM_F_ENV_PTR]
    ldr     x6, [x2, #EVM_CS_DEPTH]
    str     x6, [x0, #EVM_F_DEPTH]
    ret
FN_END mako_evm_host_attach_child

/* void mako_evm_host_build_child_frame(EvmHost *host, const EvmChildSpec *cs, u8 *base). */
FN_BEGIN mako_evm_host_build_child_frame
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x1                          // cs
    mov     x21, x2                          // base
    mov     x0, x21
    add     x1, x21, #EVM_CHILD_OFF_STACK
    movz    x2, #EVM_CHILD_OFF_MEM
    add     x2, x21, x2
    mov     x3, #EVM_CHILD_MEM_CAP
    ldr     x4, [x20, #EVM_CS_GAS]
    ldr     x5, [x20, #EVM_CS_SPEC_ID]
    bl      SYM(mako_evm_frame_init)
    mov     x0, x21
    add     x1, x20, #EVM_CS_CALLER
    add     x2, x20, #EVM_CS_ADDR
    add     x3, x20, #EVM_CS_VALUE
    ldp     x4, x5, [x20, #EVM_CS_IN_PTR]
    ldr     x6, [x20, #EVM_CS_FLAGS]
    bl      SYM(mako_evm_frame_set_call_ctx)
    mov     x0, x21
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_evm_host_attach_child)
    ldp     x0, x1, [x20, #EVM_CS_CODE_PTR]
    movz    x2, #EVM_CHILD_OFF_JD
    add     x2, x21, x2
    mov     x3, #EVM_CHILD_JD_CAP
    bl      SYM(mako_evm_analyze_jumpdests)
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_host_build_child_frame

/* i64 mako_evm_host_run_child(
 *     EvmHost *host, const EvmChildSpec *cs, EvmCallResult *res_out). */
FN_BEGIN mako_evm_host_run_child
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x22, [x19, #EVM_H_ARENA_OFF]
    movz    x3, #EVM_CHILD_ARENA_STRIDE
    adds    x4, x22, x3
    b.cs    .Lhrc_full
    ldr     x5, [x19, #EVM_H_ARENA_CAP]
    cmp     x4, x5
    b.hi    .Lhrc_full
    str     x22, [sp, #64]
    ldr     x23, [x19, #EVM_H_ARENA_PTR]
    add     x23, x23, x22
    ldp     x5, x6, [x19, #EVM_H_CUR_CALLER]
    stp     x5, x6, [sp, #72]
    mov     x0, x19
    add     x1, x20, #EVM_CS_CALLER
    add     x2, x20, #EVM_CS_ADDR
    mov     x3, x4                           // new arena_off
    bl      SYM(mako_evm_host_set_arena_ctx)
    add     x0, sp, #88
    add     x1, x19, #EVM_H_CUR_VAL
    bl      SYM(mako_evm_u256_copy)
    add     x0, x19, #EVM_H_CUR_VAL
    add     x1, x20, #EVM_CS_VALUE
    bl      SYM(mako_evm_u256_copy)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_evm_host_build_child_frame)
    mov     x0, x23
    ldr     x1, [x19, #EVM_H_MAX_STEPS]
    bl      SYM(mako_evm_run)
    mov     x0, x23
    ldr     x1, [x20, #EVM_CS_GAS]
    ldp     x2, x3, [x20, #EVM_CS_OUT_PTR]
    mov     x4, x21
    bl      SYM(mako_evm_child_read_result)
    add     x0, x19, #EVM_H_CUR_VAL
    add     x1, sp, #88
    bl      SYM(mako_evm_u256_copy)
    mov     x0, x19
    ldp     x1, x2, [sp, #72]
    ldr     x3, [sp, #64]
    bl      SYM(mako_evm_host_set_arena_ctx)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    mov     x0, #MAKO_OK
    ret
.Lhrc_full:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_evm_host_run_child

/* i64 mako_evm_host_call_precompile(
 *     EvmHost *host, const EvmCallParams *p, u64 pid, EvmCallResult *res_out). */
FN_BEGIN mako_evm_host_call_precompile
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x1                          // p
    mov     x20, x3                          // res_out
    /* pcreq=[sp,#48..111], pcres=[sp,#112..127] */
    str     x2, [sp, #(48 + EVM_PC_ID)]
    ldr     x4, [x19, #EVM_CP_SPEC_ID]
    str     x4, [sp, #(48 + EVM_PC_SPEC_ID)]
    ldp     x4, x5, [x19, #EVM_CP_IN_PTR]
    stp     x4, x5, [sp, #(48 + EVM_PC_IN_PTR)]
    ldr     x4, [x19, #EVM_CP_GAS]
    str     x4, [sp, #(48 + EVM_PC_GAS_LIMIT)]
    ldp     x4, x5, [x19, #EVM_CP_OUT_PTR]
    stp     x4, x5, [sp, #(48 + EVM_PC_OUT_PTR)]
    str     xzr, [sp, #(48 + EVM_PC_EXT_FN)]

    add     x0, sp, #48
    add     x1, sp, #112
    bl      SYM(mako_evm_precompile_exec)
    cbnz    x0, .Lhcp_fail
    ldr     x2, [sp, #(112 + EVM_PCR_GAS_USED)]
    ldr     x4, [sp, #(112 + EVM_PCR_OUT_LEN)]
    mov     x1, #EVM_STATUS_RETURN
    mov     x3, #0
    b       .Lhcp_store
.Lhcp_fail:
    mov     x1, #EVM_STATUS_PRECOMPILE
    ldr     x2, [x19, #EVM_CP_GAS]
    mov     x3, #0
    mov     x4, #0
.Lhcp_store:
    mov     x5, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    stp     x1, x2, [x5, #EVM_CRES_STATUS]
    stp     x3, x4, [x5, #EVM_CRES_GAS_REFUND]
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_host_call_precompile

/* void mako_evm_host_call_build_spec(
 *     const EvmHost *host, const EvmCallParams *p, const EvmAccountInfo *a, EvmChildSpec *cs). */
FN_BEGIN mako_evm_host_call_build_spec
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // host
    mov     x20, x1                          // p
    mov     x21, x2                          // acct
    mov     x22, x3                          // cs
    ldr     x23, [x20, #EVM_CP_KIND]
    cmp     x23, #EVM_CALL_KIND_DELEGATE
    b.eq    .Lcbs_deleg
    ldr     x1, [x19, #EVM_H_CUR_ADDR]
    add     x0, x22, #EVM_CS_CALLER
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x22, #EVM_CS_VALUE
    add     x1, x20, #EVM_CP_VALUE
    bl      SYM(mako_evm_u256_copy)
    cmp     x23, #EVM_CALL_KIND_CALLCODE
    b.eq    .Lcbs_keep_addr
    add     x1, x20, #EVM_CP_TARGET
    b       .Lcbs_addr
.Lcbs_deleg:
    ldr     x1, [x19, #EVM_H_CUR_CALLER]
    add     x0, x22, #EVM_CS_CALLER
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x22, #EVM_CS_VALUE
    add     x1, x19, #EVM_H_CUR_VAL
    bl      SYM(mako_evm_u256_copy)
.Lcbs_keep_addr:
    ldr     x1, [x19, #EVM_H_CUR_ADDR]
.Lcbs_addr:
    add     x0, x22, #EVM_CS_ADDR
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ldp     x2, x3, [x21, #EVM_AI_CODE_PTR]
    ldp     x4, x5, [x20, #EVM_CP_IN_PTR]
    ldp     x6, x7, [x20, #EVM_CP_OUT_PTR]
    ldr     x8, [x20, #EVM_CP_GAS]
    ldr     x9, [x20, #EVM_CP_DEPTH]
    ldr     x10, [x20, #EVM_CP_IS_STATIC]
    ldr     x11, [x20, #EVM_CP_SPEC_ID]
    mov     x0, x22
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x2, x3, [x0, #EVM_CS_CODE_PTR]
    stp     x4, x5, [x0, #EVM_CS_IN_PTR]
    stp     x6, x7, [x0, #EVM_CS_OUT_PTR]
    stp     x8, x9, [x0, #EVM_CS_GAS]
    stp     x10, x11, [x0, #EVM_CS_FLAGS]
    ret
FN_END mako_evm_host_call_build_spec

/* i64 mako_evm_host_call(EvmHost *host, const EvmCallParams *p, EvmCallResult *res_out). */
FN_BEGIN mako_evm_host_call
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    bl      SYM(mako_evm_journal_checkpoint)
    mov     x22, x0
    ldr     x3, [x20, #EVM_CP_KIND]
    cmp     x3, #EVM_CALL_KIND_CALLCODE
    b.hi    .Lhc_chk_pc
    mov     x0, x19
    ldr     x1, [x19, #EVM_H_CUR_ADDR]
    add     x2, x20, #EVM_CP_TARGET
    csel    x2, x1, x2, eq                   // CALLCODE checks cur_addr >= val without moving ETH
    add     x3, x20, #EVM_CP_VALUE
    bl      SYM(mako_evm_host_transfer)
    cbnz    x0, .Lhc_transfer_fail
.Lhc_chk_pc:
    add     x0, x20, #EVM_CP_TARGET
    ldr     x1, [x20, #EVM_CP_SPEC_ID]
    bl      SYM(mako_evm_precompile_id)
    cbz     x0, .Lhc_contract
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    mov     x3, x21
    bl      SYM(mako_evm_host_call_precompile)
    b       .Lhc_settle
.Lhc_contract:
    mov     x0, x19
    add     x1, x20, #EVM_CP_TARGET
    ldr     x2, [x20, #EVM_CP_SPEC_ID]
    add     x3, sp, #64
    bl      SYM(mako_evm_host_resolve_code)
    cbnz    x0, .Lhc_done
    ldr     x2, [sp, #(64 + EVM_AI_CODE_LEN)]
    cbz     x2, .Lhc_empty_ok
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #144
    bl      SYM(mako_evm_host_call_build_spec)
    mov     x0, x19
    add     x1, sp, #144
    mov     x2, x21
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lhc_done
.Lhc_settle:
    ldr     x2, [x21, #EVM_CRES_STATUS]
    cmp     x2, #EVM_STATUS_REVERT
    b.lo    .Lhc_ok
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    mov     x1, x22
    bl      SYM(mako_evm_journal_revert)
.Lhc_ok:
    mov     x0, #MAKO_OK
    b       .Lhc_done
.Lhc_empty_ok:
    mov     x1, #EVM_STATUS_STOP
    b       .Lhc_short_ret
.Lhc_transfer_fail:
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    mov     x1, x22
    bl      SYM(mako_evm_journal_revert)
    mov     x1, #EVM_STATUS_REVERT
.Lhc_short_ret:
    mov     x0, x21
    mov     x2, #0
    bl      SYM(mako_evm_call_res_fail)
    mov     x0, #MAKO_OK
.Lhc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_evm_host_call

/* void mako_evm_host_create_derive(
 *     const u8 sender[20], const EvmCreateParams *p, u64 nonce, u8 addr_out[20]). */
FN_BEGIN mako_evm_host_create_derive
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // sender
    mov     x20, x1                          // p
    mov     x21, x3                          // addr_out
    /* hash32=[sp,#48..79], salt_be=[sp,#80..111] */
    ldr     x4, [x20, #EVM_CR_IS_CREATE2]
    cbnz    x4, .Lhcd_c2
    mov     x1, x2                           // nonce
    mov     x2, x21
    bl      SYM(mako_evm_create_addr)
    b       .Lhcd_done
.Lhcd_c2:
    add     x0, sp, #48
    ldp     x1, x2, [x20, #EVM_CR_INIT_PTR]
    bl      SYM(mako_keccak256)
    add     x0, sp, #80
    add     x1, x20, #EVM_CR_SALT
    bl      SYM(mako_u256_to_be)
    mov     x0, x19
    add     x1, sp, #80
    add     x2, sp, #48
    mov     x3, x21
    bl      SYM(mako_evm_create2_addr)
.Lhcd_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_host_create_derive

/* i64 mako_evm_acct_init_created(EvmAcctEntry *ae) -> MAKO_OK or MAKO_ERR_INVALID (EIP-684). */
FN_BEGIN mako_evm_acct_init_created
    ldr     x1, [x0, #EVM_AE_NONCE]
    ldr     x2, [x0, #EVM_AE_CODE_LEN]
    orr     x1, x1, x2
    cbnz    x1, .Laic_collide
    mov     x1, #1
    str     x1, [x0, #EVM_AE_NONCE]
    mov     x1, #(EVM_AF_EXISTS | EVM_AF_WARM | EVM_AF_CREATED)
    str     x1, [x0, #EVM_AE_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Laic_collide:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_acct_init_created

/* u64 mako_evm_acct_bump_nonce(EvmAcctEntry *ae) -> old_nonce (increments ae->nonce). */
FN_BEGIN mako_evm_acct_bump_nonce
    ldr     x1, [x0, #EVM_AE_NONCE]
    add     x2, x1, #1
    str     x2, [x0, #EVM_AE_NONCE]
    mov     x0, x1
    ret
FN_END mako_evm_acct_bump_nonce

/* i64 mako_evm_host_create_finish_deploy(
 *     EvmHost *host, const EvmCreateParams *p, u64 new_idx, const u8 new_addr[20],
 *     u8 *code_dst, EvmCallResult *res_out) -> MAKO_OK or MAKO_ERR_OUT_OF_GAS. */
FN_BEGIN mako_evm_host_create_finish_deploy
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // host
    mov     x20, x1                          // p
    mov     x21, x2                          // new_idx
    mov     x22, x3                          // new_addr
    mov     x23, x4                          // code_dst
    mov     x24, x5                          // res_out
    ldr     x2, [x24, #EVM_CRES_STATUS]
    cmp     x2, #EVM_STATUS_RETURN
    b.eq    .Lcfd_has_out
    mov     x0, x24
    bl      SYM(mako_evm_call_res_clear_out)
    mov     x1, #0
    b       .Lcfd_save_len
.Lcfd_has_out:
    ldr     x1, [x24, #EVM_CRES_OUT_LEN]
.Lcfd_save_len:
    str     x1, [sp, #64]                    // deployed_len
    mov     x0, x23
    bl      SYM(mako_evm_validate_deployed_code)
    cbnz    x0, .Lcfd_oog
    ldr     x1, [sp, #64]                    // deployed_len <= 24576 (validated above)
    lsl     x2, x1, #4                       // 16 * len
    add     x2, x2, x1, lsl #3               // 24 * len
    add     x2, x2, x1                       // 25 * len
    lsl     x2, x2, #3                       // 200 * len (shift-add, zero multiplier!)
    ldr     x3, [x24, #EVM_CRES_GAS_USED]
    adds    x3, x3, x2
    b.cs    .Lcfd_oog
    ldr     x4, [x20, #EVM_CR_GAS]
    cmp     x3, x4
    b.hi    .Lcfd_oog
    str     x3, [sp, #72]                    // save updated gas_used on stack
    ldr     x5, [x19, #EVM_H_CODE_OFF]
    ldr     x6, [x19, #EVM_H_CODE_CAP]
    adds    x5, x5, x1
    b.cs    .Lcfd_oog
    cmp     x5, x6
    b.hi    .Lcfd_oog
    add     x0, x24, #EVM_CRES_CREATED_ADDR
    mov     x1, x22
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    mov     x1, #EVM_JK_ACCT_CODE
    mov     x2, x21
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_evm_journal_push_u64)
    cbnz    x0, .Lcfd_oog
    ldr     x1, [sp, #64]                    // deployed_len
    ldr     x7, [sp, #72]                    // updated gas_used
    ldr     x2, [x19, #EVM_H_STATE_PTR]
    ldr     x3, [x2, #EVM_ST_ACCTS_PTR]
    add     x3, x3, x21, lsl #7
    mov     x4, x23                          // code_dst
    ldr     x5, [x19, #EVM_H_CODE_OFF]
    add     x5, x5, x1
    mov     x6, x19
    mov     x8, x24                          // res_out
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x7, [x8, #EVM_CRES_GAS_USED]
    stp     x4, x1, [x3, #EVM_AE_CODE_PTR]
    str     x5, [x6, #EVM_H_CODE_OFF]
    mov     x0, #MAKO_OK
    ret
.Lcfd_oog:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
FN_END mako_evm_host_create_finish_deploy

/* void mako_evm_host_create_build_spec(
 *     const EvmHost *host, const EvmCreateParams *p, const u8 new_addr[20], EvmChildSpec *cs). */
FN_BEGIN mako_evm_host_create_build_spec
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x1                          // p
    mov     x21, x2                          // new_addr
    mov     x22, x3                          // cs
    add     x0, x22, #EVM_CS_CALLER
    ldr     x1, [x19, #EVM_H_CUR_ADDR]
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x22, #EVM_CS_ADDR
    mov     x1, x21
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x22, #EVM_CS_VALUE
    add     x1, x20, #EVM_CR_VALUE
    bl      SYM(mako_evm_u256_copy)
    ldp     x2, x3, [x20, #EVM_CR_INIT_PTR]
    ldr     x4, [x19, #EVM_H_CODE_ARENA]
    ldr     x5, [x19, #EVM_H_CODE_OFF]
    ldr     x6, [x19, #EVM_H_CODE_CAP]
    add     x4, x4, x5
    sub     x6, x6, x5
    ldr     x7, [x20, #EVM_CR_GAS]
    ldr     x8, [x20, #EVM_CR_DEPTH]
    mov     x9, #EVM_FLAG_CREATE
    ldr     x10, [x20, #EVM_CR_SPEC_ID]
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x2, x3, [x0, #EVM_CS_CODE_PTR]
    stp     xzr, xzr, [x0, #EVM_CS_IN_PTR]
    stp     x4, x6, [x0, #EVM_CS_OUT_PTR]
    stp     x7, x8, [x0, #EVM_CS_GAS]
    stp     x9, x10, [x0, #EVM_CS_FLAGS]
    ret
FN_END mako_evm_host_create_build_spec

/* void mako_evm_host_create_copy_revert(
 *     const EvmCreateParams *p, const u8 *src, const EvmCallResult *res).
 * Per EIP-211: copies revert returndata from child staging buffer into parent out_ptr. */
FN_BEGIN mako_evm_host_create_copy_revert
    ldr     x3, [x2, #EVM_CRES_STATUS]
    cmp     x3, #EVM_STATUS_REVERT
    b.ne    .Lccr_ret
    ldr     x3, [x2, #EVM_CRES_OUT_LEN]
    cbz     x3, .Lccr_ret
    ldp     x4, x5, [x0, #EVM_CR_OUT_PTR]    // x4=out_ptr, x5=out_cap
    cbz     x4, .Lccr_ret
    cbz     x5, .Lccr_ret
    cmp     x3, x5
    csel    x2, x3, x5, lo                   // copy_len = min(out_len, out_cap)
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x4                           // dst = p->out_ptr (x1 = src)
    bl      SYM(mako_bytes_copy)
    ldp     x29, x30, [sp], #16
.Lccr_ret:
    ret
FN_END mako_evm_host_create_copy_revert

/* i64 mako_evm_host_create(EvmHost *host, const EvmCreateParams *p, EvmCallResult *res_out). */
FN_BEGIN mako_evm_host_create
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // host
    mov     x20, x1                          // p
    mov     x21, x2                          // res_out
    /* cs=[sp,#64..223], new_addr=[sp,#224..243], idx=[sp,#256], cp=[sp,#264] */
    ldr     x22, [x19, #EVM_H_STATE_PTR]
    ldr     x24, [x19, #EVM_H_CUR_ADDR]
    mov     x0, x22
    mov     x1, x24
    add     x2, x20, #EVM_CR_VALUE
    add     x3, sp, #256                     // old_nonce
    bl      SYM(mako_evm_state_prepare_create)
    cmp     x0, #MAKO_ERR_INVALID
    b.eq    .Lhcr_prefail
    cbnz    x0, .Lhcr_done
    mov     x0, x22
    bl      SYM(mako_evm_journal_checkpoint)
    str     x0, [sp, #264]
    mov     x0, x24
    mov     x1, x20
    ldr     x2, [sp, #256]
    add     x3, sp, #224
    bl      SYM(mako_evm_host_create_derive)
    mov     x0, x22
    add     x1, sp, #224
    add     x2, sp, #256                     // new_idx
    bl      SYM(mako_evm_state_claim_created)
    cbnz    x0, .Lhcr_revert_oog
    ldr     x23, [sp, #256]
    mov     x0, x19
    mov     x1, x24
    add     x2, sp, #224
    add     x3, x20, #EVM_CR_VALUE
    bl      SYM(mako_evm_host_transfer)
    cbnz    x0, .Lhcr_revert_oog
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #224
    add     x3, sp, #64
    bl      SYM(mako_evm_host_create_build_spec)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x21
    bl      SYM(mako_evm_host_run_child)
    cbnz    x0, .Lhcr_done
    ldr     x2, [x21, #EVM_CRES_STATUS]
    cmp     x2, #EVM_STATUS_SELFDESTRUCT
    b.hi    .Lhcr_child_fail
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    add     x3, sp, #224
    ldr     x4, [sp, #(64 + EVM_CS_OUT_PTR)]
    mov     x5, x21
    bl      SYM(mako_evm_host_create_finish_deploy)
    cbz     x0, .Lhcr_done
.Lhcr_revert_oog:
    mov     x0, x21
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    ldr     x2, [x20, #EVM_CR_GAS]
    bl      SYM(mako_evm_call_res_fail)
    b       .Lhcr_revert_child
.Lhcr_child_fail:
    mov     x0, x20
    ldr     x1, [sp, #(64 + EVM_CS_OUT_PTR)]
    mov     x2, x21
    bl      SYM(mako_evm_host_create_copy_revert)
.Lhcr_revert_child:
    mov     x0, x22
    ldr     x1, [sp, #264]
    bl      SYM(mako_evm_journal_revert)
    mov     x0, #MAKO_OK
    b       .Lhcr_done
.Lhcr_prefail:
    mov     x0, x21
    mov     x1, #EVM_STATUS_REVERT
    mov     x2, #0
    bl      SYM(mako_evm_call_res_fail)
    mov     x0, #MAKO_OK
.Lhcr_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_evm_host_create
