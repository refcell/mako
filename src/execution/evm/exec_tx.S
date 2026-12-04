/* End-to-end Cancun + Prague + Base/OP-Stack transaction executor over EvmHost & EvmState.
 * Covers validation, EIP-2930 access lists, EIP-7702 delegations, OP-Stack deposits, top-level
 * CALL/CREATE dispatch, EIP-3529/7623 & Base fee-vault settlement, LogsBloom, and tx reset. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* ============================================================================
 * 1. OP-Stack predeploy addresses & unjournaled tx-level state helpers
 * ============================================================================ */

/* void mako_evm_op_predeploy_addr(u8 out[20], u64 low_byte).
 * Writes canonical OP-Stack predeploy 0x42000000000000000000000000000000000000XX. */
FN_BEGIN mako_evm_op_predeploy_addr
    mov     x2, #0x42
    stp     x2, xzr, [x0, #0]
    str     wzr, [x0, #16]
    strb    w1, [x0, #19]
    ret
FN_END mako_evm_op_predeploy_addr

/* i64 mako_evm_state_add_balance(EvmState *st, const u8 addr[20], const U256 *delta).
 * Credits delta wei to addr (unjournaled tx-level mint/settlement); marks EVM_AF_EXISTS. */
FN_BEGIN mako_evm_state_add_balance
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // st
    mov     x20, x1                          // addr
    mov     x21, x2                          // delta
    mov     x0, x21
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lsab_ok
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lsab_done
    ldr     x22, [sp, #48]
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x3, x3, x22, lsl #7
    add     x0, x3, #EVM_AE_BALANCE
    mov     x1, x0
    mov     x2, x21
    bl      SYM(mako_u256_add)
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x3, x3, x22, lsl #7
    ldr     x4, [x3, #EVM_AE_FLAGS]
    orr     x4, x4, #EVM_AF_EXISTS
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x4, [x3, #EVM_AE_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lsab_ok:
    mov     x0, #MAKO_OK
.Lsab_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_add_balance

/* i64 mako_evm_state_sub_balance(EvmState *st, const u8 addr[20], const U256 *delta).
 * Debits delta wei from addr (unjournaled tx-level fee debit); UNDERFLOW if balance < delta. */
FN_BEGIN mako_evm_state_sub_balance
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // st
    mov     x20, x1                          // addr
    mov     x21, x2                          // delta
    mov     x0, x21
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lssb_ok
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lssb_done
    ldr     x22, [sp, #48]
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x3, x22, lsl #7
    add     x0, x0, #EVM_AE_BALANCE
    mov     x1, x21
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.lt    .Lssb_udf
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x3, x22, lsl #7
    add     x0, x0, #EVM_AE_BALANCE
    mov     x1, x0
    mov     x2, x21
    bl      SYM(mako_u256_sub)
.Lssb_ok:
    mov     x0, #MAKO_OK
    b       .Lssb_done
.Lssb_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lssb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_sub_balance

/* i64 mako_evm_tx_credit_u64(EvmState *st, const u8 addr[20], u64 wei).
 * Credits a u64 wei amount to addr (no-op when wei == 0). */
FN_BEGIN mako_evm_tx_credit_u64
    cbz     x2, .Lcu_zero
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x2, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x2, sp, #16
    bl      SYM(mako_evm_state_add_balance)
    ldp     x29, x30, [sp], #48
    ret
.Lcu_zero:
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_tx_credit_u64

/* i64 mako_evm_tx_credit_u128(EvmState *st, const u8 addr[20], u64 lo, u64 hi).
 * Credits a 128-bit wei amount to addr (no-op when lo == 0 && hi == 0). */
FN_BEGIN mako_evm_tx_credit_u128
    orr     x4, x2, x3
    cbz     x4, .Lcu128_zero
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x2, x3, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x2, sp, #16
    bl      SYM(mako_evm_state_add_balance)
    ldp     x29, x30, [sp], #48
    ret
.Lcu128_zero:
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_tx_credit_u128

/* i64 mako_evm_state_bump_nonce_raw(EvmState *st, const u8 addr[20]).
 * Unjournaled tx-level sender nonce increment (saturating check against UINT64_MAX). */
FN_BEGIN mako_evm_state_bump_nonce_raw
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                          // st
    add     x2, sp, #32
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lbnr_done
    ldr     x1, [sp, #32]
    ldr     x2, [x19, #EVM_ST_ACCTS_PTR]
    add     x2, x2, x1, lsl #7
    ldr     x3, [x2, #EVM_AE_NONCE]
    cmp     x3, #-1
    b.eq    .Lbnr_ovf
    add     x3, x3, #1
    ldr     x4, [x2, #EVM_AE_FLAGS]
    orr     x4, x4, #EVM_AF_EXISTS
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x3, [x2, #EVM_AE_NONCE]
    str     x4, [x2, #EVM_AE_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lbnr_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lbnr_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_state_bump_nonce_raw

/* ============================================================================
 * 2. Post-transaction cleanup: EIP-6780 sweep, EIP-2929 cold reset, EIP-2200 commit
 * ============================================================================ */

/* void mako_evm_state_reset_accts(EvmState *st).
 * Sweeps EIP-6780 selfdestructed accounts and clears per-tx WARM/CREATED flags. */
FN_BEGIN mako_evm_state_reset_accts
    ldr     x1, [x0, #EVM_ST_ACCTS_PTR]
    ldr     x2, [x0, #EVM_ST_ACCTS_LEN]
    mov     x3, #0
.Lra_loop:
    cmp     x3, x2
    b.hs    .Lra_done
    add     x4, x1, x3, lsl #7
    ldr     x5, [x4, #EVM_AE_FLAGS]
    tst     x5, #EVM_AF_SELFDESTRUCT
    b.ne    .Lra_destroy
    and     x5, x5, #~(EVM_AF_WARM | EVM_AF_CREATED)
    str     x5, [x4, #EVM_AE_FLAGS]
    b       .Lra_next
.Lra_destroy:
    stp     xzr, xzr, [x4, #EVM_AE_BALANCE]
    stp     xzr, xzr, [x4, #(EVM_AE_BALANCE + 16)]
    str     xzr, [x4, #EVM_AE_NONCE]
    stp     xzr, xzr, [x4, #EVM_AE_CODE_PTR]
    str     xzr, [x4, #EVM_AE_FLAGS]
.Lra_next:
    add     x3, x3, #1
    b       .Lra_loop
.Lra_done:
    ret
FN_END mako_evm_state_reset_accts

/* void mako_evm_state_reset_slots(EvmState *st).
 * Commits slot current -> original (EIP-2200) and clears per-tx WARM flags (EIP-2929). */
FN_BEGIN mako_evm_state_reset_slots
    ldr     x1, [x0, #EVM_ST_SLOTS_PTR]
    ldr     x2, [x0, #EVM_ST_SLOTS_LEN]
    mov     x3, #0
.Lrs_loop:
    cmp     x3, x2
    b.hs    .Lrs_done
    add     x4, x1, x3, lsl #7
    ldp     x5, x6, [x4, #EVM_SE_CURRENT]
    ldp     x7, x8, [x4, #(EVM_SE_CURRENT + 16)]
    stp     x5, x6, [x4, #EVM_SE_ORIGINAL]
    stp     x7, x8, [x4, #(EVM_SE_ORIGINAL + 16)]
    str     xzr, [x4, #EVM_SE_FLAGS]
    add     x3, x3, #1
    b       .Lrs_loop
.Lrs_done:
    ret
FN_END mako_evm_state_reset_slots

/* void mako_evm_slot_zero_current(EvmSlotEntry *se).
 * Zeroes the 32-byte current value of a storage slot entry. */
FN_BEGIN mako_evm_slot_zero_current
    stp     xzr, xzr, [x0, #EVM_SE_CURRENT]
    stp     xzr, xzr, [x0, #(EVM_SE_CURRENT + 16)]
    ret
FN_END mako_evm_slot_zero_current

/* void mako_evm_state_sweep_sd_slots(EvmState *st).
 * EIP-6780: zeroes current value of every storage slot owned by a selfdestructed account
 * before mako_evm_state_reset_accts clears EVM_AF_SELFDESTRUCT. */
FN_BEGIN mako_evm_state_sweep_sd_slots
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                          // st
    ldr     x20, [x19, #EVM_ST_SLOTS_PTR]    // slots_ptr
    ldr     x21, [x19, #EVM_ST_SLOTS_LEN]    // slots_len
    ldr     x22, [x19, #EVM_ST_ACCTS_PTR]    // accts_ptr
    mov     x23, #0                          // i = 0
.Lsss_loop:
    cmp     x23, x21
    b.hs    .Lsss_done
    mov     x0, x19
    add     x1, x20, x23, lsl #7             // &slots[i].addr (EVM_SE_ADDR == 0)
    bl      SYM(mako_evm_state_find_acct)
    tbnz    x0, #63, .Lsss_next
    add     x2, x22, x0, lsl #7              // &accts[idx]
    ldr     x3, [x2, #EVM_AE_FLAGS]
    tst     x3, #EVM_AF_SELFDESTRUCT
    b.eq    .Lsss_next
    add     x0, x20, x23, lsl #7             // &slots[i]
    bl      SYM(mako_evm_slot_zero_current)
.Lsss_next:
    add     x23, x23, #1
    b       .Lsss_loop
.Lsss_done:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_sweep_sd_slots

/* void mako_evm_state_tx_reset(EvmState *st).
 * Commits transaction state, sweeps selfdestructs, clears transient storage and journal. */
FN_BEGIN mako_evm_state_tx_reset
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_evm_state_sweep_sd_slots)
    mov     x0, x19
    bl      SYM(mako_evm_state_reset_accts)
    mov     x0, x19
    bl      SYM(mako_evm_state_reset_slots)
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     xzr, [x0, #EVM_ST_TRANS_LEN]
    str     xzr, [x0, #EVM_ST_JRN_LEN]
    ret
FN_END mako_evm_state_tx_reset

/* ============================================================================
 * 3. EIP-2929 precompile warming & EIP-2930 RLP access-list warming
 * ============================================================================ */

/* i64 mako_evm_tx_warm_precompiles(EvmState *st, u64 spec_id) -> MAKO_OK | FULL.
 * Warms 0x01..0x09 (always), 0x0a (Ecotone+), 0x0b..0x11 (Isthmus+), 0x100 (Fjord+). */
FN_BEGIN mako_evm_tx_warm_precompiles
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // st
    mov     x20, x1                          // spec_id
    mov     x21, #9
    cmp     x20, #EVM_SPEC_ECOTONE
    mov     x2, #10
    csel    x21, x2, x21, hs
    cmp     x20, #EVM_SPEC_ISTHMUS
    mov     x2, #17
    csel    x21, x2, x21, hs                 // max_id in {9, 10, 17}
    /* addr[20] at [sp,#48..67], cold_out at [sp,#72]. */
    stp     xzr, xzr, [sp, #48]
    str     wzr, [sp, #64]
    mov     x22, #1
.Lwp_loop:
    cmp     x22, x21
    b.hi    .Lwp_p256
    strb    w22, [sp, #67]
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #72
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Lwp_done
    add     x22, x22, #1
    b       .Lwp_loop
.Lwp_p256:
    cmp     x20, #EVM_SPEC_FJORD
    b.lo    .Lwp_ok
    mov     w2, #1
    strb    w2, [sp, #66]
    strb    wzr, [sp, #67]                   // 0x0000...0100 (RIP-7212 P256VERIFY)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, sp, #72
    bl      SYM(mako_evm_state_warm_acct)
    b       .Lwp_done
.Lwp_ok:
    mov     x0, #MAKO_OK
.Lwp_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_tx_warm_precompiles

/* i64 mako_evm_tx_warm_al_keys(EvmState *st, const u8 addr[20], const u8 *kp, u64 kl).
 * Decodes each RLP B256 storage key for addr and warms its slot in EvmState. */
FN_BEGIN mako_evm_tx_warm_al_keys
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          // st
    mov     x20, x1                          // addr
    /* cur=[sp,#32..47], be32=[sp,#48..79], key=[sp,#80..111], val=[sp,#112..143], cold=[sp,#144] */
    stp     x2, x3, [sp, #32]
.Lwak_loop:
    ldr     x2, [sp, #40]
    cbz     x2, .Lwak_ok
    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_b256)
    cbnz    x0, .Lwak_done
    add     x0, sp, #80
    add     x1, sp, #48
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    add     x3, sp, #112
    add     x4, sp, #144
    bl      SYM(mako_evm_state_sload)
    cbnz    x0, .Lwak_done
    b       .Lwak_loop
.Lwak_ok:
    mov     x0, #MAKO_OK
.Lwak_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_evm_tx_warm_al_keys

/* i64 mako_evm_tx_warm_access_list(EvmState *st, const u8 *al_ptr, u64 al_len).
 * Warms all addresses and storage keys from a validated EIP-2930 RLP access-list payload. */
FN_BEGIN mako_evm_tx_warm_access_list
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                          // st
    /* cur=[sp,#32..47], entry(48B)=[sp,#48..95], cold=[sp,#96] */
    stp     x1, x2, [sp, #32]
.Lwal_loop:
    ldr     x2, [sp, #40]
    cbz     x2, .Lwal_ok
    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_access_list_next)
    cbnz    x0, .Lwal_done
    mov     x0, x19
    add     x1, sp, #(48 + AL_ENTRY_ADDR)
    add     x2, sp, #96
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Lwal_done
    mov     x0, x19
    add     x1, sp, #(48 + AL_ENTRY_ADDR)
    ldp     x2, x3, [sp, #(48 + AL_ENTRY_KEYS_PTR)]
    bl      SYM(mako_evm_tx_warm_al_keys)
    cbnz    x0, .Lwal_done
    b       .Lwal_loop
.Lwal_ok:
    mov     x0, #MAKO_OK
.Lwal_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_tx_warm_access_list

/* ============================================================================
 * 4. EIP-7702 authorization recovery & delegation installation
 * ============================================================================ */

/* u64 mako_evm_eip7702_check_low_s(const U256 *s) -> 1 if 0 < s <= secp256k1n/2, else 0. */
FN_BEGIN mako_evm_eip7702_check_low_s
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    orr     x5, x1, x2
    orr     x5, x5, x3
    orr     x5, x5, x4
    cbz     x5, .Lls_bad
    /* HALF_N = (w0=0xDFE92F46681B20A0, w1=0x5D576E7357A4501D, w2=0xFFFFFFFFFFFFFFFF,
     *           w3=0x7FFFFFFFFFFFFFFF). Compare s <= HALF_N via 256-bit borrow check. */
    movz    x5, #0x20A0
    movk    x5, #0x681B, lsl #16
    movk    x5, #0x2F46, lsl #32
    movk    x5, #0xDFE9, lsl #48
    movz    x6, #0x501D
    movk    x6, #0x57A4, lsl #16
    movk    x6, #0x6E73, lsl #32
    movk    x6, #0x5D57, lsl #48
    mov     x7, #-1                          // 0xFFFFFFFFFFFFFFFF
    lsr     x8, x7, #1                       // 0x7FFFFFFFFFFFFFFF
    /* Compute HALF_N - s: no borrow (C=1) iff s <= HALF_N! */
    subs    xzr, x5, x1
    sbcs    xzr, x6, x2
    sbcs    xzr, x7, x3
    sbcs    xzr, x8, x4
    cset    x0, hs
    ret
.Lls_bad:
    mov     x0, #0
    ret
FN_END mako_evm_eip7702_check_low_s

/* u64 mako_evm_tx_auth_recover(const MakoAuthTuple *auth, u8 authority_out[20]) -> 1 | 0.
 * Checks low-s, hashes EIP-7702 signing preimage, runs secp256k1 ecrecover. */
FN_BEGIN mako_evm_tx_auth_recover
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          // auth
    mov     x20, x1                          // authority_out
    /* in128=[sp,#32..159], out32=[sp,#160..191]. */
    add     x0, x19, #AUTH_SIG_S
    bl      SYM(mako_evm_eip7702_check_low_s)
    cbz     x0, .Lar_fail
    add     x0, sp, #32                      // hash -> in128[0..31]
    add     x1, x19, #AUTH_CHAIN_ID
    add     x2, x19, #AUTH_ADDR
    ldr     x3, [x19, #AUTH_NONCE]
    bl      SYM(mako_auth_signing_hash)
    cbnz    x0, .Lar_fail
    /* in128[32..63] = 31 zeros || (27 + y_parity). */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    ldr     x1, [x19, #AUTH_Y_PARITY]
    cmp     x1, #1
    b.hi    .Lar_fail
    add     x1, x1, #27
    strb    w1, [sp, #95]
    /* in128[64..95] = r_be, in128[96..127] = s_be. */
    add     x0, sp, #96
    add     x1, x19, #AUTH_SIG_R
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #128
    add     x1, x19, #AUTH_SIG_S
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #160
    add     x1, sp, #32
    bl      SYM(mako_secp_ecrecover_precompile)
    cbz     x0, .Lar_fail
    mov     x0, x20
    add     x1, sp, #172                     // out32[12..31]
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #1
    b       .Lar_done
.Lar_fail:
    mov     x0, #0
.Lar_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_evm_tx_auth_recover

/* void mako_evm_auth_commit_acct(
 *     EvmHost *host, EvmAcctEntry *ae, const u8 *code_ptr, u64 code_len,
 *     u64 new_code_off, u64 new_nonce, i64 *refund_acc, u64 add_refund).
 * Leaf commit helper for EIP-7702 authority code, nonce, flags, arena offset, and refund. */
FN_BEGIN mako_evm_auth_commit_acct
    stp     x2, x3, [x1, #EVM_AE_CODE_PTR]
    str     x5, [x1, #EVM_AE_NONCE]
    ldr     x8, [x1, #EVM_AE_FLAGS]
    orr     x8, x8, #(EVM_AF_EXISTS | EVM_AF_WARM)
    str     x8, [x1, #EVM_AE_FLAGS]
    str     x4, [x0, #EVM_H_CODE_OFF]
    ldr     x9, [x6]
    add     x9, x9, x7
    str     x9, [x6]
    ret
FN_END mako_evm_auth_commit_acct

/* i64 mako_evm_auth_check_and_install(
 *     EvmHost *host, EvmAcctEntry *ae, const MakoAuthTuple *auth, i64 *refund_acc).
 * Verifies authority has empty or delegated code and matching nonce, then installs delegation. */
FN_BEGIN mako_evm_auth_check_and_install
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x1                          // ae
    mov     x21, x2                          // auth
    mov     x22, x3                          // refund_acc
    ldr     x4, [x20, #EVM_AE_NONCE]
    ldr     x5, [x21, #AUTH_NONCE]
    cmp     x4, x5
    b.ne    .Laci_skip
    ldp     x0, x1, [x20, #EVM_AE_CODE_PTR]
    cbz     x1, .Laci_go
    add     x2, sp, #48
    bl      SYM(mako_evm_eip7702_parse)
    cbz     x0, .Laci_skip
.Laci_go:
    /* EIP-161/7702 non-empty check: balance != 0 || nonce != 0 || code_len != 0. */
    ldp     x4, x5, [x20, #EVM_AE_BALANCE]
    ldp     x6, x7, [x20, #(EVM_AE_BALANCE + 16)]
    orr     x4, x4, x5
    orr     x4, x4, x6
    orr     x4, x4, x7
    ldr     x5, [x20, #EVM_AE_NONCE]
    ldr     x6, [x20, #EVM_AE_CODE_LEN]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cmp     x4, #0
    mov     x5, #(EVM_GAS_EIP7702_EMPTY - EVM_GAS_EIP7702_AUTH)
    csel    x5, x5, xzr, ne                  // add_refund = 12500 iff account non-empty
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #AUTH_ADDR
    ldr     x3, [x21, #AUTH_NONCE]
    add     x3, x3, #1
    mov     x4, x22
    bl      SYM(mako_evm_auth_install_code)
    b       .Laci_done
.Laci_skip:
    mov     x0, #MAKO_OK
.Laci_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_auth_check_and_install

/* i64 mako_evm_tx_apply_one_auth(
 *     EvmHost *host, u64 chain_id, const MakoAuthTuple *auth, i64 *refund_acc) -> MAKO_OK|FULL.
 * Applies one EIP-7702 authorization tuple; invalid tuples are skipped without error. */
FN_BEGIN mako_evm_tx_apply_one_auth
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x2                          // auth
    mov     x21, x3                          // refund_acc
    /* authority[20]=[sp,#48..67], idx/cold=[sp,#72]. */
    ldp     x4, x5, [x20, #AUTH_CHAIN_ID]
    ldp     x6, x7, [x20, #(AUTH_CHAIN_ID + 16)]
    orr     x5, x5, x6
    orr     x5, x5, x7
    cbnz    x5, .Laoa_ok
    cmp     x4, x1
    ccmp    x4, #0, #4, ne                   // Z=1 iff chain_id==0 || chain_id==env.chain_id
    b.ne    .Laoa_ok
    ldr     x4, [x20, #AUTH_NONCE]
    cmp     x4, #-1
    b.eq    .Laoa_ok
    mov     x0, x20
    add     x1, sp, #48
    bl      SYM(mako_evm_tx_auth_recover)
    cbz     x0, .Laoa_ok
    ldr     x22, [x19, #EVM_H_STATE_PTR]
    mov     x0, x22
    add     x1, sp, #48
    add     x2, sp, #72
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Laoa_done
    mov     x0, x22
    add     x1, sp, #48
    add     x2, sp, #72
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Laoa_done
    ldr     x4, [sp, #72]
    ldr     x5, [x22, #EVM_ST_ACCTS_PTR]
    mov     x0, x19
    add     x1, x5, x4, lsl #7
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_evm_auth_check_and_install)
    b       .Laoa_done
.Laoa_ok:
    mov     x0, #MAKO_OK
.Laoa_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_tx_apply_one_auth

/* i64 mako_evm_auth_install_code(
 *     EvmHost *host, EvmAcctEntry *ae, const u8 target[20], u64 new_nonce,
 *     i64 *refund_acc, u64 add_refund) -> MAKO_OK | FULL. */
FN_BEGIN mako_evm_auth_install_code
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // host
    mov     x20, x1                          // ae
    mov     x21, x3                          // new_nonce
    mov     x22, x4                          // refund_acc
    mov     x23, x5                          // add_refund
    /* code23=[sp,#64..87], code_dst=[sp,#96]. */
    mov     x0, x2
    add     x1, sp, #64
    bl      SYM(mako_evm_eip7702_encode)
    mov     x3, x0                           // new_code_len (0 or 23)
    ldr     x4, [x19, #EVM_H_CODE_OFF]
    cbz     x3, .Laic_clear
    add     x5, x4, x3
    ldr     x6, [x19, #EVM_H_CODE_CAP]
    cmp     x5, x6
    b.hi    .Laic_full
    ldr     x24, [x19, #EVM_H_CODE_ARENA]
    add     x24, x24, x4
    mov     x0, x24
    add     x1, sp, #64
    mov     x2, x3
    bl      SYM(mako_bytes_copy)
    mov     x2, x24
    mov     x3, #EVM_EIP7702_CODE_LEN
    ldr     x4, [x19, #EVM_H_CODE_OFF]
    add     x4, x4, #EVM_EIP7702_CODE_LEN
    b       .Laic_commit
.Laic_clear:
    mov     x2, #0
.Laic_commit:
    mov     x0, x19
    mov     x1, x20
    mov     x5, x21
    mov     x6, x22
    mov     x7, x23
    bl      SYM(mako_evm_auth_commit_acct)
    mov     x0, #MAKO_OK
    b       .Laic_done
.Laic_full:
    mov     x0, #MAKO_ERR_FULL
.Laic_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_auth_install_code

/* i64 mako_evm_tx_apply_auth_list(
 *     EvmHost *host, u64 chain_id, const u8 *ptr, u64 len, i64 *refund_acc) -> MAKO_OK|err. */
FN_BEGIN mako_evm_tx_apply_auth_list
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x1                          // chain_id
    mov     x21, x4                          // refund_acc
    /* cur=[sp,#48..63], auth(144B)=[sp,#64..207]. */
    stp     x2, x3, [sp, #48]
.Laal_loop:
    ldr     x2, [sp, #56]
    cbz     x2, .Laal_ok
    add     x0, sp, #64
    add     x1, sp, #48
    bl      SYM(mako_auth_tuple_decode)
    cbnz    x0, .Laal_done
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    mov     x3, x21
    bl      SYM(mako_evm_tx_apply_one_auth)
    cbnz    x0, .Laal_done
    b       .Laal_loop
.Laal_ok:
    mov     x0, #MAKO_OK
.Laal_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_evm_tx_apply_auth_list

/* ============================================================================
 * 5. Transaction validation, intrinsic gas, fee calculation & upfront debit
 * ============================================================================ */

/* i64 mako_evm_tx_prepare_fees(const EvmEnv *env, const EvmTxExecReq *req, EvmTxPrepOut *prep).
 * Validates EIP-1559 fee bounds and computes Base L1 data fee + Isthmus/Jovian operator fee. */
FN_BEGIN mako_evm_tx_prepare_fees
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // env
    mov     x20, x1                          // req
    mov     x21, x2                          // prep
    ldr     x3, [x20, #EVM_TXR_TX_TYPE]
    cmp     x3, #EVM_TX_TYPE_DEPOSIT
    b.eq    .Lpf_deposit
    /* Validate max_fee >= base_fee and compute effective gas price. */
    ldr     x0, [x19, #EVM_ENV_BASEFEE]
    ldr     x1, [x20, #EVM_TXR_MAX_FEE]
    ldr     x2, [x20, #EVM_TXR_MAX_PRIO]
    add     x3, sp, #48                      // eff_price_tmp
    bl      SYM(mako_evm_eip1559_eff_gas_price)
    cbnz    x0, .Lpf_done
    ldr     x22, [sp, #48]                   // eff_price
    ldr     x0, [x20, #EVM_TXR_L1_PARAMS]
    cbz     x0, .Lpf_no_l1
    ldr     x1, [x20, #EVM_TXR_SPEC_ID]
    ldr     x2, [x20, #EVM_TXR_L1_DATA_OR_FLZ]
    mov     x3, #0                           // is_deposit = 0
    add     x4, x21, #EVM_TXP_L1_FEE
    bl      SYM(mako_evm_l1_data_fee)
    ldr     x0, [x20, #EVM_TXR_L1_PARAMS]
    ldr     x1, [x20, #EVM_TXR_GAS_LIMIT]
    ldr     x2, [x20, #EVM_TXR_SPEC_ID]
    bl      SYM(mako_evm_operator_fee)
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1, #EVM_TXP_EFF_PRICE]
    str     x0, [x1, #EVM_TXP_OP_FEE_LIM]
    mov     x0, #MAKO_OK
    ret
.Lpf_no_l1:
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1, #EVM_TXP_EFF_PRICE]
    str     xzr, [x1, #EVM_TXP_OP_FEE_LIM]
    stp     xzr, xzr, [x1, #EVM_TXP_L1_FEE]
    stp     xzr, xzr, [x1, #(EVM_TXP_L1_FEE + 16)]
    mov     x0, #MAKO_OK
    ret
.Lpf_deposit:
    mov     x1, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     xzr, [x1, #EVM_TXP_EFF_PRICE]
    str     xzr, [x1, #EVM_TXP_OP_FEE_LIM]
    stp     xzr, xzr, [x1, #EVM_TXP_L1_FEE]
    stp     xzr, xzr, [x1, #(EVM_TXP_L1_FEE + 16)]
    mov     x0, #MAKO_OK
    ret
.Lpf_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_tx_prepare_fees

/* i64 mako_evm_tx_validate_lists(
 *     const EvmTxExecReq *req, u64 *addrs_out, u64 *keys_out, u64 *auths_out) -> MAKO_OK|err.
 * Validates EIP-7702 structural rules plus EIP-2930 access-list and EIP-7702 auth-list RLP. */
FN_BEGIN mako_evm_tx_validate_lists
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // req
    mov     x20, x1                          // addrs_out
    mov     x21, x2                          // keys_out
    mov     x22, x3                          // auths_out
    /* tmp addrs=[sp,#48], keys=[sp,#56], auths=[sp,#64]. */
    ldr     x4, [x19, #EVM_TXR_TX_TYPE]
    ldr     x5, [x19, #EVM_TXR_AUTH_LEN]
    cmp     x4, #4
    b.ne    .Lvl_non7702
    ldr     x6, [x19, #EVM_TXR_SPEC_ID]
    cmp     x6, #EVM_SPEC_ISTHMUS
    b.lo    .Lvl_inv
    ldr     x6, [x19, #EVM_TXR_IS_CREATE]
    cbnz    x6, .Lvl_inv
    cbz     x5, .Lvl_inv
    b       .Lvl_al
.Lvl_non7702:
    cbnz    x5, .Lvl_inv
    cbz     x4, .Lvl_no_al
    cmp     x4, #EVM_TX_TYPE_DEPOSIT
    b.ne    .Lvl_al
.Lvl_no_al:
    ldr     x6, [x19, #EVM_TXR_AL_LEN]
    cbnz    x6, .Lvl_inv
.Lvl_al:
    stp     xzr, xzr, [sp, #48]
    str     xzr, [sp, #64]
    ldp     x0, x1, [x19, #EVM_TXR_AL_PTR]
    cbz     x1, .Lvl_auth
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_access_list_validate_and_gas)
    tbnz    x0, #63, .Lvl_done
.Lvl_auth:
    ldp     x0, x1, [x19, #EVM_TXR_AUTH_PTR]
    cbz     x1, .Lvl_ok
    add     x2, sp, #64
    bl      SYM(mako_auth_list_validate_and_gas)
    tbnz    x0, #63, .Lvl_done
.Lvl_ok:
    ldp     x4, x5, [sp, #48]
    ldr     x6, [sp, #64]
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x4, [x1]
    str     x5, [x2]
    str     x6, [x3]
    mov     x0, #MAKO_OK
    ret
.Lvl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lvl_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_tx_validate_lists

/* i64 mako_evm_tx_check_gas_limit(u64 spec_id, u64 tx_type, u64 gas_limit, u64 blk_limit).
 * Validates gas_limit <= blk_limit and EIP-7825 (Azul+ non-deposit gas_limit <= 2^24). */
FN_BEGIN mako_evm_tx_check_gas_limit
    cmp     x2, x3
    b.hi    .Lcgl_inv
    cmp     x0, #EVM_SPEC_AZUL
    b.lo    .Lcgl_ok
    cmp     x1, #EVM_TX_TYPE_DEPOSIT
    b.eq    .Lcgl_ok
    movz    x4, #0x0100, lsl #16             // 16,777,216 = 2^24 (EIP-7825)
    cmp     x2, x4
    b.hi    .Lcgl_inv
.Lcgl_ok:
    mov     x0, #MAKO_OK
    ret
.Lcgl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_tx_check_gas_limit

/* i64 mako_evm_tx_prepare(const EvmEnv *env, const EvmTxExecReq *req, EvmTxPrepOut *prep).
 * Full pre-execution validation: deposit rules, gas limit, EIP-2930/7702 lists, intrinsic &
 * EIP-7623 floor gas, and Base L1/operator fees. */
FN_BEGIN mako_evm_tx_prepare
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // env
    mov     x20, x1                          // req
    mov     x21, x2                          // prep
    /* txg(64B)=[sp,#48..111], al_addrs=[sp,#112], al_keys=[sp,#120], auth_cnt=[sp,#128],
     * init_gas=[sp,#136], floor_gas=[sp,#144]. */
    ldr     x0, [x20, #EVM_TXR_SPEC_ID]
    ldr     x1, [x20, #EVM_TXR_TX_TYPE]
    ldr     x2, [x20, #EVM_TXR_IS_SYSTEM]
    bl      SYM(mako_evm_op_validate_deposit)
    cbnz    x0, .Lpr_done
    ldr     x0, [x20, #EVM_TXR_SPEC_ID]
    ldr     x1, [x20, #EVM_TXR_TX_TYPE]
    ldr     x2, [x20, #EVM_TXR_GAS_LIMIT]
    ldr     x3, [x19, #EVM_ENV_GASLIMIT]
    bl      SYM(mako_evm_tx_check_gas_limit)
    cbnz    x0, .Lpr_done
    mov     x0, x20
    add     x1, sp, #112
    add     x2, sp, #120
    add     x3, sp, #128
    bl      SYM(mako_evm_tx_validate_lists)
    cbnz    x0, .Lpr_done
    ldr     x3, [x20, #EVM_TXR_SPEC_ID]
    ldp     x4, x5, [x20, #EVM_TXR_DATA_PTR]
    ldr     x6, [x20, #EVM_TXR_IS_CREATE]
    ldp     x7, x8, [sp, #112]
    ldr     x9, [sp, #128]
    ldr     x10, [x20, #EVM_TXR_TX_TYPE]
    cmp     x10, #EVM_TX_TYPE_DEPOSIT
    cset    x10, eq
    stp     x3, x4, [sp, #(48 + EVM_TXG_SPEC_ID)]
    stp     x5, x6, [sp, #(48 + EVM_TXG_DATA_LEN)]
    stp     x7, x8, [sp, #(48 + EVM_TXG_ACCESS_ADDRS)]
    stp     x9, x10, [sp, #(48 + EVM_TXG_AUTH_COUNT)]
    add     x0, sp, #48
    add     x1, sp, #136
    add     x2, sp, #144
    bl      SYM(mako_evm_tx_intrinsic_gas)
    cbnz    x0, .Lpr_done
    ldr     x3, [x20, #EVM_TXR_GAS_LIMIT]
    ldp     x4, x5, [sp, #136]               // init_gas, floor_gas
    cmp     x3, x4
    b.lo    .Lpr_oog
    cmp     x3, x5
    b.lo    .Lpr_oog
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_tx_prepare_fees)
    cbnz    x0, .Lpr_done
    ldp     x4, x5, [sp, #136]
    ldp     x6, x7, [sp, #112]
    ldr     x8, [sp, #128]
    mov     x1, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    stp     x4, x5, [x1, #EVM_TXP_INIT_GAS]
    stp     x6, x7, [x1, #EVM_TXP_AL_ADDRS]
    str     x8, [x1, #EVM_TXP_AUTH_COUNT]
    mov     x0, #MAKO_OK
    ret
.Lpr_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lpr_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_evm_tx_prepare

/* void mako_evm_tx_calc_gas_cost(
 *     u64 gas_limit, u64 price, const U256 *extra_val, const U256 *l1_fee, u64 op_fee, U256 *out).
 * Computes 256-bit gas_limit * price + (extra_val ? *extra_val : 0) + *l1_fee + op_fee. */
FN_BEGIN mako_evm_tx_calc_gas_cost
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #112]
    mov     x19, x2                          // extra_val (nullable)
    mov     x20, x3                          // l1_fee
    mov     x21, x4                          // op_fee
    mov     x22, x5                          // out
    mov     x23, #0                          // overflow carry accumulator
    /* a=[sp,#48..79], b=[sp,#80..111]. */
    stp     x0, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     x1, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x22
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_u256_mul)
    cbz     x19, .Lcgc_l1
    mov     x0, x22
    mov     x1, x22
    mov     x2, x19
    bl      SYM(mako_u256_add)
    orr     x23, x23, x0
.Lcgc_l1:
    mov     x0, x22
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_u256_add)
    orr     x23, x23, x0
    stp     x21, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x22
    mov     x1, x22
    add     x2, sp, #80
    bl      SYM(mako_u256_add)
    orr     x0, x23, x0
    ldp     x23, xzr, [sp, #112]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_tx_calc_gas_cost

/* i64 mako_evm_tx_check_sender(
 *     const EvmAcctEntry *ae, const EvmTxExecReq *req, const EvmTxPrepOut *prep).
 * Validates sender nonce, EIP-3607 (EOA or EIP-7702 delegated), and max upfront balance. */
FN_BEGIN mako_evm_tx_check_sender
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // ae
    mov     x20, x1                          // req
    mov     x21, x2                          // prep
    /* cost(32B)=[sp,#48..79], tmp20=[sp,#80..99]. */
    ldr     x5, [x19, #EVM_AE_NONCE]
    ldr     x6, [x20, #EVM_TXR_NONCE]
    cmp     x5, x6
    b.ne    .Lcs_inv
    cmp     x6, #-1
    b.eq    .Lcs_inv                         // EIP-2681: tx nonce must be < 2^64 - 1
    ldp     x0, x1, [x19, #EVM_AE_CODE_PTR]
    cbz     x1, .Lcs_bal
    ldr     x4, [x20, #EVM_TXR_SPEC_ID]
    cmp     x4, #EVM_SPEC_ISTHMUS
    b.lo    .Lcs_inv
    add     x2, sp, #80
    bl      SYM(mako_evm_eip7702_parse)
    cbz     x0, .Lcs_inv
.Lcs_bal:
    ldr     x0, [x20, #EVM_TXR_GAS_LIMIT]
    ldr     x1, [x20, #EVM_TXR_MAX_FEE]
    add     x2, x20, #EVM_TXR_VALUE
    add     x3, x21, #EVM_TXP_L1_FEE
    ldr     x4, [x21, #EVM_TXP_OP_FEE_LIM]
    add     x5, sp, #48
    bl      SYM(mako_evm_tx_calc_gas_cost)
    cbnz    x0, .Lcs_udf                     // u256 upfront cost overflow -> insufficient funds
    add     x0, x19, #EVM_AE_BALANCE
    add     x1, sp, #48
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.lt    .Lcs_udf
    mov     x0, #MAKO_OK
    b       .Lcs_done
.Lcs_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lcs_done
.Lcs_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lcs_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_evm_tx_check_sender

/* i64 mako_evm_tx_debit_caller(EvmState *st, const EvmTxExecReq *req, const EvmTxPrepOut *prep).
 * Deposit: mints req->mint and bumps sender nonce if !is_create.
 * Normal: checks sender, debits upfront fees, and bumps sender nonce if !is_create. */
FN_BEGIN mako_evm_tx_debit_caller
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // st
    mov     x20, x1                          // req
    mov     x21, x2                          // prep
    /* cost(32B)=[sp,#48..79], idx=[sp,#80]. */
    ldr     x3, [x20, #EVM_TXR_TX_TYPE]
    cmp     x3, #EVM_TX_TYPE_DEPOSIT
    b.eq    .Ldc_deposit
    mov     x0, x19
    add     x1, x20, #EVM_TXR_CALLER
    add     x2, sp, #80
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Ldc_done
    ldr     x3, [sp, #80]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x4, x3, lsl #7
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_tx_check_sender)
    cbnz    x0, .Ldc_done
    ldr     x0, [x20, #EVM_TXR_GAS_LIMIT]
    ldr     x1, [x21, #EVM_TXP_EFF_PRICE]
    mov     x2, #0
    add     x3, x21, #EVM_TXP_L1_FEE
    ldr     x4, [x21, #EVM_TXP_OP_FEE_LIM]
    add     x5, sp, #48
    bl      SYM(mako_evm_tx_calc_gas_cost)
    cbnz    x0, .Ldc_udf
    mov     x0, x19
    add     x1, x20, #EVM_TXR_CALLER
    add     x2, sp, #48
    bl      SYM(mako_evm_state_sub_balance)
    cbnz    x0, .Ldc_done
    b       .Ldc_bump
.Ldc_deposit:
    mov     x0, x19
    add     x1, x20, #EVM_TXR_CALLER
    add     x2, x20, #EVM_TXR_MINT
    bl      SYM(mako_evm_state_add_balance)
    cbnz    x0, .Ldc_done
.Ldc_bump:
    ldr     x3, [x20, #EVM_TXR_IS_CREATE]
    cbnz    x3, .Ldc_ok
    mov     x0, x19
    add     x1, x20, #EVM_TXR_CALLER
    bl      SYM(mako_evm_state_bump_nonce_raw)
    b       .Ldc_done
.Ldc_ok:
    mov     x0, #MAKO_OK
    b       .Ldc_done
.Ldc_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Ldc_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_tx_debit_caller

/* ============================================================================
 * 6. Pre-execution context setup, top-level dispatch, vault settlement & bloom
 * ============================================================================ */

/* i64 mako_evm_tx_warm_targets(EvmHost *host, const EvmTxExecReq *req) -> MAKO_OK | ERR.
 * Warms caller, coinbase, target (if !is_create), precompiles, and EIP-2930 access list. */
FN_BEGIN mako_evm_tx_warm_targets
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x1                          // req
    ldr     x21, [x19, #EVM_H_STATE_PTR]
    mov     x0, x21
    add     x1, x20, #EVM_TXR_CALLER
    add     x2, sp, #48
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Lwt_done
    /* EIP-3651 (Shanghai / Base Canyon+): pre-warm COINBASE only when spec >= CANYON. */
    ldr     x3, [x20, #EVM_TXR_SPEC_ID]
    cmp     x3, #EVM_SPEC_CANYON
    b.lo    .Lwt_to
    ldr     x1, [x19, #EVM_H_ENV_PTR]
    add     x1, x1, #EVM_ENV_COINBASE
    mov     x0, x21
    add     x2, sp, #48
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Lwt_done
.Lwt_to:
    ldr     x3, [x20, #EVM_TXR_IS_CREATE]
    cbnz    x3, .Lwt_pc
    mov     x0, x21
    add     x1, x20, #EVM_TXR_TO
    add     x2, sp, #48
    bl      SYM(mako_evm_state_warm_acct)
    cbnz    x0, .Lwt_done
.Lwt_pc:
    mov     x0, x21
    ldr     x1, [x20, #EVM_TXR_SPEC_ID]
    bl      SYM(mako_evm_tx_warm_precompiles)
    cbnz    x0, .Lwt_done
    ldp     x1, x2, [x20, #EVM_TXR_AL_PTR]
    cbz     x2, .Lwt_ok
    mov     x0, x21
    bl      SYM(mako_evm_tx_warm_access_list)
    b       .Lwt_done
.Lwt_ok:
    mov     x0, #MAKO_OK
.Lwt_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_tx_warm_targets

/* i64 mako_evm_tx_setup_ctx(
 *     EvmHost *host, const EvmTxExecReq *req, const EvmTxPrepOut *prep, i64 *auth_refund_out).
 * Warms targets/access list, applies EIP-7702 authorizations, and initializes env & host ctx. */
FN_BEGIN mako_evm_tx_setup_ctx
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x1                          // req
    mov     x21, x2                          // prep
    mov     x22, x3                          // auth_refund_out
    bl      SYM(mako_evm_tx_warm_targets)
    cbnz    x0, .Lsc_done
    str     xzr, [sp, #48]                   // auth_refund = 0
    ldp     x2, x3, [x20, #EVM_TXR_AUTH_PTR]
    cbz     x3, .Lsc_env
    mov     x0, x19
    ldr     x1, [x19, #EVM_H_ENV_PTR]
    ldr     x1, [x1, #EVM_ENV_CHAINID]
    add     x4, sp, #48
    bl      SYM(mako_evm_tx_apply_auth_list)
    cbnz    x0, .Lsc_done
.Lsc_env:
    ldr     x0, [x19, #EVM_H_ENV_PTR]
    add     x0, x0, #EVM_ENV_ORIGIN
    add     x1, x20, #EVM_TXR_CALLER
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_H_CUR_VAL
    add     x1, x20, #EVM_TXR_VALUE
    bl      SYM(mako_evm_u256_copy)
    ldr     x1, [x19, #EVM_H_ENV_PTR]
    ldr     x2, [x21, #EVM_TXP_EFF_PRICE]
    add     x3, x20, #EVM_TXR_CALLER
    ldr     x5, [sp, #48]
    mov     x0, x19
    mov     x6, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x2, xzr, [x1, #EVM_ENV_GASPRICE]
    stp     xzr, xzr, [x1, #(EVM_ENV_GASPRICE + 16)]
    stp     x3, x3, [x0, #EVM_H_CUR_CALLER]
    str     x5, [x6]
    mov     x0, #MAKO_OK
    ret
.Lsc_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_tx_setup_ctx

/* i64 mako_evm_tx_deposit_preflight(
 *     EvmState *st, const EvmTxExecReq *req, u64 exec_gas, EvmCallResult *cres_out).
 * OP-Stack FailedDeposit preflight: if caller.balance < req->value (or CREATE nonce == MAX),
 * bumps nonce (for CREATE when < MAX), fills OOG cres_out consuming all exec_gas, returns 1. */
FN_BEGIN mako_evm_tx_deposit_preflight
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // st
    mov     x20, x1                          // req
    mov     x21, x2                          // exec_gas
    mov     x22, x3                          // cres_out
    add     x1, x20, #EVM_TXR_CALLER
    bl      SYM(mako_evm_state_find_acct)
    cmp     x0, #0
    b.lt    .Ldp_done
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x23, x3, x0, lsl #7              // ae
    add     x0, x23, #EVM_AE_BALANCE
    add     x1, x20, #EVM_TXR_VALUE
    bl      SYM(mako_u256_cmp)
    ldr     x24, [x23, #EVM_AE_NONCE]
    cmp     x0, #0
    b.lt    .Ldp_fail
    ldr     x3, [x20, #EVM_TXR_IS_CREATE]
    cbz     x3, .Ldp_ok
    cmp     x24, #-1
    b.eq    .Ldp_fail
.Ldp_ok:
    mov     x0, #0
    b       .Ldp_done
.Ldp_fail:
    mov     x0, x22
    mov     x1, #EVM_CALL_RESULT_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x3, [x20, #EVM_TXR_IS_CREATE]
    cbz     x3, .Ldp_set_res
    cmp     x24, #-1
    b.eq    .Ldp_set_res
    mov     x0, x19
    add     x1, x20, #EVM_TXR_CALLER
    bl      SYM(mako_evm_state_bump_nonce_raw)
    cbnz    x0, .Ldp_done
.Ldp_set_res:
    mov     x0, x22
    mov     x1, #EVM_STATUS_OUT_OF_GAS
    mov     x2, x21
    bl      SYM(mako_evm_call_res_fail)
    mov     x0, #1
.Ldp_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_tx_deposit_preflight

/* i64 mako_evm_tx_dispatch_top(
 *     EvmHost *host, const EvmTxExecReq *req, u64 exec_gas, EvmCallResult *cres_out).
 * Executes the top-level CREATE or CALL frame via EvmHost and preserves sender nonce on failed
 * top-level CREATE. */
FN_BEGIN mako_evm_tx_dispatch_top
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // host
    mov     x20, x1                          // req
    mov     x21, x2                          // exec_gas
    mov     x22, x3                          // cres_out
    ldr     x3, [x20, #EVM_TXR_TX_TYPE]
    cmp     x3, #EVM_TX_TYPE_DEPOSIT
    b.ne    .Ldt_run
    ldr     x0, [x19, #EVM_H_STATE_PTR]
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_evm_tx_deposit_preflight)
    cmp     x0, #0
    b.lt    .Ldt_done
    cbnz    x0, .Ldt_ok
.Ldt_run:
    /* params(128B) at [sp,#64..191]. */
    add     x0, sp, #64
    mov     x1, #EVM_CALL_PARAMS_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x3, [x20, #EVM_TXR_IS_CREATE]
    cbnz    x3, .Ldt_create
    /* Build EvmCallParams at [sp,#64]. */
    str     x21, [sp, #(64 + EVM_CP_GAS)]
    add     x0, sp, #(64 + EVM_CP_TARGET)
    add     x1, x20, #EVM_TXR_TO
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(64 + EVM_CP_VALUE)
    add     x1, x20, #EVM_TXR_VALUE
    bl      SYM(mako_evm_u256_copy)
    ldp     x4, x5, [x20, #EVM_TXR_DATA_PTR]
    stp     x4, x5, [sp, #(64 + EVM_CP_IN_PTR)]
    ldp     x4, x5, [x20, #EVM_TXR_OUT_PTR]
    stp     x4, x5, [sp, #(64 + EVM_CP_OUT_PTR)]
    ldr     x4, [x20, #EVM_TXR_SPEC_ID]
    str     x4, [sp, #(64 + EVM_CP_SPEC_ID)]
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x22
    bl      SYM(mako_evm_host_call)
    b       .Ldt_done
.Ldt_create:
    /* Build EvmCreateParams at [sp,#64]. */
    str     x21, [sp, #(64 + EVM_CR_GAS)]
    add     x0, sp, #(64 + EVM_CR_VALUE)
    add     x1, x20, #EVM_TXR_VALUE
    bl      SYM(mako_evm_u256_copy)
    ldp     x4, x5, [x20, #EVM_TXR_DATA_PTR]
    stp     x4, x5, [sp, #(64 + EVM_CR_INIT_PTR)]
    ldp     x4, x5, [x20, #EVM_TXR_OUT_PTR]
    stp     x4, x5, [sp, #(64 + EVM_CR_OUT_PTR)]
    ldr     x4, [x20, #EVM_TXR_SPEC_ID]
    str     x4, [sp, #(64 + EVM_CR_SPEC_ID)]
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x22
    bl      SYM(mako_evm_host_create)
.Ldt_ok:
    mov     x0, #MAKO_OK
.Ldt_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_evm_tx_dispatch_top

/* void mako_evm_tx_build_bloom(const EvmState *st, u64 log_start, u64 log_count, u8 bloom[256]).
 * Accrues st->logs[log_start..log_start+log_count-1] into 256-byte transaction LogsBloom. */
FN_BEGIN mako_evm_tx_build_bloom
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ldr     x19, [x0, #EVM_ST_LOGS_PTR]
    mov     x20, x1                          // cur_idx
    add     x21, x1, x2                      // end_idx
    mov     x22, x3                          // bloom
    mov     x0, x22
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
.Lbb_loop:
    cmp     x20, x21
    b.hs    .Lbb_done
    mov     x0, x22
    add     x1, x19, x20, lsl #8
    bl      SYM(mako_evm_log_accrue_bloom)
    add     x20, x20, #1
    b       .Lbb_loop
.Lbb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_tx_build_bloom

/* void mako_evm_tx_write_fee_res(
 *     EvmTxExecRes *res, u64 gas_used, u64 gas_ref, u64 eff_price, u64 op_fee).
 * Leaf store helper for fee/gas fields on EvmTxExecRes. */
FN_BEGIN mako_evm_tx_write_fee_res
    stp     x1, x2, [x0, #EVM_TXO_GAS_USED]
    str     x3, [x0, #EVM_TXO_EFF_GAS_PRICE]
    str     x4, [x0, #EVM_TXO_OP_FEE_WEI]
    ret
FN_END mako_evm_tx_write_fee_res

/* i64 mako_evm_tx_credit_base_vaults(
 *     EvmState *st, const EvmEnv *env, const EvmTxPrepOut *prep,
 *     u64 final_gas, u64 op_fee_final) -> MAKO_OK | FULL.
 * Credits coinbase priority tip, BaseFeeVault, L1FeeVault, and OperatorFeeVault. */
FN_BEGIN mako_evm_tx_credit_base_vaults
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          // st
    mov     x20, x1                          // env
    mov     x21, x2                          // prep
    mov     x22, x3                          // final_gas
    mov     x23, x4                          // op_fee_final
    /* vault[20] at [sp,#64..83]. */
    ldr     x4, [x21, #EVM_TXP_EFF_PRICE]
    ldr     x5, [x20, #EVM_ENV_BASEFEE]
    subs    x6, x4, x5
    csel    x6, xzr, x6, lo
    mul     x2, x22, x6
    umulh   x3, x22, x6
    mov     x0, x19
    add     x1, x20, #EVM_ENV_COINBASE
    bl      SYM(mako_evm_tx_credit_u128)
    cbnz    x0, .Lcbv_done
    add     x0, sp, #64
    mov     x1, #EVM_VAULT_BASE_FEE
    bl      SYM(mako_evm_op_predeploy_addr)
    ldr     x5, [x20, #EVM_ENV_BASEFEE]
    mul     x2, x22, x5
    umulh   x3, x22, x5
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_evm_tx_credit_u128)
    cbnz    x0, .Lcbv_done
    add     x0, sp, #64
    mov     x1, #EVM_VAULT_L1_FEE
    bl      SYM(mako_evm_op_predeploy_addr)
    mov     x0, x19
    add     x1, sp, #64
    add     x2, x21, #EVM_TXP_L1_FEE
    bl      SYM(mako_evm_state_add_balance)
    cbnz    x0, .Lcbv_done
    add     x0, sp, #64
    mov     x1, #EVM_VAULT_OPERATOR
    bl      SYM(mako_evm_op_predeploy_addr)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x23
    bl      SYM(mako_evm_tx_credit_u64)
.Lcbv_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_evm_tx_credit_base_vaults

/* i64 mako_evm_tx_settle_vaults(
 *     EvmState *st, const EvmEnv *env, const EvmTxExecReq *req, const EvmTxPrepOut *prep,
 *     u64 gas_rem, i64 refund_cnt, EvmTxExecRes *res) -> MAKO_OK | FULL.
 * Settles caller reimbursement, coinbase priority tip, and Base BaseFee/L1Fee/Operator vaults. */
FN_BEGIN mako_evm_tx_settle_vaults
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // st
    mov     x20, x1                          // env
    mov     x21, x2                          // req
    mov     x22, x3                          // prep
    mov     x23, x6                          // res
    /* zero_l1(96B)=[sp,#64..159], settle(48B)=[sp,#160..207], gas_rem=[sp,#208]. */
    ldr     x7, [x21, #EVM_TXR_TX_TYPE]
    cmp     x7, #EVM_TX_TYPE_DEPOSIT
    b.eq    .Lsv_deposit
    str     x4, [sp, #208]                   // save gas_rem
    mov     x24, x5                          // save refund_cnt
    ldr     x0, [x21, #EVM_TXR_L1_PARAMS]
    cbnz    x0, .Lsv_settle
    add     x0, sp, #64
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #64
.Lsv_settle:
    ldr     x1, [x21, #EVM_TXR_SPEC_ID]
    ldr     x2, [x21, #EVM_TXR_GAS_LIMIT]
    ldr     x3, [sp, #208]                   // gas_rem
    mov     x4, x24                          // refund_cnt
    ldr     x5, [x22, #EVM_TXP_FLOOR_GAS]
    ldr     x6, [x22, #EVM_TXP_EFF_PRICE]
    add     x7, sp, #160                     // &settle
    bl      SYM(mako_evm_tx_settle)
    mov     x0, x19
    add     x1, x21, #EVM_TXR_CALLER
    ldp     x2, x3, [sp, #(160 + EVM_TSO_CALLER_REFUND_WEI)]
    bl      SYM(mako_evm_tx_credit_u128)
    cbnz    x0, .Lsv_done
    ldr     x3, [x22, #EVM_TXP_OP_FEE_LIM]
    ldr     x4, [sp, #(160 + EVM_TSO_OP_FEE_REFUND)]
    subs    x24, x3, x4
    csel    x24, xzr, x24, lo                // op_fee_final
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    ldr     x3, [sp, #(160 + EVM_TSO_FINAL_GAS)]
    mov     x4, x24
    bl      SYM(mako_evm_tx_credit_base_vaults)
    cbnz    x0, .Lsv_done
    add     x0, x23, #EVM_TXO_L1_FEE_WEI
    add     x1, x22, #EVM_TXP_L1_FEE
    bl      SYM(mako_evm_u256_copy)
    mov     x0, x23
    ldr     x1, [sp, #(160 + EVM_TSO_FINAL_GAS)]
    ldr     x2, [sp, #(160 + EVM_TSO_EFF_REFUND)]
    ldr     x3, [x22, #EVM_TXP_EFF_PRICE]
    mov     x4, x24
    bl      SYM(mako_evm_tx_write_fee_res)
    mov     x0, #MAKO_OK
    b       .Lsv_done
.Lsv_deposit:
    ldr     x1, [x21, #EVM_TXR_GAS_LIMIT]
    subs    x24, x1, x4
    csel    x24, xzr, x24, lo
    ldr     x3, [x21, #EVM_TXR_SPEC_ID]
    cmp     x3, #EVM_SPEC_REGOLITH
    b.lo    .Lsv_dep_noref
    mov     x0, x24
    mov     x1, x5
    bl      SYM(mako_evm_gas_effective_refund)
    mov     x2, x0
    sub     x1, x24, x2
    b       .Lsv_dep_write
.Lsv_dep_noref:
    mov     x1, x24
    mov     x2, #0
.Lsv_dep_write:
    mov     x0, x23
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_evm_tx_write_fee_res)
    mov     x0, #MAKO_OK
.Lsv_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_evm_tx_settle_vaults

/* ============================================================================
 * 7. Top-level transaction execution entrypoint
 * ============================================================================ */

/* i64 mako_evm_exec_tx(EvmHost *host, const EvmTxExecReq *req, EvmTxExecRes *res).
 * Executes one complete Ethereum/Cancun/Prague/Base/OP-Stack transaction end-to-end. */
FN_BEGIN mako_evm_exec_tx
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          // host
    mov     x20, x1                          // req
    mov     x21, x2                          // res
    /* prep(96B)=[sp,#64..159], cres(64B)=[sp,#160..223], auth_ref=[sp,#224], log0=[sp,#232]. */
    mov     x0, x21
    mov     x1, #EVM_TXO_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x22, [x19, #EVM_H_STATE_PTR]
    ldr     x23, [x19, #EVM_H_ENV_PTR]
    ldr     x3, [x22, #EVM_ST_LOGS_LEN]
    str     x3, [sp, #232]                   // log_start
    /* 1. Validate tx fields, access/auth lists, intrinsic & floor gas, and Base L1/op fees. */
    mov     x0, x23
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_evm_tx_prepare)
    cbnz    x0, .Letx_done
    /* 2. Check nonce/EIP-3607/balance and debit upfront fees (or mint deposit). */
    mov     x0, x22
    mov     x1, x20
    add     x2, sp, #64
    bl      SYM(mako_evm_tx_debit_caller)
    cbnz    x0, .Letx_done
    /* 3. Warm accounts/precompiles/access list, apply EIP-7702 auths, set env/host ctx. */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #224
    bl      SYM(mako_evm_tx_setup_ctx)
    cbnz    x0, .Letx_done
    /* 4. Dispatch top-level CALL or CREATE with exec_gas = gas_limit - init_gas. */
    ldr     x2, [x20, #EVM_TXR_GAS_LIMIT]
    ldr     x3, [sp, #(64 + EVM_TXP_INIT_GAS)]
    sub     x24, x2, x3                      // exec_gas
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    add     x3, sp, #160
    bl      SYM(mako_evm_tx_dispatch_top)
    cbnz    x0, .Letx_done
    /* 5. Settle gas refund, EIP-7623 floor, caller reimbursement, coinbase & Base vaults. */
    ldr     x3, [sp, #(160 + EVM_CRES_GAS_USED)]
    subs    x4, x24, x3
    csel    x4, xzr, x4, lo                  // gas_rem
    ldr     x5, [sp, #224]                   // auth_refund
    ldr     x6, [sp, #(160 + EVM_CRES_GAS_REFUND)]
    add     x5, x5, x6                       // total_refund
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    add     x3, sp, #64
    mov     x6, x21
    bl      SYM(mako_evm_tx_settle_vaults)
    cbnz    x0, .Letx_done
    /* 6. Build transaction LogsBloom and commit/reset per-tx EVM state. */
    ldr     x1, [sp, #232]                   // log_start
    ldr     x2, [x22, #EVM_ST_LOGS_LEN]
    subs    x2, x2, x1
    csel    x2, xzr, x2, lo                  // log_count
    mov     x24, x2
    mov     x0, x22
    add     x3, x21, #EVM_TXO_BLOOM
    bl      SYM(mako_evm_tx_build_bloom)
    mov     x0, x22
    bl      SYM(mako_evm_state_tx_reset)
    /* 7. Copy created_addr and populate final receipt status/out_len/logs metadata. */
    add     x0, x21, #EVM_TXO_CREATED_ADDR
    add     x1, sp, #(160 + EVM_CRES_CREATED_ADDR)
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ldr     x1, [sp, #(160 + EVM_CRES_STATUS)]
    cmp     x1, #EVM_STATUS_STOP
    ccmp    x1, #EVM_STATUS_SELFDESTRUCT, #2, hs
    cset    x2, ls                           // success = (1 <= status <= 3)
    ldr     x3, [sp, #(160 + EVM_CRES_OUT_LEN)]
    ldr     x4, [sp, #232]                   // log_start
    mov     x5, x24                          // log_count
    mov     x0, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    stp     x1, x2, [x0, #EVM_TXO_STATUS]
    str     x3, [x0, #EVM_TXO_OUT_LEN]
    stp     x4, x5, [x0, #EVM_TXO_LOG_START]
    mov     x0, #MAKO_OK
    ret
.Letx_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_evm_exec_tx
