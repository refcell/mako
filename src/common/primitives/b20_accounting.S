/* Base Precompile EVM Gas Accounting, ERC-8056 Scheduled Multiplier Transitions,
 * B-20 ERC-7201 Storage Slot Derivation & Streaming AbiFingerprint (pure AArch64 assembly).
 *
 * Matches public base/base:
 *   - crates/common/precompile-storage/src/evm.rs
 *   - crates/common/precompiles/src/common/{core_storage.rs,abi_fingerprint.rs}
 *   - crates/common/precompiles/src/b20_asset/{storage.rs,logic/v2.rs}
 *
 * All 20 functions are formally verified under proofs/specs/common/b20_accounting_spec.py. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* 1. u64 mako_b20a_keccak_gas(u64 data_len)
 * Exact EVM metered_keccak256 gas: 30 + 6 * ceil(data_len / 32).
 * Uses overflow-free (len >> 5) + ((len & 31) != 0); max result < 2^62. */
FN_BEGIN mako_b20a_keccak_gas
    lsr     x1, x0, #5
    ands    xzr, x0, #31
    cinc    x1, x1, ne                  /* words = ceil(data_len / 32) <= 2^59 */
    lsl     x2, x1, #2
    add     x2, x2, x1, lsl #1          /* 6 * words */
    add     x0, x2, #MAKO_B20A_GAS_KECCAK
    ret
FN_END mako_b20a_keccak_gas

/* 2. i64 mako_b20a_log_gas(u64 *out_gas, u64 topic_count, u64 data_len)
 * Exact EVM emit_event gas: 375 + 375 * topic_count + 8 * data_len.
 * Rejects topic_count > 4 (MAKO_ERR_INVALID) and u64 overflow (MAKO_ERR_OVERFLOW). */
FN_BEGIN mako_b20a_log_gas
    cmp     x1, #4
    b.hi    .Lb20a_lg_inv
    lsr     x3, x2, #61
    cbnz    x3, .Lb20a_lg_ovf
    lsl     x4, x2, #3                  /* 8 * data_len (exact) */
    add     x5, x1, #1                  /* 1 + topic_count in [1, 5] */
    mov     x6, #MAKO_B20A_GAS_LOG
    mul     x5, x5, x6                  /* 375 * (1 + topic_count) <= 1875 */
    adds    x4, x4, x5
    b.cs    .Lb20a_lg_ovf
    str     x4, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lb20a_lg_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lb20a_lg_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_b20a_log_gas

/* 3. i64 mako_b20a_set_code_gas(u64 *out_gas, u64 code_len, u64 is_new_code)
 * Exact EvmPrecompileStorageProvider::set_code gas:
 *   200 * code_len + (is_new_code ? (32000 + 30 + 6 * ceil(code_len / 32)) : 0).
 * Checked against u64 overflow via exact max_len = floor((2^64-1)/200). */
FN_BEGIN mako_b20a_set_code_gas
    movz    x3, #0x47ae
    movk    x3, #0x7ae1, lsl #16
    movk    x3, #0xae14, lsl #32
    movk    x3, #0x0147, lsl #48        /* 0x0147ae147ae147ae = floor((2^64-1)/200) */
    cmp     x1, x3
    b.hi    .Lb20a_sc_ovf
    /* 200 * code_len = (code_len << 7) + (code_len << 6) + (code_len << 3). */
    lsl     x4, x1, #7
    add     x4, x4, x1, lsl #6
    add     x4, x4, x1, lsl #3
    cbz     x2, .Lb20a_sc_store
    /* New code: add CREATE (32000) + KECCAK (30 + 6 * ceil(code_len / 32)). */
    lsr     x5, x1, #5
    ands    xzr, x1, #31
    cinc    x5, x5, ne
    lsl     x6, x5, #2
    add     x6, x6, x5, lsl #1          /* 6 * words */
    movz    x7, #32030                  /* 32000 + 30 */
    add     x6, x6, x7
    adds    x4, x4, x6
    b.cs    .Lb20a_sc_ovf
.Lb20a_sc_store:
    str     x4, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lb20a_sc_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_b20a_set_code_gas

/* 4. u64 mako_b20a_account_access_gas(u64 is_cold) -> 2600 if cold else 100. */
FN_BEGIN mako_b20a_account_access_gas
    mov     x1, #MAKO_B20A_GAS_WARM_READ
    movz    x2, #2600
    cmp     x0, #0
    csel    x0, x2, x1, ne
    ret
FN_END mako_b20a_account_access_gas

/* 5. u64 mako_b20a_sload_gas(u64 is_cold) -> 2100 if cold else 100. */
FN_BEGIN mako_b20a_sload_gas
    mov     x1, #MAKO_B20A_GAS_WARM_READ
    movz    x2, #MAKO_B20A_GAS_COLD_SLOAD
    cmp     x0, #0
    csel    x0, x2, x1, ne
    ret
FN_END mako_b20a_sload_gas

/* 6. u64 mako_b20a_sstore_stipend_ok(u64 gas_remaining)
 * EIP-2200 reentrancy sentry: returns 1 iff gas_remaining > 2300. */
FN_BEGIN mako_b20a_sstore_stipend_ok
    movz    x1, #MAKO_B20A_GAS_CALL_STIPEND
    cmp     x0, x1
    cset    x0, hi
    ret
FN_END mako_b20a_sstore_stipend_ok

/* 7. void mako_b20a_sstore_gas(u64 *out_cost, i64 *out_refund, const MakoU256 *orig,
 *                              const MakoU256 *curr, const MakoU256 *new_val, u64 is_cold)
 * Exact EIP-2200 + EIP-2929 + EIP-3529 post-London SSTORE cost & signed refund. */
FN_BEGIN mako_b20a_sstore_gas
    /* Load 6 flags across orig(x2), curr(x3), new(x4) into x6..x11. */
    ldp     x12, x13, [x2, #0]
    ldp     x14, x15, [x2, #16]
    orr     x6, x12, x13
    orr     x7, x14, x15
    orr     x6, x6, x7                  /* orig_nz != 0 */

    ldp     x7, x8, [x3, #0]
    ldp     x9, x10, [x3, #16]
    eor     x11, x12, x7
    eor     x16, x13, x8
    orr     x11, x11, x16
    eor     x16, x14, x9
    orr     x11, x11, x16
    eor     x16, x15, x10
    orr     x11, x11, x16               /* orig_ne_curr != 0 */

    orr     x16, x7, x8
    orr     x17, x9, x10
    orr     x17, x16, x17               /* curr_nz != 0 */

    /* Load new_val and compute curr_ne_new (x7), orig_ne_new (x8), new_nz (x9). */
    ldp     x2, x3, [x4, #0]            /* new w0, w1 */
    eor     x7, x7, x2
    eor     x8, x8, x3
    orr     x7, x7, x8
    eor     x12, x12, x2
    eor     x13, x13, x3
    orr     x8, x12, x13
    orr     x16, x2, x3

    ldp     x2, x3, [x4, #16]           /* new w2, w3 */
    eor     x9, x9, x2
    eor     x10, x10, x3
    orr     x9, x9, x10
    orr     x7, x7, x9                  /* curr_ne_new != 0 */
    eor     x14, x14, x2
    eor     x15, x15, x3
    orr     x14, x14, x15
    orr     x8, x8, x14                 /* orig_ne_new != 0 */
    orr     x2, x2, x3
    orr     x9, x16, x2                 /* new_nz != 0 */

    /* Cold penalty: x10 = is_cold ? 2100 : 0. */
    movz    x12, #MAKO_B20A_GAS_COLD_SLOAD
    cmp     x5, #0
    csel    x10, x12, xzr, ne

    /* Default warm cost = 100 + cold, refund = 0. */
    mov     x12, #MAKO_B20A_GAS_WARM_READ
    add     x12, x12, x10
    mov     x13, #0

    cbz     x7, .Lb20a_ss_done          /* noop: curr == new_val */
    cbnz    x11, .Lb20a_ss_dirty        /* dirty: orig != curr */

    /* Clean slot (orig == curr != new_val). */
    cbnz    x6, .Lb20a_ss_clean_nz
    movz    x12, #MAKO_B20A_GAS_SSTORE_SET
    add     x12, x12, x10
    b       .Lb20a_ss_done
.Lb20a_ss_clean_nz:
    movz    x12, #MAKO_B20A_GAS_SSTORE_RESET
    add     x12, x12, x10
    movz    x14, #MAKO_B20A_GAS_SSTORE_CLEARS
    cmp     x9, #0
    csel    x13, x14, xzr, eq           /* new == 0 -> refund +4800 */
    b       .Lb20a_ss_done

.Lb20a_ss_dirty:
    /* Dirty slot: cost stays 100 + cold. */
    cbz     x6, .Lb20a_ss_dirty_eq
    movz    x14, #MAKO_B20A_GAS_SSTORE_CLEARS
    cbnz    x17, .Lb20a_ss_d_cnz
    sub     x13, x13, x14               /* orig != 0 && curr == 0 -> refund -= 4800 */
    b       .Lb20a_ss_dirty_eq
.Lb20a_ss_d_cnz:
    cbnz    x9, .Lb20a_ss_dirty_eq
    add     x13, x13, x14               /* orig != 0 && curr != 0 && new == 0 -> refund += 4800 */
.Lb20a_ss_dirty_eq:
    cbnz    x8, .Lb20a_ss_done          /* orig != new_val */
    movz    x14, #19900                 /* 20000 - 100 */
    movz    x15, #2800                  /* 2900 - 100 */
    cmp     x6, #0
    csel    x14, x14, x15, eq
    add     x13, x13, x14
.Lb20a_ss_done:
    str     x12, [x0, #0]
    str     x13, [x1, #0]
    ret
FN_END mako_b20a_sstore_gas

/* 8. i64 mako_b20a_deduct_gas(u64 *gas_remaining, u64 cost)
 * Exact Gas::record_regular_cost: underflow leaves *gas_remaining unchanged. */
FN_BEGIN mako_b20a_deduct_gas
    ldr     x2, [x0, #0]
    cmp     x2, x1
    b.lo    .Lb20a_dg_oof
    sub     x2, x2, x1
    str     x2, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.Lb20a_dg_oof:
    mov     x0, #MAKO_ERR_UNDERFLOW
    ret
FN_END mako_b20a_deduct_gas

/* 9. u64 mako_b20a_validate_schedule_mul(const MakoU256 *new_mul, const MakoU256 *effective_at,
 *                                        u64 now_ts, u64 pending_effective_at)
 * Exact AssetV2::update_ui_multiplier revert precedence:
 *   1) new_mul == 0 || new_mul > U128_MAX -> 1 (InvalidMultiplier)
 *   2) effective_at <= now_ts -> 2 (EffectiveAtInPast)
 *   3) effective_at > U64_MAX -> 3 (EffectiveAtTooFar)
 *   4) pending_effective_at > now_ts -> 4 (UIMultiplierUpdateExists)
 *   else -> 0 (OK). */
FN_BEGIN mako_b20a_validate_schedule_mul
    ldp     x4, x5, [x0, #U256_W0]
    ldp     x6, x7, [x0, #U256_W2]
    orr     x8, x6, x7
    cbnz    x8, .Lb20a_vs_badmul
    orr     x8, x4, x5
    cbz     x8, .Lb20a_vs_badmul

    ldp     x4, x5, [x1, #U256_W0]
    ldp     x6, x7, [x1, #U256_W2]
    orr     x8, x5, x6
    orr     x8, x8, x7                  /* high 192 bits of effective_at */
    cbnz    x8, .Lb20a_vs_toofar        /* > U64_MAX (also > now_ts) */
    cmp     x4, x2
    b.ls    .Lb20a_vs_past
    cmp     x3, x2
    b.hi    .Lb20a_vs_exists
    mov     x0, #MAKO_B20A_SCHED_OK
    ret
.Lb20a_vs_badmul:
    mov     x0, #MAKO_B20A_SCHED_BAD_MUL
    ret
.Lb20a_vs_past:
    mov     x0, #MAKO_B20A_SCHED_IN_PAST
    ret
.Lb20a_vs_toofar:
    mov     x0, #MAKO_B20A_SCHED_TOO_FAR
    ret
.Lb20a_vs_exists:
    mov     x0, #MAKO_B20A_SCHED_EXISTS
    ret
FN_END mako_b20a_validate_schedule_mul

/* 10. u64 mako_b20a_should_fold_matured(u64 pending_effective_at, u64 now_ts)
 * Returns 1 iff pending_effective_at != 0 && pending_effective_at <= now_ts. */
FN_BEGIN mako_b20a_should_fold_matured
    cbz     x0, .Lb20a_sf_no
    cmp     x0, x1
    cset    x0, ls
    ret
.Lb20a_sf_no:
    mov     x0, #0
    ret
FN_END mako_b20a_should_fold_matured

/* 11. u64 mako_b20a_can_cancel_mul(u64 pending_effective_at, u64 now_ts)
 * Exact AssetV2::cancel_ui_multiplier_update: returns 1 iff pending_effective_at > now_ts. */
FN_BEGIN mako_b20a_can_cancel_mul
    cmp     x0, x1
    cset    x0, hi
    ret
FN_END mako_b20a_can_cancel_mul

/* 12. void mako_b20a_new_ui_multiplier(MakoU256 *out, const MakoU256 *cur_mul,
 *                                      const MakoU256 *pending_word, u64 now_ts)
 * Exact AssetV2::new_ui_multiplier (alias-safe):
 *   If pending_effective_at > now_ts -> pending_mul (low 128b).
 *   Else if pending_effective_at != 0 -> matured pending_mul.
 *   Else -> cur_mul. */
FN_BEGIN mako_b20a_new_ui_multiplier
    ldp     x4, x5, [x1, #U256_W0]
    ldp     x6, x7, [x1, #U256_W2]
    ldp     x8, x9, [x2, #U256_W0]
    ldr     x10, [x2, #U256_W2]         /* pending_effective_at */
    cmp     x10, x3
    b.hi    .Lb20a_nm_pend
    cbnz    x10, .Lb20a_nm_pend
    stp     x4, x5, [x0, #U256_W0]
    stp     x6, x7, [x0, #U256_W2]
    ret
.Lb20a_nm_pend:
    stp     x8, x9, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    ret
FN_END mako_b20a_new_ui_multiplier

/* 13. i64 mako_b20a_balance_slot(u8 out32[32], const u8 account[20])
 * Exact B20CoreStorage::balances[account] = keccak256(zero12 || account || ns_slot(CORE, 4)). */
FN_BEGIN mako_b20a_balance_slot
    ldr     x2, [x1, #0]
    ldr     x3, [x1, #8]
    ldr     w4, [x1, #16]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    str     xzr, [sp, #32]
    str     wzr, [sp, #40]
    stur    x2, [sp, #44]
    stur    x3, [sp, #52]
    str     w4, [sp, #60]
    add     x0, sp, #64
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #MAKO_B20_SLOT_BALANCES
    bl      SYM(mako_b20_ns_slot)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #MAKO_OK
    ret
FN_END mako_b20a_balance_slot

/* 14. i64 mako_b20a_nonce_slot(u8 out32[32], const u8 owner[20])
 * Exact B20CoreStorage::nonces[owner] = keccak256(zero12 || owner || ns_slot(CORE, 13)). */
FN_BEGIN mako_b20a_nonce_slot
    ldr     x2, [x1, #0]
    ldr     x3, [x1, #8]
    ldr     w4, [x1, #16]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    str     xzr, [sp, #32]
    str     wzr, [sp, #40]
    stur    x2, [sp, #44]
    stur    x3, [sp, #52]
    str     w4, [sp, #60]
    add     x0, sp, #64
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #MAKO_B20_SLOT_NONCES
    bl      SYM(mako_b20_ns_slot)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #MAKO_OK
    ret
FN_END mako_b20a_nonce_slot

/* 15. i64 mako_b20a_allowance_slot(u8 out32[32], const u8 owner[20], const u8 spender[20])
 * Exact nested B20CoreStorage::allowances[owner][spender] (offset 5). */
FN_BEGIN mako_b20a_allowance_slot
    ldr     x3, [x1, #0]
    ldr     x4, [x1, #8]
    ldr     w5, [x1, #16]
    ldr     x6, [x2, #0]
    ldr     x7, [x2, #8]
    ldr     w8, [x2, #16]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    /* [sp+32..64] = zero12 || owner; [sp+96..128] = zero12 || spender. */
    str     xzr, [sp, #32]
    str     wzr, [sp, #40]
    stur    x3, [sp, #44]
    stur    x4, [sp, #52]
    str     w5, [sp, #60]
    str     xzr, [sp, #96]
    str     wzr, [sp, #104]
    stur    x6, [sp, #108]
    stur    x7, [sp, #116]
    str     w8, [sp, #124]
    /* base_slot -> [sp+64..96] */
    add     x0, sp, #64
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #MAKO_B20_SLOT_ALLOWANCES
    bl      SYM(mako_b20_ns_slot)
    /* outer = keccak256(owner_padded || base_slot) -> [sp+64..96] */
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    /* Copy spender_padded from [sp+96..128] into [sp+32..64], then hash [sp+32..96]. */
    ldp     x3, x4, [sp, #96]
    ldp     x5, x6, [sp, #112]
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    mov     x0, #MAKO_OK
    ret
FN_END mako_b20a_allowance_slot

/* 16. i64 mako_b20a_role_slot(u8 out32[32], const u8 role[32], const u8 account[20])
 * Exact nested B20CoreStorage::roles[role][account] (offset 6). */
FN_BEGIN mako_b20a_role_slot
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldr     x7, [x2, #0]
    ldr     x8, [x2, #8]
    ldr     w9, [x2, #16]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    /* [sp+32..64] = role32; [sp+96..128] = zero12 || account20. */
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    str     xzr, [sp, #96]
    str     wzr, [sp, #104]
    stur    x7, [sp, #108]
    stur    x8, [sp, #116]
    str     w9, [sp, #124]
    add     x0, sp, #64
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #MAKO_B20_SLOT_ROLES
    bl      SYM(mako_b20_ns_slot)
    add     x0, sp, #64
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x3, x4, [sp, #96]
    ldp     x5, x6, [sp, #112]
    stp     x3, x4, [sp, #32]
    stp     x5, x6, [sp, #48]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    mov     x0, #MAKO_OK
    ret
FN_END mako_b20a_role_slot

/* 17. i64 mako_b20a_role_admin_slot(u8 out32[32], const u8 role[32])
 * Exact B20CoreStorage::role_admins[role] = keccak256(role || ns_slot(CORE, 7)). */
FN_BEGIN mako_b20a_role_admin_slot
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    stp     x2, x3, [sp, #32]
    stp     x4, x5, [sp, #48]
    add     x0, sp, #64
    mov     x1, #MAKO_B20_NS_CORE
    mov     x2, #MAKO_B20_SLOT_ROLE_ADMINS
    bl      SYM(mako_b20_ns_slot)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #64
    bl      SYM(mako_keccak256)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #MAKO_OK
    ret
FN_END mako_b20a_role_admin_slot

/* 18. i64 mako_b20a_policy_slot_loc(u64 *out_slot_off, u64 *out_byte_off, u64 policy_kind)
 * Maps B20PolicyType (0..5) to (slot_offset, byte_offset) in B20CoreStorage:
 *   0: (9,0), 1: (9,8), 2: (9,16), 3: (10,0), 4: (14,0), 5: (14,8). */
FN_BEGIN mako_b20a_policy_slot_loc
    cmp     x2, #5
    b.hi    .Lb20a_psl_inv
    cmp     x2, #0
    b.eq    .Lb20a_psl_0
    cmp     x2, #1
    b.eq    .Lb20a_psl_1
    cmp     x2, #2
    b.eq    .Lb20a_psl_2
    cmp     x2, #3
    b.eq    .Lb20a_psl_3
    cmp     x2, #4
    b.eq    .Lb20a_psl_4
    mov     x3, #MAKO_B20_SLOT_SEIZE_POLS
    mov     x4, #8
    b       .Lb20a_psl_store
.Lb20a_psl_0:
    mov     x3, #MAKO_B20_SLOT_TRANSFER_POLS
    mov     x4, #0
    b       .Lb20a_psl_store
.Lb20a_psl_1:
    mov     x3, #MAKO_B20_SLOT_TRANSFER_POLS
    mov     x4, #8
    b       .Lb20a_psl_store
.Lb20a_psl_2:
    mov     x3, #MAKO_B20_SLOT_TRANSFER_POLS
    mov     x4, #16
    b       .Lb20a_psl_store
.Lb20a_psl_3:
    mov     x3, #MAKO_B20_SLOT_MINT_POL
    mov     x4, #0
    b       .Lb20a_psl_store
.Lb20a_psl_4:
    mov     x3, #MAKO_B20_SLOT_SEIZE_POLS
    mov     x4, #0
.Lb20a_psl_store:
    str     x3, [x0, #0]
    str     x4, [x1, #0]
    mov     x0, #MAKO_OK
    ret
.Lb20a_psl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_b20a_policy_slot_loc

/* 19. void mako_b20a_pack_seize_policies(MakoU256 *out_word, u64 exempt_id, u64 receiver_id)
 * Packs B20CoreStorage slot 14: W0 = seize_exempt, W1 = seize_receiver, W2 = W3 = 0. */
FN_BEGIN mako_b20a_pack_seize_policies
    stp     x1, x2, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    ret
FN_END mako_b20a_pack_seize_policies

/* 20. i64 mako_b20a_abi_fingerprint(u8 out32[32], const MakoAbiFpSpec *spec)
 * Streaming AbiFingerprint::compute over pre-sorted arrays:
 *   keccak256(sels[n_sels*4] || ev[n_ev*32] || err[n_err*4] || u8(enum_count) || ords[n_ords]).
 * Rejects counts above caps (1024 / 1024 / 1024 / 256) with MAKO_ERR_BOUNDS. */
FN_BEGIN mako_b20a_abi_fingerprint
    ldr     x2, [x1, #ABIFP_N_SELS]
    cmp     x2, #ABIFP_MAX_ITEMS
    b.hi    .Lb20a_fp_bnds
    ldr     x3, [x1, #ABIFP_N_EV]
    cmp     x3, #ABIFP_MAX_ITEMS
    b.hi    .Lb20a_fp_bnds
    ldr     x4, [x1, #ABIFP_N_ERR]
    cmp     x4, #ABIFP_MAX_ITEMS
    b.hi    .Lb20a_fp_bnds
    ldr     x5, [x1, #ABIFP_N_ORDS]
    cmp     x5, #ABIFP_MAX_ORDS
    b.hi    .Lb20a_fp_bnds

    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* out32 */
    mov     x20, x1                     /* spec */

    /* Init KeccakCtx at [sp+48..256]; enum_count byte at [sp+256]. */
    add     x0, sp, #48
    bl      SYM(mako_keccak_init)

    ldr     x2, [x20, #ABIFP_N_SELS]
    cbz     x2, .Lb20a_fp_ev
    add     x0, sp, #48
    ldr     x1, [x20, #ABIFP_SELS_PTR]
    lsl     x2, x2, #2                  /* n_sels * 4 */
    bl      SYM(mako_keccak_update)

.Lb20a_fp_ev:
    ldr     x2, [x20, #ABIFP_N_EV]
    cbz     x2, .Lb20a_fp_err
    add     x0, sp, #48
    ldr     x1, [x20, #ABIFP_EV_PTR]
    lsl     x2, x2, #5                  /* n_ev * 32 */
    bl      SYM(mako_keccak_update)

.Lb20a_fp_err:
    ldr     x2, [x20, #ABIFP_N_ERR]
    cbz     x2, .Lb20a_fp_cnt
    add     x0, sp, #48
    ldr     x1, [x20, #ABIFP_ERR_PTR]
    lsl     x2, x2, #2                  /* n_err * 4 */
    bl      SYM(mako_keccak_update)

.Lb20a_fp_cnt:
    ldr     x6, [x20, #ABIFP_ENUM_COUNT]
    strb    w6, [sp, #256]
    add     x0, sp, #48
    add     x1, sp, #256
    mov     x2, #1
    bl      SYM(mako_keccak_update)

    ldr     x2, [x20, #ABIFP_N_ORDS]
    cbz     x2, .Lb20a_fp_fin
    add     x0, sp, #48
    ldr     x1, [x20, #ABIFP_ORDS_PTR]
    bl      SYM(mako_keccak_update)

.Lb20a_fp_fin:
    add     x0, sp, #48
    mov     x1, x19
    bl      SYM(mako_keccak_final)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    mov     x0, #MAKO_OK
    ret
.Lb20a_fp_bnds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_b20a_abi_fingerprint
