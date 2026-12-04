/* Base Precompile ABI Dispatch, Selectors, Revert Codecs & Event Topics in AArch64 assembly.
 *
 * Implements the pure ABI wire codecs, selector classifiers, fork-gated dispatch guards,
 * calldata/output gas math, Solidity Panic/custom-error encoders, and ActivationRegistry
 * mutation/admin precedence validators from base-precompile-abi, base-precompile-storage,
 * and base-precompiles (ActivationRegistry, TransactionContext, NonceManager).
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* ============================================================================
 * 1. mako_pabi_selector_extract(u32 *out_sel, const u8 *data, u64 len) -> s64
 *    Extracts big-endian 4-byte selector into *out_sel. If len < 4, writes 0
 *    and returns MAKO_ERR_BOUNDS (mirrors decode_precompile_call! [0;4]).
 * ============================================================================ */
FN_BEGIN mako_pabi_selector_extract
    cmp     x2, #4
    b.lo    .L_pabi_selex_short
    ldr     w9, [x1, #0]
    rev     x9, x9
    lsr     x9, x9, #32
    str     w9, [x0, #0]
    mov     x0, #MAKO_OK
    ret
.L_pabi_selex_short:
    str     wzr, [x0, #0]
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_pabi_selector_extract

/* ============================================================================
 * 2. mako_pabi_activation_selector_id(u64 sel, u64 state_enabled) -> s64
 *    Maps 4B selector (low 32 bits of x0) to MAKO_PABI_ACT_* or MAKO_ERR_NOT_FOUND.
 *    Pre-Cobalt (state_enabled == 0): setAdmin(address) returns MAKO_ERR_NOT_FOUND.
 * ============================================================================ */
FN_BEGIN mako_pabi_activation_selector_id
    mov     w0, w0
    movz    w9, #0xaf80
    movk    w9, #0xba87, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_act_0
    movz    w9, #0xfd9b
    movk    w9, #0xde5b, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_act_1
    movz    w9, #0xa440
    movk    w9, #0xf851, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_act_2
    movz    w9, #0x6c02
    movk    w9, #0x704b, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_act_3
    movz    w9, #0x6e85
    movk    w9, #0x59db, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_act_4
    movz    w9, #0xe84c
    movk    w9, #0x22ee, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_act_5
.L_pabi_act_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.L_pabi_act_0:
    mov     x0, #MAKO_PABI_ACT_IS_ACTIVATED
    ret
.L_pabi_act_1:
    mov     x0, #MAKO_PABI_ACT_CHECK_ACTIVATED
    ret
.L_pabi_act_2:
    mov     x0, #MAKO_PABI_ACT_ADMIN
    ret
.L_pabi_act_3:
    cbz     x1, .L_pabi_act_nf
    mov     x0, #MAKO_PABI_ACT_SET_ADMIN
    ret
.L_pabi_act_4:
    mov     x0, #MAKO_PABI_ACT_ACTIVATE
    ret
.L_pabi_act_5:
    mov     x0, #MAKO_PABI_ACT_DEACTIVATE
    ret
FN_END mako_pabi_activation_selector_id

/* ============================================================================
 * 3. mako_pabi_txctx_selector_id(u64 sel) -> s64
 *    Maps 4B selector (low 32 bits) to MAKO_PABI_TXCTX_* or MAKO_ERR_NOT_FOUND.
 * ============================================================================ */
FN_BEGIN mako_pabi_txctx_selector_id
    mov     w0, w0
    movz    w9, #0x3f50
    movk    w9, #0xbead, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_txc_0
    movz    w9, #0x3a9d
    movk    w9, #0x690b, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_txc_1
    movz    w9, #0xe3f3
    movk    w9, #0xe14f, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_txc_2
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.L_pabi_txc_0:
    mov     x0, #MAKO_PABI_TXCTX_SENDER
    ret
.L_pabi_txc_1:
    mov     x0, #MAKO_PABI_TXCTX_PAYER
    ret
.L_pabi_txc_2:
    mov     x0, #MAKO_PABI_TXCTX_SENDER_ACTOR
    ret
FN_END mako_pabi_txctx_selector_id

/* ============================================================================
 * 4. mako_pabi_nonce_selector_id(u64 sel) -> s64
 *    Maps 4B selector (low 32 bits) to MAKO_PABI_NONCE_GET or MAKO_ERR_NOT_FOUND.
 * ============================================================================ */
FN_BEGIN mako_pabi_nonce_selector_id
    mov     w0, w0
    movz    w9, #0x5803
    movk    w9, #0x8953, lsl #16
    cmp     w0, w9
    b.eq    .L_pabi_nm_0
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.L_pabi_nm_0:
    mov     x0, #MAKO_PABI_NONCE_GET
    ret
FN_END mako_pabi_nonce_selector_id

/* ============================================================================
 * 5. mako_pabi_error_selector(u64 err_id) -> s64
 *    Returns 32-bit custom/standard ABI error selector for err_id in 0..16,
 *    or MAKO_ERR_NOT_FOUND if err_id >= MAKO_PABI_ERR_COUNT.
 * ============================================================================ */
FN_BEGIN mako_pabi_error_selector
    cmp     x0, #MAKO_PABI_ERR_COUNT
    b.hs    .L_pabi_esel_nf
    ADR_PAGE(x9, .L_pabi_err_sels)
    ADD_PAGEOFF(x9, .L_pabi_err_sels)
    ldr     w0, [x9, x0, lsl #2]
    ret
.L_pabi_esel_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_pabi_error_selector

/* ============================================================================
 * 6. mako_pabi_event_topic(u8 out[32], u64 event_id) -> s64
 *    Writes 32-byte keccak256 topic0 for IActivationRegistry event_id in 0..2.
 * ============================================================================ */
FN_BEGIN mako_pabi_event_topic
    cmp     x1, #MAKO_PABI_EVT_COUNT
    b.hs    .L_pabi_evt_nf
    ADR_PAGE(x9, .L_pabi_evt_topics)
    ADD_PAGEOFF(x9, .L_pabi_evt_topics)
    add     x9, x9, x1, lsl #5
    ldp     x2, x3, [x9, #0]
    ldp     x4, x5, [x9, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.L_pabi_evt_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_pabi_event_topic

/* ============================================================================
 * 7. mako_pabi_calldata_gas(u64 byte_len, u64 word_gas) -> u64
 *    Computes ceil(byte_len / 32).saturating_mul(word_gas) without overflow.
 * ============================================================================ */
FN_BEGIN mako_pabi_calldata_gas
    lsr     x9, x0, #5
    tst     x0, #31
    cinc    x9, x9, ne
    umulh   x10, x9, x1
    mul     x0, x9, x1
    cbz     x10, .L_pabi_cgas_ok
    mov     x0, #-1
.L_pabi_cgas_ok:
    ret
FN_END mako_pabi_calldata_gas

/* ============================================================================
 * 8. mako_pabi_error_is_system(u64 err_kind) -> u64
 *    Returns 1 iff err_kind is PANIC(0), OUT_OF_GAS(1), SLOT_OVERFLOW(4),
 *    or FATAL(7); else 0 (mirrors BasePrecompileError::is_system_error).
 * ============================================================================ */
FN_BEGIN mako_pabi_error_is_system
    cmp     x0, #MAKO_PABI_ERRKIND_PANIC
    b.eq    .L_pabi_sys_yes
    cmp     x0, #MAKO_PABI_ERRKIND_OUT_OF_GAS
    b.eq    .L_pabi_sys_yes
    cmp     x0, #MAKO_PABI_ERRKIND_SLOT_OVERFLOW
    b.eq    .L_pabi_sys_yes
    cmp     x0, #MAKO_PABI_ERRKIND_FATAL
    b.eq    .L_pabi_sys_yes
    mov     x0, #0
    ret
.L_pabi_sys_yes:
    mov     x0, #1
    ret
FN_END mako_pabi_error_is_system

/* ============================================================================
 * 9. mako_pabi_encode_panic(u8 out[36], u64 panic_code) -> u64
 *    ABI-encodes Solidity Panic(uint256): 0x4e487b71 + 24 zero bytes + BE u64.
 *    Always returns 36.
 * ============================================================================ */
FN_BEGIN mako_pabi_encode_panic
    movz    w9, #0x484e
    movk    w9, #0x717b, lsl #16
    str     w9, [x0, #0]
    str     xzr, [x0, #4]
    str     xzr, [x0, #12]
    str     xzr, [x0, #20]
    rev     x1, x1
    str     x1, [x0, #28]
    mov     x0, #36
    ret
FN_END mako_pabi_encode_panic

/* ============================================================================
 * 10. mako_pabi_encode_err_empty(u8 out[4], u64 sel) -> u64
 *     Writes 4-byte big-endian selector (low 32 bits of sel) to out[0..4].
 *     Always returns 4.
 * ============================================================================ */
FN_BEGIN mako_pabi_encode_err_empty
    mov     w1, w1
    rev     x1, x1
    lsr     x1, x1, #32
    str     w1, [x0, #0]
    mov     x0, #4
    ret
FN_END mako_pabi_encode_err_empty

/* ============================================================================
 * 11. mako_pabi_encode_err_addr(u8 out[36], u64 sel, const u8 addr[20]) -> u64
 *     Encodes 1-address custom error: 4B BE sel + 12B zero pad + 20B addr.
 *     Always returns 36.
 * ============================================================================ */
FN_BEGIN mako_pabi_encode_err_addr
    mov     w1, w1
    rev     x1, x1
    lsr     x1, x1, #32
    str     w1, [x0, #0]
    str     xzr, [x0, #4]
    str     wzr, [x0, #12]
    ldr     x9, [x2, #0]
    ldr     x10, [x2, #8]
    ldr     w11, [x2, #16]
    str     x9, [x0, #16]
    str     x10, [x0, #24]
    str     w11, [x0, #32]
    mov     x0, #36
    ret
FN_END mako_pabi_encode_err_addr

/* ============================================================================
 * 12. mako_pabi_encode_err_b32(u8 out[36], u64 sel, const u8 b32[32]) -> u64
 *     Encodes 1-bytes32 custom error: 4B BE sel + 32B value. Always returns 36.
 * ============================================================================ */
FN_BEGIN mako_pabi_encode_err_b32
    mov     w1, w1
    rev     x1, x1
    lsr     x1, x1, #32
    str     w1, [x0, #0]
    ldp     x9, x10, [x2, #0]
    ldp     x11, x12, [x2, #16]
    str     x9, [x0, #4]
    str     x10, [x0, #12]
    str     x11, [x0, #20]
    str     x12, [x0, #28]
    mov     x0, #36
    ret
FN_END mako_pabi_encode_err_b32

/* ============================================================================
 * 13. mako_pabi_encode_decode_fail(u8 *out, u64 out_cap, u64 sel,
 *                                  const u8 *msg, u64 msg_len,
 *                                  u64 compact_cobalt) -> s64
 *     Fork-gated AbiDecodeFailed encoding:
 *     - compact_cobalt != 0 (Cobalt+): 4B BE sel only (returns 4).
 *     - compact_cobalt == 0 (Legacy): 4B BE sel + msg[0..msg_len] (returns 4+msg_len).
 *     Returns MAKO_ERR_BOUNDS if out_cap is insufficient.
 * ============================================================================ */
FN_BEGIN mako_pabi_encode_decode_fail
    cmp     x1, #4
    b.lo    .L_pabi_df_bounds
    cbnz    x5, .L_pabi_df_sel_only
    sub     x9, x1, #4
    cmp     x4, x9
    b.hi    .L_pabi_df_bounds
    cbz     x4, .L_pabi_df_sel_only
    mov     w2, w2
    rev     x2, x2
    lsr     x2, x2, #32
    str     w2, [x0, #0]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x4
    add     x0, x0, #4
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #4
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.L_pabi_df_sel_only:
    mov     w2, w2
    rev     x2, x2
    lsr     x2, x2, #32
    str     w2, [x0, #0]
    mov     x0, #4
    ret
.L_pabi_df_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_pabi_encode_decode_fail

/* ============================================================================
 * 14. mako_pabi_decode_call_empty(const u8 *data, u64 len, u64 exp_sel) -> s64
 *     Validates 0-arg ABI call: len >= 4 and BE selector == low32(exp_sel).
 *     Returns MAKO_OK or MAKO_ERR_NOT_FOUND.
 * ============================================================================ */
FN_BEGIN mako_pabi_decode_call_empty
    cmp     x1, #4
    b.lo    .L_pabi_dce_nf
    ldr     w9, [x0, #0]
    rev     x9, x9
    lsr     x9, x9, #32
    cmp     w9, w2
    b.ne    .L_pabi_dce_nf
    mov     x0, #MAKO_OK
    ret
.L_pabi_dce_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_pabi_decode_call_empty

/* ============================================================================
 * 15. mako_pabi_decode_call_b32(u8 out[32], const u8 *data, u64 len,
 *                               u64 exp_sel) -> s64
 *     Validates 1-bytes32 ABI call (len >= 36, selector match).
 *     Returns MAKO_ERR_NOT_FOUND on short/wrong selector, MAKO_ERR_INVALID on
 *     len < 36, else copies data[4..36] to out[0..32] and returns MAKO_OK.
 * ============================================================================ */
FN_BEGIN mako_pabi_decode_call_b32
    cmp     x2, #4
    b.lo    .L_pabi_dcb_nf
    ldr     w9, [x1, #0]
    rev     x9, x9
    lsr     x9, x9, #32
    cmp     w9, w3
    b.ne    .L_pabi_dcb_nf
    cmp     x2, #36
    b.lo    .L_pabi_dcb_inv
    ldr     x9, [x1, #4]
    ldr     x10, [x1, #12]
    ldr     x11, [x1, #20]
    ldr     x12, [x1, #28]
    stp     x9, x10, [x0, #0]
    stp     x11, x12, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.L_pabi_dcb_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.L_pabi_dcb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pabi_decode_call_b32

/* ============================================================================
 * 16. mako_pabi_decode_call_addr(u8 out[20], const u8 *data, u64 len,
 *                                u64 exp_sel) -> s64
 *     Validates 1-address ABI call (len >= 36, selector match, zero upper 12B
 *     padding per abi_decode_validate).
 * ============================================================================ */
FN_BEGIN mako_pabi_decode_call_addr
    cmp     x2, #4
    b.lo    .L_pabi_dca_nf
    ldr     w9, [x1, #0]
    rev     x9, x9
    lsr     x9, x9, #32
    cmp     w9, w3
    b.ne    .L_pabi_dca_nf
    cmp     x2, #36
    b.lo    .L_pabi_dca_inv
    ldr     x9, [x1, #4]
    ldr     w10, [x1, #12]
    orr     x9, x9, x10
    cbnz    x9, .L_pabi_dca_inv
    ldr     x9, [x1, #16]
    ldr     x10, [x1, #24]
    ldr     w11, [x1, #32]
    str     x9, [x0, #0]
    str     x10, [x0, #8]
    str     w11, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.L_pabi_dca_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.L_pabi_dca_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pabi_decode_call_addr

/* ============================================================================
 * 17. mako_pabi_decode_call_get_nonce(u8 out_addr[20], MakoU256 *out_key,
 *                                     const u8 *data, u64 len) -> s64
 *     Validates INonceManager::getNonce(address,uint256) (selector 0x89535803):
 *     len >= 68, zero upper 12B on account, decodes 20B addr and LE MakoU256 key.
 * ============================================================================ */
FN_BEGIN mako_pabi_decode_call_get_nonce
    cmp     x3, #4
    b.lo    .L_pabi_dgn_nf
    ldr     w9, [x2, #0]
    rev     x9, x9
    lsr     x9, x9, #32
    movz    w10, #0x5803
    movk    w10, #0x8953, lsl #16
    cmp     w9, w10
    b.ne    .L_pabi_dgn_nf
    cmp     x3, #68
    b.lo    .L_pabi_dgn_inv
    ldr     x9, [x2, #4]
    ldr     w10, [x2, #12]
    orr     x9, x9, x10
    cbnz    x9, .L_pabi_dgn_inv
    ldr     x9, [x2, #16]
    ldr     x10, [x2, #24]
    ldr     w11, [x2, #32]
    str     x9, [x0, #0]
    str     x10, [x0, #8]
    str     w11, [x0, #16]
    ldr     x9, [x2, #36]
    ldr     x10, [x2, #44]
    ldr     x11, [x2, #52]
    ldr     x12, [x2, #60]
    rev     x9, x9
    rev     x10, x10
    rev     x11, x11
    rev     x12, x12
    stp     x12, x11, [x1, #0]
    stp     x10, x9, [x1, #16]
    mov     x0, #MAKO_OK
    ret
.L_pabi_dgn_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.L_pabi_dgn_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_pabi_decode_call_get_nonce

/* ============================================================================
 * 18. mako_pabi_check_activation_guard(u64 is_direct, u64 upgrade,
 *                                      const MakoU256 *call_value) -> u64
 *     Direct-call check first (DELEGATECALL), then Cobalt+ nonzero value check
 *     (NONPAYABLE). Pre-Cobalt accepts nonzero value for historical replay.
 * ============================================================================ */
FN_BEGIN mako_pabi_check_activation_guard
    cbz     x0, .L_pabi_ag_dc
    cmp     x1, #MAKO_SCHED_UPG_COBALT
    b.lo    .L_pabi_ag_ok
    ldp     x9, x10, [x2, #0]
    ldp     x11, x12, [x2, #16]
    orr     x9, x9, x10
    orr     x11, x11, x12
    orr     x9, x9, x11
    cbnz    x9, .L_pabi_ag_np
.L_pabi_ag_ok:
    mov     x0, #MAKO_PABI_GUARD_OK
    ret
.L_pabi_ag_dc:
    mov     x0, #MAKO_PABI_GUARD_DELEGATECALL
    ret
.L_pabi_ag_np:
    mov     x0, #MAKO_PABI_GUARD_NONPAYABLE
    ret
FN_END mako_pabi_check_activation_guard

/* ============================================================================
 * 19. mako_pabi_check_activation_mutate(u64 is_static, const u8 caller[20],
 *                                       const u8 eff_admin[20], u64 to_active,
 *                                       u64 cur_active) -> u64
 *     Exact ActivationRegistryStorage::set_activated revert precedence:
 *     1. static -> STATIC
 *     2. caller==0 || eff_admin==0 || caller!=eff_admin -> UNAUTH
 *     3. to_active!=0 && cur_active!=0 -> ALREADY
 *     4. to_active==0 && cur_active==0 -> NOT_ACT
 *     5. OK
 * ============================================================================ */
FN_BEGIN mako_pabi_check_activation_mutate
    cbnz    x0, .L_pabi_am_static
    ldr     x9, [x1, #0]
    ldr     x10, [x1, #8]
    ldr     w11, [x1, #16]
    orr     x12, x9, x10
    orr     x12, x12, x11
    cbz     x12, .L_pabi_am_unauth
    ldr     x12, [x2, #0]
    ldr     x13, [x2, #8]
    ldr     w14, [x2, #16]
    orr     x15, x12, x13
    orr     x15, x15, x14
    cbz     x15, .L_pabi_am_unauth
    eor     x9, x9, x12
    eor     x10, x10, x13
    eor     x11, x11, x14
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .L_pabi_am_unauth
    cbz     x3, .L_pabi_am_deact
    cbnz    x4, .L_pabi_am_already
    mov     x0, #MAKO_PABI_ACT_ERR_OK
    ret
.L_pabi_am_deact:
    cbz     x4, .L_pabi_am_not_act
    mov     x0, #MAKO_PABI_ACT_ERR_OK
    ret
.L_pabi_am_static:
    mov     x0, #MAKO_PABI_ACT_ERR_STATIC
    ret
.L_pabi_am_unauth:
    mov     x0, #MAKO_PABI_ACT_ERR_UNAUTH
    ret
.L_pabi_am_already:
    mov     x0, #MAKO_PABI_ACT_ERR_ALREADY
    ret
.L_pabi_am_not_act:
    mov     x0, #MAKO_PABI_ACT_ERR_NOT_ACT
    ret
FN_END mako_pabi_check_activation_mutate

/* ============================================================================
 * 20. mako_pabi_check_set_admin(u64 is_static, u64 state_enabled,
 *                               const u8 new_admin[20], const u8 caller[20],
 *                               const u8 eff_admin[20]) -> u64
 *     Exact ActivationRegistryStorage::set_admin revert precedence:
 *     1. static -> STATIC
 *     2. !state_enabled -> ADMIN_DISABLED
 *     3. new_admin==0 -> ZERO_ADMIN
 *     4. caller==0 || eff_admin==0 || caller!=eff_admin -> UNAUTH
 *     5. OK
 * ============================================================================ */
FN_BEGIN mako_pabi_check_set_admin
    cbnz    x0, .L_pabi_sa_static
    cbz     x1, .L_pabi_sa_disabled
    ldr     x9, [x2, #0]
    ldr     x10, [x2, #8]
    ldr     w11, [x2, #16]
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbz     x9, .L_pabi_sa_zero
    ldr     x9, [x3, #0]
    ldr     x10, [x3, #8]
    ldr     w11, [x3, #16]
    orr     x12, x9, x10
    orr     x12, x12, x11
    cbz     x12, .L_pabi_sa_unauth
    ldr     x12, [x4, #0]
    ldr     x13, [x4, #8]
    ldr     w14, [x4, #16]
    orr     x15, x12, x13
    orr     x15, x15, x14
    cbz     x15, .L_pabi_sa_unauth
    eor     x9, x9, x12
    eor     x10, x10, x13
    eor     x11, x11, x14
    orr     x9, x9, x10
    orr     x9, x9, x11
    cbnz    x9, .L_pabi_sa_unauth
    mov     x0, #MAKO_PABI_ACT_ERR_OK
    ret
.L_pabi_sa_static:
    mov     x0, #MAKO_PABI_ACT_ERR_STATIC
    ret
.L_pabi_sa_disabled:
    mov     x0, #MAKO_PABI_ACT_ERR_ADMIN_DISABLED
    ret
.L_pabi_sa_zero:
    mov     x0, #MAKO_PABI_ACT_ERR_ZERO_ADMIN
    ret
.L_pabi_sa_unauth:
    mov     x0, #MAKO_PABI_ACT_ERR_UNAUTH
    ret
FN_END mako_pabi_check_set_admin

/* ============================================================================
 * RODATA lookup tables (selectors & event topic0s)
 * ============================================================================ */
SECTION_RODATA
    .balign 4
.L_pabi_err_sels:
    .word   0x8e4a23d6      /* 0:  Unauthorized(address) */
    .word   0x866b0041      /* 1:  AlreadyActivated(bytes32) */
    .word   0xb9b2a425      /* 2:  FeatureNotActivated(bytes32) */
    .word   0x0d89438e      /* 3:  DelegateCallNotAllowed() */
    .word   0xbeaba5b7      /* 4:  StaticCallNotAllowed() */
    .word   0xeccf5125      /* 5:  AdminStorageNotEnabled() */
    .word   0x3ef39b81      /* 6:  ZeroAdminAddress() */
    .word   0x6fb1b0e9      /* 7:  NonPayable() */
    .word   0x1bc81ca9      /* 8:  ProtocolNonceNotSupported() */
    .word   0xdf9b1c41      /* 9:  InvalidNonceKey() */
    .word   0x422f1627      /* 10: InvalidReplayId() */
    .word   0xadc15572      /* 11: NonceOverflow() */
    .word   0xd54ed552      /* 12: InvalidExpiringNonceExpiry() */
    .word   0x4ba8e2af      /* 13: ExpiringNonceReplay() */
    .word   0x4adf682a      /* 14: ExpiringNonceSetFull() */
    .word   0x4e487b71      /* 15: Panic(uint256) */
    .word   0x08c379a0      /* 16: Error(string) */

    .balign 8
.L_pabi_evt_topics:
    /* 0: FeatureActivated(bytes32,address) */
    .byte   0x8c, 0x7a, 0x0e, 0xcd, 0xbb, 0x8d, 0x96, 0xe8
    .byte   0x67, 0xe4, 0x3e, 0xc1, 0xae, 0xf8, 0x00, 0x27
    .byte   0x97, 0x6e, 0xe4, 0x93, 0xc1, 0x8b, 0xef, 0x39
    .byte   0x9f, 0xa7, 0x99, 0xed, 0x19, 0x75, 0x24, 0x51
    /* 1: FeatureDeactivated(bytes32,address) */
    .byte   0x15, 0xbf, 0x65, 0xa7, 0x82, 0xc3, 0x25, 0x8c
    .byte   0x63, 0x26, 0x8b, 0xa9, 0xd7, 0xae, 0xd7, 0x10
    .byte   0xcf, 0x9f, 0x93, 0x15, 0xd3, 0x68, 0x7d, 0x9a
    .byte   0x46, 0x32, 0xcc, 0xda, 0xd7, 0x92, 0x6c, 0x84
    /* 2: AdminChanged(address,address,address) */
    .byte   0x4e, 0xb5, 0x72, 0xe9, 0x91, 0x96, 0xbe, 0xd0
    .byte   0x27, 0x0f, 0xbd, 0x5b, 0x17, 0xa9, 0x48, 0xe1
    .byte   0x9c, 0x3f, 0x50, 0xa9, 0x78, 0x38, 0xcb, 0x0d
    .byte   0x2a, 0x75, 0xa8, 0x23, 0xff, 0x8e, 0x6c, 0x50
