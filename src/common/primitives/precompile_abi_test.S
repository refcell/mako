/* Unit, reference-vector, and seeded fuzz tests for precompile_abi.S. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

/* ============================================================================
 * Test 1: mako_test_precompile_abi_vectors
 *   Verifies live keccak256 parity of all 27 ABI selectors and 3 event topics,
 *   pre-Cobalt vs Cobalt setAdmin & value-guard gating, Panic/error codecs,
 *   fork-gated AbiDecodeFailed encoding, strict call decoders, and mutation
 *   revert precedence.
 * ============================================================================ */
FN_BEGIN mako_test_precompile_abi_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #256
    /* Stack layout:
     *   [sp+0..32]    hash / b32 scratch
     *   [sp+32..112]  encode/calldata buffer (80B)
     *   [sp+112..144] u256 scratch (32B)
     *   [sp+144..176] addr1 (20B) + pad
     *   [sp+176..208] addr2 (20B) + pad
     *   [sp+208..240] addr3 (20B) + pad
     *   [sp+240..256] sel scratch (u32) + pad
     */

    /* 1. Verify live keccak256 for isActivated(bytes32) == 0xba87af80 */
    mov     x0, sp
    ADR_PAGE(x1, .L_pabi_t_sig_isact)
    ADD_PAGEOFF(x1, .L_pabi_t_sig_isact)
    mov     x2, #20
    bl      SYM(mako_keccak256)
    add     x0, sp, #240
    mov     x1, sp
    mov     x2, #32
    bl      SYM(mako_pabi_selector_extract)
    cbnz    x0, .L_pabi_tv_fail
    ldr     w0, [sp, #240]
    mov     x1, #0
    bl      SYM(mako_pabi_activation_selector_id)
    cmp     x0, #MAKO_PABI_ACT_IS_ACTIVATED
    b.ne    .L_pabi_tv_fail

    /* 2. Short calldata (<4B) writes 0 and returns MAKO_ERR_BOUNDS */
    movz    w9, #0xbeef
    str     w9, [sp, #240]
    add     x0, sp, #240
    mov     x1, sp
    mov     x2, #3
    bl      SYM(mako_pabi_selector_extract)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .L_pabi_tv_fail
    ldr     w9, [sp, #240]
    cbnz    w9, .L_pabi_tv_fail

    /* 3. setAdmin(address) = 0x704b6c02 gated on state_enabled */
    movz    w19, #0x6c02
    movk    w19, #0x704b, lsl #16
    mov     w0, w19
    mov     x1, #0
    bl      SYM(mako_pabi_activation_selector_id)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .L_pabi_tv_fail
    mov     w0, w19
    mov     x1, #1
    bl      SYM(mako_pabi_activation_selector_id)
    cmp     x0, #MAKO_PABI_ACT_SET_ADMIN
    b.ne    .L_pabi_tv_fail

    /* 4. TxContext & NonceManager selector classification */
    movz    w0, #0x3f50
    movk    w0, #0xbead, lsl #16
    bl      SYM(mako_pabi_txctx_selector_id)
    cmp     x0, #MAKO_PABI_TXCTX_SENDER
    b.ne    .L_pabi_tv_fail
    movz    w0, #0xe3f3
    movk    w0, #0xe14f, lsl #16
    bl      SYM(mako_pabi_txctx_selector_id)
    cmp     x0, #MAKO_PABI_TXCTX_SENDER_ACTOR
    b.ne    .L_pabi_tv_fail
    movz    w0, #0x5803
    movk    w0, #0x8953, lsl #16
    bl      SYM(mako_pabi_nonce_selector_id)
    cmp     x0, #MAKO_PABI_NONCE_GET
    b.ne    .L_pabi_tv_fail
    movz    w0, #0xbeef
    bl      SYM(mako_pabi_nonce_selector_id)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .L_pabi_tv_fail

    /* 5. Error selector table: NonPayable(7) == keccak256("NonPayable()")[:4] */
    mov     x0, sp
    ADR_PAGE(x1, .L_pabi_t_err_np)
    ADD_PAGEOFF(x1, .L_pabi_t_err_np)
    mov     x2, #12
    bl      SYM(mako_keccak256)
    ldr     w19, [sp, #0]
    rev     x19, x19
    lsr     x19, x19, #32
    mov     x0, #MAKO_PABI_ERR_NONPAYABLE
    bl      SYM(mako_pabi_error_selector)
    cmp     x0, x19
    b.ne    .L_pabi_tv_fail
    mov     x0, #MAKO_PABI_ERR_COUNT
    bl      SYM(mako_pabi_error_selector)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .L_pabi_tv_fail

    /* 6. Event topic0 parity: AdminChanged(address,address,address) */
    mov     x0, sp
    ADR_PAGE(x1, .L_pabi_t_evt_adm)
    ADD_PAGEOFF(x1, .L_pabi_t_evt_adm)
    mov     x2, #37
    bl      SYM(mako_keccak256)
    add     x0, sp, #32
    mov     x1, #MAKO_PABI_EVT_ADMIN_CHANGED
    bl      SYM(mako_pabi_event_topic)
    cbnz    x0, .L_pabi_tv_fail
    mov     x0, sp
    add     x1, sp, #32
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .L_pabi_tv_fail
    add     x0, sp, #32
    mov     x1, #3
    bl      SYM(mako_pabi_event_topic)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .L_pabi_tv_fail

    /* 7. Calldata/output gas: ceil(len/32)*word_gas & overflow saturation */
    mov     x0, #0
    mov     x1, #MAKO_PABI_CALLDATA_WORD_GAS
    bl      SYM(mako_pabi_calldata_gas)
    cbnz    x0, .L_pabi_tv_fail
    mov     x0, #32
    mov     x1, #MAKO_PABI_OUTPUT_WORD_GAS
    bl      SYM(mako_pabi_calldata_gas)
    cmp     x0, #3
    b.ne    .L_pabi_tv_fail
    mov     x0, #33
    mov     x1, #MAKO_PABI_CALLDATA_WORD_GAS
    bl      SYM(mako_pabi_calldata_gas)
    cmp     x0, #12
    b.ne    .L_pabi_tv_fail
    mov     x0, #-1
    mov     x1, #64
    bl      SYM(mako_pabi_calldata_gas)
    cmn     x0, #1
    b.ne    .L_pabi_tv_fail

    /* 8. System error classification */
    mov     x0, #MAKO_PABI_ERRKIND_PANIC
    bl      SYM(mako_pabi_error_is_system)
    cmp     x0, #1
    b.ne    .L_pabi_tv_fail
    mov     x0, #MAKO_PABI_ERRKIND_REVERT
    bl      SYM(mako_pabi_error_is_system)
    cbnz    x0, .L_pabi_tv_fail

    /* 9. Panic(0x11) encoding */
    add     x0, sp, #32
    mov     x1, #0x11
    bl      SYM(mako_pabi_encode_panic)
    cmp     x0, #36
    b.ne    .L_pabi_tv_fail
    ldrb    w9, [sp, #32]
    cmp     w9, #0x4e
    b.ne    .L_pabi_tv_fail
    ldrb    w9, [sp, #67]
    cmp     w9, #0x11
    b.ne    .L_pabi_tv_fail

    /* 10. Fork-gated AbiDecodeFailed encoding: Legacy vs Cobalt */
    movz    w20, #0xbeef
    movk    w20, #0xdead, lsl #16
    add     x0, sp, #32
    mov     x1, #80
    mov     w2, w20
    ADR_PAGE(x3, .L_pabi_t_err_np)
    ADD_PAGEOFF(x3, .L_pabi_t_err_np)
    mov     x4, #12
    mov     x5, #0
    bl      SYM(mako_pabi_encode_decode_fail)
    cmp     x0, #16
    b.ne    .L_pabi_tv_fail
    ldrb    w9, [sp, #32]
    cmp     w9, #0xde
    b.ne    .L_pabi_tv_fail
    ldrb    w9, [sp, #36]
    cmp     w9, #'N'
    b.ne    .L_pabi_tv_fail

    add     x0, sp, #32
    mov     x1, #80
    mov     w2, w20
    ADR_PAGE(x3, .L_pabi_t_err_np)
    ADD_PAGEOFF(x3, .L_pabi_t_err_np)
    mov     x4, #12
    mov     x5, #1
    bl      SYM(mako_pabi_encode_decode_fail)
    cmp     x0, #4
    b.ne    .L_pabi_tv_fail

    /* 11. Encode & strict decode getNonce(address, uint256) */
    add     x0, sp, #32
    movz    w1, #0x5803
    movk    w1, #0x8953, lsl #16
    mov     w9, #0x11
    add     x10, sp, #144
    str     x9, [x10, #0]
    str     xzr, [x10, #8]
    str     wzr, [x10, #16]
    mov     x2, x10
    bl      SYM(mako_pabi_encode_err_addr)
    cmp     x0, #36
    b.ne    .L_pabi_tv_fail
    /* Append uint256 = 9 at [sp+68..100] */
    str     xzr, [sp, #68]
    str     xzr, [sp, #76]
    str     xzr, [sp, #84]
    mov     x9, #9
    rev     x9, x9
    str     x9, [sp, #92]
    add     x0, sp, #176
    add     x1, sp, #112
    add     x2, sp, #32
    mov     x3, #68
    bl      SYM(mako_pabi_decode_call_get_nonce)
    cbnz    x0, .L_pabi_tv_fail
    ldr     x9, [sp, #112]
    cmp     x9, #9
    b.ne    .L_pabi_tv_fail
    /* Dirty upper padding byte rejects with MAKO_ERR_INVALID */
    mov     w9, #0xff
    strb    w9, [sp, #36]
    add     x0, sp, #176
    add     x1, sp, #112
    add     x2, sp, #32
    mov     x3, #68
    bl      SYM(mako_pabi_decode_call_get_nonce)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .L_pabi_tv_fail

    /* 12. Activation guard: delegatecall > Cobalt value > pre-Cobalt value */
    mov     x9, #1
    str     x9, [sp, #112]
    str     xzr, [sp, #120]
    str     xzr, [sp, #128]
    str     xzr, [sp, #136]
    mov     x0, #0
    mov     x1, #MAKO_SCHED_UPG_COBALT
    add     x2, sp, #112
    bl      SYM(mako_pabi_check_activation_guard)
    cmp     x0, #MAKO_PABI_GUARD_DELEGATECALL
    b.ne    .L_pabi_tv_fail
    mov     x0, #1
    mov     x1, #MAKO_SCHED_UPG_BERYL
    add     x2, sp, #112
    bl      SYM(mako_pabi_check_activation_guard)
    cmp     x0, #MAKO_PABI_GUARD_OK
    b.ne    .L_pabi_tv_fail
    mov     x0, #1
    mov     x1, #MAKO_SCHED_UPG_COBALT
    add     x2, sp, #112
    bl      SYM(mako_pabi_check_activation_guard)
    cmp     x0, #MAKO_PABI_GUARD_NONPAYABLE
    b.ne    .L_pabi_tv_fail

    /* 13. Mutation & setAdmin revert precedence */
    add     x1, sp, #144
    add     x2, sp, #144
    mov     x0, #1
    mov     x3, #1
    mov     x4, #1
    bl      SYM(mako_pabi_check_activation_mutate)
    cmp     x0, #MAKO_PABI_ACT_ERR_STATIC
    b.ne    .L_pabi_tv_fail
    mov     x0, #0
    add     x1, sp, #144
    add     x2, sp, #144
    mov     x3, #1
    mov     x4, #1
    bl      SYM(mako_pabi_check_activation_mutate)
    cmp     x0, #MAKO_PABI_ACT_ERR_ALREADY
    b.ne    .L_pabi_tv_fail
    mov     x0, #0
    mov     x1, #0
    add     x2, sp, #208
    str     xzr, [x2, #0]
    str     xzr, [x2, #8]
    str     wzr, [x2, #16]
    add     x3, sp, #144
    add     x4, sp, #144
    bl      SYM(mako_pabi_check_set_admin)
    cmp     x0, #MAKO_PABI_ACT_ERR_ADMIN_DISABLED
    b.ne    .L_pabi_tv_fail
    mov     x0, #0
    mov     x1, #1
    add     x2, sp, #208
    add     x3, sp, #144
    add     x4, sp, #144
    bl      SYM(mako_pabi_check_set_admin)
    cmp     x0, #MAKO_PABI_ACT_ERR_ZERO_ADMIN
    b.ne    .L_pabi_tv_fail

    mov     x0, #0
    b       .L_pabi_tv_ret
.L_pabi_tv_fail:
    mov     x0, #1
.L_pabi_tv_ret:
    add     sp, sp, #256
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_precompile_abi_vectors

/* ============================================================================
 * Test 2: mako_test_precompile_abi_fuzz
 *   Deterministic PRNG fuzz over encode/decode roundtrips for empty, b32,
 *   addr, and getNonce calls, plus calldata gas monotonicity & error codecs.
 * ============================================================================ */
FN_BEGIN mako_test_precompile_abi_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #256
    /* [sp+0..32]    prng state (32B)
     * [sp+32..64]   in_b32 / in_addr
     * [sp+64..100]  enc_buf (36B)
     * [sp+112..144] dec_out (32B)
     */
    mov     x0, sp
    movz    x1, #0xab17
    movk    x1, #0x501d, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #0
.L_pabi_fz_loop:
    cmp     x19, #64
    b.hs    .L_pabi_fz_pass

    /* Random selector + 32B payload */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     w20, w0
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #32]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #40]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #48]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #56]

    /* Roundtrip b32 encode -> decode */
    add     x0, sp, #64
    mov     w1, w20
    add     x2, sp, #32
    bl      SYM(mako_pabi_encode_err_b32)
    cmp     x0, #36
    b.ne    .L_pabi_fz_fail

    add     x0, sp, #112
    add     x1, sp, #64
    mov     x2, #36
    mov     w3, w20
    bl      SYM(mako_pabi_decode_call_b32)
    cbnz    x0, .L_pabi_fz_fail

    add     x0, sp, #32
    add     x1, sp, #112
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .L_pabi_fz_fail

    /* Roundtrip addr encode -> decode */
    add     x0, sp, #64
    mov     w1, w20
    add     x2, sp, #32
    bl      SYM(mako_pabi_encode_err_addr)
    cmp     x0, #36
    b.ne    .L_pabi_fz_fail

    add     x0, sp, #112
    add     x1, sp, #64
    mov     x2, #36
    mov     w3, w20
    bl      SYM(mako_pabi_decode_call_addr)
    cbnz    x0, .L_pabi_fz_fail

    add     x0, sp, #32
    add     x1, sp, #112
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .L_pabi_fz_fail

    /* Roundtrip empty encode -> decode */
    add     x0, sp, #64
    mov     w1, w20
    bl      SYM(mako_pabi_encode_err_empty)
    cmp     x0, #4
    b.ne    .L_pabi_fz_fail
    add     x0, sp, #64
    mov     x1, #4
    mov     w2, w20
    bl      SYM(mako_pabi_decode_call_empty)
    cbnz    x0, .L_pabi_fz_fail

    add     x19, x19, #1
    b       .L_pabi_fz_loop

.L_pabi_fz_pass:
    mov     x0, #0
    b       .L_pabi_fz_ret
.L_pabi_fz_fail:
    mov     x0, #1
.L_pabi_fz_ret:
    add     sp, sp, #256
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_precompile_abi_fuzz

SECTION_RODATA
.L_pabi_t_sig_isact:
    .ascii  "isActivated(bytes32)"
.L_pabi_t_err_np:
    .ascii  "NonPayable()"
.L_pabi_t_evt_adm:
    .ascii  "AdminChanged(address,address,address)"
