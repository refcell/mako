/* Tests & deterministic PRNG fuzz for Base RPC TransactionRequest & simulation
 * planner (src/common/consensus/tx_request.S). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* i64 mako_test_tx_request_vectors(void) -> 0 on pass. */
FN_BEGIN mako_test_tx_request_vectors
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #768            /* [0..255] req, [256..351] plan, [352..511] buf, [512..] ov */

    /* 1. is_base_tx: AA bits, explicit 0x79, plain 1559 */
    mov     x0, #0
    mov     x1, #MAKO_TX_EIP1559
    bl      SYM(mako_txreq_is_base_tx)
    cbnz    x0, .Lfail

    mov     x0, #TXREQ_F_TX_TYPE
    mov     x1, #MAKO_TX_BASE_AA
    bl      SYM(mako_txreq_is_base_tx)
    cmp     x0, #1
    b.ne    .Lfail

    mov     x0, #TXREQ_F_TX_TYPE
    mov     x1, #MAKO_TX_EIP1559
    bl      SYM(mako_txreq_is_base_tx)
    cbnz    x0, .Lfail

    mov     x0, #TXREQ_F_NONCE_KEY
    mov     x1, #0
    bl      SYM(mako_txreq_is_base_tx)
    cmp     x0, #1
    b.ne    .Lfail

    /* 2. k1_authenticator & unsigned_open_payer & default auth stubs */
    add     x0, sp, #352
    bl      SYM(mako_txreq_k1_authenticator)
    ldrb    w1, [sp, #371]
    cmp     w1, #1
    b.ne    .Lfail

    add     x0, sp, #352
    mov     x1, #20
    bl      SYM(mako_txreq_is_prefixed_auth)
    cmp     x0, #1
    b.ne    .Lfail

    add     x0, sp, #352
    mov     x1, #19
    bl      SYM(mako_txreq_is_prefixed_auth)
    cbnz    x0, .Lfail

    add     x0, sp, #352
    bl      SYM(mako_txreq_unsigned_open_payer)
    ldrb    w1, [sp, #370]
    cmp     w1, #0x81
    b.ne    .Lfail
    ldrb    w1, [sp, #371]
    cmp     w1, #0x30
    b.ne    .Lfail

    /* default_bare_auth bounds + fill */
    add     x0, sp, #352
    mov     x1, #64
    bl      SYM(mako_txreq_default_bare_auth)
    cmn     x0, #(-MAKO_ERR_BOUNDS)
    b.ne    .Lfail

    add     x0, sp, #352
    mov     x1, #65
    bl      SYM(mako_txreq_default_bare_auth)
    cmp     x0, #65
    b.ne    .Lfail
    ldrb    w1, [sp, #352]
    ldrb    w2, [sp, #416]
    and     w1, w1, w2
    cmp     w1, #0xFF
    b.ne    .Lfail

    /* default_prefixed_auth bounds + prefix + fill */
    add     x0, sp, #352
    mov     x1, #84
    bl      SYM(mako_txreq_default_prefixed_auth)
    cmn     x0, #(-MAKO_ERR_BOUNDS)
    b.ne    .Lfail

    add     x0, sp, #352
    mov     x1, #85
    bl      SYM(mako_txreq_default_prefixed_auth)
    cmp     x0, #85
    b.ne    .Lfail
    add     x0, sp, #352
    mov     x1, #85
    bl      SYM(mako_txreq_is_prefixed_auth)
    cmp     x0, #1
    b.ne    .Lfail
    ldrb    w1, [sp, #372]          /* byte 20 = 0xFF */
    ldrb    w2, [sp, #436]          /* byte 84 = 0xFF */
    and     w1, w1, w2
    cmp     w1, #0xFF
    b.ne    .Lfail

    /* 3. stub_supplied_auth: prefixed preserves selector [0..20), fills rest 0xFF */
    add     x0, sp, #448
    mov     x1, #85
    add     x2, sp, #352
    mov     x3, #85
    mov     x4, #1
    bl      SYM(mako_txreq_stub_supplied_auth)
    cmp     x0, #85
    b.ne    .Lfail
    add     x0, sp, #448
    mov     x1, #85
    bl      SYM(mako_txreq_is_prefixed_auth)
    cmp     x0, #1
    b.ne    .Lfail
    /* unprefixed fills byte 0..len with 0xFF */
    add     x0, sp, #448
    mov     x1, #65
    add     x2, sp, #352
    mov     x3, #65
    mov     x4, #0
    bl      SYM(mako_txreq_stub_supplied_auth)
    cmp     x0, #65
    b.ne    .Lfail
    ldrb    w1, [sp, #448]
    cmp     w1, #0xFF
    b.ne    .Lfail

    /* 4. plan_base_sim: error & happy paths */
    mov     x0, sp
    mov     x1, #TXREQ_SIZE
    bl      SYM(mako_bytes_zero)
    /* NotTxBase */
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cmp     x0, #MAKO_TXSIM_ERR_NOT_TX_BASE
    b.ne    .Lfail

    /* MissingSender */
    mov     x3, #TXREQ_F_NONCE_KEY
    str     x3, [sp, #TXREQ_FLAGS]
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cmp     x0, #MAKO_TXSIM_ERR_MISSING_SENDER
    b.ne    .Lfail

    /* SenderFromMismatch */
    mov     x3, #(TXREQ_F_SENDER | TXREQ_F_FROM)
    str     x3, [sp, #TXREQ_FLAGS]
    mov     w4, #0x11
    strb    w4, [sp, #(TXREQ_SENDER + 19)]
    mov     w4, #0x22
    strb    w4, [sp, #(TXREQ_FROM + 19)]
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cmp     x0, #MAKO_TXSIM_ERR_SENDER_MISMATCH
    b.ne    .Lfail

    /* Matching sender & from + named payer default + single call + gas clamp */
    mov     w4, #0x11
    strb    w4, [sp, #(TXREQ_FROM + 19)]
    mov     x3, #(TXREQ_F_SENDER | TXREQ_F_FROM | TXREQ_F_PAYER | TXREQ_F_TO_CALL | TXREQ_F_GAS)
    str     x3, [sp, #TXREQ_FLAGS]
    mov     x4, #MAKO_BTX_PAYER_NAMED
    str     x4, [sp, #TXREQ_PAYER_MODE]
    movz    x4, #0x86A0
    movk    x4, #0x000F, lsl #16    /* 1_000_000 > cap 500_000 */
    str     x4, [sp, #TXREQ_GAS]
    add     x0, sp, #256
    mov     x1, sp
    movz    x2, #0xA120
    movk    x2, #0x0007, lsl #16    /* cap = 500_000 */
    bl      SYM(mako_txreq_plan_base_sim)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #(256 + TXSIM_GAS_LIMIT)]
    movz    x2, #0xA120
    movk    x2, #0x0007, lsl #16
    cmp     x1, x2
    b.ne    .Lfail
    ldr     x1, [sp, #(256 + TXSIM_EXPLICIT_SENDER)]
    cmp     x1, #1
    b.ne    .Lfail
    ldr     x1, [sp, #(256 + TXSIM_SENDER_AUTH_ACT)]
    cmp     x1, #MAKO_TXSIM_AUTH_DEFAULT_PFX
    b.ne    .Lfail
    ldr     x1, [sp, #(256 + TXSIM_PAYER_AUTH_LEN)]
    cmp     x1, #85
    b.ne    .Lfail
    ldr     x1, [sp, #(256 + TXSIM_CALLS_MODE)]
    cmp     x1, #MAKO_TXSIM_CALLS_SINGLE
    b.ne    .Lfail
    ldr     x1, [sp, #(256 + TXSIM_CALL_PHASES)]
    cmp     x1, #1
    b.ne    .Lfail

    /* Calls + zero value & empty data should NOT trigger CallsAndSingleCall */
    mov     x3, #(TXREQ_F_SENDER | TXREQ_F_CALLS | TXREQ_F_VALUE | TXREQ_F_DATA)
    str     x3, [sp, #TXREQ_FLAGS]
    mov     x4, #3
    str     x4, [sp, #TXREQ_NUM_CALL_PHASES]
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #(256 + TXSIM_CALLS_MODE)]
    cmp     x1, #MAKO_TXSIM_CALLS_BATCH
    b.ne    .Lfail
    ldr     x1, [sp, #(256 + TXSIM_CALL_PHASES)]
    cmp     x1, #3
    b.ne    .Lfail

    /* Calls + non-zero value triggers CallsAndSingleCall */
    mov     x4, #1
    str     x4, [sp, #TXREQ_VALUE]
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cmp     x0, #MAKO_TXSIM_ERR_CALLS_AND_SINGLE
    b.ne    .Lfail

    /* Non-zero value without to triggers SingleNoTo */
    mov     x3, #(TXREQ_F_SENDER | TXREQ_F_VALUE)
    str     x3, [sp, #TXREQ_FLAGS]
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cmp     x0, #MAKO_TXSIM_ERR_SINGLE_NO_TO
    b.ne    .Lfail

    /* To=Create triggers ContractCreate */
    mov     x3, #(TXREQ_F_SENDER | TXREQ_F_TO_CREATE)
    str     x3, [sp, #TXREQ_FLAGS]
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cmp     x0, #MAKO_TXSIM_ERR_CONTRACT_CREATE
    b.ne    .Lfail

    /* 1025 call phases triggers TooManyPhases */
    mov     x3, #(TXREQ_F_SENDER | TXREQ_F_CALLS)
    str     x3, [sp, #TXREQ_FLAGS]
    mov     x4, #1025
    str     x4, [sp, #TXREQ_NUM_CALL_PHASES]
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cmp     x0, #MAKO_TXSIM_ERR_TOO_MANY_PHASES
    b.ne    .Lfail

    /* 2 account changes triggers TooManyChanges */
    mov     x3, #(TXREQ_F_SENDER | TXREQ_F_ACCT_CHANGES)
    str     x3, [sp, #TXREQ_FLAGS]
    mov     x4, #2
    str     x4, [sp, #TXREQ_NUM_ACCT_CHANGES]
    add     x0, sp, #256
    mov     x1, sp
    mov     x2, #50000
    bl      SYM(mako_txreq_plan_base_sim)
    cmp     x0, #MAKO_TXSIM_ERR_TOO_MANY_CHANGES
    b.ne    .Lfail

    /* 5. payer_json_encode & payer_json_decode */
    /* NONE -> "null" */
    add     x0, sp, #352
    mov     x1, #64
    mov     x2, #MAKO_BTX_PAYER_NONE
    add     x3, sp, #448
    bl      SYM(mako_txreq_payer_json_encode)
    cmp     x0, #4
    b.ne    .Lfail
    /* OPEN -> "\"0x00\"" and decode "0x00" -> OPEN */
    add     x0, sp, #352
    mov     x1, #64
    mov     x2, #MAKO_BTX_PAYER_OPEN
    add     x3, sp, #448
    bl      SYM(mako_txreq_payer_json_encode)
    cmp     x0, #6
    b.ne    .Lfail
    add     x0, sp, #480            /* out_mode */
    add     x1, sp, #448            /* out_addr */
    add     x2, sp, #353            /* inner "0x00" */
    mov     x3, #4
    bl      SYM(mako_txreq_payer_json_decode)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #480]
    cmp     x1, #MAKO_BTX_PAYER_OPEN
    b.ne    .Lfail

    /* Reject "0X00" (uppercase X) for open payer */
    mov     w4, #'X'
    strb    w4, [sp, #354]
    add     x0, sp, #480
    add     x1, sp, #448
    add     x2, sp, #353
    mov     x3, #4
    bl      SYM(mako_txreq_payer_json_decode)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lfail

    /* NAMED round-trip: address 0x00..b2 */
    add     x0, sp, #448
    mov     x1, #20
    bl      SYM(mako_bytes_zero)
    mov     w4, #0xB2
    strb    w4, [sp, #467]
    add     x0, sp, #352
    mov     x1, #64
    mov     x2, #MAKO_BTX_PAYER_NAMED
    add     x3, sp, #448
    bl      SYM(mako_txreq_payer_json_encode)
    cmp     x0, #44
    b.ne    .Lfail
    add     x0, sp, #480
    add     x1, sp, #488
    add     x2, sp, #353            /* inner "0x00..b2" */
    mov     x3, #42
    bl      SYM(mako_txreq_payer_json_decode)
    cbnz    x0, .Lfail
    ldr     x1, [sp, #480]
    cmp     x1, #MAKO_BTX_PAYER_NAMED
    b.ne    .Lfail
    add     x0, sp, #448
    add     x1, sp, #488
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lfail

    /* Reject 20-byte zero address in JSON decode */
    mov     w4, #'0'
    strb    w4, [sp, #393]
    strb    w4, [sp, #394]
    add     x0, sp, #480
    add     x1, sp, #488
    add     x2, sp, #353
    mov     x3, #42
    bl      SYM(mako_txreq_payer_json_decode)
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.ne    .Lfail

    /* 6. effective_gas_price_rpc, preferred_tx_type, channel_nonce, override_lookup */
    mov     x0, #MAKO_TX_DEPOSIT
    mov     x1, #1
    mov     x2, #100
    mov     x3, #200
    mov     x4, #50
    bl      SYM(mako_txreq_effective_gas_price_rpc)
    cbnz    x0, .Lfail

    mov     x0, #MAKO_TX_EIP1559
    mov     x1, #1
    mov     x2, #100
    mov     x3, #200
    mov     x4, #50
    bl      SYM(mako_txreq_effective_gas_price_rpc)
    cmp     x0, #150
    b.ne    .Lfail

    mov     x0, #MAKO_TX_EIP1559
    mov     x1, #1
    mov     x2, #100
    mov     x3, #80                 /* max_fee < base_fee -> base_fee */
    mov     x4, #50
    bl      SYM(mako_txreq_effective_gas_price_rpc)
    cmp     x0, #100
    b.ne    .Lfail

    /* EIP-4844 converts to EIP-1559 on Base */
    mov     x0, #TXREQ_F_TX_TYPE
    mov     x1, #MAKO_TX_EIP4844
    bl      SYM(mako_txreq_preferred_tx_type)
    cmp     x0, #MAKO_TX_EIP1559
    b.ne    .Lfail

    /* decode_channel_nonce extracts low 64 bits */
    movz    x4, #0xBEEF
    movk    x4, #0xDEAD, lsl #16
    str     x4, [sp, #352]
    mov     x5, #-1
    str     x5, [sp, #360]
    add     x0, sp, #352
    bl      SYM(mako_txreq_decode_channel_nonce)
    cmp     x0, x4
    b.ne    .Lfail

    /* override_lookup: hit, full-state miss -> Some(0), state-diff miss -> None */
    add     x0, sp, #512
    mov     x1, #256
    bl      SYM(mako_bytes_zero)
    mov     w4, #0xAA
    strb    w4, [sp, #512]          /* entry[0].key[0] = 0xAA */
    mov     w4, #0x55
    strb    w4, [sp, #544]          /* entry[0].val[0] = 0x55 */
    mov     w4, #0xBB
    strb    w4, [sp, #576]          /* entry[1].key[0] = 0xBB */
    mov     w4, #0x77
    strb    w4, [sp, #608]          /* entry[1].val[0] = 0x77 */
    /* lookup key=0xBB */
    add     x0, sp, #352            /* out_val */
    mov     x1, #0                  /* state_diff */
    add     x2, sp, #512            /* entries */
    mov     x3, #2
    add     x4, sp, #576            /* key = entry[1].key */
    bl      SYM(mako_txreq_override_lookup)
    cmp     x0, #1
    b.ne    .Lfail
    ldrb    w1, [sp, #352]
    cmp     w1, #0x77
    b.ne    .Lfail
    /* miss with state_diff -> 0 */
    add     x0, sp, #352
    mov     x1, #0
    add     x2, sp, #512
    mov     x3, #2
    add     x4, sp, #640            /* zero key not in table */
    bl      SYM(mako_txreq_override_lookup)
    cbnz    x0, .Lfail
    /* miss with full_state -> 1 with zeroed out_val */
    add     x0, sp, #352
    mov     x1, #1
    add     x2, sp, #512
    mov     x3, #2
    add     x4, sp, #640
    bl      SYM(mako_txreq_override_lookup)
    cmp     x0, #1
    b.ne    .Lfail
    add     x0, sp, #352
    bl      SYM(mako_b256_is_zero)
    cmp     x0, #1
    b.ne    .Lfail

    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, #1
.Ldone:
    add     sp, sp, #768
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_tx_request_vectors

/* i64 mako_test_tx_request_fuzz(void) -> 0 on pass.
 * 256-iteration deterministic PRNG fuzz across effective_gas_price_rpc,
 * stub_supplied_auth, and payer JSON round-trip. */
FN_BEGIN mako_test_tx_request_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #320            /* [0..31]=prng, [32..159]=in, [160..287]=out, [288..319]=aux */

    mov     x0, sp
    movz    x1, #0x7901
    movk    x1, #0xBA5E, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Lfuzz_loop:
    cmp     x19, #256
    b.hs    .Lfuzz_ok

    /* Fuzz effective_gas_price_rpc invariants:
     * non-deposit w/ base_fee: res >= base_fee and (max_fee >= base_fee => res <= max_fee) */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     x20, x0                 /* base_fee */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     x21, x0                 /* max_fee */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     x22, x0                 /* max_prio */
    mov     x0, #MAKO_TX_EIP1559
    mov     x1, #1
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_txreq_effective_gas_price_rpc)
    cmp     x0, x20
    b.lo    .Lfuzz_fail
    cmp     x21, x20
    b.lo    .Lfuzz_stub
    cmp     x0, x21
    b.hi    .Lfuzz_fail

.Lfuzz_stub:
    /* Fuzz stub_supplied_auth: len in [0..100], prefixed in {0,1} */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x20, x0, #63
    add     x20, x20, #25           /* len in [25..88] */
    lsr     x21, x0, #8
    and     x21, x21, #1            /* prefixed */
    str     x0, [sp, #32]
    str     x0, [sp, #40]
    str     w0, [sp, #48]
    add     x0, sp, #160
    mov     x1, #128
    add     x2, sp, #32
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_txreq_stub_supplied_auth)
    cmp     x0, x20
    b.ne    .Lfuzz_fail
    /* Last byte is always 0xFF since len >= 25 > 20 */
    sub     x1, x20, #1
    add     x2, sp, #160
    ldrb    w3, [x2, x1]
    cmp     w3, #0xFF
    b.ne    .Lfuzz_fail

    /* Fuzz payer JSON round-trip with random non-zero 20B addr */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #288]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    orr     x0, x0, #1              /* guarantee non-zero */
    str     x0, [sp, #296]
    str     w19, [sp, #304]
    add     x0, sp, #160
    mov     x1, #64
    mov     x2, #MAKO_BTX_PAYER_NAMED
    add     x3, sp, #288
    bl      SYM(mako_txreq_payer_json_encode)
    cmp     x0, #44
    b.ne    .Lfuzz_fail
    add     x0, sp, #312            /* out_mode */
    add     x1, sp, #32             /* out_addr */
    add     x2, sp, #161            /* strip quotes */
    mov     x3, #42
    bl      SYM(mako_txreq_payer_json_decode)
    cbnz    x0, .Lfuzz_fail
    ldr     x1, [sp, #312]
    cmp     x1, #MAKO_BTX_PAYER_NAMED
    b.ne    .Lfuzz_fail
    add     x0, sp, #32
    add     x1, sp, #288
    bl      SYM(mako_addr_eq)
    cmp     x0, #1
    b.ne    .Lfuzz_fail

    add     x19, x19, #1
    b       .Lfuzz_loop
.Lfuzz_ok:
    mov     x0, #0
    b       .Lfuzz_ret
.Lfuzz_fail:
    mov     x0, #1
.Lfuzz_ret:
    add     sp, sp, #320
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_tx_request_fuzz
