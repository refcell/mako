/* Base RPC TransactionRequest, TxBase (0x79) simulation planning, stub auth
 * synthesis, canonical payer JSON codec, channel nonce & state-override lookup.
 * Matches public base/base crates/common/rpc-types/src/{base_tx.rs,
 * transaction/request.rs, transaction.rs} and consensus/src/transaction/
 * base_tx/payer_serde.rs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* u64 mako_txreq_is_base_tx(u64 flags, u64 tx_type) -> 1 iff Base AA request. */
FN_BEGIN mako_txreq_is_base_tx
    tst     x0, #TXREQ_AA_MASK
    b.ne    .Libt_true
    tst     x0, #TXREQ_F_TX_TYPE
    b.eq    .Libt_false
    cmp     x1, #MAKO_TX_BASE_AA
    cset    x0, eq
    ret
.Libt_true:
    mov     x0, #1
    ret
.Libt_false:
    mov     x0, #0
    ret
FN_END mako_txreq_is_base_tx

/* u64 mako_txreq_is_prefixed_auth(const u8 *blob, u64 len) -> 1 iff
 * len >= 20 and blob[0..20] == K1_AUTHENTICATOR (0x00..01). */
FN_BEGIN mako_txreq_is_prefixed_auth
    cmp     x1, #MAKO_TXREQ_AUTH_SEL_LEN
    b.lo    .Lipa_false
    ldp     x2, x3, [x0, #0]
    ldr     w4, [x0, #16]
    movz    w5, #0x0100, lsl #16    /* LE bytes [0,0,0,1] = address(1)[16..19] */
    orr     x2, x2, x3
    eor     x4, x4, x5
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret
.Lipa_false:
    mov     x0, #0
    ret
FN_END mako_txreq_is_prefixed_auth

/* void mako_txreq_unsigned_open_payer(u8 out[20]).
 * Writes 0x0000000000000000000000000000000000008130. */
FN_BEGIN mako_txreq_unsigned_open_payer
    stp     xzr, xzr, [x0, #0]
    movz    w1, #0x3081, lsl #16    /* LE bytes [0x00, 0x00, 0x81, 0x30] */
    str     w1, [x0, #16]
    ret
FN_END mako_txreq_unsigned_open_payer

/* void mako_txreq_k1_authenticator(u8 out[20]).
 * Writes 0x0000000000000000000000000000000000000001. */
FN_BEGIN mako_txreq_k1_authenticator
    stp     xzr, xzr, [x0, #0]
    movz    w1, #0x0100, lsl #16    /* LE bytes [0x00, 0x00, 0x00, 0x01] */
    str     w1, [x0, #16]
    ret
FN_END mako_txreq_k1_authenticator

/* i64 mako_txreq_default_bare_auth(u8 *out, u64 cap) -> 65 | MAKO_ERR_BOUNDS.
 * Writes 65 bytes of STUB_AUTH_FILL (0xFF). */
FN_BEGIN mako_txreq_default_bare_auth
    cmp     x1, #MAKO_TXREQ_K1_SIG_LEN
    b.lo    .Ldba_oob
    mov     x2, #-1                 /* 0xFFFFFFFFFFFFFFFF */
    stp     x2, x2, [x0, #0]
    stp     x2, x2, [x0, #16]
    stp     x2, x2, [x0, #32]
    stp     x2, x2, [x0, #48]
    strb    w2, [x0, #64]
    mov     x0, #MAKO_TXREQ_K1_SIG_LEN
    ret
.Ldba_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_txreq_default_bare_auth

/* i64 mako_txreq_default_prefixed_auth(u8 *out, u64 cap) -> 85 | BOUNDS.
 * Writes K1_AUTHENTICATOR(20) || [0xFF; 65]. */
FN_BEGIN mako_txreq_default_prefixed_auth
    cmp     x1, #MAKO_TXREQ_PREFIXED_LEN
    b.lo    .Ldpa_oob
    stp     xzr, xzr, [x0, #0]
    movz    w2, #0x0100, lsl #16    /* bytes 16..19 = [0,0,0,1] */
    str     w2, [x0, #16]
    mov     x3, #-1
    str     w3, [x0, #20]           /* bytes 20..23 */
    stp     x3, x3, [x0, #24]       /* bytes 24..39 */
    stp     x3, x3, [x0, #40]       /* bytes 40..55 */
    stp     x3, x3, [x0, #56]       /* bytes 56..71 */
    str     x3, [x0, #72]           /* bytes 72..79 */
    str     w3, [x0, #80]           /* bytes 80..83 */
    strb    w3, [x0, #84]           /* byte 84 */
    mov     x0, #MAKO_TXREQ_PREFIXED_LEN
    ret
.Ldpa_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_txreq_default_prefixed_auth

/* i64 mako_txreq_stub_supplied_auth(u8 *out, u64 cap, const u8 *blob, u64 len,
 *     u64 prefixed) -> len | MAKO_ERR_BOUNDS.
 * Keeps prefix [0..kept) verbatim (kept = prefixed ? min(len,20) : 0) and fills
 * [kept..len) with 0xFF. */
FN_BEGIN mako_txreq_stub_supplied_auth
    cmp     x1, x3
    b.lo    .Lssa_oob
    mov     x5, #0
    cbz     x4, .Lssa_fill_init
    mov     x6, #MAKO_TXREQ_AUTH_SEL_LEN
    cmp     x3, x6
    csel    x5, x3, x6, lo          /* kept = min(len, 20) */
    mov     x7, #0
.Lssa_copy:
    cmp     x7, x5
    b.hs    .Lssa_fill_init
    ldrb    w8, [x2, x7]
    strb    w8, [x0, x7]
    add     x7, x7, #1
    b       .Lssa_copy
.Lssa_fill_init:
    mov     x7, x5
    mov     w8, #MAKO_TXREQ_STUB_FILL
.Lssa_fill:
    cmp     x7, x3
    b.hs    .Lssa_done
    strb    w8, [x0, x7]
    add     x7, x7, #1
    b       .Lssa_fill
.Lssa_done:
    mov     x0, x3
    ret
.Lssa_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_txreq_stub_supplied_auth

/* u64 mako_txreq_resolve_sender(u8 out_acct[20], const MakoTxReq *req) ->
 * MAKO_TXSIM_OK | MAKO_TXSIM_ERR_MISSING_SENDER | MAKO_TXSIM_ERR_SENDER_MISMATCH. */
FN_BEGIN mako_txreq_resolve_sender
    ldr     x2, [x1, #TXREQ_FLAGS]
    tst     x2, #TXREQ_F_SENDER
    b.eq    .Lrs_no_sender
    tst     x2, #TXREQ_F_FROM
    b.eq    .Lrs_copy_sender
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x0, x1, #TXREQ_SENDER
    add     x1, x1, #TXREQ_FROM
    bl      SYM(mako_addr_eq)
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    cbz     x2, .Lrs_mismatch
.Lrs_copy_sender:
    ldp     x3, x4, [x1, #TXREQ_SENDER]
    ldr     w5, [x1, #(TXREQ_SENDER + 16)]
    stp     x3, x4, [x0, #0]
    str     w5, [x0, #16]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrs_no_sender:
    tst     x2, #TXREQ_F_FROM
    b.eq    .Lrs_missing
    ldp     x3, x4, [x1, #TXREQ_FROM]
    ldr     w5, [x1, #(TXREQ_FROM + 16)]
    stp     x3, x4, [x0, #0]
    str     w5, [x0, #16]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrs_missing:
    mov     x0, #MAKO_TXSIM_ERR_MISSING_SENDER
    ret
.Lrs_mismatch:
    mov     x0, #MAKO_TXSIM_ERR_SENDER_MISMATCH
    ret
FN_END mako_txreq_resolve_sender

/* void mako_txreq_resolve_sender_auth(u64 *out_explicit, u64 *out_act,
 *     u64 *out_len, const MakoTxReq *req). */
FN_BEGIN mako_txreq_resolve_sender_auth
    ldr     x4, [x3, #TXREQ_FLAGS]
    tst     x4, #TXREQ_F_SENDER_AUTH
    b.ne    .Lrsa_supplied
    tst     x4, #TXREQ_F_SENDER
    b.ne    .Lrsa_def_pfx
    mov     x5, #0
    mov     x6, #MAKO_TXSIM_AUTH_DEFAULT_BARE
    mov     x7, #MAKO_TXREQ_K1_SIG_LEN
    str     x5, [x0, #0]
    str     x6, [x1, #0]
    str     x7, [x2, #0]
    ret
.Lrsa_def_pfx:
    mov     x5, #1
    mov     x6, #MAKO_TXSIM_AUTH_DEFAULT_PFX
    mov     x7, #MAKO_TXREQ_PREFIXED_LEN
    str     x5, [x0, #0]
    str     x6, [x1, #0]
    str     x7, [x2, #0]
    ret
.Lrsa_supplied:
    ldp     x5, x6, [x3, #TXREQ_SENDER_AUTH]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x6
    mov     x0, x5
    mov     x1, x6
    bl      SYM(mako_txreq_is_prefixed_auth)
    mov     x5, x0                  /* prefixed (0/1) */
    mov     x6, #MAKO_TXSIM_AUTH_STUB_PFX
    mov     x7, #MAKO_TXSIM_AUTH_STUB_BARE
    cmp     x5, #0
    csel    x6, x6, x7, ne
    mov     x8, x19
    mov     x9, x20
    mov     x10, x21
    mov     x11, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x5, [x8, #0]
    str     x6, [x9, #0]
    str     x11, [x10, #0]
    ret
FN_END mako_txreq_resolve_sender_auth

/* u64 mako_txreq_resolve_payer_auth(u64 *out_act, u64 *out_len,
 *     const MakoTxReq *req) -> MAKO_TXSIM_OK | MAKO_TXSIM_ERR_UNREC_PAYER_AUTH. */
FN_BEGIN mako_txreq_resolve_payer_auth
    ldr     x3, [x2, #TXREQ_FLAGS]
    tst     x3, #TXREQ_F_PAYER
    b.eq    .Lrpa_none
    ldr     x4, [x2, #TXREQ_PAYER_MODE]
    cbz     x4, .Lrpa_none
    cmp     x4, #MAKO_BTX_PAYER_OPEN
    b.eq    .Lrpa_open
    cmp     x4, #MAKO_BTX_PAYER_NAMED
    b.ne    .Lrpa_unrec
    tst     x3, #TXREQ_F_PAYER_AUTH
    b.eq    .Lrpa_named_def
    ldp     x5, x6, [x2, #TXREQ_PAYER_AUTH]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x6
    mov     x0, x5
    mov     x1, x6
    bl      SYM(mako_txreq_is_prefixed_auth)
    mov     x5, x0
    mov     x7, x19
    mov     x8, x20
    mov     x9, x21
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    cbz     x5, .Lrpa_unrec
    mov     x6, #MAKO_TXSIM_AUTH_STUB_PFX
    str     x6, [x7, #0]
    str     x9, [x8, #0]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrpa_named_def:
    mov     x5, #MAKO_TXSIM_AUTH_DEFAULT_PFX
    mov     x6, #MAKO_TXREQ_PREFIXED_LEN
    str     x5, [x0, #0]
    str     x6, [x1, #0]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrpa_open:
    tst     x3, #TXREQ_F_PAYER_AUTH
    b.eq    .Lrpa_open_def
    ldr     x6, [x2, #(TXREQ_PAYER_AUTH + SLICE_LEN)]
    mov     x5, #MAKO_TXSIM_AUTH_KEEP_RAW
    str     x5, [x0, #0]
    str     x6, [x1, #0]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrpa_open_def:
    mov     x5, #MAKO_TXSIM_AUTH_DEFAULT_BARE
    mov     x6, #MAKO_TXREQ_K1_SIG_LEN
    str     x5, [x0, #0]
    str     x6, [x1, #0]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrpa_none:
    str     xzr, [x0, #0]
    str     xzr, [x1, #0]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrpa_unrec:
    mov     x0, #MAKO_TXSIM_ERR_UNREC_PAYER_AUTH
    ret
FN_END mako_txreq_resolve_payer_auth

/* u64 mako_txreq_resolve_calls(u64 *out_mode, u64 *out_phases,
 *     const MakoTxReq *req) -> OK | CALLS_AND_SINGLE | CONTRACT_CREATE | SINGLE_NO_TO. */
FN_BEGIN mako_txreq_resolve_calls
    ldr     x3, [x2, #TXREQ_FLAGS]
    /* single_call = has_to || (has_value && value != 0) || (has_data && data.len != 0) */
    mov     x4, #0
    tst     x3, #(TXREQ_F_TO_CALL | TXREQ_F_TO_CREATE)
    cset    x4, ne
    tst     x3, #TXREQ_F_VALUE
    b.eq    .Lrc_chk_data
    ldp     x5, x6, [x2, #TXREQ_VALUE]
    ldp     x7, x8, [x2, #(TXREQ_VALUE + 16)]
    orr     x5, x5, x6
    orr     x7, x7, x8
    orr     x5, x5, x7
    cmp     x5, #0
    cset    x6, ne
    orr     x4, x4, x6
.Lrc_chk_data:
    tst     x3, #TXREQ_F_DATA
    b.eq    .Lrc_branch
    ldr     x5, [x2, #(TXREQ_DATA + SLICE_LEN)]
    cmp     x5, #0
    cset    x6, ne
    orr     x4, x4, x6
.Lrc_branch:
    tst     x3, #TXREQ_F_CALLS
    b.eq    .Lrc_no_calls
    cbnz    x4, .Lrc_both
    ldr     x5, [x2, #TXREQ_NUM_CALL_PHASES]
    mov     x6, #MAKO_TXSIM_CALLS_BATCH
    str     x6, [x0, #0]
    str     x5, [x1, #0]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrc_no_calls:
    cbz     x4, .Lrc_empty
    tst     x3, #TXREQ_F_TO_CREATE
    b.ne    .Lrc_create
    tst     x3, #TXREQ_F_TO_CALL
    b.eq    .Lrc_no_to
    mov     x5, #MAKO_TXSIM_CALLS_SINGLE
    mov     x6, #1
    str     x5, [x0, #0]
    str     x6, [x1, #0]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrc_empty:
    str     xzr, [x0, #0]
    str     xzr, [x1, #0]
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lrc_both:
    mov     x0, #MAKO_TXSIM_ERR_CALLS_AND_SINGLE
    ret
.Lrc_create:
    mov     x0, #MAKO_TXSIM_ERR_CONTRACT_CREATE
    ret
.Lrc_no_to:
    mov     x0, #MAKO_TXSIM_ERR_SINGLE_NO_TO
    ret
FN_END mako_txreq_resolve_calls

/* u64 mako_txreq_clamp_gas(u64 has_gas, u64 req_gas, u64 gas_limit_cap) -> u64. */
FN_BEGIN mako_txreq_clamp_gas
    cbz     x0, .Lcg_cap
    cmp     x1, x2
    csel    x0, x1, x2, lo
    ret
.Lcg_cap:
    mov     x0, x2
    ret
FN_END mako_txreq_clamp_gas

/* u64 mako_txreq_validate_structure_plan(u64 call_phases, u64 acct_changes,
 *     u64 explicit_sender, u64 sender_auth_len, u64 payer_mode,
 *     u64 payer_auth_len) -> MAKO_TXSIM_OK | structural err. */
FN_BEGIN mako_txreq_validate_structure_plan
    cmp     x0, #MAKO_TXREQ_MAX_CALL_PHASES
    b.hi    .Lvsp_phases
    mov     x6, #MAKO_TXREQ_PREFIXED_LEN
    mov     x7, #MAKO_TXREQ_K1_SIG_LEN
    cmp     x2, #0
    csel    x6, x6, x7, ne
    cmp     x3, x6
    b.ne    .Lvsp_sauth
    cbz     x4, .Lvsp_pnone
    cmp     x4, #MAKO_BTX_PAYER_OPEN
    b.eq    .Lvsp_popen
    cmp     x4, #MAKO_BTX_PAYER_NAMED
    b.ne    .Lvsp_pauth
    cmp     x5, #MAKO_TXREQ_PREFIXED_LEN
    b.ne    .Lvsp_pauth
    b       .Lvsp_acct
.Lvsp_pnone:
    cbnz    x5, .Lvsp_pauth
    b       .Lvsp_acct
.Lvsp_popen:
    cmp     x5, #MAKO_TXREQ_K1_SIG_LEN
    b.ne    .Lvsp_pauth
.Lvsp_acct:
    cmp     x1, #MAKO_TXREQ_MAX_ACCT_CHANGES
    b.hi    .Lvsp_changes
    mov     x0, #MAKO_TXSIM_OK
    ret
.Lvsp_phases:
    mov     x0, #MAKO_TXSIM_ERR_TOO_MANY_PHASES
    ret
.Lvsp_sauth:
    mov     x0, #MAKO_TXSIM_ERR_BAD_SENDER_AUTH
    ret
.Lvsp_pauth:
    mov     x0, #MAKO_TXSIM_ERR_BAD_PAYER_AUTH
    ret
.Lvsp_changes:
    mov     x0, #MAKO_TXSIM_ERR_TOO_MANY_CHANGES
    ret
FN_END mako_txreq_validate_structure_plan

/* u64 mako_txreq_plan_base_sim(MakoTxSimPlan *out, const MakoTxReq *req,
 *     u64 gas_limit_cap) -> MAKO_TXSIM_OK | MAKO_TXSIM_ERR_*. */
FN_BEGIN mako_txreq_plan_base_sim
    ldr     x3, [x1, #TXREQ_FLAGS]
    ldr     x4, [x1, #TXREQ_TX_TYPE]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* req */
    mov     x21, x2                 /* gas_limit_cap */
    mov     x22, x3                 /* flags */
    mov     x0, x3
    mov     x1, x4
    bl      SYM(mako_txreq_is_base_tx)
    cbnz    x0, .Lpbs_sender
    mov     x0, #MAKO_TXSIM_ERR_NOT_TX_BASE
    b       .Lpbs_ret
.Lpbs_sender:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_txreq_resolve_sender)
    cbnz    x0, .Lpbs_ret
    add     x0, x19, #TXSIM_EXPLICIT_SENDER
    add     x1, x19, #TXSIM_SENDER_AUTH_ACT
    add     x2, x19, #TXSIM_SENDER_AUTH_LEN
    mov     x3, x20
    bl      SYM(mako_txreq_resolve_sender_auth)
    add     x0, x19, #TXSIM_PAYER_AUTH_ACT
    add     x1, x19, #TXSIM_PAYER_AUTH_LEN
    mov     x2, x20
    bl      SYM(mako_txreq_resolve_payer_auth)
    cbnz    x0, .Lpbs_ret
    add     x0, x19, #TXSIM_CALLS_MODE
    add     x1, x19, #TXSIM_CALL_PHASES
    mov     x2, x20
    bl      SYM(mako_txreq_resolve_calls)
    cbnz    x0, .Lpbs_ret
    /* Effective payer_mode = (flags & TXREQ_F_PAYER) ? req->payer_mode : 0 */
    mov     x23, #0
    tst     x22, #TXREQ_F_PAYER
    b.eq    .Lpbs_pm_set
    ldr     x23, [x20, #TXREQ_PAYER_MODE]
.Lpbs_pm_set:
    str     x23, [x19, #TXSIM_PAYER_MODE]
    /* Clamp gas limit */
    tst     x22, #TXREQ_F_GAS
    cset    x0, ne
    ldr     x1, [x20, #TXREQ_GAS]
    mov     x2, x21
    bl      SYM(mako_txreq_clamp_gas)
    str     x0, [x19, #TXSIM_GAS_LIMIT]
    /* Effective acct_changes = (flags & TXREQ_F_ACCT_CHANGES) ? req->n_ac : 0 */
    mov     x1, #0
    tst     x22, #TXREQ_F_ACCT_CHANGES
    b.eq    .Lpbs_val
    ldr     x1, [x20, #TXREQ_NUM_ACCT_CHANGES]
.Lpbs_val:
    ldr     x0, [x19, #TXSIM_CALL_PHASES]
    ldr     x2, [x19, #TXSIM_EXPLICIT_SENDER]
    ldr     x3, [x19, #TXSIM_SENDER_AUTH_LEN]
    mov     x4, x23
    ldr     x5, [x19, #TXSIM_PAYER_AUTH_LEN]
    bl      SYM(mako_txreq_validate_structure_plan)
.Lpbs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_txreq_plan_base_sim

/* i64 mako_txreq_payer_json_decode(u64 *out_mode, u8 out_addr[20],
 *     const u8 *str, u64 len) -> MAKO_OK | MAKO_ERR_INVALID.
 * Matches TxBasePayerSerde::deserialize on inner JSON string contents:
 * "0x00" -> OPEN (0x00..00), non-zero 20B hex address -> NAMED, else INVALID. */
FN_BEGIN mako_txreq_payer_json_decode
    cmp     x3, #4
    b.ne    .Lpjd_addr
    ldr     w4, [x2, #0]
    movz    w5, #0x7830             /* '0','x' */
    movk    w5, #0x3030, lsl #16    /* '0','0' */
    cmp     w4, w5
    b.ne    .Lpjd_inv
    mov     x4, #MAKO_BTX_PAYER_OPEN
    str     x4, [x0, #0]
    stp     xzr, xzr, [x1, #0]
    str     wzr, [x1, #16]
    mov     x0, #MAKO_OK
    ret
.Lpjd_addr:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out_mode */
    mov     x20, x1                 /* out_addr */
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_addr_from_hex)
    cbnz    x0, .Lpjd_err
    mov     x0, x20
    bl      SYM(mako_addr_is_zero)
    cbnz    x0, .Lpjd_err           /* zero address forbidden; open mode is "0x00" */
    mov     x4, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x5, #MAKO_BTX_PAYER_NAMED
    str     x5, [x4, #0]
    mov     x0, #MAKO_OK
    ret
.Lpjd_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lpjd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txreq_payer_json_decode

/* i64 mako_txreq_payer_json_encode(u8 *out, u64 cap, u64 payer_mode,
 *     const u8 addr[20]) -> written bytes (4|6|44) | MAKO_ERR_BOUNDS | INVALID.
 * NONE -> "null" (4B), OPEN -> "\"0x00\"" (6B), NAMED -> "\"0x<40 hex>\"" (44B). */
FN_BEGIN mako_txreq_payer_json_encode
    cbz     x2, .Lpje_null
    cmp     x2, #MAKO_BTX_PAYER_OPEN
    b.eq    .Lpje_open
    cmp     x2, #MAKO_BTX_PAYER_NAMED
    b.ne    .Lpje_inv
    cmp     x1, #44
    b.lo    .Lpje_oob
    ldp     x4, x5, [x3, #0]
    ldr     w6, [x3, #16]
    orr     x4, x4, x5
    orr     x4, x4, x6
    cbz     x4, .Lpje_inv           /* reject zero addr in NAMED mode */
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     w4, #0x22               /* '"' */
    strb    w4, [x0, #0]
    movz    w5, #0x7830             /* "0x" */
    strh    w5, [x0, #1]
    add     x0, x0, #3
    mov     x1, x3
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_hex_encode)
    mov     x6, x19
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    mov     w4, #0x22               /* '"' */
    strb    w4, [x6, #43]
    mov     x0, #44
    ret
.Lpje_null:
    cmp     x1, #4
    b.lo    .Lpje_oob
    movz    w4, #0x756E             /* 'n','u' */
    movk    w4, #0x6C6C, lsl #16    /* 'l','l' */
    str     w4, [x0, #0]
    mov     x0, #4
    ret
.Lpje_open:
    cmp     x1, #6
    b.lo    .Lpje_oob
    movz    w4, #0x3022             /* '"','0' */
    movk    w4, #0x3078, lsl #16    /* 'x','0' */
    str     w4, [x0, #0]
    movz    w5, #0x2230             /* '0','"' */
    strh    w5, [x0, #4]
    mov     x0, #6
    ret
.Lpje_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lpje_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txreq_payer_json_encode

/* u64 mako_txreq_decode_channel_nonce(const u8 slot_val_le[32]) -> u64.
 * Matches TxBaseNonce::decode_channel_nonce: slot_value & u64::MAX. */
FN_BEGIN mako_txreq_decode_channel_nonce
    ldr     x0, [x0, #0]
    ret
FN_END mako_txreq_decode_channel_nonce

/* u64 mako_txreq_effective_gas_price_rpc(u64 tx_type, u64 has_base_fee,
 *     u64 base_fee, u64 max_fee, u64 max_prio) -> u64.
 * Matches Transaction::from_transaction:
 * Deposit -> 0; no base_fee -> max_fee; else base_fee + min(prio, max_fee - base_fee). */
FN_BEGIN mako_txreq_effective_gas_price_rpc
    cmp     x0, #MAKO_TX_DEPOSIT
    b.eq    .Legp_zero
    cbz     x1, .Legp_max
    cmp     x3, x2
    b.lo    .Legp_base_only
    sub     x5, x3, x2              /* headroom = max_fee - base_fee */
    cmp     x4, x5
    csel    x5, x4, x5, lo          /* tip = min(max_prio, headroom) */
    add     x0, x2, x5
    ret
.Legp_base_only:
    mov     x0, x2
    ret
.Legp_max:
    mov     x0, x3
    ret
.Legp_zero:
    mov     x0, #0
    ret
FN_END mako_txreq_effective_gas_price_rpc

/* u64 mako_txreq_preferred_tx_type(u64 flags, u64 explicit_type) -> tx_type.
 * Matches BaseTransactionRequest: Base AA -> 0x79; EIP-4844 (0x03) -> EIP-1559 (0x02);
 * explicit type -> explicit; auth_list -> 7702; 1559/blob fields -> 1559;
 * access_list+gas_price -> 2930; gas_price -> legacy; default -> 1559. */
FN_BEGIN mako_txreq_preferred_tx_type
    tst     x0, #TXREQ_AA_MASK
    b.ne    .Lpt_base
    tst     x0, #TXREQ_F_TX_TYPE
    b.eq    .Lpt_infer
    cmp     x1, #MAKO_TX_EIP4844
    mov     x2, #MAKO_TX_EIP1559
    csel    x0, x2, x1, eq
    ret
.Lpt_infer:
    tst     x0, #TXREQ_F_AUTH_LIST
    b.ne    .Lpt_7702
    movz    x2, #0x0046, lsl #16    /* (1<<17)|(1<<18)|(1<<22) = 0x460000 */
    tst     x0, x2
    b.ne    .Lpt_1559
    tst     x0, #TXREQ_F_GAS_PRICE
    b.eq    .Lpt_1559
    tst     x0, #TXREQ_F_ACCESS_LIST
    b.ne    .Lpt_2930
    mov     x0, #MAKO_TX_LEGACY
    ret
.Lpt_2930:
    mov     x0, #MAKO_TX_EIP2930
    ret
.Lpt_1559:
    mov     x0, #MAKO_TX_EIP1559
    ret
.Lpt_7702:
    mov     x0, #MAKO_TX_EIP7702
    ret
.Lpt_base:
    mov     x0, #MAKO_TX_BASE_AA
    ret
FN_END mako_txreq_preferred_tx_type

/* i64 mako_txreq_override_lookup(u8 out_val[32], u64 has_full_state,
 *     const u8 *entries, u64 count, const u8 key[32]) -> 1 (Some) | 0 (None).
 * Each entry is 64B: [key(32B), val(32B)]. Matches TxBaseNonce::override_for_slot:
 * full state replacement returns Some(0) on miss; state_diff returns None on miss. */
FN_BEGIN mako_txreq_override_lookup
    ldp     x5, x6, [x4, #0]        /* preload key[0..15] */
    ldp     x7, x8, [x4, #16]       /* preload key[16..31] */
    mov     x9, #0                  /* idx */
.Lol_loop:
    cmp     x9, x3
    b.hs    .Lol_miss
    add     x10, x2, x9, lsl #6     /* entries + idx * 64 */
    ldp     x11, x12, [x10, #0]
    eor     x11, x11, x5
    eor     x12, x12, x6
    orr     x13, x11, x12
    ldp     x11, x12, [x10, #16]
    eor     x11, x11, x7
    eor     x12, x12, x8
    orr     x13, x13, x11
    orr     x13, x13, x12
    cbz     x13, .Lol_hit
    add     x9, x9, #1
    b       .Lol_loop
.Lol_hit:
    ldp     x11, x12, [x10, #32]
    ldp     x13, x14, [x10, #48]
    stp     x11, x12, [x0, #0]
    stp     x13, x14, [x0, #16]
    mov     x0, #1
    ret
.Lol_miss:
    cbz     x1, .Lol_none
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    mov     x0, #1
    ret
.Lol_none:
    mov     x0, #0
    ret
FN_END mako_txreq_override_lookup
