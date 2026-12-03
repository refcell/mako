/* EIP-7702 0xef0100 delegation indicator codec, EIP-8430 BaseTx (0x79)
 * timestamp normalization & validity-window validator, structural/auth checks,
 * AccountChange::Delegation RLP codec, and streaming domain Keccak-256 hashes. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* void mako_deleg_encode(u8 out[23], const u8 target[20])
 * Encodes EIP-7702 delegation indicator 0xef0100 || target[0..19]. Alias-safe. */
FN_BEGIN mako_deleg_encode
    ldp     x2, x3, [x1, #0]
    ldr     w4, [x1, #16]
    mov     w5, #0x01ef
    strh    w5, [x0, #0]
    strb    wzr, [x0, #2]
    stur    x2, [x0, #3]
    stur    x3, [x0, #11]
    stur    w4, [x0, #19]
    ret
FN_END mako_deleg_encode

/* i64 mako_deleg_decode(u8 target_out[20], const u8 *code, u64 code_len)
 * Strict EIP-7702 delegation indicator decoder: exact 23B and 0xef0100 prefix. */
FN_BEGIN mako_deleg_decode
    cmp     x2, #MAKO_DELEG_INDICATOR_SIZE
    b.ne    .Ldd_inv
    ldrh    w3, [x1, #0]
    ldrb    w4, [x1, #2]
    mov     w5, #0x01ef
    eor     w3, w3, w5
    orr     w3, w3, w4
    cbnz    w3, .Ldd_inv
    ldur    x3, [x1, #3]
    ldur    x4, [x1, #11]
    ldur    w5, [x1, #19]
    stp     x3, x4, [x0, #0]
    str     w5, [x0, #16]
    mov     x0, #MAKO_OK
    ret
.Ldd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_deleg_decode

/* u64 mako_btx_normalize_ts_ms(u64 value) -> u64
 * EIP-8430 Timestamp Normalization: values < 10^11 (seconds) scale by 1000
 * (0 * 1000 == 0); values >= 10^11 (ms) pass through unchanged. */
FN_BEGIN mako_btx_normalize_ts_ms
    movz    x1, #0xe800
    movk    x1, #0x4876, lsl #16
    movk    x1, #0x0017, lsl #32    /* 100_000_000_000 = 10^11 */
    mov     x2, #1000
    mul     x3, x0, x2
    cmp     x0, x1
    csel    x0, x3, x0, lo
    ret
FN_END mako_btx_normalize_ts_ms

/* u64 mako_btx_is_nonce_free(const U256 *nonce_key) -> 1 iff nonce_key == U256::MAX. */
FN_BEGIN mako_btx_is_nonce_free
    ldp     x1, x2, [x0, #U256_W0]
    ldp     x3, x4, [x0, #U256_W2]
    and     x1, x1, x2
    and     x3, x3, x4
    and     x1, x1, x3
    adds    x1, x1, #1              /* zero iff all 256 bits are 1 */
    cset    x0, eq
    ret
FN_END mako_btx_is_nonce_free

/* u64 mako_btx_is_expired_at(const MakoBaseTxWindow *w, u64 now_ms) -> 0 | 1
 * Matches TxBase::is_expired_at(now_ms):
 *   vb == 0 -> 0; nonce_free -> (now_ms >= vb); nonce_bearing -> (now_ms > vb). */
FN_BEGIN mako_btx_is_expired_at
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* now_ms */

    ldr     x0, [x19, #BTXWIN_VALID_BEFORE]
    bl      SYM(mako_btx_normalize_ts_ms)
    cbz     x0, .Liea_ret           /* vb == 0 -> return 0 */
    mov     x21, x0                 /* vb_ms */

    add     x0, x19, #BTXWIN_NONCE_KEY
    bl      SYM(mako_btx_is_nonce_free)
    cbnz    x0, .Liea_nf
    cmp     x20, x21
    cset    x0, hi                  /* nonce-bearing: now_ms > vb_ms */
    b       .Liea_ret
.Liea_nf:
    cmp     x20, x21
    cset    x0, hs                  /* nonce-free: now_ms >= vb_ms */
.Liea_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_is_expired_at

/* u64 mako_btx_validate_timestamp(const MakoBaseTxWindow *w, u64 now_ms) -> 0..5
 * Matches TxBaseSigned::validate_timestamp(now_ms) identically. */
FN_BEGIN mako_btx_validate_timestamp
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* now_ms */

    ldr     x0, [x19, #BTXWIN_VALID_AFTER]
    bl      SYM(mako_btx_normalize_ts_ms)
    mov     x21, x0                 /* va_ms */

    ldr     x0, [x19, #BTXWIN_VALID_BEFORE]
    bl      SYM(mako_btx_normalize_ts_ms)
    mov     x22, x0                 /* vb_ms */

    add     x0, x19, #BTXWIN_NONCE_KEY
    bl      SYM(mako_btx_is_nonce_free)
    cbnz    x0, .Lvt_nf

    /* Nonce-bearing path */
    cbz     x21, .Lvt_nb_exp
    cmp     x20, x21
    b.lo    .Lvt_nyv
.Lvt_nb_exp:
    cbz     x22, .Lvt_ok
    cmp     x20, x22
    b.hi    .Lvt_exp
    b       .Lvt_ok

.Lvt_nf:
    /* Nonce-free structural precondition: nonce_seq == 0 && vb_ms != 0 */
    ldr     x1, [x19, #BTXWIN_NONCE_SEQ]
    cbnz    x1, .Lvt_nf_mal
    cbz     x22, .Lvt_nf_mal
    cbz     x21, .Lvt_nf_exp_chk
    cmp     x20, x21
    b.lo    .Lvt_nyv
.Lvt_nf_exp_chk:
    cmp     x20, x22
    b.hs    .Lvt_nf_exp
    mov     x2, #MAKO_BTX_NONCE_FREE_WINDOW_MS
    adds    x3, x20, x2
    csinv   x3, x3, xzr, cc         /* now_ms.saturating_add(20_000) */
    cmp     x22, x3
    b.hi    .Lvt_nf_far
.Lvt_ok:
    mov     x0, #MAKO_BTX_TS_OK
    b       .Lvt_ret
.Lvt_nf_mal:
    mov     x0, #MAKO_BTX_TS_NONCE_FREE_MALFORMED
    b       .Lvt_ret
.Lvt_nyv:
    mov     x0, #MAKO_BTX_TS_NOT_YET_VALID
    b       .Lvt_ret
.Lvt_nf_exp:
    mov     x0, #MAKO_BTX_TS_NONCE_FREE_EXPIRED
    b       .Lvt_ret
.Lvt_nf_far:
    mov     x0, #MAKO_BTX_TS_NONCE_FREE_TOO_FAR
    b       .Lvt_ret
.Lvt_exp:
    mov     x0, #MAKO_BTX_TS_EXPIRED
.Lvt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_validate_timestamp

/* u64 mako_btx_is_named_k1(const u8 *auth, u64 len) -> 1 iff auth is address(1) || 65B. */
FN_BEGIN mako_btx_is_named_k1
    cmp     x1, #MAKO_BTX_NAMED_K1_LEN
    b.ne    .Lnk1_false
    ldp     x2, x3, [x0, #0]
    ldr     w4, [x0, #16]
    movz    w5, #0x0100, lsl #16    /* LE bytes [0,0,0,1] = address(1)[16..19] */
    orr     x2, x2, x3
    eor     x4, x4, x5
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret
.Lnk1_false:
    mov     x0, #0
    ret
FN_END mako_btx_is_named_k1

/* i64 mako_btx_validate_auth(u64 has_explicit_sender, const u8 *s_auth, u64 s_len,
 *     u64 payer_mode, const u8 *p_auth, u64 p_len) -> MAKO_OK | MAKO_ERR_INVALID.
 * Matches TxBaseStructure::{validate_sender_auth, validate_payer_auth}. */
FN_BEGIN mako_btx_validate_auth
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x3                 /* payer_mode */
    mov     x20, x4                 /* p_auth */
    mov     x21, x5                 /* p_len */

    cbnz    x0, .Lva_named_sender
    cmp     x2, #MAKO_BTX_K1_SIG_LEN
    b.ne    .Lva_inv
    b       .Lva_payer
.Lva_named_sender:
    mov     x0, x1
    mov     x1, x2
    bl      SYM(mako_btx_is_named_k1)
    cbz     x0, .Lva_inv

.Lva_payer:
    cbz     x19, .Lva_payer_none
    cmp     x19, #MAKO_BTX_PAYER_OPEN
    b.eq    .Lva_payer_open
    cmp     x19, #MAKO_BTX_PAYER_NAMED
    b.ne    .Lva_inv
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_btx_is_named_k1)
    cbz     x0, .Lva_inv
    b       .Lva_ok
.Lva_payer_none:
    cbnz    x21, .Lva_inv
    b       .Lva_ok
.Lva_payer_open:
    cmp     x21, #MAKO_BTX_K1_SIG_LEN
    b.ne    .Lva_inv
.Lva_ok:
    mov     x0, #MAKO_OK
    b       .Lva_ret
.Lva_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lva_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_validate_auth

/* i64 mako_btx_validate_static(u64 tx_chain_id, u64 local_chain_id, u64 max_fee,
 *     u64 max_prio, u64 gas_limit, u64 call_phases, u64 acct_changes) -> MAKO_OK|ERR. */
FN_BEGIN mako_btx_validate_static
    cmp     x0, x1
    b.ne    .Lvs_inv
    cmp     x2, x3
    b.lo    .Lvs_inv
    cbz     x4, .Lvs_inv
    cbz     x2, .Lvs_inv
    cmp     x5, #MAKO_BTX_MAX_CALL_PHASES
    b.hi    .Lvs_inv
    cmp     x6, #MAKO_BTX_MAX_ACCT_CHANGES
    b.hi    .Lvs_inv
    mov     x0, #MAKO_OK
    ret
.Lvs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_validate_static

/* i64 mako_btx_acct_change_encode(u8 *out, u64 cap, const u8 target[20]) -> 23 | ERR_BOUNDS
 * Canonical wire encoding of AccountChange::Delegation: rlp([0x01, target20]) =
 * 0xd6 0x01 0x94 || target[0..19]. Alias-safe. */
FN_BEGIN mako_btx_acct_change_encode
    cmp     x1, #MAKO_DELEG_INDICATOR_SIZE
    b.lo    .Lace_oob
    ldp     x3, x4, [x2, #0]
    ldr     w5, [x2, #16]
    mov     w6, #0x01d6
    mov     w7, #0x94
    strh    w6, [x0, #0]
    strb    w7, [x0, #2]
    stur    x3, [x0, #3]
    stur    x4, [x0, #11]
    stur    w5, [x0, #19]
    mov     x0, #MAKO_DELEG_INDICATOR_SIZE
    ret
.Lace_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_btx_acct_change_encode

/* i64 mako_btx_acct_change_decode(u8 target_out[20], const u8 *in, u64 in_len)
 * Strict canonical decoder for AccountChange::Delegation (rlp([0x01, target20])).
 * Rejects reserved type bytes (0x00, 0x02+) with MAKO_ERR_INVALID, malformed RLP
 * with MAKO_ERR_RLP_SYNTAX. Returns 23 on success. */
FN_BEGIN mako_btx_acct_change_decode
    cmp     x2, #MAKO_DELEG_INDICATOR_SIZE
    b.ne    .Lacd_syn
    ldrb    w3, [x1, #0]
    cmp     w3, #0xd6
    b.ne    .Lacd_syn
    ldrb    w4, [x1, #1]
    cmp     w4, #MAKO_BTX_ACCT_CHG_DELEGATION
    b.ne    .Lacd_inv
    ldrb    w5, [x1, #2]
    cmp     w5, #0x94
    b.ne    .Lacd_syn
    ldur    x3, [x1, #3]
    ldur    x4, [x1, #11]
    ldur    w5, [x1, #19]
    stp     x3, x4, [x0, #0]
    str     w5, [x0, #16]
    mov     x0, #MAKO_DELEG_INDICATOR_SIZE
    ret
.Lacd_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Lacd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_acct_change_decode

/* i64 mako_btx_domain_hash(u8 out32[32], u64 domain, const u8 *rlp_fields, u64 fields_len)
 * Zero-allocation streaming Keccak-256:
 *   keccak256([0x79, domain] || rlp_list_header(fields_len) || rlp_fields[0..fields_len])
 * domain: 0=SENDER (0x7900), 1=PAYER (0x7901), 2=REPLAY_ID (0x7902). */
FN_BEGIN mako_btx_domain_hash
    cmp     x1, #MAKO_BTX_DOMAIN_REPLAY_ID
    b.hi    .Ldh_inv_leaf
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#63]: prefix(2B) + rlp_list_hdr(1..9B); [sp,#64..#271]: Keccak256Ctx(208B) */
    mov     x19, x0                 /* out32 */
    mov     x20, x2                 /* rlp_fields */
    mov     x21, x3                 /* fields_len */

    mov     w4, #0x79
    strb    w4, [sp, #48]
    strb    w1, [sp, #49]

    add     x0, sp, #50
    mov     x1, #14
    mov     x2, x21
    bl      SYM(mako_rlp_encode_list_header)
    tbnz    x0, #63, .Ldh_ret
    add     x22, x0, #2             /* total header bytes = 2 + list_hdr_len */

    add     x0, sp, #64
    bl      SYM(mako_keccak_init)

    add     x0, sp, #64
    add     x1, sp, #48
    mov     x2, x22
    bl      SYM(mako_keccak_update)

    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak_update)

    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_keccak_final)
    mov     x0, #MAKO_OK
.Ldh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
.Ldh_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_domain_hash
