/* EIP-8430 BaseTx (0x79) TxBase / TxBaseSigned / TxBaseStructure canonical RLP
 * envelope codecs, nested account_changes & call-phase validators, domain signing
 * hash builders (sender 0x7900, payer 0x7901, replay_id 0x7902), and static +
 * structural admission validators.
 * Matches public base/base crates/common/consensus/src/transaction/base_tx/
 * {tx.rs, signed.rs, structure.rs, account_changes.rs, constants.rs}. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* i64 mako_btx_w_u128(Slice *w, u64 lo, u64 hi) -> MAKO_OK | MAKO_ERR_BOUNDS.
 * Canonical RLP integer writer for 128-bit unsigned fee values via U256. */
FN_BEGIN mako_btx_w_u128
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x1, x2, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    add     x1, sp, #16
    bl      SYM(mako_rlp_w_u256)
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_w_u128

/* i64 mako_btx_decode_u128(u64 *out_lo, u64 *out_hi, Slice *cur) -> MAKO_OK | err.
 * Strict canonical RLP u128 decoder; rejects >16-byte integers with OVERFLOW. */
FN_BEGIN mako_btx_decode_u128
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out_lo */
    mov     x20, x1                 /* out_hi */
    add     x0, sp, #32             /* tmp U256 at [sp,#32..#63] */
    mov     x1, x2                  /* cur */
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Ldu128_ret
    ldp     x3, x4, [sp, #48]       /* w2, w3 */
    orr     x5, x3, x4
    cbnz    x5, .Ldu128_ovf
    ldp     x1, x2, [sp, #32]       /* w0, w1 */
    mov     x6, x19
    mov     x7, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x6, #0]
    str     x2, [x7, #0]
    mov     x0, #MAKO_OK
    ret
.Ldu128_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Ldu128_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_decode_u128

/* i64 mako_btx_w_payer(Slice *w, u64 payer_mode, const u8 *payer20) -> MAKO_OK|err.
 * 0=NONE -> 0x80; 1=OPEN -> 0x00; 2=NAMED -> 20B RLP (rejects zero addr). */
FN_BEGIN mako_btx_w_payer
    cmp     x1, #MAKO_BTX_PAYER_NAMED
    b.hi    .Lwp_inv
    b.eq    .Lwp_named
    ldp     x3, x4, [x0, #SLICE_PTR]
    cbz     x4, .Lwp_oob
    mov     w5, #0x80
    cmp     x1, #MAKO_BTX_PAYER_OPEN
    csel    w5, wzr, w5, eq         /* OPEN -> 0x00, NONE -> 0x80 */
    strb    w5, [x3, #0]
    add     x3, x3, #1
    sub     x4, x4, #1
    stp     x3, x4, [x0, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lwp_named:
    ldp     x3, x4, [x2, #0]
    ldr     w5, [x2, #16]
    orr     x6, x3, x4
    orr     x6, x6, x5
    cbz     x6, .Lwp_inv            /* reject 20B zero address */
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x2
    bl      SYM(mako_rlp_w_addr)
    ldp     x29, x30, [sp], #16
    ret
.Lwp_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lwp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_w_payer

/* i64 mako_btx_decode_payer(u64 *out_mode, u8 *out_addr20, Slice *cur) -> OK|err.
 * [] -> NONE(0), [0x00] -> OPEN(1), 20B!=0 -> NAMED(2), 20B==0 -> RLP_CANON. */
FN_BEGIN mako_btx_decode_payer
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out_mode */
    mov     x20, x1                 /* out_addr20 */
    add     x0, sp, #32             /* raw Slice at [sp,#32..#47] */
    mov     x1, x2                  /* cur */
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Ldp_err
    ldp     x2, x3, [sp, #32]       /* raw.ptr, raw.len */
    cbz     x3, .Ldp_none
    cmp     x3, #1
    b.eq    .Ldp_open
    cmp     x3, #ADDR_SIZE
    b.ne    .Ldp_inv
    ldp     x4, x5, [x2, #0]
    ldr     w6, [x2, #16]
    orr     x7, x4, x5
    orr     x7, x7, x6
    cbz     x7, .Ldp_canon          /* 20-byte zero address forbidden */
    mov     x8, x19
    mov     x9, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x10, #MAKO_BTX_PAYER_NAMED
    str     x10, [x8, #0]
    stp     x4, x5, [x9, #0]
    str     w6, [x9, #16]
    mov     x0, #MAKO_OK
    ret
.Ldp_open:
    ldrb    w4, [x2, #0]
    cbnz    w4, .Ldp_inv
    mov     x4, #MAKO_BTX_PAYER_OPEN
    b       .Ldp_zero_store
.Ldp_none:
    mov     x4, #MAKO_BTX_PAYER_NONE
.Ldp_zero_store:
    mov     x8, x19
    mov     x9, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x4, [x8, #0]
    stp     xzr, xzr, [x9, #0]
    str     wzr, [x9, #16]
    mov     x0, #MAKO_OK
    ret
.Ldp_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    b       .Ldp_err
.Ldp_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldp_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_decode_payer

/* i64 mako_btx_validate_acct_changes(const u8 *pay, u64 len) -> count(0..1) | err.
 * Validates canonical account_changes list payload (max 1 Delegation entry = 23B). */
FN_BEGIN mako_btx_validate_acct_changes
    cbz     x1, .Lvac_zero
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                 /* orig len */
    mov     x2, x1
    cmp     x1, #MAKO_DELEG_INDICATOR_SIZE
    mov     x3, #MAKO_DELEG_INDICATOR_SIZE
    csel    x2, x3, x2, hi          /* probe first 23B if len > 23 */
    mov     x1, x0
    add     x0, sp, #32             /* tmp target[20] at [sp,#32..#55] */
    bl      SYM(mako_btx_acct_change_decode)
    tbnz    x0, #63, .Lvac_ret      /* malformed or reserved type byte */
    cmp     x19, #MAKO_DELEG_INDICATOR_SIZE
    b.ne    .Lvac_inv               /* >1 entry or trailing bytes */
    mov     x0, #1
.Lvac_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lvac_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lvac_ret
.Lvac_zero:
    mov     x0, #0
    ret
FN_END mako_btx_validate_acct_changes

/* i64 mako_btx_validate_calls_phase(const u8 *pay, u64 len) -> call_count | err.
 * Decodes every canonical Call inside one call phase list payload. */
FN_BEGIN mako_btx_validate_calls_phase
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x0, x1, [sp, #32]       /* cur Slice at [sp,#32..#47] */
    mov     x19, #0                 /* call_count */
    /* tmp MakoBaseTxCall (72B) at [sp,#48..#119] */
.Lvcp_loop:
    ldr     x1, [sp, #40]           /* cur.len */
    cbz     x1, .Lvcp_done
    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_btx_call_decode)
    tbnz    x0, #63, .Lvcp_ret
    add     x19, x19, #1
    b       .Lvcp_loop
.Lvcp_done:
    mov     x0, x19
.Lvcp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_btx_validate_calls_phase

/* i64 mako_btx_validate_calls(const u8 *pay, u64 len) -> phase_count(0..1024)|err.
 * Validates outer calls list payload: at most 1024 phases, each a list of Calls. */
FN_BEGIN mako_btx_validate_calls
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x0, x1, [sp, #32]       /* cur Slice at [sp,#32..#47] */
    mov     x19, #0                 /* phase_count */
    /* phase Slice at [sp,#48..#63] */
.Lvc_loop:
    ldr     x1, [sp, #40]           /* cur.len */
    cbz     x1, .Lvc_done
    cmp     x19, #MAKO_BTX_MAX_CALL_PHASES
    b.hs    .Lvc_too_many
    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_list)
    tbnz    x0, #63, .Lvc_ret
    ldp     x0, x1, [sp, #48]
    bl      SYM(mako_btx_validate_calls_phase)
    tbnz    x0, #63, .Lvc_ret
    add     x19, x19, #1
    b       .Lvc_loop
.Lvc_too_many:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lvc_ret
.Lvc_done:
    mov     x0, x19
.Lvc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_validate_calls

/* i64 mako_btx_encode_body_fields(Slice *w, const MakoBaseTx *tx,
 *     const u8 *sender_override) -> MAKO_OK | err.
 * Encodes the 13 TxBase body fields in canonical wire order. */
FN_BEGIN mako_btx_encode_body_fields
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* tx */
    mov     x21, x2                 /* sender_override */

    ldr     x1, [x20, #BTX_CHAIN_ID]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    add     x1, x20, #BTX_SENDER
    ldr     x2, [x20, #BTX_HAS_SENDER]
    cbz     x21, .Lebf_sender_go
    mov     x1, x21
    mov     x2, #1
.Lebf_sender_go:
    bl      SYM(mako_rlp_w_opt_addr)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    add     x1, x20, #BTX_NONCE_KEY
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldr     x1, [x20, #BTX_NONCE_SEQ]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldr     x1, [x20, #BTX_VALID_AFTER]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldr     x1, [x20, #BTX_VALID_BEFORE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #BTX_MAX_PRIO_LO]
    bl      SYM(mako_btx_w_u128)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #BTX_MAX_FEE_LO]
    bl      SYM(mako_btx_w_u128)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldr     x1, [x20, #BTX_GAS_LIMIT]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #BTX_ACCT_CHANGES]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #BTX_CALLS]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #BTX_METADATA]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lebf_ret

    mov     x0, x19
    ldr     x1, [x20, #BTX_PAYER_MODE]
    add     x2, x20, #BTX_PAYER
    bl      SYM(mako_btx_w_payer)
.Lebf_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_encode_body_fields

/* i64 mako_btx_encode_replay_fields(Slice *w, const MakoBaseTx *tx,
 *     const u8 *resolved_sender) -> MAKO_OK | err.
 * Encodes [chain_id, resolved_sender, valid_after, valid_before,
 * account_changes, calls, metadata, payer] for nonce-free replay_id (0x7902). */
FN_BEGIN mako_btx_encode_replay_fields
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* tx */
    mov     x21, x2                 /* resolved_sender */

    ldr     x1, [x20, #BTX_CHAIN_ID]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lerf_ret

    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Lerf_ret

    mov     x0, x19
    ldr     x1, [x20, #BTX_VALID_AFTER]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lerf_ret

    mov     x0, x19
    ldr     x1, [x20, #BTX_VALID_BEFORE]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lerf_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #BTX_ACCT_CHANGES]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lerf_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #BTX_CALLS]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lerf_ret

    mov     x0, x19
    ldp     x1, x2, [x20, #BTX_METADATA]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lerf_ret

    mov     x0, x19
    ldr     x1, [x20, #BTX_PAYER_MODE]
    add     x2, x20, #BTX_PAYER
    bl      SYM(mako_btx_w_payer)
.Lerf_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_encode_replay_fields

/* i64 mako_btx_decode_body_fields(MakoBaseTx *out, Slice *cur) -> MAKO_OK | err.
 * Decodes all 13 TxBase body fields and captures zero-copy metered_payload slice. */
FN_BEGIN mako_btx_decode_body_fields
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* cur */

    bl      SYM(mako_rlp_decode_u64) /* chain_id at +0 */
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_SENDER
    add     x1, x19, #BTX_HAS_SENDER
    mov     x2, x20
    bl      SYM(mako_tx_decode_opt_addr)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_NONCE_KEY
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_NONCE_SEQ
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_VALID_AFTER
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_VALID_BEFORE
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_MAX_PRIO_LO
    add     x1, x19, #BTX_MAX_PRIO_HI
    mov     x2, x20
    bl      SYM(mako_btx_decode_u128)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_MAX_FEE_LO
    add     x1, x19, #BTX_MAX_FEE_HI
    mov     x2, x20
    bl      SYM(mako_btx_decode_u128)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_GAS_LIMIT
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Ldbf_ret

    ldr     x21, [x20, #SLICE_PTR]  /* metered_payload start */
    add     x0, x19, #BTX_ACCT_CHANGES
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_CALLS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Ldbf_ret

    add     x0, x19, #BTX_METADATA
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Ldbf_ret

    ldr     x2, [x20, #SLICE_PTR]   /* metered_payload end */
    sub     x2, x2, x21
    stp     x21, x2, [x19, #BTX_METERED_PAYLOAD]

    add     x0, x19, #BTX_PAYER_MODE
    add     x1, x19, #BTX_PAYER
    mov     x2, x20
    bl      SYM(mako_btx_decode_payer)
.Ldbf_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_decode_body_fields

/* i64 mako_btx_encode_signed(u8 *out, u64 cap, const MakoBaseTx *tx,
 *     u8 *scratch, u64 scratch_cap) -> encoded_len | err.
 * Encodes EIP-2718 TxBaseSigned: 0x79 || rlp([13 body fields, sender_auth, payer_auth]). */
FN_BEGIN mako_btx_encode_signed
    cbz     x1, .Les_oob_leaf
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* cap */
    mov     x21, x2                 /* tx */
    mov     x22, x3                 /* scratch */
    mov     x23, x4                 /* scratch_cap */

    stp     x3, x4, [sp, #64]       /* sw = {scratch, scratch_cap} */
    add     x0, sp, #64
    mov     x1, x21
    mov     x2, #0                  /* wire sender */
    bl      SYM(mako_btx_encode_body_fields)
    cbnz    x0, .Les_ret

    add     x0, sp, #64
    ldp     x1, x2, [x21, #BTX_SENDER_AUTH]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Les_ret

    add     x0, sp, #64
    ldp     x1, x2, [x21, #BTX_PAYER_AUTH]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Les_ret

    ldr     x2, [sp, #72]           /* sw.rem */
    sub     x24, x23, x2            /* payload_len = scratch_cap - sw.rem */
    mov     w3, #MAKO_TX_BASE_AA
    strb    w3, [x19, #0]
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x24
    bl      SYM(mako_rlp_encode_list_header)
    tbnz    x0, #63, .Les_ret
    mov     x23, x0                 /* hdr_len */
    add     x3, x23, #1             /* 1 + hdr_len */
    sub     x4, x20, x3             /* cap - (1 + hdr_len) */
    cmp     x4, x24
    b.lo    .Les_oob
    add     x0, x19, x3
    mov     x1, x22
    mov     x2, x24
    bl      SYM(mako_bytes_copy)
    add     x0, x23, #1
    add     x0, x0, x24
.Les_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Les_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Les_ret
.Les_oob_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_btx_encode_signed

/* i64 mako_btx_decode_signed(MakoBaseTx *out, const u8 *in, u64 in_len) -> OK|err.
 * Strict canonical EIP-2718 TxBaseSigned decoder (0x79 || rlp([15 fields])). */
FN_BEGIN mako_btx_decode_signed
    cbz     x2, .Lds_syn_leaf
    ldrb    w3, [x1, #0]
    cmp     w3, #MAKO_TX_BASE_AA
    b.ne    .Lds_inv_leaf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* out */
    add     x4, x1, #1
    sub     x5, x2, #1
    stp     x4, x5, [sp, #32]       /* env_cur at [sp,#32..#47] */
    add     x0, sp, #48             /* body Slice at [sp,#48..#63] */
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lds_ret
    ldr     x2, [sp, #40]           /* env_cur.len must be 0 */
    cbnz    x2, .Lds_canon

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_btx_decode_body_fields)
    cbnz    x0, .Lds_ret

    add     x0, x19, #BTX_SENDER_AUTH
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lds_ret

    add     x0, x19, #BTX_PAYER_AUTH
    add     x1, sp, #48
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lds_ret

    ldr     x2, [sp, #56]           /* body.len must be 0 */
    cbnz    x2, .Lds_canon

    ldp     x0, x1, [x19, #BTX_ACCT_CHANGES]
    bl      SYM(mako_btx_validate_acct_changes)
    tbnz    x0, #63, .Lds_ret
    str     x0, [x19, #BTX_ACCT_CHG_COUNT]

    ldp     x0, x1, [x19, #BTX_CALLS]
    bl      SYM(mako_btx_validate_calls)
    tbnz    x0, #63, .Lds_ret
    str     x0, [x19, #BTX_CALL_PHASES]
    str     xzr, [x19, #BTX_RESERVED]
    mov     x0, #MAKO_OK
.Lds_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lds_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    b       .Lds_ret
.Lds_syn_leaf:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Lds_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_decode_signed

/* i64 mako_btx_signing_hash(u8 *out32, u64 domain, const MakoBaseTx *tx,
 *     const u8 *resolved_sender, u8 *scratch, u64 scratch_cap) -> MAKO_OK | err.
 * Computes sender_signature_hash (0), payer_signature_hash (1), or replay_id (2). */
FN_BEGIN mako_btx_signing_hash
    cmp     x1, #MAKO_BTX_DOMAIN_REPLAY_ID
    b.hi    .Lsh_inv_leaf
    cbz     x1, .Lsh_go
    cbz     x3, .Lsh_inv_leaf       /* PAYER & REPLAY_ID require resolved_sender */
.Lsh_go:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                 /* out32 */
    mov     x20, x1                 /* domain */
    mov     x21, x4                 /* scratch */
    mov     x22, x5                 /* scratch_cap */
    stp     x4, x5, [sp, #64]       /* sw = {scratch, scratch_cap} */

    cmp     x20, #MAKO_BTX_DOMAIN_REPLAY_ID
    b.eq    .Lsh_replay
    add     x0, sp, #64
    mov     x1, x2                  /* tx */
    mov     x2, x3                  /* sender_override */
    cmp     x20, #MAKO_BTX_DOMAIN_SENDER
    csel    x2, xzr, x2, eq         /* SENDER domain uses wire sender (NULL) */
    bl      SYM(mako_btx_encode_body_fields)
    b       .Lsh_hash
.Lsh_replay:
    add     x0, sp, #64
    mov     x1, x2                  /* tx */
    mov     x2, x3                  /* resolved_sender */
    bl      SYM(mako_btx_encode_replay_fields)
.Lsh_hash:
    cbnz    x0, .Lsh_ret
    ldr     x4, [sp, #72]           /* sw.rem */
    sub     x3, x22, x4             /* fields_len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_btx_domain_hash)
.Lsh_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lsh_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_signing_hash

/* u64 mako_btx_validate_admission(const MakoBaseTx *tx, u64 local_chain_id) -> 0..4.
 * Exact 128-bit TxBaseSigned::validate_admission_static. */
FN_BEGIN mako_btx_validate_admission
    ldr     x2, [x0, #BTX_CHAIN_ID]
    cmp     x2, x1
    b.ne    .Lva_chain
    ldp     x3, x4, [x0, #BTX_MAX_PRIO_LO]
    ldp     x5, x6, [x0, #BTX_MAX_FEE_LO]
    subs    xzr, x5, x3
    sbcs    xzr, x6, x4             /* C=0 iff max_fee < max_prio */
    b.lo    .Lva_tip
    ldr     x7, [x0, #BTX_GAS_LIMIT]
    cbz     x7, .Lva_gas
    orr     x8, x5, x6
    cbz     x8, .Lva_fee
    mov     x0, #MAKO_BTX_STATIC_OK
    ret
.Lva_chain:
    mov     x0, #MAKO_BTX_STATIC_CHAIN_ID
    ret
.Lva_tip:
    mov     x0, #MAKO_BTX_STATIC_TIP_GT_CAP
    ret
.Lva_gas:
    mov     x0, #MAKO_BTX_STATIC_ZERO_GAS
    ret
.Lva_fee:
    mov     x0, #MAKO_BTX_STATIC_ZERO_FEE
    ret
FN_END mako_btx_validate_admission

/* u64 mako_btx_validate_structure(const MakoBaseTx *tx) -> 0..4.
 * Exact TxBaseStructure::validate: call_phases<=1024, sender/payer auth, acct_changes<=1. */
FN_BEGIN mako_btx_validate_structure
    ldr     x1, [x0, #BTX_CALL_PHASES]
    cmp     x1, #MAKO_BTX_MAX_CALL_PHASES
    b.hi    .Lvs_phases_leaf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0

    /* 1. sender_auth: EOA -> 65B; Named -> K1_AUTHENTICATOR || 65B */
    ldr     x2, [x19, #BTX_HAS_SENDER]
    ldp     x0, x1, [x19, #BTX_SENDER_AUTH]
    cbnz    x2, .Lvs_named_sender
    cmp     x1, #MAKO_BTX_K1_SIG_LEN
    b.ne    .Lvs_bad_sender
    b       .Lvs_payer
.Lvs_named_sender:
    bl      SYM(mako_btx_is_named_k1)
    cbz     x0, .Lvs_bad_sender

    /* 2. payer_auth: NONE -> 0B; OPEN -> 65B; NAMED -> K1_AUTHENTICATOR || 65B */
.Lvs_payer:
    ldr     x2, [x19, #BTX_PAYER_MODE]
    ldp     x0, x1, [x19, #BTX_PAYER_AUTH]
    cbz     x2, .Lvs_payer_none
    cmp     x2, #MAKO_BTX_PAYER_OPEN
    b.eq    .Lvs_payer_open
    cmp     x2, #MAKO_BTX_PAYER_NAMED
    b.ne    .Lvs_bad_payer
    bl      SYM(mako_btx_is_named_k1)
    cbz     x0, .Lvs_bad_payer
    b       .Lvs_acct
.Lvs_payer_none:
    cbnz    x1, .Lvs_bad_payer
    b       .Lvs_acct
.Lvs_payer_open:
    cmp     x1, #MAKO_BTX_K1_SIG_LEN
    b.ne    .Lvs_bad_payer

    /* 3. account_changes count <= 1 */
.Lvs_acct:
    ldr     x2, [x19, #BTX_ACCT_CHG_COUNT]
    cmp     x2, #MAKO_BTX_MAX_ACCT_CHANGES
    b.hi    .Lvs_bad_acct
    mov     x0, #MAKO_BTX_STRUCT_OK
    b       .Lvs_ret
.Lvs_bad_sender:
    mov     x0, #MAKO_BTX_STRUCT_BAD_SENDER_AUTH
    b       .Lvs_ret
.Lvs_bad_payer:
    mov     x0, #MAKO_BTX_STRUCT_BAD_PAYER_AUTH
    b       .Lvs_ret
.Lvs_bad_acct:
    mov     x0, #MAKO_BTX_STRUCT_BAD_ACCT_CHANGE
.Lvs_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lvs_phases_leaf:
    mov     x0, #MAKO_BTX_STRUCT_TOO_MANY_PHASES
    ret
FN_END mako_btx_validate_structure

/* u64 mako_btx_k1_sig_has_strict_v(const u8 *raw, u64 len) -> 1 | 0.
 * Matches TxBaseSigned::parse_raw_k1_signature: len == 65 && raw[64] in {27, 28}. */
FN_BEGIN mako_btx_k1_sig_has_strict_v
    cmp     x1, #MAKO_BTX_K1_SIG_LEN
    b.ne    .Lsv_false
    ldrb    w2, [x0, #64]
    sub     w2, w2, #27
    cmp     w2, #1
    cset    x0, ls
    ret
.Lsv_false:
    mov     x0, #0
    ret
FN_END mako_btx_k1_sig_has_strict_v
