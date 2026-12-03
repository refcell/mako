/* BaseTx (0x79) Call, CoinbaseTip, and TxBaseReceipt canonical RLP codecs &
 * committed-phases invariants matching base-ref/crates/common/consensus:
 *   - transaction/base_tx/{call,coinbase_tip}.rs
 *   - receipts/base_tx.rs & receipts/envelope.rs (type 0x79). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* i64 mako_btx_call_encode(Slice *w, const MakoBaseTxCall *call, u8 *scratch, u64 cap)
 * Encodes rlp([to, value, data]) into w using scratch buffer. Returns MAKO_OK or err. */
FN_BEGIN mako_btx_call_encode
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* call */
    mov     x21, x2                 /* scratch */
    mov     x22, x3                 /* scratch_cap */
    /* ic[16] at [sp,#48..#63] */
    stp     x21, x22, [sp, #48]

    add     x0, sp, #48
    add     x1, x20, #BTXCALL_TO
    bl      SYM(mako_rlp_w_addr)
    cbnz    x0, .Lbce_err

    add     x0, sp, #48
    add     x1, x20, #BTXCALL_VALUE
    bl      SYM(mako_rlp_w_u256)
    cbnz    x0, .Lbce_err

    add     x0, sp, #48
    ldp     x1, x2, [x20, #BTXCALL_DATA]
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lbce_err

    ldr     x2, [sp, #56]           /* ic.rem */
    sub     x2, x22, x2             /* payload_len */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_rlp_w_list)
.Lbce_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_btx_call_encode

/* i64 mako_btx_call_decode(MakoBaseTxCall *call, Slice *cur) -> MAKO_OK or err.
 * Strict canonical RLP decoder for rlp([to, value, data]). */
FN_BEGIN mako_btx_call_decode
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* call */
    /* lc[16] at [sp,#32..#47] */

    add     x0, sp, #32
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lbcd_err

    add     x0, x19, #BTXCALL_TO
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_addr)
    cbnz    x0, .Lbcd_err

    add     x0, x19, #BTXCALL_VALUE
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_u256)
    cbnz    x0, .Lbcd_err

    add     x0, x19, #BTXCALL_DATA
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lbcd_err

    add     x0, sp, #32
    bl      SYM(mako_rlp_expect_empty)
.Lbcd_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_btx_call_decode

/* u64 mako_btx_coinbase_tip_from_call(U256 *tip_out, const MakoBaseTxCall *call,
 *     u64 phase0_call_count) -> 1 (Some) | 0 (None).
 * Matches CoinbaseTip::decode: requires phase0_call_count==1, to==SEQUENCER_FEE_VAULT
 * (0x4200..0011), data.len==0, value!=0. Copies value to tip_out when returning 1. */
FN_BEGIN mako_btx_coinbase_tip_from_call
    cmp     x2, #1
    b.ne    .Lct_none
    ldr     x3, [x1, #(BTXCALL_DATA + SLICE_LEN)]
    cbnz    x3, .Lct_none
    /* Check call->to == 0x4200000000000000000000000000000000000011:
     * LE bytes [0..7]=0x42, [8..15]=0, [16..19]=0x11000000. */
    ldp     x3, x4, [x1, #BTXCALL_TO]
    ldr     w5, [x1, #(BTXCALL_TO + 16)]
    mov     x6, #0x42
    eor     x3, x3, x6
    orr     x3, x3, x4
    movz    w6, #0x1100, lsl #16
    eor     w5, w5, w6
    orr     x3, x3, x5
    cbnz    x3, .Lct_none
    /* Check call->value != 0 and copy U256. */
    ldp     x3, x4, [x1, #(BTXCALL_VALUE + U256_W0)]
    ldp     x5, x6, [x1, #(BTXCALL_VALUE + U256_W2)]
    orr     x7, x3, x4
    orr     x7, x7, x5
    orr     x7, x7, x6
    cbz     x7, .Lct_none
    stp     x3, x4, [x0, #U256_W0]
    stp     x5, x6, [x0, #U256_W2]
    mov     x0, #1
    ret
.Lct_none:
    mov     x0, #0
    ret
FN_END mako_btx_coinbase_tip_from_call

/* u64 mako_btx_receipt_validate_phases(u64 status, u64 committed, u64 phase_count)
 * Returns 0 (OK), 1 (EXCEEDS: committed > phase_count), or
 * 2 (STATUS_MISMATCH: (status != 0) != (committed == phase_count)). */
FN_BEGIN mako_btx_receipt_validate_phases
    cmp     x1, x2
    b.hi    .Lrvp_exceeds
    cset    x3, eq                  /* all_committed = (committed == phase_count) */
    cmp     x0, #0
    cset    x4, ne                  /* st_bool = (status != 0) */
    cmp     x4, x3
    b.ne    .Lrvp_mismatch
    mov     x0, #MAKO_BTX_PHASES_OK
    ret
.Lrvp_exceeds:
    mov     x0, #MAKO_BTX_PHASES_EXCEEDS
    ret
.Lrvp_mismatch:
    mov     x0, #MAKO_BTX_PHASES_STATUS_MISMATCH
    ret
FN_END mako_btx_receipt_validate_phases

/* u64 mako_btx_receipt_phase_committed(u64 committed, u64 index) -> 1 iff index < committed. */
FN_BEGIN mako_btx_receipt_phase_committed
    cmp     x1, x0
    cset    x0, lo
    ret
FN_END mako_btx_receipt_phase_committed

/* i64 mako_btx_receipt_phase_statuses(u8 *out, u64 cap, u64 status, u64 committed,
 *     u64 phase_count) -> MAKO_OK | MAKO_ERR_INVALID | MAKO_ERR_BOUNDS.
 * Validates phase invariant; sets out[0..committed)=1 and [committed..phase_count)=0. */
FN_BEGIN mako_btx_receipt_phase_statuses
    cmp     x3, x4
    b.hi    .Lrps_inv
    cset    x5, eq
    cmp     x2, #0
    cset    x6, ne
    cmp     x6, x5
    b.ne    .Lrps_inv
    cmp     x4, x1
    b.hi    .Lrps_oob
    mov     x5, #0                  /* i = 0 */
.Lrps_loop:
    cmp     x5, x4
    b.hs    .Lrps_ok
    cmp     x5, x3
    cset    w6, lo                  /* 1 if i < committed else 0 */
    strb    w6, [x0, x5]
    add     x5, x5, #1
    b       .Lrps_loop
.Lrps_ok:
    mov     x0, #MAKO_OK
    ret
.Lrps_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lrps_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_btx_receipt_phase_statuses

/* i64 mako_btx_receipt_encode_fields(Slice *w, const MakoBaseTxReceipt *rcpt)
 * Encodes [status, cumulative_gas_used, logs_bloom, logs, committed_phases]. */
FN_BEGIN mako_btx_receipt_encode_fields
    ldr     x2, [x1, #BTXRCPT_STATUS]
    cmp     x2, #1
    b.hi    .Lbref_inv
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* w */
    mov     x20, x1                 /* rcpt */

    mov     x1, x2                  /* status (0 or 1) */
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lbref_err

    mov     x0, x19
    ldr     x1, [x20, #BTXRCPT_CUM_GAS]
    bl      SYM(mako_rlp_w_u64)
    cbnz    x0, .Lbref_err

    mov     x0, x19
    add     x1, x20, #BTXRCPT_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_rlp_w_bytes)
    cbnz    x0, .Lbref_err

    mov     x0, x19
    ldp     x1, x2, [x20, #BTXRCPT_LOGS]
    bl      SYM(mako_rlp_w_list)
    cbnz    x0, .Lbref_err

    mov     x0, x19
    ldr     x1, [x20, #BTXRCPT_COMMITTED_PHASES]
    bl      SYM(mako_rlp_w_u64)
.Lbref_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbref_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_receipt_encode_fields

/* i64 mako_btx_receipt_encode(u8 *dst, u64 cap, const MakoBaseTxReceipt *rcpt,
 *     u8 *scratch, u64 scratch_cap) -> encoded len or err.
 * EIP-2718 BaseReceiptEnvelope::Base: 0x79 || rlp([status, cum_gas, bloom, logs, phases]). */
FN_BEGIN mako_btx_receipt_encode
    cbz     x1, .Lbre_oob_leaf
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* cap (>= 1) */
    mov     x21, x3                 /* scratch */
    mov     x22, x4                 /* scratch_cap */
    /* w[16] at [sp,#48..#63] */
    stp     x21, x22, [sp, #48]

    add     x0, sp, #48
    mov     x1, x2                  /* rcpt */
    bl      SYM(mako_btx_receipt_encode_fields)
    cbnz    x0, .Lbre_ret

    ldr     x3, [sp, #56]           /* w.rem */
    sub     x3, x22, x3             /* fields_len */
    mov     w4, #MAKO_TX_BASE_AA
    strb    w4, [x19, #0]
    add     x0, x19, #1
    sub     x1, x20, #1
    mov     x2, x21
    bl      SYM(mako_rlp_encode_list)
    tbnz    x0, #63, .Lbre_ret
    add     x0, x0, #1
.Lbre_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbre_oob_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_btx_receipt_encode

/* i64 mako_btx_receipt_decode_fields(MakoBaseTxReceipt *rcpt, Slice *cur) -> MAKO_OK | err.
 * Decodes [status(bool), cum_gas, bloom(256B), logs_list, committed_phases] + expect_empty. */
FN_BEGIN mako_btx_receipt_decode_fields
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* rcpt */
    mov     x20, x1                 /* cur */
    /* bloom_sl[16] at [sp,#32..#47] */

    add     x0, x19, #BTXRCPT_STATUS
    mov     x1, x20
    bl      SYM(mako_tx_decode_bool)
    cbnz    x0, .Lbrdf_err
    str     xzr, [x19, #BTXRCPT_FLAGS]

    add     x0, x19, #BTXRCPT_CUM_GAS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lbrdf_err

    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_rlp_decode_bytes)
    cbnz    x0, .Lbrdf_err
    ldp     x1, x2, [sp, #32]
    cmp     x2, #BLOOM_SIZE
    b.ne    .Lbrdf_syn
    add     x0, x19, #BTXRCPT_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_copy)

    add     x0, x19, #BTXRCPT_LOGS
    mov     x1, x20
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lbrdf_err

    add     x0, x19, #BTXRCPT_COMMITTED_PHASES
    mov     x1, x20
    bl      SYM(mako_rlp_decode_u64)
    cbnz    x0, .Lbrdf_err

    mov     x0, x20
    bl      SYM(mako_rlp_expect_empty)
    b       .Lbrdf_err
.Lbrdf_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lbrdf_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_btx_receipt_decode_fields

/* i64 mako_btx_receipt_decode(MakoBaseTxReceipt *rcpt, const u8 *in, u64 in_len)
 * Strict EIP-2718 BaseReceiptEnvelope::Base decoder (0x79 || rlp(fields)). */
FN_BEGIN mako_btx_receipt_decode
    cbz     x2, .Lbrd_syn_leaf
    ldrb    w3, [x1, #0]
    cmp     w3, #MAKO_TX_BASE_AA
    b.ne    .Lbrd_inv_leaf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0                 /* rcpt */
    /* outer[16]=[sp,#32..#47], inner[16]=[sp,#48..#63] */
    add     x4, x1, #1
    sub     x5, x2, #1
    stp     x4, x5, [sp, #32]

    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_list)
    cbnz    x0, .Lbrd_ret

    add     x0, sp, #32
    bl      SYM(mako_rlp_expect_empty)
    cbnz    x0, .Lbrd_ret

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_btx_receipt_decode_fields)
.Lbrd_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbrd_syn_leaf:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Lbrd_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_btx_receipt_decode
