/* Base L2 Native 200 ms Block Builder (mako_payload_build) in pure AArch64 assembly.
 *
 * Applies mandatory OP Stack deposit txs first (L1BlockInfo + user deposits),
 * packs MakoTxPool transactions ordered by effective tip up to block gas limit, DA size cap,
 * and Base's 150 ms seal deadline (MAKO_L2_BLOCK_MS = 200, MAKO_L2_SEAL_MS = 150), routes
 * fees to all 4 OP Stack vaults with Z3-proved ETH conservation, and seals exact MPT roots.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../chainspec/chainspec.inc"
#include "../txpool/txpool.inc"
#include "../db/db.inc"
#include "payload.inc"

/* i64 mako_payload_db_credit(MakoStateDb *db, const u8 addr[20], const U256 *amt) -> OK|err.
 * Journaled U256 balance credit with exact 256-bit overflow detection; skips zero amount. */
FN_BEGIN mako_payload_db_credit
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#79]: new_bal[32] */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* addr */
    mov     x21, x2                 /* amt */
    mov     x0, x21
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpcred_ok
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lpcred_ret
    ldr     x9, [x19, #DB_ACC_PTR]
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    add     x0, sp, #48
    add     x1, x9, #DB_ACC_BALANCE
    mov     x2, x21
    bl      SYM(mako_u256_add)
    cbnz    x0, .Lpcred_ovf
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_db_j_set_balance)
    b       .Lpcred_ret
.Lpcred_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Lpcred_ret
.Lpcred_ok:
    mov     x0, #MAKO_OK
.Lpcred_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_payload_db_credit

/* i64 mako_payload_db_debit(MakoStateDb *db, const u8 addr[20], const U256 *amt) -> OK|err.
 * Journaled U256 balance debit with exact underflow check; skips zero amount. */
FN_BEGIN mako_payload_db_debit
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#79]: new_bal[32] */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* addr */
    mov     x21, x2                 /* amt */
    mov     x0, x21
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lpdeb_ok
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lpdeb_udf
    ldr     x9, [x19, #DB_ACC_PTR]
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    add     x0, sp, #48
    add     x1, x9, #DB_ACC_BALANCE
    mov     x2, x21
    bl      SYM(mako_u256_sub)
    cbnz    x0, .Lpdeb_udf
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    bl      SYM(mako_db_j_set_balance)
    b       .Lpdeb_ret
.Lpdeb_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
    b       .Lpdeb_ret
.Lpdeb_ok:
    mov     x0, #MAKO_OK
.Lpdeb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_payload_db_debit

/* i64 mako_payload_db_transfer(MakoStateDb *db, const u8 from[20], const u8 to[20],
 *                              const U256 *val) -> MAKO_OK or err.
 * Alias-safe journaled value transfer: debits `from` then credits `to`. */
FN_BEGIN mako_payload_db_transfer
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* db */
    mov     x20, x2                 /* to */
    mov     x21, x3                 /* val */
    mov     x2, x3
    bl      SYM(mako_payload_db_debit)
    tbnz    x0, #63, .Lpxfr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_payload_db_credit)
.Lpxfr_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_payload_db_transfer

/* void mako_payload_read_db_bal(const MakoStateDb *db, const u8 addr[20], U256 *out_bal).
 * Reads account balance into out_bal (0 if account is absent). */
FN_BEGIN mako_payload_read_db_bal
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* db */
    mov     x20, x2                 /* out_bal */
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lprb_zero
    ldr     x9, [x19, #DB_ACC_PTR]
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     x0, x20
    add     x1, x9, #DB_ACC_BALANCE
    bl      SYM(mako_u256_copy)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lprb_zero:
    mov     x0, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    stp     xzr, xzr, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    ret
FN_END mako_payload_read_db_bal

/* u64 mako_payload_read_db_nonce(const MakoStateDb *db, u64 acc_idx). */
FN_BEGIN mako_payload_read_db_nonce
    ldr     x9, [x0, #DB_ACC_PTR]
    add     x9, x9, x1, lsl #DB_ACC_SHIFT
    ldr     x0, [x9, #DB_ACC_NONCE]
    ret
FN_END mako_payload_read_db_nonce

/* u64 mako_payload_read_da_scalar(const MakoL1FeeParams *l1p). */
FN_BEGIN mako_payload_read_da_scalar
    ldr     x0, [x0, #L1FEE_DA_SCALAR]
    ret
FN_END mako_payload_read_da_scalar

/* void mako_payload_write_slice(MakoSlice *arr, u64 idx, const u8 *ptr, u64 len). */
FN_BEGIN mako_payload_write_slice
    add     x9, x0, x1, lsl #4
    stp     x2, x3, [x9, #SLICE_PTR]
    ret
FN_END mako_payload_write_slice

/* i64 mako_payload_append_slice_pair(MakoPayloadOut *out, const u8 *raw_tx, u64 raw_len,
 *                                    const u8 *rcpt_ptr, u64 rcpt_len, u64 cnt) -> MAKO_OK. */
FN_BEGIN mako_payload_append_slice_pair
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* out */
    mov     x20, x3                 /* rcpt_ptr */
    mov     x21, x4                 /* rcpt_len */
    mov     x22, x5                 /* cnt */
    ldr     x0, [x19, #POUT_TX_SLICES]
    mov     x3, x2                  /* raw_len */
    mov     x2, x1                  /* raw_tx */
    mov     x1, x22                 /* cnt */
    bl      SYM(mako_payload_write_slice)
    ldr     x0, [x19, #POUT_RCPT_SLICES]
    mov     x1, x22
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_payload_write_slice)
    ldr     x9, [x19, #POUT_RCPT_ARENA_USED]
    add     x9, x9, x21
    add     x10, x22, #1
    mov     x1, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x9, [x1, #POUT_RCPT_ARENA_USED]
    str     x10, [x1, #POUT_TX_COUNT]
    mov     x0, #MAKO_OK
    ret
FN_END mako_payload_append_slice_pair

/* MakoHeader *mako_payload_reset_out(MakoPayloadOut *out) -> out->header. */
FN_BEGIN mako_payload_reset_out
    str     xzr, [x0, #POUT_TX_COUNT]
    str     xzr, [x0, #POUT_RCPT_ARENA_USED]
    stp     xzr, xzr, [x0, #POUT_DEP_INCLUDED]
    stp     xzr, xzr, [x0, #POUT_CUM_GAS]
    stp     xzr, xzr, [x0, #POUT_CUM_DA_FOOTPRINT]
    stp     xzr, xzr, [x0, #POUT_SKIPPED_COUNT]
    stp     xzr, xzr, [x0, #POUT_TOTAL_BASE_FEES]
    stp     xzr, xzr, [x0, #POUT_TOTAL_OP_FEES]
    ldr     x0, [x0, #POUT_HEADER]
    ret
FN_END mako_payload_reset_out

/* i64 mako_payload_record_receipt(MakoPayloadOut *out, MakoHeader *hdr, const MakoReceipt *rcpt,
 *                                 const u8 *raw_tx, u64 raw_len, const MakoPayloadScratch *scr).
 * Encodes canonical EIP-2718 receipt into arena, records tx/rcpt slices, and ORs block bloom. */
FN_BEGIN mako_payload_record_receipt
    ldp     x9, x10, [x0, #POUT_TX_CAP]     /* x9=tx_cap, x10=tx_count */
    cmp     x10, x9
    b.hs    .Lprr_full_fast
    ldp     x11, x12, [x0, #POUT_RCPT_ARENA_CAP] /* x11=cap, x12=used */
    cmp     x12, x11
    b.hi    .Lprr_bounds_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* rcpt */
    mov     x22, x3                 /* raw_tx */
    mov     x23, x4                 /* raw_len */
    mov     x24, x10                /* idx = tx_count */
    ldr     x25, [x19, #POUT_RCPT_ARENA]
    add     x25, x25, x12           /* dst = arena + used */
    sub     x1, x11, x12            /* rem = cap - used */
    mov     x0, x25
    ldp     x3, x4, [x5, #PSCR_RLP_TMP_BUF]
    bl      SYM(mako_receipt_encode)
    tbnz    x0, #63, .Lprr_ret
    mov     x26, x0                 /* rlen */
    add     x0, x20, #HDR_BLOOM
    add     x1, x20, #HDR_BLOOM
    add     x2, x21, #RECEIPT_BLOOM
    bl      SYM(mako_bloom_or)
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    mov     x3, x25
    mov     x4, x26
    mov     x5, x24
    bl      SYM(mako_payload_append_slice_pair)
.Lprr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lprr_full_fast:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lprr_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_payload_record_receipt

/* i64 mako_payload_emit_deposit_rcpt(MakoPayloadOut *out, MakoHeader *hdr, u64 status,
 *     u64 old_nonce, const MakoTx *tx, const Slice *raw_sl, u64 upg_id,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Builds canonical OP Stack 0x7e deposit receipt (Regolith+/Canyon+ fields) and records it. */
FN_BEGIN mako_payload_emit_deposit_rcpt
    stp     x29, x30, [sp, #-416]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#96..#415]: MakoReceipt (320B) */
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* status */
    mov     x22, x3                 /* old_nonce */
    ldr     x23, [x4, #TX_FLAGS]    /* tx_flags */
    mov     x24, x5                 /* raw_sl */
    mov     x25, x6                 /* upg_id */
    mov     x26, x7                 /* scr */
    add     x0, sp, #96
    mov     x1, #RECEIPT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #RECEIPT_FLAG_STATUS
    tbnz    x23, #2, .Lpedr_store   /* TX_FLAGS_IS_SYSTEM_TX -> omit depositNonce */
    cmp     x25, #MAKO_UPG_REGOLITH
    b.lo    .Lpedr_store
    orr     x9, x9, #RECEIPT_FLAG_DEP_NONCE
    cmp     x25, #MAKO_UPG_CANYON
    b.lo    .Lpedr_store
    orr     x9, x9, #RECEIPT_FLAG_DEP_VER
.Lpedr_store:
    mov     x10, #MAKO_TX_DEPOSIT
    mov     x11, #1
    ldr     x12, [x19, #POUT_CUM_GAS]
    stp     x10, x9, [sp, #(96 + RECEIPT_TX_TYPE)]
    stp     x21, x12, [sp, #(96 + RECEIPT_STATUS)]
    stp     x22, x11, [sp, #(96 + RECEIPT_DEP_NONCE)]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #96
    ldp     x3, x4, [x24, #SLICE_PTR]
    mov     x5, x26
    bl      SYM(mako_payload_record_receipt)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #416
    ret
FN_END mako_payload_emit_deposit_rcpt

/* i64 mako_payload_run_deposit_state(MakoStateDb *db, const MakoTx *tx, u64 upg_id,
 *     u64 *out_gas, u64 *out_nonce) -> status (0 or 1) or < 0 fatal error.
 * Applies unconditional OP Stack mint, nonce bump, intrinsic gas, and snapshot-safe transfer. */
FN_BEGIN mako_payload_run_deposit_state
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: U256 mint (32B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* tx */
    mov     x21, x2                 /* upg_id */
    mov     x22, x3                 /* out_gas */
    mov     x23, x4                 /* out_nonce */
    ldp     x9, x10, [x20, #TX_MINT_LO]
    stp     x9, x10, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x19
    add     x1, x20, #TX_FROM
    add     x2, sp, #80
    bl      SYM(mako_payload_db_credit)
    tbnz    x0, #63, .Lprds_ret
    mov     x0, x19
    add     x1, x20, #TX_FROM
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Lprds_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_payload_read_db_nonce)
    mov     x24, x0                 /* old_nonce */
    ldr     x10, [x20, #TX_FLAGS]
    tbz     x10, #2, .Lprds_bump
    cmp     x21, #MAKO_UPG_REGOLITH
    b.lo    .Lprds_body
.Lprds_bump:
    mov     x0, x19
    add     x1, x20, #TX_FROM
    add     x2, x24, #1
    bl      SYM(mako_db_j_set_nonce)
    tbnz    x0, #63, .Lprds_ret
.Lprds_body:
    ldp     x0, x1, [x20, #TX_INPUT]
    mov     x9, #1
    lsl     x9, x9, #52
    cmp     x1, x9
    b.hs    .Lprds_fail_gas
    ldr     x9, [x20, #TX_FLAGS]
    tst     x9, #TX_FLAGS_HAS_TO
    cset    x2, eq
    mov     x3, #0                  /* deposit exempt from EIP-7623 floor */
    bl      SYM(mako_payload_calc_intrinsic_gas)
    mov     x25, x0
    ldr     x9, [x20, #TX_GAS_LIMIT]
    cmp     x9, x25
    b.lo    .Lprds_fail_gas
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x26, x0                 /* snap_id */
    ldr     x9, [x20, #TX_FLAGS]
    tbz     x9, #0, .Lprds_commit
    mov     x0, x19
    add     x1, x20, #TX_FROM
    add     x2, x20, #TX_TO
    add     x3, x20, #TX_VALUE
    bl      SYM(mako_payload_db_transfer)
    tbnz    x0, #63, .Lprds_revert
.Lprds_commit:
    mov     x0, x19
    bl      SYM(mako_db_commit)
    mov     x0, #1
    b       .Lprds_ret
.Lprds_revert:
    mov     x0, x19
    mov     x1, x26
    bl      SYM(mako_db_revert)
.Lprds_fail_gas:
    ldr     x25, [x20, #TX_GAS_LIMIT]
    mov     x0, #0
.Lprds_ret:
    mov     x1, x22
    mov     x2, x25
    mov     x3, x23
    mov     x4, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    tbnz    x0, #63, .Lprds_err_ret
    str     x2, [x1]
    str     x4, [x3]
.Lprds_err_ret:
    ret
FN_END mako_payload_run_deposit_state

/* i64 mako_payload_exec_deposit(MakoStateDb *db, MakoHeader *hdr, MakoPayloadOut *out,
 *     const MakoPayloadAttrs *attrs, const u8 *raw_tx, u64 raw_len,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Decodes, validates block gas, executes deposit state transition, and records receipt. */
FN_BEGIN mako_payload_exec_deposit
    stp     x29, x30, [sp, #-496]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#95]: raw_sl, [sp,#96..#111]: {gas_used, old_nonce}, [sp,#112..#495]: MakoTx */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* attrs */
    mov     x23, x4                 /* raw_tx */
    mov     x24, x5                 /* raw_len */
    mov     x25, x6                 /* scr */
    stp     x23, x24, [sp, #80]
    add     x0, sp, #112
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lped_ret
    ldr     x9, [sp, #(112 + TX_TYPE)]
    cmp     x9, #MAKO_TX_DEPOSIT
    b.ne    .Lped_invalid
    ldr     x9, [x20, #HDR_GAS_LIMIT]
    ldr     x10, [x21, #POUT_CUM_GAS]
    cmp     x9, x10
    b.lo    .Lped_oog
    sub     x9, x9, x10
    ldr     x11, [sp, #(112 + TX_GAS_LIMIT)]
    cmp     x11, x9
    b.hi    .Lped_oog
    ldr     x9, [x22, #PATTR_EVM_ARENA]
    cbz     x9, .Lped_legacy
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #112
    add     x5, sp, #80
    mov     x6, x25
    bl      SYM(mako_payload_exec_deposit_evm)
    cmp     x0, #1
    b.ne    .Lped_ret
.Lped_legacy:
    mov     x0, x19
    add     x1, sp, #112
    ldr     x2, [x22, #PATTR_UPG_ID]
    add     x3, sp, #96
    add     x4, sp, #104
    bl      SYM(mako_payload_run_deposit_state)
    tbnz    x0, #63, .Lped_ret
    mov     x2, x0                  /* status (0 or 1) */
    ldp     x9, x3, [sp, #96]       /* x9=gas_used, x3=old_nonce */
    ldr     x10, [x21, #POUT_CUM_GAS]
    add     x10, x10, x9
    str     x10, [x21, #POUT_CUM_GAS]
    ldr     x11, [x21, #POUT_CUM_BYTES]
    add     x11, x11, x24
    str     x11, [x21, #POUT_CUM_BYTES]
    ldr     x12, [x21, #POUT_DEP_INCLUDED]
    add     x12, x12, #1
    str     x12, [x21, #POUT_DEP_INCLUDED]
    mov     x0, x21
    mov     x1, x20
    add     x4, sp, #112
    add     x5, sp, #80
    ldr     x6, [x22, #PATTR_UPG_ID]
    mov     x7, x25
    bl      SYM(mako_payload_emit_deposit_rcpt)
    b       .Lped_ret
.Lped_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lped_ret
.Lped_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lped_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #496
    ret
FN_END mako_payload_exec_deposit

/* i64 mako_payload_apply_deposits(MakoStateDb *db, MakoHeader *hdr, MakoPayloadOut *out,
 *     const MakoPayloadAttrs *attrs, const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Executes all consensus-mandatory deposits in order (L1BlockInfo first, then user deposits). */
FN_BEGIN mako_payload_apply_deposits
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* attrs */
    mov     x23, x4                 /* scr */
    ldp     x24, x25, [x22, #PATTR_DEP_COUNT] /* x24=dep_count, x25=dep_txs */
    mov     x26, #0                 /* i = 0 */
.Lpad_loop:
    cmp     x26, x24
    b.hs    .Lpad_ok
    add     x9, x25, x26, lsl #4
    ldp     x4, x5, [x9, #SLICE_PTR]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x6, x23
    bl      SYM(mako_payload_exec_deposit)
    cbnz    x0, .Lpad_ret
    add     x26, x26, #1
    b       .Lpad_loop
.Lpad_ok:
    mov     x0, #MAKO_OK
.Lpad_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_payload_apply_deposits

/* void mako_payload_calc_fees(const u8 *raw, u64 raw_len, u64 gas_limit, u64 gas_used,
 *     const MakoPayloadAttrs *attrs, const MakoPayloadScratch *scr, u64 out_fees[4]).
 * Computes OP Stack L1 data fee, operator fee (limit & used), and Jovian DA footprint. */
FN_BEGIN mako_payload_calc_fees
    ldr     x9, [x4, #PATTR_L1_FEE_PARAMS]
    cbz     x9, .Lpcf_zero_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* raw */
    mov     x20, x1                 /* raw_len */
    mov     x21, x2                 /* gas_limit */
    mov     x22, x3                 /* gas_used */
    mov     x23, x4                 /* attrs */
    mov     x24, x5                 /* scr */
    mov     x25, x6                 /* out_fees */
    mov     x26, x9                 /* l1_params */
    mov     x2, x26
    ldr     x3, [x23, #PATTR_UPG_ID]
    ldr     x4, [x24, #PSCR_FLZ_HTAB]
    bl      SYM(mako_l1_fee_calculate)
    str     x0, [sp, #80]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x26
    ldr     x4, [x23, #PATTR_UPG_ID]
    bl      SYM(mako_l1_fee_operator)
    str     x0, [sp, #88]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x26
    ldr     x4, [x23, #PATTR_UPG_ID]
    bl      SYM(mako_l1_fee_operator)
    str     x0, [sp, #96]
    ldr     x9, [x23, #PATTR_FLAGS]
    tbz     x9, #2, .Lpcf_no_da     /* PATTR_F_JOVIAN_DA */
    ldr     x2, [x24, #PSCR_FLZ_HTAB]
    mov     x0, x20
    cbz     x2, .Lpcf_da_calc
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_flz_compress_len)
.Lpcf_da_calc:
    str     x0, [sp, #104]
    mov     x0, x26
    bl      SYM(mako_payload_read_da_scalar)
    mov     x1, x0
    ldr     x0, [sp, #104]
    bl      SYM(mako_l1fee_jovian_da_footprint)
    b       .Lpcf_store_da
.Lpcf_no_da:
    mov     x0, #0
.Lpcf_store_da:
    mov     x1, x25
    ldp     x2, x3, [sp, #80]
    ldr     x4, [sp, #96]
    mov     x5, x0
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x2, x3, [x1, #PFEE_L1]
    stp     x4, x5, [x1, #PFEE_OP_USED]
    ret
.Lpcf_zero_fast:
    stp     xzr, xzr, [x6, #PFEE_L1]
    stp     xzr, xzr, [x6, #PFEE_OP_USED]
    ret
FN_END mako_payload_calc_fees

/* i64 mako_payload_credit_vaults(MakoStateDb *db, const u8 coinbase[20],
 *                                const MakoVaultLedger *ledger) -> MAKO_OK or err.
 * Credits non-zero settled fees to coinbase + 3 OP Stack fee vaults (alias-safe). */
FN_BEGIN mako_payload_credit_vaults
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* coinbase */
    mov     x21, x2                 /* ledger */
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, #LEDGER_COINBASE
    bl      SYM(mako_payload_db_credit)
    tbnz    x0, #63, .Lpcv_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_base_fee_vault))
    ADD_PAGEOFF(x1, SYM(mako_addr_base_fee_vault))
    add     x2, x21, #LEDGER_BASE_FEE_VAULT
    bl      SYM(mako_payload_db_credit)
    tbnz    x0, #63, .Lpcv_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_l1_fee_vault))
    ADD_PAGEOFF(x1, SYM(mako_addr_l1_fee_vault))
    add     x2, x21, #LEDGER_L1_FEE_VAULT
    bl      SYM(mako_payload_db_credit)
    tbnz    x0, #63, .Lpcv_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_addr_op_fee_vault))
    ADD_PAGEOFF(x1, SYM(mako_addr_op_fee_vault))
    add     x2, x21, #LEDGER_OP_FEE_VAULT
    bl      SYM(mako_payload_db_credit)
.Lpcv_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_payload_credit_vaults

/* i64 mako_payload_settle_pool_state(MakoStateDb *db, const MakoHeader *hdr, const MakoTx *tx,
 *     const MakoTxFeeReq *req, u64 sender_nonce) -> PAYLOAD_TX_OK | SKIP_BAL | <0 err.
 * Atomically settles OP Stack fees (exact ETH conservation), bumps nonce, transfers tx value. */
FN_BEGIN mako_payload_settle_pool_state
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#80..#239]: MakoVaultLedger (160B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* tx */
    mov     x22, x3                 /* req */
    mov     x23, x4                 /* sender_nonce */
    add     x0, sp, #80
    mov     x1, #LEDGER_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    add     x1, x21, #TX_FROM
    add     x2, sp, #(80 + LEDGER_CALLER)
    bl      SYM(mako_payload_read_db_bal)
    add     x0, sp, #80
    mov     x1, x22
    bl      SYM(mako_fee_apply_tx)
    cbnz    x0, .Lpsps_skip_bal
    /* Journaled state transition: caller bal -> nonce+1 -> 4 vaults -> value transfer. */
    mov     x0, x19
    bl      SYM(mako_db_snapshot)
    mov     x24, x0                 /* snap_id */
    mov     x0, x19
    add     x1, x21, #TX_FROM
    add     x2, sp, #(80 + LEDGER_CALLER)
    bl      SYM(mako_db_j_set_balance)
    tbnz    x0, #63, .Lpsps_revert
    mov     x0, x19
    add     x1, x21, #TX_FROM
    add     x2, x23, #1
    bl      SYM(mako_db_j_set_nonce)
    tbnz    x0, #63, .Lpsps_revert
    mov     x0, x19
    add     x1, x20, #HDR_BENEFICIARY
    add     x2, sp, #80
    bl      SYM(mako_payload_credit_vaults)
    tbnz    x0, #63, .Lpsps_revert
    ldr     x9, [x21, #TX_FLAGS]
    tbz     x9, #0, .Lpsps_commit
    mov     x0, x19
    add     x1, x21, #TX_FROM
    add     x2, x21, #TX_TO
    add     x3, x21, #TX_VALUE
    bl      SYM(mako_payload_db_transfer)
    tbnz    x0, #63, .Lpsps_revert
.Lpsps_commit:
    mov     x0, x19
    bl      SYM(mako_db_commit)
    mov     x0, #PAYLOAD_TX_OK
    b       .Lpsps_ret
.Lpsps_revert:
    mov     x23, x0
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_db_revert)
    mov     x0, x23
    b       .Lpsps_ret
.Lpsps_skip_bal:
    mov     x0, #PAYLOAD_TX_SKIP_BAL
.Lpsps_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_payload_settle_pool_state

/* i64 mako_payload_account_pool_tx(MakoPayloadOut *out, MakoHeader *hdr, u64 tx_type,
 *     u64 gas_used, u64 eff_tip, const u64 fees[4], const Slice *raw_sl,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Updates block gas/DA/revenue metrics and emits canonical pool transaction receipt. */
FN_BEGIN mako_payload_account_pool_tx
    stp     x29, x30, [sp, #-400]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#80..#399]: MakoReceipt (320B) */
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* tx_type */
    mov     x22, x6                 /* raw_sl */
    mov     x23, x7                 /* scr */
    ldr     x9, [x19, #POUT_CUM_GAS]
    add     x24, x9, x3             /* new_cum_gas */
    str     x24, [x19, #POUT_CUM_GAS]
    ldr     x9, [x19, #POUT_CUM_BYTES]
    ldr     x10, [x22, #SLICE_LEN]
    add     x9, x9, x10
    str     x9, [x19, #POUT_CUM_BYTES]
    ldr     x9, [x19, #POUT_CUM_DA_FOOTPRINT]
    ldr     x10, [x5, #PFEE_DA_FOOTPRINT]
    adds    x9, x9, x10
    csinv   x9, x9, xzr, cc
    str     x9, [x19, #POUT_CUM_DA_FOOTPRINT]
    ldr     x9, [x19, #POUT_POOL_INCLUDED]
    add     x9, x9, #1
    str     x9, [x19, #POUT_POOL_INCLUDED]
    /* Priority fees += sat_mul(eff_tip, gas_used). */
    mul     x9, x4, x3
    umulh   x10, x4, x3
    cmp     x10, #0
    csinv   x9, x9, xzr, eq
    ldr     x11, [x19, #POUT_TOTAL_PRIO_FEES]
    adds    x11, x11, x9
    csinv   x11, x11, xzr, cc
    str     x11, [x19, #POUT_TOTAL_PRIO_FEES]
    /* Base fees += sat_mul(base_fee, gas_used). */
    ldr     x12, [x20, #HDR_BASE_FEE]
    mul     x9, x12, x3
    umulh   x10, x12, x3
    cmp     x10, #0
    csinv   x9, x9, xzr, eq
    ldr     x11, [x19, #POUT_TOTAL_BASE_FEES]
    adds    x11, x11, x9
    csinv   x11, x11, xzr, cc
    str     x11, [x19, #POUT_TOTAL_BASE_FEES]
    /* L1 & operator fees. */
    ldr     x9, [x5, #PFEE_L1]
    ldr     x11, [x19, #POUT_TOTAL_L1_FEES]
    adds    x11, x11, x9
    csinv   x11, x11, xzr, cc
    str     x11, [x19, #POUT_TOTAL_L1_FEES]
    ldr     x9, [x5, #PFEE_OP_USED]
    ldr     x11, [x19, #POUT_TOTAL_OP_FEES]
    adds    x11, x11, x9
    csinv   x11, x11, xzr, cc
    str     x11, [x19, #POUT_TOTAL_OP_FEES]
    add     x0, sp, #80
    mov     x1, #RECEIPT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #RECEIPT_FLAG_STATUS
    mov     x10, #1
    stp     x21, x9, [sp, #(80 + RECEIPT_TX_TYPE)]
    stp     x10, x24, [sp, #(80 + RECEIPT_STATUS)]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    ldp     x3, x4, [x22, #SLICE_PTR]
    mov     x5, x23
    bl      SYM(mako_payload_record_receipt)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #400
    ret
FN_END mako_payload_account_pool_tx

/* u64 mako_payload_calc_intrinsic_gas(const u8 *data, u64 data_len, u64 is_create, u64 is_prague).
 * Computes Yellow Paper + EIP-2028 + EIP-3860 + EIP-7623 intrinsic gas cost (data_len < 2^52). */
FN_BEGIN mako_payload_calc_intrinsic_gas
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x1                 /* data_len */
    mov     x20, x2                 /* is_create */
    mov     x21, x3                 /* is_prague */
    bl      SYM(mako_txpool_count_calldata_tokens)
    mov     x7, #TX_GAS_BASE
    lsl     x8, x0, #2
    add     x7, x7, x8
    cbz     x20, .Lpcig_prague
    mov     x8, #TX_GAS_CREATE
    add     x7, x7, x8
    add     x8, x19, #31
    lsr     x8, x8, #5
    lsl     x8, x8, #1
    add     x7, x7, x8
.Lpcig_prague:
    cbz     x21, .Lpcig_done
    mov     x8, #TX_GAS_BASE
    lsl     x9, x0, #3
    add     x8, x8, x9
    lsl     x9, x0, #1
    add     x8, x8, x9
    cmp     x7, x8
    csel    x7, x8, x7, lo
.Lpcig_done:
    mov     x0, x7
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_payload_calc_intrinsic_gas

/* i64 mako_payload_prepare_pool_tx(MakoStateDb *db, MakoTx *tx_out, const MakoPayloadAttrs *attrs,
 *     const MakoPoolTx *ptx, const Slice *raw_sl, u64 out_meta[2]) -> PAYLOAD_TX_OK | SKIP_*.
 * Decodes pool tx, binds recovered sender, checks account nonce, and computes intrinsic gas. */
FN_BEGIN mako_payload_prepare_pool_tx
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* tx_out */
    mov     x21, x2                 /* attrs */
    mov     x22, x3                 /* ptx */
    mov     x23, x5                 /* out_meta[2]: {acc_nonce, gas_used} */
    mov     x0, x20
    ldp     x1, x2, [x4, #SLICE_PTR]
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lpppt_skip_dec
    ldr     x9, [x20, #TX_TYPE]
    cmp     x9, #MAKO_TX_DEPOSIT
    b.eq    .Lpppt_skip_dec
    add     x0, x20, #TX_FROM
    add     x1, x22, #PTX_SENDER_W0
    bl      SYM(mako_db_copy20)
    mov     x0, x19
    add     x1, x22, #PTX_SENDER_W0
    bl      SYM(mako_db_find_account)
    mov     x24, #0                 /* acc_nonce = 0 if absent */
    tbnz    x0, #63, .Lpppt_chk_nonce
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_payload_read_db_nonce)
    mov     x24, x0
.Lpppt_chk_nonce:
    ldr     x9, [x22, #PTX_NONCE]
    cmp     x24, x9
    b.ne    .Lpppt_skip_nonce
    ldp     x0, x1, [x20, #TX_INPUT]
    mov     x9, #1
    lsl     x9, x9, #52
    cmp     x1, x9
    b.hs    .Lpppt_skip_gas
    ldr     x9, [x20, #TX_FLAGS]
    tst     x9, #TX_FLAGS_HAS_TO
    cset    x2, eq
    ldr     x10, [x21, #PATTR_UPG_ID]
    cmp     x10, #MAKO_UPG_ISTHMUS
    cset    x3, hs
    bl      SYM(mako_payload_calc_intrinsic_gas)
    ldr     x9, [x22, #PTX_GAS_LIMIT]
    cmp     x9, x0
    b.lo    .Lpppt_skip_gas
    mov     x1, x23
    mov     x2, x24
    mov     x3, x0
    mov     x0, #PAYLOAD_TX_OK
    b       .Lpppt_ret
.Lpppt_skip_dec:
    mov     x0, #PAYLOAD_TX_SKIP_DECODE
    b       .Lpppt_ret
.Lpppt_skip_nonce:
    mov     x0, #PAYLOAD_TX_SKIP_NONCE
    b       .Lpppt_ret
.Lpppt_skip_gas:
    mov     x0, #PAYLOAD_TX_SKIP_GAS
.Lpppt_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    cbnz    x0, .Lpppt_done
    stp     x2, x3, [x1]
.Lpppt_done:
    ret
FN_END mako_payload_prepare_pool_tx

/* i64 mako_payload_apply_pool_fees(MakoStateDb *db, const MakoHeader *hdr, const MakoTx *tx,
 *     const MakoPoolTx *ptx, u64 gas_used, const u64 fees[4], u64 acc_nonce)
 *     -> PAYLOAD_TX_OK | PAYLOAD_TX_SKIP_BAL | <0 err.
 * Builds MakoTxFeeReq and atomically executes OP Stack fee settlement + value transfer. */
FN_BEGIN mako_payload_apply_pool_fees
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#80..#183]: MakoTxFeeReq (104B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* tx */
    mov     x22, x5                 /* fees */
    mov     x23, x6                 /* acc_nonce */
    ldr     x9, [x3, #PTX_GAS_LIMIT]
    stp     x9, x4, [sp, #(80 + FEEREQ_GAS_LIMIT)]
    ldr     x9, [x20, #HDR_BASE_FEE]
    ldr     x10, [x3, #PTX_MAX_FEE]
    stp     x9, x10, [sp, #(80 + FEEREQ_BASE_FEE)]
    ldr     x9, [x3, #PTX_MAX_PRIO]
    stp     x9, xzr, [sp, #(80 + FEEREQ_MAX_PRIORITY)]
    add     x0, sp, #(80 + FEEREQ_TX_VALUE)
    add     x1, x21, #TX_VALUE
    bl      SYM(mako_u256_copy)
    ldp     x9, x10, [x22, #PFEE_L1]
    stp     x9, x10, [sp, #(80 + FEEREQ_L1_FEE)]
    ldr     x11, [x22, #PFEE_OP_USED]
    str     x11, [sp, #(80 + FEEREQ_OP_FEE_USED)]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #80
    mov     x4, x23
    bl      SYM(mako_payload_settle_pool_state)
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_payload_apply_pool_fees

/* i64 mako_payload_precheck_pool_tx(const MakoHeader *hdr, const MakoPayloadOut *out,
 *     const MakoPayloadAttrs *attrs, const MakoPoolTx *ptx, const MakoPayloadScratch *scr,
 *     u64 *out_eff_tip, const Slice **out_raw_sl) -> PAYLOAD_TX_OK | SKIP_*.
 * Pure leaf pre-check for tx_id bounds, block gas, DA size cap, base fee, and eff_tip. */
FN_BEGIN mako_payload_precheck_pool_tx
    ldr     x9, [x3, #PTX_TX_ID]
    ldp     x10, x11, [x4, #PSCR_POOL_TXS]  /* x10=pool_txs, x11=pool_tx_cap */
    cmp     x9, x11
    b.hs    .Lppre_skip_dec
    add     x12, x10, x9, lsl #4            /* raw_sl = &pool_txs[tx_id] */
    ldr     x9, [x0, #HDR_GAS_LIMIT]
    ldr     x10, [x1, #POUT_CUM_GAS]
    cmp     x9, x10
    b.lo    .Lppre_skip_gas
    sub     x9, x9, x10
    ldr     x11, [x3, #PTX_GAS_LIMIT]
    cmp     x11, x9
    b.hi    .Lppre_skip_gas
    ldr     x9, [x2, #PATTR_MAX_BLOCK_BYTES]
    cbz     x9, .Lppre_chk_fee
    ldr     x10, [x1, #POUT_CUM_BYTES]
    ldr     x11, [x12, #SLICE_LEN]
    adds    x10, x10, x11
    b.cs    .Lppre_skip_da
    cmp     x10, x9
    b.hi    .Lppre_skip_da
.Lppre_chk_fee:
    ldr     x9, [x3, #PTX_MAX_FEE]
    ldr     x10, [x0, #HDR_BASE_FEE]
    cmp     x9, x10
    b.lo    .Lppre_skip_fee
    sub     x11, x9, x10
    ldr     x13, [x3, #PTX_MAX_PRIO]
    cmp     x13, x11
    csel    x11, x13, x11, lo       /* eff_tip */
    str     x11, [x5]
    str     x12, [x6]
    mov     x0, #PAYLOAD_TX_OK
    ret
.Lppre_skip_dec:
    mov     x0, #PAYLOAD_TX_SKIP_DECODE
    ret
.Lppre_skip_gas:
    mov     x0, #PAYLOAD_TX_SKIP_GAS
    ret
.Lppre_skip_da:
    mov     x0, #PAYLOAD_TX_SKIP_DA
    ret
.Lppre_skip_fee:
    mov     x0, #PAYLOAD_TX_SKIP_FEE
    ret
FN_END mako_payload_precheck_pool_tx

/* i64 mako_payload_exec_pool_tx(MakoStateDb *db, MakoHeader *hdr, MakoPayloadOut *out,
 *     const MakoPayloadAttrs *attrs, const MakoPoolTx *ptx, const MakoPayloadScratch *scr)
 *     -> PAYLOAD_TX_OK (0), PAYLOAD_TX_SKIP_* (>0), or fatal error (<0). */
FN_BEGIN mako_payload_exec_pool_tx
    sub     sp, sp, #528
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#95]: meta/precheck, [sp,#96..#127]: fees[4], [sp,#144..#527]: MakoTx(384B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* attrs */
    mov     x23, x4                 /* ptx */
    mov     x24, x5                 /* scr */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    add     x5, sp, #80             /* out_eff_tip */
    add     x6, sp, #88             /* out_raw_sl */
    bl      SYM(mako_payload_precheck_pool_tx)
    cbnz    x0, .Lpept_ret
    ldp     x25, x26, [sp, #80]     /* x25=eff_tip, x26=raw_sl */
    mov     x0, x19
    add     x1, sp, #144
    mov     x2, x22
    mov     x3, x23
    mov     x4, x26
    add     x5, sp, #80
    bl      SYM(mako_payload_prepare_pool_tx)
    cbnz    x0, .Lpept_ret
    ldr     x9, [x22, #PATTR_EVM_ARENA]
    cbz     x9, .Lpept_legacy
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #144
    mov     x5, x26
    mov     x6, x24
    bl      SYM(mako_payload_exec_pool_evm)
    b       .Lpept_ret
.Lpept_legacy:
    ldp     x0, x1, [x26, #SLICE_PTR]
    ldr     x2, [x23, #PTX_GAS_LIMIT]
    ldr     x3, [sp, #88]           /* gas_used */
    mov     x4, x22
    mov     x5, x24
    add     x6, sp, #96
    bl      SYM(mako_payload_calc_fees)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #144
    mov     x3, x23
    ldr     x4, [sp, #88]           /* gas_used */
    add     x5, sp, #96
    ldr     x6, [sp, #80]           /* acc_nonce */
    bl      SYM(mako_payload_apply_pool_fees)
    cbnz    x0, .Lpept_ret
    mov     x0, x21
    mov     x1, x20
    ldr     x2, [sp, #(144 + TX_TYPE)]
    ldr     x3, [sp, #88]           /* gas_used */
    mov     x4, x25                 /* eff_tip */
    add     x5, sp, #96
    mov     x6, x26                 /* raw_sl */
    mov     x7, x24                 /* scr */
    bl      SYM(mako_payload_account_pool_tx)
.Lpept_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #528
    ret
FN_END mako_payload_exec_pool_tx

/* i64 mako_payload_pack_pool_step(MakoStateDb *db, MakoHeader *hdr, MakoPayloadOut *out,
 *     const MakoPayloadAttrs *attrs, MakoTxPool *pool, u64 deadline_ns,
 *     const MakoPayloadScratch *scr) -> 0=ok, 1=skip, 2..5=(stop_reason+2), <0=err. */
FN_BEGIN mako_payload_pack_pool_step
    ldp     x9, x10, [x2, #POUT_TX_CAP]     /* x9=tx_cap, x10=tx_count */
    cmp     x10, x9
    b.hs    .Lppps_max_txs
    ldr     x9, [x1, #HDR_GAS_LIMIT]
    ldr     x10, [x2, #POUT_CUM_GAS]
    cmp     x9, x10
    b.lo    .Lppps_gas_full
    sub     x9, x9, x10
    mov     x10, #PAYLOAD_MIN_TX_GAS
    cmp     x9, x10
    b.lo    .Lppps_gas_full
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#143]: MakoPoolTx ptx (64B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* attrs */
    mov     x23, x4                 /* pool */
    mov     x24, x5                 /* deadline_ns */
    mov     x25, x6                 /* scr */
    ldr     x0, [x25, #PSCR_IO_VT]
    cbz     x0, .Lppps_pop
    bl      SYM(mako_slot_now_ns)
    mov     x1, x0
    mov     x0, x24
    bl      SYM(mako_slot_remaining_ns)
    cbz     x0, .Lppps_deadline
.Lppps_pop:
    mov     x0, x23
    ldr     x1, [x20, #HDR_BASE_FEE]
    add     x2, sp, #80
    bl      SYM(mako_txpool_pop_best_by_effective_tip)
    cbnz    x0, .Lppps_empty
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #80
    mov     x5, x25
    bl      SYM(mako_payload_exec_pool_tx)
    tbnz    x0, #63, .Lppps_ret
    cbz     x0, .Lppps_ret
    mov     x0, #1                  /* skipped */
    b       .Lppps_ret
.Lppps_deadline:
    mov     x0, #(PAYLOAD_STOP_DEADLINE + 2)
    b       .Lppps_ret
.Lppps_empty:
    mov     x0, #(PAYLOAD_STOP_POOL_EMPTY + 2)
.Lppps_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lppps_max_txs:
    mov     x0, #(PAYLOAD_STOP_MAX_TXS + 2)
    ret
.Lppps_gas_full:
    mov     x0, #(PAYLOAD_STOP_GAS_FULL + 2)
    ret
FN_END mako_payload_pack_pool_step

/* i64 mako_payload_pack_pool(MakoStateDb *db, MakoHeader *hdr, MakoPayloadOut *out,
 *     const MakoPayloadAttrs *attrs, MakoTxPool *pool, u64 deadline_ns,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Packs highest-tip ready txs until 150 ms seal deadline, gas full, tx_cap, or pool empty. */
FN_BEGIN mako_payload_pack_pool
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* attrs */
    mov     x23, x4                 /* pool */
    mov     x24, x5                 /* deadline_ns */
    mov     x25, x6                 /* scr */
    ldr     x26, [x23, #POOL_CAP]   /* upper loop bound */
    mov     x27, #0                 /* skipped_count delta */
.Lppp_loop:
    cbz     x26, .Lppp_empty
    sub     x26, x26, #1
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_payload_pack_pool_step)
    tbnz    x0, #63, .Lppp_ret
    cbz     x0, .Lppp_loop
    cmp     x0, #1
    b.eq    .Lppp_skip
    sub     x9, x0, #2
    b       .Lppp_done
.Lppp_skip:
    add     x27, x27, #1
    b       .Lppp_loop
.Lppp_empty:
    mov     x9, #PAYLOAD_STOP_POOL_EMPTY
.Lppp_done:
    mov     x1, x21
    mov     x2, x9
    mov     x3, x27
    mov     x0, #MAKO_OK
    b       .Lppp_epilog
.Lppp_ret:
    mov     x1, x21
    mov     x3, x27
.Lppp_epilog:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ldr     x9, [x1, #POUT_SKIPPED_COUNT]
    add     x9, x9, x3
    str     x9, [x1, #POUT_SKIPPED_COUNT]
    tbnz    x0, #63, .Lppp_done_ret
    str     x2, [x1, #POUT_STOP_REASON]
.Lppp_done_ret:
    ret
FN_END mako_payload_pack_pool

/* i64 mako_payload_prepare_block(MakoStateDb *db, MakoHeader *hdr, const MakoHeader *parent,
 *                                const MakoPayloadAttrs *attrs) -> MAKO_OK or err.
 * Initializes child header & applies pre-execution EIP-4788 and EIP-2935 system calls. */
FN_BEGIN mako_payload_prepare_block
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* parent */
    mov     x22, x3                 /* attrs */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_payload_init_header)
    cbnz    x0, .Lppb_ret
    ldr     x9, [x22, #PATTR_FLAGS]
    tbz     x9, #0, .Lppb_2935
    mov     x0, x19
    ldr     x1, [x22, #PATTR_TIMESTAMP]
    add     x2, x22, #PATTR_BEACON_ROOT
    bl      SYM(mako_payload_apply_eip4788)
    cbnz    x0, .Lppb_ret
.Lppb_2935:
    ldr     x9, [x22, #PATTR_FLAGS]
    tbz     x9, #1, .Lppb_ok
    mov     x0, x19
    ldr     x1, [x21, #HDR_NUMBER]
    add     x1, x1, #1
    add     x2, x21, #HDR_HASH
    bl      SYM(mako_payload_apply_eip2935)
    b       .Lppb_ret
.Lppb_ok:
    mov     x0, #MAKO_OK
.Lppb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_payload_prepare_block

/* i64 mako_payload_build(MakoStateDb *db, const MakoHeader *parent,
 *     const MakoPayloadAttrs *attrs, MakoTxPool *pool, MakoPayloadOut *out,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Top-level Base L2 regular 200 ms block builder (150 ms seal deadline). */
FN_BEGIN mako_payload_build
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80]: deadline_ns (8B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* parent */
    mov     x21, x2                 /* attrs */
    mov     x22, x3                 /* pool (nullable) */
    mov     x23, x4                 /* out */
    mov     x24, x5                 /* scr */
    mov     x0, x23
    bl      SYM(mako_payload_reset_out)
    mov     x25, x0                 /* hdr = out->header */
    /* Steps 1-2: Init child header & pre-execution EIP-4788 / EIP-2935 system calls. */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_payload_prepare_block)
    cbnz    x0, .Lpb_ret
    /* Step 3: Consensus-mandatory deposits first (never cut off by seal deadline). */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x23
    mov     x3, x21
    mov     x4, x24
    bl      SYM(mako_payload_apply_deposits)
    cbnz    x0, .Lpb_ret
    /* Step 4: Compute 150 ms seal deadline & pack txpool unless no_tx_pool. */
    ldr     x0, [x21, #PATTR_SLOT_START_NS]
    add     x1, sp, #80
    bl      SYM(mako_seal_deadline)
    cbnz    x0, .Lpb_ret
    ldr     x9, [x21, #PATTR_NO_TX_POOL]
    cbnz    x9, .Lpb_no_pool
    cbz     x22, .Lpb_no_pool
    mov     x0, x19
    mov     x1, x25
    mov     x2, x23
    mov     x3, x21
    mov     x4, x22
    ldr     x5, [sp, #80]
    mov     x6, x24
    bl      SYM(mako_payload_pack_pool)
    cbnz    x0, .Lpb_ret
    b       .Lpb_seal
.Lpb_no_pool:
    mov     x9, #PAYLOAD_STOP_NO_POOL
    str     x9, [x23, #POUT_STOP_REASON]
.Lpb_seal:
    /* Step 5: Compute txs_root, receipts_root, state_root, header RLP & block hash. */
    mov     x0, x25
    mov     x1, x19
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_payload_seal_header)
.Lpb_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_payload_build
