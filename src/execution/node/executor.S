/* Base L2 pure state-transition block executor & validator in pure AArch64 assembly.
 *
 * Implements (StateDB, ParentHeader, Header, Txs) -> ValidatedBlock:
 *   1. Full Ethereum/OP Stack header validation (parent link, PoS invariants, EIP-1559 base fee)
 *   2. Pre-execution system calls (EIP-4788 beacon block root, EIP-2935 block hash history)
 *   3. Deposit-first transaction execution + ECDSA sender recovery + OP Stack fee vaults
 *   4. Post-execution commitment validation (gas used, Jovian DA footprint, bloom,
 *      transactions MPT root, receipts MPT root, StateDB MPT root, Keccak-256 block hash).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../chainspec/chainspec.inc"
#include "../txpool/txpool.inc"
#include "../payload/payload.inc"
#include "node.inc"

.text

/* i64 mako_block_set_err(MakoBlockOut *out, u64 err_code, u64 tx_idx) -> 0 or MAKO_ERR_INVALID.
 * Records granular block error code and failing transaction index into MakoBlockOut. */
FN_BEGIN mako_block_set_err
    stp     x1, x2, [x0, #BOUT_ERR_CODE]
    mov     x9, #MAKO_ERR_INVALID
    cmp     x1, #BLK_VALID
    csel    x0, xzr, x9, eq
    ret
FN_END mako_block_set_err

/* void mako_block_reset_out(MakoBlockOut *out).
 * Resets dynamic counters, fee totals, and 256-byte logs bloom while preserving caller buffers. */
FN_BEGIN mako_block_reset_out
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    stp     xzr, xzr, [x19, #BOUT_ERR_CODE]
    stp     xzr, xzr, [x19, #BOUT_TX_COUNT]
    stp     xzr, xzr, [x19, #BOUT_USER_TX_COUNT]
    stp     xzr, xzr, [x19, #BOUT_CUM_BYTES]
    stp     xzr, xzr, [x19, #BOUT_HDR_RLP_LEN]
    stp     xzr, xzr, [x19, #BOUT_TOTAL_PRIO_FEES]
    stp     xzr, xzr, [x19, #BOUT_TOTAL_L1_FEES]
    add     x0, x19, #BOUT_BLOOM
    bl      SYM(mako_bloom_zero)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_block_reset_out

/* i64 mako_block_record_receipt(MakoBlockOut *out, const MakoReceipt *rcpt,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Encodes canonical EIP-2718/Deposit receipt into out->rcpt_arena, ORs bloom, appends slice. */
FN_BEGIN mako_block_record_receipt
    ldp     x9, x10, [x0, #BOUT_RCPT_ARENA_CAP] /* x9=arena_cap, x10=tx_cap */
    ldr     x11, [x0, #BOUT_TX_COUNT]
    cmp     x11, x10
    b.hs    .Lbrr_full_fast
    ldr     x12, [x0, #BOUT_RCPT_ARENA_USED]
    cmp     x12, x9
    b.hi    .Lbrr_bounds_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* rcpt */
    mov     x21, x11                /* tx_count */
    mov     x22, x12                /* arena_used */
    ldr     x23, [x19, #BOUT_RCPT_ARENA]
    add     x23, x23, x22           /* dst = arena + used */
    sub     x1, x9, x22             /* rem = cap - used */
    mov     x0, x23
    mov     x5, x2
    mov     x2, x20
    ldp     x3, x4, [x5, #PSCR_RLP_TMP_BUF]
    bl      SYM(mako_receipt_encode)
    tbnz    x0, #63, .Lbrr_ret
    mov     x24, x0                 /* rlen */
    add     x0, x19, #BOUT_BLOOM
    add     x1, x19, #BOUT_BLOOM
    add     x2, x20, #RECEIPT_BLOOM
    bl      SYM(mako_bloom_or)
    ldr     x0, [x19, #BOUT_RCPT_SLICES]
    mov     x1, x21
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_payload_write_slice)
    add     x9, x22, x24
    add     x10, x21, #1
    mov     x1, x19
    mov     x0, #MAKO_OK
.Lbrr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    cbnz    x0, .Lbrr_done
    str     x9, [x1, #BOUT_RCPT_ARENA_USED]
    str     x10, [x1, #BOUT_TX_COUNT]
.Lbrr_done:
    ret
.Lbrr_full_fast:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lbrr_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_block_record_receipt

/* u64 mako_block_validate_header_core(const MakoHeader *parent, const MakoHeader *hdr)
 *     -> BLK_VALID (0) or BLK_ERR_* (1..6).
 * Verifies parent hash, number == parent+1, timestamp, and PoS ommers/difficulty/nonce. */
FN_BEGIN mako_block_validate_header_core
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                 /* parent */
    mov     x20, x1                 /* hdr */
    add     x0, x20, #HDR_PARENT_HASH
    add     x1, x19, #HDR_HASH
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lbvhc_parent
    ldr     x9, [x19, #HDR_NUMBER]
    adds    x9, x9, #1
    b.cs    .Lbvhc_num
    ldr     x10, [x20, #HDR_NUMBER]
    cmp     x10, x9
    b.ne    .Lbvhc_num
    ldr     x9, [x20, #HDR_TIMESTAMP]
    ldr     x10, [x19, #HDR_TIMESTAMP]
    cmp     x9, x10
    b.lo    .Lbvhc_ts
    add     x0, x20, #HDR_OMMERS_HASH
    bl      SYM(mako_is_empty_ommers_hash)
    cbz     x0, .Lbvhc_ommers
    add     x0, x20, #HDR_DIFFICULTY
    bl      SYM(mako_b256_is_zero)
    cbz     x0, .Lbvhc_diff
    ldr     x9, [x20, #HDR_NONCE]
    cbnz    x9, .Lbvhc_nonce
    mov     x0, #BLK_VALID
    b       .Lbvhc_ret
.Lbvhc_parent:
    mov     x0, #BLK_ERR_PARENT_HASH
    b       .Lbvhc_ret
.Lbvhc_num:
    mov     x0, #BLK_ERR_NUMBER
    b       .Lbvhc_ret
.Lbvhc_ts:
    mov     x0, #BLK_ERR_TIMESTAMP
    b       .Lbvhc_ret
.Lbvhc_ommers:
    mov     x0, #BLK_ERR_OMMERS
    b       .Lbvhc_ret
.Lbvhc_diff:
    mov     x0, #BLK_ERR_DIFFICULTY
    b       .Lbvhc_ret
.Lbvhc_nonce:
    mov     x0, #BLK_ERR_NONCE
.Lbvhc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_block_validate_header_core

/* u64 mako_block_validate_header_gas(const MakoHeader *parent, const MakoHeader *hdr,
 *     const MakoBlockCfg *cfg) -> BLK_VALID (0) or BLK_ERR_* (7..10).
 * Verifies gas limit > 0, gas_used <= gas_limit, extra_data <= 32B, and EIP-1559 base fee. */
FN_BEGIN mako_block_validate_header_gas
    ldr     x9, [x1, #HDR_GAS_LIMIT]
    cbz     x9, .Lbvhg_gas_lim
    ldr     x10, [x1, #HDR_GAS_USED]
    cmp     x10, x9
    b.hi    .Lbvhg_gas_used
    ldr     x9, [x1, #(HDR_EXTRA_DATA + SLICE_LEN)]
    cmp     x9, #BLK_MAX_EXTRA_DATA
    b.hi    .Lbvhg_extra
    ldr     x9, [x1, #HDR_FLAGS]
    tbz     x9, #0, .Lbvhg_bf_fast
    ldr     x9, [x2, #BCFG_FLAGS]
    tbnz    x9, #5, .Lbvhg_ok_fast  /* BLK_F_SKIP_BASEFEE */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#87]: MakoBaseFeeCtx (56B), [sp,#88..#95]: expected_bf (u64) */
    mov     x19, x0                 /* parent */
    mov     x20, x1                 /* hdr */
    ldp     x9, x10, [x2, #BCFG_CHAIN_ID] /* x9=chain_id, x10=bf_mode */
    stp     x9, x10, [sp, #(32 + BF_CTX_CHAIN_ID)]
    ldr     x9, [x20, #HDR_TIMESTAMP]
    ldr     x10, [x19, #HDR_GAS_USED]
    stp     x9, x10, [sp, #(32 + BF_CTX_TIMESTAMP)]
    ldr     x9, [x19, #HDR_GAS_LIMIT]
    ldr     x10, [x19, #HDR_BASE_FEE]
    stp     x9, x10, [sp, #(32 + BF_CTX_GAS_LIMIT)]
    ldr     x9, [x19, #HDR_BLOB_GAS_USED]
    str     x9, [sp, #(32 + BF_CTX_BLOB_GAS_USED)]
    add     x0, sp, #32
    ldp     x1, x2, [x19, #HDR_EXTRA_DATA]
    add     x3, sp, #88
    bl      SYM(mako_chainspec_next_base_fee)
    cbnz    x0, .Lbvhg_bf_frame
    ldr     x9, [sp, #88]
    ldr     x10, [x20, #HDR_BASE_FEE]
    cmp     x9, x10
    b.ne    .Lbvhg_bf_frame
    mov     x0, #BLK_VALID
    b       .Lbvhg_ret
.Lbvhg_bf_frame:
    mov     x0, #BLK_ERR_BASE_FEE
.Lbvhg_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lbvhg_gas_lim:
    mov     x0, #BLK_ERR_GAS_LIMIT
    ret
.Lbvhg_gas_used:
    mov     x0, #BLK_ERR_GAS_USED
    ret
.Lbvhg_extra:
    mov     x0, #BLK_ERR_EXTRA_LEN
    ret
.Lbvhg_bf_fast:
    mov     x0, #BLK_ERR_BASE_FEE
    ret
.Lbvhg_ok_fast:
    mov     x0, #BLK_VALID
    ret
FN_END mako_block_validate_header_gas

/* u64 mako_block_validate_header(const MakoHeader *parent, const MakoHeader *hdr,
 *     const MakoBlockCfg *cfg) -> BLK_VALID (0) or BLK_ERR_* (1..10). */
FN_BEGIN mako_block_validate_header
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_block_validate_header_core)
    cbnz    x0, .Lbvh_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_block_validate_header_gas)
.Lbvh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_block_validate_header

/* i64 mako_block_apply_sys_calls(MakoStateDb *db, const MakoHeader *parent,
 *     const MakoHeader *hdr, const MakoBlockCfg *cfg) -> MAKO_OK or err.
 * Executes enabled pre-execution system updates (EIP-4788 beacon root, EIP-2935 block hash). */
FN_BEGIN mako_block_apply_sys_calls
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* parent */
    mov     x21, x2                 /* hdr */
    ldr     x22, [x3, #BCFG_FLAGS]  /* flags */
    tbz     x22, #0, .Lbasc_2935    /* BLK_F_EIP4788 */
    mov     x0, x19
    ldr     x1, [x21, #HDR_TIMESTAMP]
    add     x2, x21, #HDR_BEACON_ROOT
    bl      SYM(mako_payload_apply_eip4788)
    cbnz    x0, .Lbasc_ret
.Lbasc_2935:
    tbz     x22, #1, .Lbasc_ok      /* BLK_F_EIP2935 */
    mov     x0, x19
    ldr     x1, [x21, #HDR_NUMBER]
    add     x2, x20, #HDR_HASH
    bl      SYM(mako_payload_apply_eip2935)
    b       .Lbasc_ret
.Lbasc_ok:
    mov     x0, #MAKO_OK
.Lbasc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_block_apply_sys_calls

/* i64 mako_block_extract_recid(u64 tx_type, u64 v, u64 chain_id) -> 0|1 or MAKO_ERR_CRYPTO.
 * Extracts ECDSA recovery parity bit for Legacy (pre-EIP-155 & EIP-155) and EIP-2718 txs. */
FN_BEGIN mako_block_extract_recid
    cbz     x0, .Lber_legacy
    cmp     x1, #1
    b.hi    .Lber_err
    mov     x0, x1
    ret
.Lber_legacy:
    cmp     x1, #27
    b.eq    .Lber_pre155
    cmp     x1, #28
    b.eq    .Lber_pre155
    cmp     x1, #35
    b.lo    .Lber_err
    sub     x9, x1, #35
    lsr     x10, x9, #1             /* v_chain_id = (v - 35) >> 1 (overflow-free) */
    cbz     x2, .Lber_155_ok
    cmp     x10, x2
    b.ne    .Lber_err
.Lber_155_ok:
    and     x0, x9, #1
    ret
.Lber_pre155:
    sub     x0, x1, #27
    ret
.Lber_err:
    mov     x0, #MAKO_ERR_CRYPTO
    ret
FN_END mako_block_extract_recid

/* i64 mako_block_recover_sender(u8 out_sender[20], const MakoTx *tx, u64 chain_id,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Recovers EIP-2 low-s normalized secp256k1 transaction sender address from (tx, sig). */
FN_BEGIN mako_block_recover_sender
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..#95]: digest[32], [sp,#96..#127]: r_be[32], [sp,#128..#159]: s_be[32] */
    mov     x19, x0                 /* out_sender */
    mov     x20, x1                 /* tx */
    mov     x21, x3                 /* scr */
    ldr     x0, [x20, #TX_TYPE]
    ldr     x1, [x20, #TX_V]
    bl      SYM(mako_block_extract_recid)
    tbnz    x0, #63, .Lbrs_ret
    mov     x23, x0                 /* recid */
    ldp     x2, x10, [x21, #PSCR_RLP_TMP_BUF] /* x2=buf, x10=cap */
    cmp     x10, #256
    b.lo    .Lbrs_bounds
    lsr     x3, x10, #1             /* half = cap >> 1 */
    add     x4, x2, x3              /* rbuf = fbuf + half */
    mov     x5, x3
    add     x0, sp, #64
    mov     x1, x20
    bl      SYM(mako_tx_signing_hash)
    cbnz    x0, .Lbrs_ret
    add     x0, sp, #96
    add     x1, x20, #TX_SIG_R
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #128
    add     x1, x20, #TX_SIG_S
    bl      SYM(mako_u256_to_be)
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    mov     x4, x23
    mov     x5, #1                  /* enforce EIP-2 low-s */
    bl      SYM(mako_secp_ecrecover_raw)
    cbz     x0, .Lbrs_crypto
    mov     x0, #MAKO_OK
    b       .Lbrs_ret
.Lbrs_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lbrs_ret
.Lbrs_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lbrs_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_block_recover_sender

/* i64 mako_block_resolve_sender(u8 out_sender[20], const MakoTx *tx, u64 tx_idx,
 *     const MakoBlockCfg *cfg, const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Copies pre-recovered sender when provided and BLK_F_RECOVER_SENDER is clear; else ECDSA. */
FN_BEGIN mako_block_resolve_sender
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x9, [x3, #BCFG_FLAGS]
    tbnz    x9, #4, .Lbrsv_ecdsa    /* BLK_F_RECOVER_SENDER */
    ldr     x10, [x3, #BCFG_SENDERS]
    cbz     x10, .Lbrsv_ecdsa
    add     x1, x10, x2, lsl #5     /* 32-byte stride per tx slot */
    bl      SYM(mako_db_copy20)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Lbrsv_ecdsa:
    ldr     x2, [x3, #BCFG_CHAIN_ID]
    mov     x3, x4
    bl      SYM(mako_block_recover_sender)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_block_resolve_sender

/* void mako_block_build_ptx(MakoPoolTx *ptx, const MakoTx *tx, const u8 sender[20], u64 tx_idx).
 * Materializes a canonical 64-byte MakoPoolTx view (mapping Legacy/2930 gasPrice -> max_prio). */
FN_BEGIN mako_block_build_ptx
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                 /* ptx */
    ldr     x9, [x1, #TX_NONCE]
    ldr     x10, [x1, #TX_MAX_FEE]
    stp     x9, x10, [x19, #PTX_NONCE]
    ldr     x11, [x1, #TX_TYPE]
    ldr     x12, [x1, #TX_MAX_PRIO_FEE]
    cmp     x11, #MAKO_TX_EIP2930
    csel    x12, x10, x12, ls       /* Legacy & 2930: max_prio = gas_price */
    ldr     x13, [x1, #TX_GAS_LIMIT]
    stp     x12, x13, [x19, #PTX_MAX_PRIO]
    str     x3, [x19, #PTX_TX_ID]
    mov     w14, #TXPOOL_STATE_PENDING
    str     w14, [x19, #PTX_STATE]
    add     x0, x19, #PTX_SENDER_W0
    mov     x1, x2
    bl      SYM(mako_db_copy20)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_block_build_ptx

/* void mako_block_calc_fees(const u8 *raw_ptr, u64 raw_len, u64 gas_limit, u64 gas_used,
 *     const MakoBlockCfg *cfg, const MakoPayloadScratch *scr, u64 out_fees[4]).
 * Computes OP Stack L1 data fee, operator fee (limit & used), and Jovian DA footprint. */
FN_BEGIN mako_block_calc_fees
    ldr     x9, [x4, #BCFG_L1_FEE_PARAMS]
    cbz     x9, .Lbcf_zero_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: {l1_fee, op_limit, op_used, da_size} */
    mov     x19, x0                 /* raw_ptr */
    mov     x20, x1                 /* raw_len */
    mov     x21, x2                 /* gas_limit */
    mov     x22, x3                 /* gas_used */
    mov     x23, x4                 /* cfg */
    mov     x24, x5                 /* scr */
    mov     x25, x6                 /* out_fees */
    mov     x26, x9                 /* l1_params */
    mov     x2, x26
    ldr     x3, [x23, #BCFG_UPG_ID]
    ldr     x4, [x24, #PSCR_FLZ_HTAB]
    bl      SYM(mako_l1_fee_calculate)
    str     x0, [sp, #80]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x26
    ldr     x4, [x23, #BCFG_UPG_ID]
    bl      SYM(mako_l1_fee_operator)
    str     x0, [sp, #88]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x26
    ldr     x4, [x23, #BCFG_UPG_ID]
    bl      SYM(mako_l1_fee_operator)
    str     x0, [sp, #96]
    ldr     x9, [x23, #BCFG_FLAGS]
    tbz     x9, #2, .Lbcf_no_da     /* BLK_F_JOVIAN_DA */
    ldr     x2, [x24, #PSCR_FLZ_HTAB]
    mov     x0, x20
    cbz     x2, .Lbcf_da_calc
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_flz_compress_len)
.Lbcf_da_calc:
    str     x0, [sp, #104]
    mov     x0, x26
    bl      SYM(mako_payload_read_da_scalar)
    mov     x1, x0
    ldr     x0, [sp, #104]
    bl      SYM(mako_l1fee_jovian_da_footprint)
    b       .Lbcf_store_da
.Lbcf_no_da:
    mov     x0, #0
.Lbcf_store_da:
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
.Lbcf_zero_fast:
    stp     xzr, xzr, [x6, #PFEE_L1]
    stp     xzr, xzr, [x6, #PFEE_OP_USED]
    ret
FN_END mako_block_calc_fees

/* i64 mako_block_emit_deposit_rcpt(MakoBlockOut *out, u64 status, u64 old_nonce,
 *     u64 tx_flags, u64 upg_id, const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Builds canonical OP Stack 0x7e deposit receipt (Regolith+/Canyon+ fields) and records it. */
FN_BEGIN mako_block_emit_deposit_rcpt
    stp     x29, x30, [sp, #-400]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#80..#399]: MakoReceipt (320B) */
    mov     x19, x0                 /* out */
    mov     x20, x1                 /* status */
    mov     x21, x2                 /* old_nonce */
    mov     x22, x3                 /* tx_flags */
    mov     x23, x4                 /* upg_id */
    mov     x24, x5                 /* scr */
    add     x0, sp, #80
    mov     x1, #RECEIPT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #RECEIPT_FLAG_STATUS
    tbnz    x22, #2, .Lbedr_store   /* TX_FLAGS_IS_SYSTEM_TX -> omit depositNonce */
    cmp     x23, #MAKO_UPG_REGOLITH
    b.lo    .Lbedr_store
    orr     x9, x9, #RECEIPT_FLAG_DEP_NONCE
    cmp     x23, #MAKO_UPG_CANYON
    b.lo    .Lbedr_store
    orr     x9, x9, #RECEIPT_FLAG_DEP_VER
.Lbedr_store:
    mov     x10, #MAKO_TX_DEPOSIT
    mov     x11, #1
    ldr     x12, [x19, #BOUT_CUM_GAS]
    stp     x10, x9, [sp, #(80 + RECEIPT_TX_TYPE)]
    stp     x20, x12, [sp, #(80 + RECEIPT_STATUS)]
    stp     x21, x11, [sp, #(80 + RECEIPT_DEP_NONCE)]
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, x24
    bl      SYM(mako_block_record_receipt)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #400
    ret
FN_END mako_block_emit_deposit_rcpt

/* i64 mako_block_exec_deposit(MakoStateDb *db, const MakoHeader *hdr, MakoBlockOut *out,
 *     const MakoBlockCfg *cfg, const Slice *raw_sl, const MakoPayloadScratch *scr)
 *     -> MAKO_OK or err.
 * Decodes and executes a consensus deposit tx (0x7e) and records its receipt. */
FN_BEGIN mako_block_exec_deposit
    stp     x29, x30, [sp, #-480]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#80..#95]: {gas_used, old_nonce}, [sp,#96..#479]: MakoTx (384B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* cfg */
    ldr     x23, [x4, #SLICE_LEN]   /* raw_len */
    mov     x24, x5                 /* scr */
    add     x0, sp, #96
    ldp     x1, x2, [x4, #SLICE_PTR]
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lbed_ret
    ldr     x9, [sp, #(96 + TX_TYPE)]
    cmp     x9, #MAKO_TX_DEPOSIT
    b.ne    .Lbed_invalid
    ldr     x9, [x20, #HDR_GAS_LIMIT]
    ldr     x10, [x21, #BOUT_CUM_GAS]
    cmp     x9, x10
    b.lo    .Lbed_oog
    sub     x9, x9, x10
    ldr     x11, [sp, #(96 + TX_GAS_LIMIT)]
    cmp     x11, x9
    b.hi    .Lbed_oog
    ldr     x9, [x22, #BCFG_EVM_ARENA]
    cbz     x9, .Lbed_legacy
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #96
    mov     x5, x23
    mov     x6, x24
    bl      SYM(mako_block_exec_deposit_evm)
    cmp     x0, #1
    b.ne    .Lbed_ret
.Lbed_legacy:
    mov     x0, x19
    add     x1, sp, #96
    ldr     x2, [x22, #BCFG_UPG_ID]
    add     x3, sp, #80
    add     x4, sp, #88
    bl      SYM(mako_payload_run_deposit_state)
    tbnz    x0, #63, .Lbed_ret
    mov     x1, x0                  /* status */
    ldp     x9, x2, [sp, #80]       /* x9=gas_used, x2=old_nonce */
    ldr     x10, [x21, #BOUT_CUM_GAS]
    add     x10, x10, x9
    str     x10, [x21, #BOUT_CUM_GAS]
    ldr     x11, [x21, #BOUT_CUM_BYTES]
    add     x11, x11, x23
    str     x11, [x21, #BOUT_CUM_BYTES]
    ldr     x12, [x21, #BOUT_DEP_COUNT]
    add     x12, x12, #1
    str     x12, [x21, #BOUT_DEP_COUNT]
    mov     x0, x21
    ldr     x3, [sp, #(96 + TX_FLAGS)]
    ldr     x4, [x22, #BCFG_UPG_ID]
    mov     x5, x24
    bl      SYM(mako_block_emit_deposit_rcpt)
    b       .Lbed_ret
.Lbed_invalid:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbed_ret
.Lbed_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lbed_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #480
    ret
FN_END mako_block_exec_deposit

/* i64 mako_block_check_normal_pre(const MakoHeader *hdr, const MakoBlockOut *out,
 *     const MakoTx *tx, const MakoBlockCfg *cfg, u64 raw_len, u64 *out_eff_tip)
 *     -> MAKO_OK or err.
 * Checks non-deposit type, remaining block gas, max block bytes, and EIP-1559 effective tip. */
FN_BEGIN mako_block_check_normal_pre
    ldr     x9, [x2, #TX_TYPE]
    cmp     x9, #MAKO_TX_DEPOSIT
    b.eq    .Lbcnp_inv
    ldr     x10, [x0, #HDR_GAS_LIMIT]
    ldr     x11, [x1, #BOUT_CUM_GAS]
    cmp     x10, x11
    b.lo    .Lbcnp_oog
    sub     x10, x10, x11
    ldr     x12, [x2, #TX_GAS_LIMIT]
    cmp     x12, x10
    b.hi    .Lbcnp_oog
    ldr     x10, [x3, #BCFG_MAX_BLOCK_BYTES]
    cbz     x10, .Lbcnp_fee
    ldr     x11, [x1, #BOUT_CUM_BYTES]
    adds    x11, x11, x4
    b.cs    .Lbcnp_bounds
    cmp     x11, x10
    b.hi    .Lbcnp_bounds
.Lbcnp_fee:
    ldr     x10, [x2, #TX_MAX_FEE]
    ldr     x11, [x0, #HDR_BASE_FEE]
    cmp     x10, x11
    b.lo    .Lbcnp_inv
    sub     x12, x10, x11           /* max_fee - base_fee */
    ldr     x13, [x2, #TX_MAX_PRIO_FEE]
    cmp     x9, #MAKO_TX_EIP2930
    csel    x13, x10, x13, ls       /* Legacy & 2930: prio = gas_price */
    cmp     x13, x12
    csel    x12, x13, x12, lo       /* eff_tip = min(prio, max_fee - base_fee) */
    str     x12, [x5]
    mov     x0, #MAKO_OK
    ret
.Lbcnp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lbcnp_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
    ret
.Lbcnp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_block_check_normal_pre

/* i64 mako_block_check_nonce_gas(MakoStateDb *db, const MakoTx *tx, u64 upg_id,
 *     u64 out_meta[2]) -> MAKO_OK or err.
 * Checks account nonce == tx->nonce and tx->gas_limit >= intrinsic gas (EIP-2028/3860/7623). */
FN_BEGIN mako_block_check_nonce_gas
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* tx */
    mov     x21, x2                 /* upg_id */
    mov     x22, x3                 /* out_meta[2]: {acc_nonce, gas_used} */
    add     x1, x20, #TX_FROM
    bl      SYM(mako_db_find_account)
    mov     x23, #0
    tbnz    x0, #63, .Lbcng_nonce
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_payload_read_db_nonce)
    mov     x23, x0
.Lbcng_nonce:
    ldr     x9, [x20, #TX_NONCE]
    cmp     x23, x9
    b.ne    .Lbcng_inv
    ldp     x0, x1, [x20, #TX_INPUT]
    mov     x9, #1
    lsl     x9, x9, #52
    cmp     x1, x9
    b.hs    .Lbcng_oog
    ldr     x9, [x20, #TX_FLAGS]
    tst     x9, #TX_FLAGS_HAS_TO
    cset    x2, eq
    cmp     x21, #MAKO_UPG_ISTHMUS
    cset    x3, hs
    bl      SYM(mako_payload_calc_intrinsic_gas)
    ldr     x9, [x20, #TX_GAS_LIMIT]
    cmp     x9, x0
    b.lo    .Lbcng_oog
    mov     x1, x22
    mov     x2, x23
    mov     x3, x0
    mov     x0, #MAKO_OK
    b       .Lbcng_ret
.Lbcng_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbcng_ret
.Lbcng_oog:
    mov     x0, #MAKO_ERR_OUT_OF_GAS
.Lbcng_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    cbnz    x0, .Lbcng_done
    stp     x2, x3, [x1]
.Lbcng_done:
    ret
FN_END mako_block_check_nonce_gas

/* i64 mako_block_account_normal_tx(MakoBlockOut *out, const MakoHeader *hdr, u64 tx_type,
 *     u64 gas_used, u64 eff_tip, const u64 fees[4], u64 raw_len, const MakoPayloadScratch *scr)
 *     -> MAKO_OK or err.
 * Updates block gas/bytes/DA/revenue accumulators and records canonical transaction receipt. */
FN_BEGIN mako_block_account_normal_tx
    stp     x29, x30, [sp, #-384]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#64..#383]: MakoReceipt (320B) */
    mov     x19, x0                 /* out */
    mov     x20, x2                 /* tx_type */
    mov     x21, x7                 /* scr */
    ldr     x9, [x19, #BOUT_CUM_GAS]
    add     x22, x9, x3             /* new_cum_gas */
    str     x22, [x19, #BOUT_CUM_GAS]
    ldr     x9, [x19, #BOUT_CUM_BYTES]
    add     x9, x9, x6
    str     x9, [x19, #BOUT_CUM_BYTES]
    ldr     x9, [x19, #BOUT_CUM_DA_FOOTPRINT]
    ldr     x10, [x5, #PFEE_DA_FOOTPRINT]
    adds    x9, x9, x10
    csinv   x9, x9, xzr, cc
    str     x9, [x19, #BOUT_CUM_DA_FOOTPRINT]
    ldr     x9, [x19, #BOUT_USER_TX_COUNT]
    add     x9, x9, #1
    str     x9, [x19, #BOUT_USER_TX_COUNT]
    mul     x9, x4, x3              /* prio = sat_mul(eff_tip, gas_used) */
    umulh   x10, x4, x3
    cmp     x10, #0
    csinv   x9, x9, xzr, eq
    ldr     x11, [x19, #BOUT_TOTAL_PRIO_FEES]
    adds    x11, x11, x9
    csinv   x11, x11, xzr, cc
    str     x11, [x19, #BOUT_TOTAL_PRIO_FEES]
    ldr     x12, [x1, #HDR_BASE_FEE]
    mul     x9, x12, x3             /* base = sat_mul(base_fee, gas_used) */
    umulh   x10, x12, x3
    cmp     x10, #0
    csinv   x9, x9, xzr, eq
    ldr     x11, [x19, #BOUT_TOTAL_BASE_FEES]
    adds    x11, x11, x9
    csinv   x11, x11, xzr, cc
    str     x11, [x19, #BOUT_TOTAL_BASE_FEES]
    ldr     x9, [x5, #PFEE_L1]
    ldr     x11, [x19, #BOUT_TOTAL_L1_FEES]
    adds    x11, x11, x9
    csinv   x11, x11, xzr, cc
    str     x11, [x19, #BOUT_TOTAL_L1_FEES]
    ldr     x9, [x5, #PFEE_OP_USED]
    ldr     x11, [x19, #BOUT_TOTAL_OP_FEES]
    adds    x11, x11, x9
    csinv   x11, x11, xzr, cc
    str     x11, [x19, #BOUT_TOTAL_OP_FEES]
    add     x0, sp, #64
    mov     x1, #RECEIPT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #RECEIPT_FLAG_STATUS
    mov     x10, #1
    stp     x20, x9, [sp, #(64 + RECEIPT_TX_TYPE)]
    stp     x10, x22, [sp, #(64 + RECEIPT_STATUS)]
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x21
    bl      SYM(mako_block_record_receipt)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #384
    ret
FN_END mako_block_account_normal_tx

/* i64 mako_block_exec_normal_tx(MakoStateDb *db, const MakoHeader *hdr, MakoBlockOut *out,
 *     const MakoBlockCfg *cfg, const Slice *raw_sl, u64 tx_idx, const MakoPayloadScratch *scr)
 *     -> MAKO_OK or err.
 * Decodes, recovers sender, validates nonce/gas/fees, settles state, and records receipt. */
/* i64 mako_block_exec_normal_legacy(MakoStateDb *db, const MakoHeader *hdr, MakoBlockOut *out,
 *     const MakoBlockCfg *cfg, const Slice *raw_sl, const MakoTx *tx, const u64 meta[2],
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err. meta = {eff_tip, tx_idx}. */
FN_BEGIN mako_block_exec_normal_legacy
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#95]: {acc_nonce, gas_used}, [sp,#96..#127]: fees[4], [sp,#144..#207]: ptx(64B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* cfg */
    mov     x23, x4                 /* raw_sl */
    mov     x24, x5                 /* tx */
    mov     x25, x6                 /* meta = {eff_tip, tx_idx} */
    mov     x26, x7                 /* scr */
    add     x0, sp, #144
    mov     x1, x24
    add     x2, x24, #TX_FROM
    ldr     x3, [x25, #8]           /* tx_idx */
    bl      SYM(mako_block_build_ptx)
    mov     x0, x19
    mov     x1, x24
    ldr     x2, [x22, #BCFG_UPG_ID]
    add     x3, sp, #80
    bl      SYM(mako_block_check_nonce_gas)
    cbnz    x0, .Lbenl_ret
    ldp     x0, x1, [x23, #SLICE_PTR]
    ldr     x2, [x24, #TX_GAS_LIMIT]
    ldr     x3, [sp, #88]           /* gas_used */
    mov     x4, x22
    mov     x5, x26
    add     x6, sp, #96
    bl      SYM(mako_block_calc_fees)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    add     x3, sp, #144
    ldr     x4, [sp, #88]           /* gas_used */
    add     x5, sp, #96
    ldr     x6, [sp, #80]           /* acc_nonce */
    bl      SYM(mako_payload_apply_pool_fees)
    tbnz    x0, #63, .Lbenl_ret
    cbnz    x0, .Lbenl_underflow
    mov     x0, x21
    mov     x1, x20
    ldr     x2, [x24, #TX_TYPE]
    ldr     x3, [sp, #88]
    ldr     x4, [x25, #0]           /* eff_tip */
    add     x5, sp, #96
    ldr     x6, [x23, #SLICE_LEN]
    mov     x7, x26
    bl      SYM(mako_block_account_normal_tx)
    b       .Lbenl_ret
.Lbenl_underflow:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lbenl_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
FN_END mako_block_exec_normal_legacy

FN_BEGIN mako_block_exec_normal_tx
    sub     sp, sp, #608
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#95]: {acc_nonce, gas_used}, [sp,#96..#127]: fees[4],
     * [sp,#128..#143]: eff_tip, [sp,#144..#207]: MakoPoolTx(64B), [sp,#224..#607]: MakoTx(384B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* cfg */
    mov     x23, x4                 /* raw_sl */
    mov     x24, x5                 /* tx_idx */
    mov     x25, x6                 /* scr */
    add     x0, sp, #224
    ldp     x1, x2, [x23, #SLICE_PTR]
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lbent_ret
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #224
    mov     x3, x22
    ldr     x4, [x23, #SLICE_LEN]
    add     x5, sp, #128
    bl      SYM(mako_block_check_normal_pre)
    cbnz    x0, .Lbent_ret
    add     x0, sp, #(224 + TX_FROM)
    add     x1, sp, #224
    mov     x2, x24
    mov     x3, x22
    mov     x4, x25
    bl      SYM(mako_block_resolve_sender)
    cbnz    x0, .Lbent_ret
    ldr     x9, [x22, #BCFG_EVM_ARENA]
    cbz     x9, .Lbent_legacy
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    add     x5, sp, #224
    mov     x6, x25
    bl      SYM(mako_block_exec_normal_evm)
    b       .Lbent_ret
.Lbent_legacy:
    str     x24, [sp, #136]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    add     x5, sp, #224
    add     x6, sp, #128
    mov     x7, x25
    bl      SYM(mako_block_exec_normal_legacy)
.Lbent_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #608
    ret
FN_END mako_block_exec_normal_tx

/* i64 mako_block_exec_one_tx(MakoStateDb *db, const MakoHeader *hdr, MakoBlockOut *out,
 *     const MakoBlockCfg *cfg, const Slice *raw_sl, u64 tx_idx, const MakoPayloadScratch *scr,
 *     u64 *seen_non_dep) -> MAKO_OK or err.
 * Enforces OP Stack deposit-first ordering and executes one transaction in block order. */
FN_BEGIN mako_block_exec_one_tx
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* cfg */
    mov     x23, x4                 /* raw_sl */
    mov     x24, x5                 /* tx_idx */
    mov     x25, x6                 /* scr */
    mov     x26, x7                 /* seen_non_dep */
    ldp     x0, x1, [x23, #SLICE_PTR]
    bl      SYM(mako_tx_detect_type)
    tbnz    x0, #63, .Lbeot_exec_err
    cmp     x0, #MAKO_TX_DEPOSIT
    b.ne    .Lbeot_normal
    ldr     x9, [x26]
    cbnz    x9, .Lbeot_dep_order
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x25
    bl      SYM(mako_block_exec_deposit)
    cbnz    x0, .Lbeot_exec_err
    b       .Lbeot_ret
.Lbeot_normal:
    mov     x9, #1
    str     x9, [x26]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_block_exec_normal_tx)
    cbnz    x0, .Lbeot_exec_err
    b       .Lbeot_ret
.Lbeot_dep_order:
    mov     x0, x21
    mov     x1, #BLK_ERR_DEPOSIT_ORDER
    mov     x2, x24
    bl      SYM(mako_block_set_err)
    b       .Lbeot_ret
.Lbeot_exec_err:
    mov     x0, x21
    mov     x1, #BLK_ERR_TX_EXEC
    mov     x2, x24
    bl      SYM(mako_block_set_err)
.Lbeot_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_block_exec_one_tx

/* i64 mako_block_exec_all_txs(MakoStateDb *db, const MakoHeader *hdr, MakoBlockOut *out,
 *     const MakoBlockCfg *cfg, const Slice *tx_slices, u64 tx_count,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err. */
FN_BEGIN mako_block_exec_all_txs
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80]: seen_non_dep (u64), [sp,#88]: tx_idx (u64) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* cfg */
    mov     x23, x4                 /* tx_slices */
    mov     x24, x5                 /* tx_count */
    mov     x25, x6                 /* scr */
    mov     x26, #0                 /* i = 0 */
    str     xzr, [sp, #80]          /* seen_non_dep = 0 */
.Lbeat_loop:
    cmp     x26, x24
    b.hs    .Lbeat_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    add     x4, x23, x26, lsl #4
    mov     x5, x26
    mov     x6, x25
    add     x7, sp, #80
    bl      SYM(mako_block_exec_one_tx)
    cbnz    x0, .Lbeat_ret
    add     x26, x26, #1
    b       .Lbeat_loop
.Lbeat_ok:
    mov     x0, #MAKO_OK
.Lbeat_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_block_exec_all_txs

/* i64 mako_block_compute_commitments(MakoStateDb *db, const MakoHeader *hdr,
 *     const Slice *tx_slices, u64 tx_count, MakoBlockOut *out, const MakoPayloadScratch *scr)
 *     -> MAKO_OK or err.
 * Computes txs_root, receipts_root, state_root, header RLP encoding, and Keccak-256 block hash. */
FN_BEGIN mako_block_compute_commitments
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x3                 /* tx_count */
    mov     x22, x4                 /* out */
    mov     x23, x5                 /* scr */
    add     x0, x22, #BOUT_TXS_ROOT
    mov     x1, x2                  /* tx_slices */
    mov     x2, x21
    ldr     x3, [x23, #PSCR_TRIE_BLD]
    bl      SYM(mako_payload_ordered_trie_root)
    cbnz    x0, .Lbcc_ret
    add     x0, x22, #BOUT_RCPTS_ROOT
    ldr     x1, [x22, #BOUT_RCPT_SLICES]
    mov     x2, x21
    ldr     x3, [x23, #PSCR_TRIE_BLD]
    bl      SYM(mako_payload_ordered_trie_root)
    cbnz    x0, .Lbcc_ret
    mov     x0, x19
    add     x1, x22, #BOUT_STATE_ROOT
    ldr     x2, [x23, #PSCR_SR_SCR]
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lbcc_ret
    ldp     x0, x1, [x23, #PSCR_HDR_RLP_BUF]
    mov     x2, x20
    ldp     x3, x4, [x23, #PSCR_RLP_TMP_BUF]
    bl      SYM(mako_header_encode)
    tbnz    x0, #63, .Lbcc_ret
    mov     x24, x0                 /* hdr_rlp_len */
    str     x24, [x22, #BOUT_HDR_RLP_LEN]
    add     x0, x22, #BOUT_BLOCK_HASH
    ldr     x1, [x23, #PSCR_HDR_RLP_BUF]
    mov     x2, x24
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lbcc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_block_compute_commitments

/* u64 mako_block_verify_commitments(const MakoHeader *hdr, const MakoBlockCfg *cfg,
 *     const MakoBlockOut *out) -> BLK_VALID (0) or BLK_ERR_* (13..19).
 * Verifies cumulative gas, Jovian DA footprint, logs bloom, txs/rcpts/state roots, block hash. */
FN_BEGIN mako_block_verify_commitments
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                 /* hdr */
    ldr     x20, [x1, #BCFG_FLAGS]  /* flags */
    mov     x21, x2                 /* out */
    ldr     x9, [x21, #BOUT_CUM_GAS]
    ldr     x10, [x19, #HDR_GAS_USED]
    cmp     x9, x10
    b.ne    .Lbvc_gas
    tbz     x20, #2, .Lbvc_bloom    /* BLK_F_JOVIAN_DA */
    ldr     x9, [x21, #BOUT_CUM_DA_FOOTPRINT]
    ldr     x10, [x19, #HDR_BLOB_GAS_USED]
    cmp     x9, x10
    b.ne    .Lbvc_da
.Lbvc_bloom:
    add     x0, x21, #BOUT_BLOOM
    add     x1, x19, #HDR_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lbvc_bloom_err
    add     x0, x21, #BOUT_TXS_ROOT
    add     x1, x19, #HDR_TXS_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lbvc_txs_err
    add     x0, x21, #BOUT_RCPTS_ROOT
    add     x1, x19, #HDR_RECEIPTS_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lbvc_rcpts_err
    add     x0, x21, #BOUT_STATE_ROOT
    add     x1, x19, #HDR_STATE_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lbvc_state_err
    tbz     x20, #3, .Lbvc_ok       /* BLK_F_CHECK_HASH */
    add     x0, x21, #BOUT_BLOCK_HASH
    add     x1, x19, #HDR_HASH
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lbvc_hash_err
.Lbvc_ok:
    mov     x0, #BLK_VALID
    b       .Lbvc_ret
.Lbvc_gas:
    mov     x0, #BLK_ERR_GAS_MISMATCH
    b       .Lbvc_ret
.Lbvc_da:
    mov     x0, #BLK_ERR_DA_FOOTPRINT
    b       .Lbvc_ret
.Lbvc_bloom_err:
    mov     x0, #BLK_ERR_BLOOM_MISMATCH
    b       .Lbvc_ret
.Lbvc_txs_err:
    mov     x0, #BLK_ERR_TXS_ROOT
    b       .Lbvc_ret
.Lbvc_rcpts_err:
    mov     x0, #BLK_ERR_RCPTS_ROOT
    b       .Lbvc_ret
.Lbvc_state_err:
    mov     x0, #BLK_ERR_STATE_ROOT
    b       .Lbvc_ret
.Lbvc_hash_err:
    mov     x0, #BLK_ERR_BLOCK_HASH
.Lbvc_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_block_verify_commitments

/* i64 mako_block_execute(MakoStateDb *db, const MakoHeader *parent, const MakoHeader *hdr,
 *     const Slice *tx_slices, u64 tx_count, const MakoBlockCfg *cfg, MakoBlockOut *out,
 *     const MakoPayloadScratch *scr) -> MAKO_OK or err.
 * Full Base L2 block executor & validator: header -> sys calls -> txs -> roots -> checks. */
FN_BEGIN mako_block_execute
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* parent */
    mov     x21, x2                 /* hdr */
    mov     x22, x3                 /* tx_slices */
    mov     x23, x4                 /* tx_count */
    mov     x24, x5                 /* cfg */
    mov     x25, x6                 /* out */
    mov     x26, x7                 /* scr */
    mov     x0, x25
    bl      SYM(mako_block_reset_out)
    ldr     x9, [x25, #BOUT_TX_CAP]
    cmp     x23, x9
    b.hi    .Lbe_bounds
    mov     x0, x20
    mov     x1, x21
    mov     x2, x24
    bl      SYM(mako_block_validate_header)
    cbnz    x0, .Lbe_fail_code
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_block_apply_sys_calls)
    cbnz    x0, .Lbe_ret
    mov     x0, x19
    mov     x1, x21
    mov     x2, x25
    mov     x3, x24
    mov     x4, x22
    mov     x5, x23
    mov     x6, x26
    bl      SYM(mako_block_exec_all_txs)
    cbnz    x0, .Lbe_ret
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x25
    mov     x5, x26
    bl      SYM(mako_block_compute_commitments)
    cbnz    x0, .Lbe_ret
    mov     x0, x21
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_block_verify_commitments)
    cbnz    x0, .Lbe_fail_code
    mov     x0, #MAKO_OK
    b       .Lbe_ret
.Lbe_fail_code:
    mov     x1, x0
    mov     x0, x25
    mov     x2, #0
    bl      SYM(mako_block_set_err)
    b       .Lbe_ret
.Lbe_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbe_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_block_execute
