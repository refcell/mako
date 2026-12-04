/* Offline Base mainnet witness-hydrated block and multi-block chain replayer.
 *
 * Pure AArch64 assembly, zero external dependencies, zero heap allocations.
 * Replays single blocks or consecutive chains against pre-state accounts/slots and
 * optional sparse Merkle Patricia Trie witnesses (mako_trie_witness_hydrate/get),
 * verifying exact pre-state root, witness inclusion/exclusion, execution state root,
 * transactions root, receipts root, logs bloom, gas used, DA footprint, and block hash.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../db/db.inc"
#include "../trie/trie.inc"
#include "../payload/payload.inc"
#include "node.inc"
#include "replay.inc"

.text

/* 1. i64 mako_replay_set_err(MakoReplayResult *res, u64 err, u64 blk_err, u64 idx)
 *      -> MAKO_ERR_INVALID. */
FN_BEGIN mako_replay_set_err
    str     x1, [x0, #RRES_ERR_CODE]
    str     x2, [x0, #RRES_BLK_ERR]
    str     x3, [x0, #RRES_FAILED_IDX]
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_replay_set_err

/* 2. void mako_replay_reset_result(MakoReplayResult *res). Zeroes 192B result struct. */
FN_BEGIN mako_replay_reset_result
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #RRES_SIZE
    bl      SYM(mako_bytes_zero)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_replay_reset_result

/* 3. const MakoDbAccount *mako_replay_get_acc_ptr(const MakoStateDb *db, u64 idx). */
FN_BEGIN mako_replay_get_acc_ptr
    ldr     x9, [x0, #DB_ACC_PTR]
    add     x0, x9, x1, lsl #DB_ACC_SHIFT
    ret
FN_END mako_replay_get_acc_ptr

/* 4. const MakoStateRootScratch *mako_replay_get_sr_scr(const MakoPayloadScratch *scr). */
FN_BEGIN mako_replay_get_sr_scr
    ldr     x0, [x0, #PSCR_SR_SCR]
    ret
FN_END mako_replay_get_sr_scr

/* 5. u64 mako_replay_read_clock(const IoVtable *io_vt) -> monotonic ns (0 if null). */
FN_BEGIN mako_replay_read_clock
    cbz     x0, .Lrrc_zero
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_io_clock_ns)
    ldp     x29, x30, [sp], #16
    ret
.Lrrc_zero:
    mov     x0, #0
    ret
FN_END mako_replay_read_clock

/* 6. i64 mako_replay_load_bout_err(const MakoBlockOut *bout, MakoReplayResult *res)
 *      -> MAKO_ERR_INVALID. Records block execution err_code and failed_tx_idx into res. */
FN_BEGIN mako_replay_load_bout_err
    ldr     x2, [x0, #BOUT_ERR_CODE]
    ldr     x3, [x0, #BOUT_FAILED_TX_IDX]
    mov     x0, x1
    mov     x1, #REPLAY_ERR_EXEC
    str     x1, [x0, #RRES_ERR_CODE]
    str     x2, [x0, #RRES_BLK_ERR]
    str     x3, [x0, #RRES_FAILED_IDX]
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_replay_load_bout_err

/* 7. i64 mako_replay_seed_account(MakoStateDb *db, const MakoReplayAccount *acc)
 *      -> MAKO_OK or negative StateDB error. */
FN_BEGIN mako_replay_seed_account
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* acc */
    ldr     x2, [x20, #RACC_NONCE]
    bl      SYM(mako_db_set_nonce)
    tbnz    x0, #63, .Lrsa1_ret
    mov     x0, x19
    mov     x1, x20                         /* RACC_ADDR == 0 */
    add     x2, x20, #RACC_BALANCE
    bl      SYM(mako_db_set_balance)
    tbnz    x0, #63, .Lrsa1_ret
    ldr     x3, [x20, #RACC_CODE_LEN]
    cbz     x3, .Lrsa1_ok
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [x20, #RACC_CODE_PTR]
    bl      SYM(mako_db_set_account_code)
    b       .Lrsa1_ret
.Lrsa1_ok:
    mov     x0, #MAKO_OK
.Lrsa1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_replay_seed_account

/* 8. i64 mako_replay_seed_accounts(MakoStateDb *db, const MakoReplayAccount *accs,
 *                                  u64 count, MakoReplayResult *res) -> MAKO_OK or err. */
FN_BEGIN mako_replay_seed_accounts
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* accs */
    mov     x21, x2                         /* count */
    mov     x22, x3                         /* res */
    cmp     x21, #REPLAY_MAX_ACCOUNTS
    b.hi    .Lrsas_bounds
    mov     x23, #0                         /* i */
.Lrsas_loop:
    cmp     x23, x21
    b.hs    .Lrsas_ok
    add     x8, x23, x23, lsl #1            /* 3 * i */
    add     x1, x20, x8, lsl #5             /* accs + 96 * i */
    mov     x0, x19
    bl      SYM(mako_replay_seed_account)
    tbnz    x0, #63, .Lrsas_fail
    add     x23, x23, #1
    b       .Lrsas_loop
.Lrsas_ok:
    mov     x0, #MAKO_OK
    b       .Lrsas_ret
.Lrsas_bounds:
    mov     x23, x21
.Lrsas_fail:
    mov     x0, x22
    mov     x1, #REPLAY_ERR_SEED_ACC
    mov     x2, #0
    mov     x3, x23
    bl      SYM(mako_replay_set_err)
.Lrsas_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_replay_seed_accounts

/* 9. i64 mako_replay_seed_slots(MakoStateDb *db, const MakoReplaySlot *slots,
 *                               u64 count, MakoReplayResult *res) -> MAKO_OK or err. */
FN_BEGIN mako_replay_seed_slots
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* slots */
    mov     x21, x2                         /* count */
    mov     x22, x3                         /* res */
    cmp     x21, #REPLAY_MAX_SLOTS
    b.hi    .Lrss_bounds
    mov     x23, #0                         /* i */
.Lrss_loop:
    cmp     x23, x21
    b.hs    .Lrss_ok
    add     x8, x23, x23, lsl #1            /* 3 * i */
    add     x9, x20, x8, lsl #5             /* slots + 96 * i */
    mov     x0, x19
    mov     x1, x9                          /* RSLOT_ADDR == 0 */
    add     x2, x9, #RSLOT_KEY
    add     x3, x9, #RSLOT_VAL
    bl      SYM(mako_db_sstore)
    tbnz    x0, #63, .Lrss_fail
    add     x23, x23, #1
    b       .Lrss_loop
.Lrss_ok:
    mov     x0, #MAKO_OK
    b       .Lrss_ret
.Lrss_bounds:
    mov     x23, x21
.Lrss_fail:
    mov     x0, x22
    mov     x1, #REPLAY_ERR_SEED_SLOT
    mov     x2, #0
    mov     x3, x23
    bl      SYM(mako_replay_set_err)
.Lrss_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_replay_seed_slots

/* 10. i64 mako_replay_verify_pre_root(MakoStateDb *db, const u8 exp_root[32],
 *                                     const MakoStateRootScratch *sr_scr,
 *                                     MakoReplayResult *res) -> MAKO_OK or err. */
FN_BEGIN mako_replay_verify_pre_root
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                         /* exp_root */
    mov     x20, x3                         /* res */
    add     x1, x20, #RRES_PRE_ROOT
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lrvpr_fail
    add     x0, x20, #RRES_PRE_ROOT
    mov     x1, x19
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lrvpr_fail
    mov     x0, #MAKO_OK
    b       .Lrvpr_ret
.Lrvpr_fail:
    mov     x0, x20
    mov     x1, #REPLAY_ERR_PRE_STATE_ROOT
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_replay_set_err)
.Lrvpr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_replay_verify_pre_root

/* 11. i64 mako_replay_verify_witness_account(const MakoMpt *mpt, const MakoStateDb *db,
 *                                            const u8 addr[20], u8 *rlp_tmp, u64 rlp_cap)
 *       -> MAKO_OK or MAKO_ERR_INVALID.
 * Verifies that addr's StateDB account matches its Keccak-authenticated sparse MPT leaf
 * (or exclusion if EIP-161 empty / absent). */
FN_BEGIN mako_replay_verify_witness_account
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: addr_hash[32], [sp,#96..#223]: wit_val[128] */
    mov     x19, x1                         /* db */
    mov     x20, x2                         /* addr */
    mov     x21, x3                         /* rlp_tmp */
    mov     x22, x4                         /* rlp_cap */
    mov     x23, x0                         /* mpt */
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_keccak256)
    mov     x0, x23
    add     x1, sp, #64
    mov     x2, #B256_SIZE
    add     x3, sp, #96
    mov     x4, #128
    bl      SYM(mako_trie_witness_get)
    mov     x24, x0                         /* wlen (or MAKO_ERR_NOT_FOUND / INVALID) */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lrvwa_check_absent
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_replay_get_acc_ptr)
    mov     x23, x0                         /* acc_ptr */
    bl      SYM(mako_db_account_is_empty)
    cbnz    x0, .Lrvwa_check_absent
    tbnz    x24, #63, .Lrvwa_fail
    mov     x0, x23
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_db_encode_account_rlp)
    tbnz    x0, #63, .Lrvwa_fail
    cmp     x0, x24
    b.ne    .Lrvwa_fail
    mov     x2, x0
    add     x0, sp, #96
    mov     x1, x21
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lrvwa_fail
    mov     x0, #MAKO_OK
    b       .Lrvwa_ret
.Lrvwa_check_absent:
    mov     x9, #MAKO_ERR_NOT_FOUND
    cmp     x24, x9
    b.ne    .Lrvwa_fail
    mov     x0, #MAKO_OK
    b       .Lrvwa_ret
.Lrvwa_fail:
    mov     x0, #MAKO_ERR_INVALID
.Lrvwa_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_replay_verify_witness_account

/* 12. i64 mako_replay_verify_witness(MakoMpt *mpt, const MakoStateDb *db,
 *                                    const MakoReplayBundle *bundle, u8 *rlp_tmp,
 *                                    u64 rlp_cap, MakoReplayResult *res) -> OK or err. */
FN_BEGIN mako_replay_verify_witness
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* mpt */
    mov     x20, x1                         /* db */
    mov     x21, x2                         /* bundle */
    mov     x22, x3                         /* rlp_tmp */
    mov     x23, x4                         /* rlp_cap */
    mov     x24, x5                         /* res */
    add     x1, x21, #RBND_PRE_ROOT
    ldr     x2, [x21, #RBND_WITNESS_NODES]
    ldr     x3, [x21, #RBND_WITNESS_COUNT]
    bl      SYM(mako_trie_witness_hydrate)
    cbnz    x0, .Lrvw_hyd_fail
    ldr     x25, [x21, #RBND_PRE_ACC_COUNT]
    cmp     x25, #REPLAY_MAX_ACCOUNTS
    b.hi    .Lrvw_hyd_fail
    ldr     x21, [x21, #RBND_PRE_ACCS]      /* accs base */
    mov     x26, #0                         /* i */
.Lrvw_loop:
    cmp     x26, x25
    b.hs    .Lrvw_ok
    add     x8, x26, x26, lsl #1            /* 3 * i */
    add     x2, x21, x8, lsl #5             /* accs + 96 * i (RACC_ADDR == 0) */
    mov     x0, x19
    mov     x1, x20
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_replay_verify_witness_account)
    cbnz    x0, .Lrvw_acc_fail
    add     x26, x26, #1
    b       .Lrvw_loop
.Lrvw_ok:
    mov     x0, #MAKO_OK
    b       .Lrvw_ret
.Lrvw_hyd_fail:
    mov     x0, x24
    mov     x1, #REPLAY_ERR_WITNESS_HYDRATE
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_replay_set_err)
    b       .Lrvw_ret
.Lrvw_acc_fail:
    mov     x0, x24
    mov     x1, #REPLAY_ERR_WITNESS_ACCOUNT
    mov     x2, #0
    mov     x3, x26
    bl      SYM(mako_replay_set_err)
.Lrvw_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_replay_verify_witness

/* 13. i64 mako_replay_check_pre(const MakoHeader *parent, const MakoBlockCfg *cfg,
 *                               const MakoReplayBundle *bundle, MakoReplayResult *res)
 *       -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_replay_check_pre
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* parent */
    mov     x20, x2                         /* bundle */
    mov     x21, x3                         /* res */
    ldr     x9, [x20, #RBND_CHAIN_ID]
    cbz     x9, .Lrcp_root
    ldr     x10, [x1, #BCFG_CHAIN_ID]
    cmp     x9, x10
    b.ne    .Lrcp_cid_fail
.Lrcp_root:
    ldr     x9, [x20, #RBND_FLAGS]
    tbz     x9, #0, .Lrcp_ok                /* REPLAY_F_VERIFY_PRE_ROOT = bit 0 */
    add     x0, x19, #HDR_STATE_ROOT
    add     x1, x20, #RBND_PRE_ROOT
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lrcp_root_fail
.Lrcp_ok:
    mov     x0, #MAKO_OK
    b       .Lrcp_ret
.Lrcp_cid_fail:
    mov     x0, x21
    mov     x1, #REPLAY_ERR_CHAIN_ID
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_replay_set_err)
    b       .Lrcp_ret
.Lrcp_root_fail:
    mov     x0, x21
    mov     x1, #REPLAY_ERR_PRE_STATE_ROOT
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_replay_set_err)
.Lrcp_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_replay_check_pre

/* 14. void mako_replay_record_summary(MakoReplayResult *res, const MakoHeader *hdr,
 *                                     const MakoBlockOut *bout, u64 elapsed_ns). */
FN_BEGIN mako_replay_record_summary
    ldr     x9, [x1, #HDR_NUMBER]
    ldr     x10, [x2, #BOUT_TX_COUNT]
    ldr     x11, [x2, #BOUT_CUM_GAS]
    ldr     x12, [x2, #BOUT_CUM_DA_FOOTPRINT]
    str     x9, [x0, #RRES_BLOCK_NUM]
    str     x10, [x0, #RRES_TX_COUNT]
    str     x11, [x0, #RRES_GAS_USED]
    str     x12, [x0, #RRES_DA_FOOTPRINT]
    str     x3, [x0, #RRES_ELAPSED_NS]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* res */
    mov     x20, x2                         /* bout */
    add     x0, x19, #RRES_STATE_ROOT
    add     x1, x20, #BOUT_STATE_ROOT
    mov     x2, #B256_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #RRES_RCPTS_ROOT
    add     x1, x20, #BOUT_RCPTS_ROOT
    mov     x2, #B256_SIZE
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #RRES_BLOCK_HASH
    add     x1, x20, #BOUT_BLOCK_HASH
    mov     x2, #B256_SIZE
    bl      SYM(mako_bytes_copy)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_replay_record_summary

/* 15. i64 mako_replay_exec_and_record(MakoStateDb *db, const MakoReplayBundle *bundle,
 *                                     const MakoReplayCtx *rctx, MakoReplayResult *res)
 *       -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_replay_exec_and_record
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* bundle */
    mov     x21, x2                         /* rctx */
    mov     x22, x3                         /* res */
    ldr     x0, [x21, #RCTX_IO_VT]
    bl      SYM(mako_replay_read_clock)
    mov     x23, x0                         /* t0 */
    mov     x0, x19
    ldr     x1, [x20, #RBND_PARENT]
    ldr     x2, [x20, #RBND_HEADER]
    ldr     x3, [x20, #RBND_TX_SLICES]
    ldr     x4, [x20, #RBND_TX_COUNT]
    ldr     x5, [x20, #RBND_CFG]
    ldr     x6, [x21, #RCTX_BOUT]
    ldr     x7, [x21, #RCTX_SCR]
    bl      SYM(mako_block_execute)
    cbnz    x0, .Lrer_fail
    ldr     x0, [x21, #RCTX_IO_VT]
    bl      SYM(mako_replay_read_clock)
    sub     x24, x0, x23                    /* elapsed_ns (0 if t1 < t0) */
    cmp     x0, x23
    csel    x3, x24, xzr, hs
    mov     x0, x22
    ldr     x1, [x20, #RBND_HEADER]
    ldr     x2, [x21, #RCTX_BOUT]
    bl      SYM(mako_replay_record_summary)
    mov     x0, #MAKO_OK
    b       .Lrer_ret
.Lrer_fail:
    ldr     x0, [x21, #RCTX_BOUT]
    mov     x1, x22
    bl      SYM(mako_replay_load_bout_err)
.Lrer_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_replay_exec_and_record

/* 16. i64 mako_replay_block(MakoStateDb *db, const MakoReplayBundle *bundle,
 *                           const MakoReplayCtx *rctx, MakoReplayResult *res)
 *       -> MAKO_OK or MAKO_ERR_INVALID.
 * Full single-block offline witness replay pipeline. */
FN_BEGIN mako_replay_block
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* bundle */
    mov     x21, x2                         /* rctx */
    mov     x22, x3                         /* res */
    mov     x0, x22
    bl      SYM(mako_replay_reset_result)
    ldr     x0, [x20, #RBND_PARENT]
    ldr     x1, [x20, #RBND_CFG]
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_replay_check_pre)
    cbnz    x0, .Lrb_ret
    ldr     x23, [x20, #RBND_FLAGS]
    tbnz    x23, #2, .Lrb_after_seed        /* REPLAY_F_SKIP_SEED = bit 2 */
    mov     x0, x19
    ldr     x1, [x20, #RBND_PRE_ACCS]
    ldr     x2, [x20, #RBND_PRE_ACC_COUNT]
    mov     x3, x22
    bl      SYM(mako_replay_seed_accounts)
    cbnz    x0, .Lrb_ret
    mov     x0, x19
    ldr     x1, [x20, #RBND_PRE_SLOTS]
    ldr     x2, [x20, #RBND_PRE_SLOT_COUNT]
    mov     x3, x22
    bl      SYM(mako_replay_seed_slots)
    cbnz    x0, .Lrb_ret
.Lrb_after_seed:
    tbz     x23, #0, .Lrb_witness           /* REPLAY_F_VERIFY_PRE_ROOT = bit 0 */
    ldr     x0, [x21, #RCTX_SCR]
    bl      SYM(mako_replay_get_sr_scr)
    mov     x2, x0
    mov     x0, x19
    add     x1, x20, #RBND_PRE_ROOT
    mov     x3, x22
    bl      SYM(mako_replay_verify_pre_root)
    cbnz    x0, .Lrb_ret
.Lrb_witness:
    tbz     x23, #1, .Lrb_exec              /* REPLAY_F_VERIFY_WITNESS = bit 1 */
    ldr     x0, [x21, #RCTX_MPT]
    mov     x1, x19
    mov     x2, x20
    ldr     x3, [x21, #RCTX_RLP_TMP]
    ldr     x4, [x21, #RCTX_RLP_CAP]
    mov     x5, x22
    bl      SYM(mako_replay_verify_witness)
    cbnz    x0, .Lrb_ret
.Lrb_exec:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_replay_exec_and_record)
.Lrb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_replay_block

/* 17. u64 mako_replay_check_chain_link(const MakoHeader *prev_hdr,
 *                                      const MakoHeader *next_parent) -> 1 if linked else 0. */
FN_BEGIN mako_replay_check_chain_link
    ldr     x9, [x0, #HDR_NUMBER]
    ldr     x10, [x1, #HDR_NUMBER]
    cmp     x9, x10
    b.ne    .Lrccl_no_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* prev_hdr */
    mov     x20, x1                         /* next_parent */
    add     x0, x19, #HDR_HASH
    add     x1, x20, #HDR_HASH
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lrccl_ret
    add     x0, x19, #HDR_STATE_ROOT
    add     x1, x20, #HDR_STATE_ROOT
    bl      SYM(mako_b256_eq)
.Lrccl_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lrccl_no_fast:
    mov     x0, #0
    ret
FN_END mako_replay_check_chain_link

/* 18. void mako_replay_chain_accum(MakoReplayChainOut *cout, const MakoReplayResult *res,
 *                                  u64 blocks_done). */
FN_BEGIN mako_replay_chain_accum
    ldr     x9, [x0, #RCHN_TOTAL_TXS]
    ldr     x10, [x1, #RRES_TX_COUNT]
    add     x9, x9, x10
    ldr     x11, [x0, #RCHN_TOTAL_GAS]
    ldr     x12, [x1, #RRES_GAS_USED]
    add     x11, x11, x12
    str     x2, [x0, #RCHN_BLOCKS]
    str     x9, [x0, #RCHN_TOTAL_TXS]
    str     x11, [x0, #RCHN_TOTAL_GAS]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #RCHN_FINAL_ROOT
    add     x1, x1, #RRES_STATE_ROOT
    mov     x2, #B256_SIZE
    bl      SYM(mako_bytes_copy)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_replay_chain_accum

/* 19. i64 mako_replay_chain(MakoStateDb *db, const MakoReplayBundle *bundles, u64 count,
 *                           const MakoReplayCtx *rctx, MakoReplayChainOut *cout)
 *       -> MAKO_OK or MAKO_ERR_INVALID.
 * Replays consecutive Base mainnet blocks, verifying chain continuity across blocks. */
FN_BEGIN mako_replay_chain
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    sub     sp, sp, #RRES_SIZE              /* [sp,#0..191]: MakoReplayResult tmp */
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* bundles */
    mov     x21, x2                         /* count */
    mov     x22, x3                         /* rctx */
    mov     x23, x4                         /* cout */
    mov     x0, x23
    mov     x1, #RCHN_SIZE
    bl      SYM(mako_bytes_zero)
    cmp     x21, #REPLAY_MAX_BLOCKS
    b.hi    .Lrch_bounds
    mov     x24, #0                         /* i */
    mov     x25, #0                         /* prev_hdr */
.Lrch_loop:
    cmp     x24, x21
    b.hs    .Lrch_ok
    add     x8, x24, x24, lsl #3            /* 9 * i */
    add     x26, x20, x8, lsl #4            /* cur_bnd = bundles + 144 * i */
    cbz     x24, .Lrch_exec
    mov     x0, x25
    ldr     x1, [x26, #RBND_PARENT]
    bl      SYM(mako_replay_check_chain_link)
    cbz     x0, .Lrch_fail
.Lrch_exec:
    mov     x0, x19
    mov     x1, x26
    mov     x2, x22
    mov     x3, sp
    bl      SYM(mako_replay_block)
    cbnz    x0, .Lrch_fail
    add     x2, x24, #1
    mov     x0, x23
    mov     x1, sp
    bl      SYM(mako_replay_chain_accum)
    ldr     x25, [x26, #RBND_HEADER]
    add     x24, x24, #1
    b       .Lrch_loop
.Lrch_ok:
    mov     x0, #MAKO_OK
    b       .Lrch_ret
.Lrch_bounds:
    mov     x24, x21
.Lrch_fail:
    str     x24, [x23, #RCHN_FAILED_IDX]
    mov     x0, #MAKO_ERR_INVALID
.Lrch_ret:
    add     sp, sp, #RRES_SIZE
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_replay_chain
