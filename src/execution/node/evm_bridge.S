/* Verified EVM bytecode execution bridge between MakoStateDb and EvmHost/EvmState.
 *
 * Bridges full contract deployment (CREATE/CREATE2), nested calls, precompiles, SSTORE/SLOAD,
 * LOG0..LOG4 with child-frame-safe log data persistence, EIP-7702 delegation, EIP-6780
 * selfdestruct cleanup, OP Stack L1/operator/base fee vault settlement, and canonical receipt
 * RLP + LogsBloom emission into both mako_block_execute and mako_payload_build.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../db/db.inc"
#include "../evm/evm_layout.inc"
#include "../chainspec/chainspec.inc"
#include "../payload/payload.inc"
#include "node.inc"
#include "evm_bridge.inc"

.text

/* u64 mako_evm_bridge_spec_id(u64 upg_id) -> EVM_SPEC_*.
 * Maps MAKO_UPG_* (includes DELTA=3) to EVM_SPEC_* (omits DELTA). */
FN_BEGIN mako_evm_bridge_spec_id
    cmp     x0, #MAKO_UPG_DELTA
    sub     x9, x0, #1
    csel    x0, x9, x0, hs
    ret
FN_END mako_evm_bridge_spec_id

/* void mako_evm_bridge_convert_l1_params(EvmL1FeeParams *dst, const MakoL1FeeParams *src).
 * Converts MakoL1FeeParams (80B) to EvmL1FeeParams (88B). */
FN_BEGIN mako_evm_bridge_convert_l1_params
    ldp     x9, x10, [x1, #L1FEE_L1_BASE_FEE]
    stp     x9, x10, [x0, #EVM_L1F_BASE_FEE]
    ldp     x9, x10, [x1, #L1FEE_BASE_SCALAR]
    stp     x9, x10, [x0, #EVM_L1F_BASE_SCALAR]
    ldp     x9, x10, [x1, #L1FEE_BLOB_SCALAR]
    stp     x9, x10, [x0, #EVM_L1F_BLOB_SCALAR]
    ldp     x9, x10, [x1, #L1FEE_OP_CONSTANT]
    stp     x9, x10, [x0, #EVM_L1F_OP_CONST]
    ldr     x9, [x1, #L1FEE_FLAGS]
    and     x9, x9, #L1FEE_FLAG_EMPTY_ECOTONE
    stp     x9, xzr, [x0, #EVM_L1F_EMPTY_ECOTONE]
    str     xzr, [x0, #80]
    ret
FN_END mako_evm_bridge_convert_l1_params

/* u64 mako_evm_bridge_l1_data_arg(const u8 *raw, u64 raw_len, u64 spec_id, u32 *flz_htab).
 * Returns FastLZ compressed length for Fjord+ (raw_len if no htab), or calldata gas pre-Fjord. */
FN_BEGIN mako_evm_bridge_l1_data_arg
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    cmp     x2, #EVM_SPEC_FJORD
    b.lo    .Llda_legacy
    cbz     x3, .Llda_raw
    mov     x2, x3
    bl      SYM(mako_flz_compress_len)
    b       .Llda_ret
.Llda_raw:
    mov     x0, x1
    b       .Llda_ret
.Llda_legacy:
    bl      SYM(mako_l1fee_calldata_gas)
.Llda_ret:
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_bridge_l1_data_arg

/* i64 mako_evm_bridge_host_log(
 *     MakoEvmBridgeHost *host, const u8 addr[20], const u8 *topics, u64 ntopics,
 *     const u8 *data, u64 dlen) -> MAKO_OK | FULL.
 * Copies non-empty log data into host->log_data_buf before delegating to mako_evm_host_log
 * so sibling child-frame allocations cannot overwrite earlier child log payloads. */
FN_BEGIN mako_evm_bridge_host_log
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    cbz     x5, .Lbhl_direct
    ldr     x9, [x0, #BEVH_LOG_BUF]
    cbz     x9, .Lbhl_direct
    ldr     x10, [x0, #BEVH_LOG_CAP]
    ldr     x11, [x0, #BEVH_LOG_OFF]
    cmp     x10, x11
    b.lo    .Lbhl_full
    sub     x12, x10, x11
    cmp     x5, x12
    b.hi    .Lbhl_full
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x23, x9, x11
    mov     x24, x5
    add     x25, x11, x5
    mov     x0, x23
    mov     x1, x4
    mov     x2, x24
    bl      SYM(mako_bytes_copy)
    str     x25, [x19, #BEVH_LOG_OFF]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
.Lbhl_direct:
    bl      SYM(mako_evm_host_log)
    b       .Lbhl_ret
.Lbhl_full:
    mov     x0, #MAKO_ERR_FULL
.Lbhl_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_bridge_host_log

/* void mako_evm_bridge_init_env(EvmEnv *env, const MakoHeader *hdr, u64 chain_id).
 * Populates EvmEnv block context from MakoHeader (converting BE mix_hash to LE U256). */
FN_BEGIN mako_evm_bridge_init_env
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, x19, #EVM_ENV_COINBASE
    add     x1, x20, #HDR_BENEFICIARY
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_ENV_PREVRANDAO
    add     x1, x20, #HDR_MIX_HASH
    bl      SYM(mako_u256_from_be)
    ldr     x9, [x20, #HDR_BASE_FEE]
    str     x9, [x19, #EVM_ENV_BASEFEE]
    ldr     x9, [x20, #HDR_TIMESTAMP]
    ldr     x10, [x20, #HDR_NUMBER]
    stp     x9, x10, [x19, #EVM_ENV_TIMESTAMP]
    ldr     x9, [x20, #HDR_GAS_LIMIT]
    stp     x9, x21, [x19, #EVM_ENV_GASLIMIT]
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_bridge_init_env

/* void mako_evm_bridge_bind_log_hook(
 *     MakoEvmBridgeHost *host, EvmHostVtable *vt, u8 *log_buf, u64 log_cap).
 * Installs child-safe log data callback into vt and resets host's per-tx log data bump pool. */
FN_BEGIN mako_evm_bridge_bind_log_hook
    ADR_PAGE(x9, SYM(mako_evm_bridge_host_log))
    ADD_PAGEOFF(x9, SYM(mako_evm_bridge_host_log))
    str     x9, [x1, #EVM_HVT_LOG]
    stp     x2, x3, [x0, #BEVH_LOG_BUF]
    stp     xzr, xzr, [x0, #BEVH_LOG_OFF]
    ret
FN_END mako_evm_bridge_bind_log_hook

/* void mako_evm_bridge_init_host(
 *     const MakoBlockEvmArena *ar, const MakoHeader *hdr, u64 chain_id).
 * Initializes EvmState, EvmEnv, MakoEvmBridgeHost, code arena, and safe log hook. */
FN_BEGIN mako_evm_bridge_init_host
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ldr     x0, [x19, #BEVM_STATE]
    ldp     x1, x2, [x19, #BEVM_ACCTS]
    ldp     x3, x4, [x19, #BEVM_SLOTS]
    ldp     x5, x6, [x19, #BEVM_TRANS]
    bl      SYM(mako_evm_state_init)
    ldr     x0, [x19, #BEVM_STATE]
    ldp     x1, x2, [x19, #BEVM_JRN]
    ldp     x3, x4, [x19, #BEVM_LOGS]
    bl      SYM(mako_evm_state_bind_journal)
    ldr     x0, [x19, #BEVM_ENV]
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_bridge_init_env)
    ldr     x0, [x19, #BEVM_HOST]
    ldr     x1, [x19, #BEVM_VT]
    ldr     x2, [x19, #BEVM_STATE]
    ldr     x3, [x19, #BEVM_ENV]
    ldp     x4, x5, [x19, #BEVM_FRAME_ARENA]
    bl      SYM(mako_evm_host_init)
    ldr     x0, [x19, #BEVM_HOST]
    ldp     x1, x2, [x19, #BEVM_CODE_ARENA]
    bl      SYM(mako_evm_host_bind_code_arena)
    ldr     x0, [x19, #BEVM_HOST]
    ldr     x1, [x19, #BEVM_VT]
    ldp     x2, x3, [x19, #BEVM_LOG_DATA_BUF]
    bl      SYM(mako_evm_bridge_bind_log_hook)
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_bridge_init_host

/* void mako_evm_bridge_copy_acct_in(EvmAcctEntry *ae, const MakoDbAccount *acc,
 *     const u8 *code_ptr, u64 code_len).
 * Populates one EvmAcctEntry from a live MakoDbAccount and optional resolved bytecode slice. */
FN_BEGIN mako_evm_bridge_copy_acct_in
    ldp     x9, x10, [x1, #DB_ACC_BALANCE]
    stp     x9, x10, [x0, #EVM_AE_BALANCE]
    ldp     x9, x10, [x1, #(DB_ACC_BALANCE + 16)]
    stp     x9, x10, [x0, #(EVM_AE_BALANCE + 16)]
    ldr     x9, [x1, #DB_ACC_NONCE]
    str     x9, [x0, #EVM_AE_NONCE]
    stp     x2, x3, [x0, #EVM_AE_CODE_PTR]
    ldp     x9, x10, [x1, #DB_ACC_CHASH]
    stp     x9, x10, [x0, #EVM_AE_CODE_HASH]
    ldp     x9, x10, [x1, #(DB_ACC_CHASH + 16)]
    stp     x9, x10, [x0, #(EVM_AE_CODE_HASH + 16)]
    mov     x9, #EVM_AF_EXISTS
    str     x9, [x0, #EVM_AE_FLAGS]
    ret
FN_END mako_evm_bridge_copy_acct_in

/* i64 mako_evm_bridge_import_one_acct(EvmState *st, const MakoStateDb *db,
 *     const MakoDbAccount *acc) -> MAKO_OK | FULL.
 * Imports one live, non-destroyed MakoDbAccount (including bytecode if loaded) into EvmState. */
FN_BEGIN mako_evm_bridge_import_one_acct
    ldr     w9, [x2, #DB_ACC_FLAGS]
    tbz     w9, #0, .Lioa_ok_fast
    tbnz    w9, #3, .Lioa_ok_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lioa_ret
    ldr     x9, [x19, #EVM_ST_ACCTS_PTR]
    ldr     x10, [sp, #48]
    add     x22, x9, x10, lsl #7
    str     xzr, [sp, #56]
    mov     x0, x20
    add     x1, x21, #DB_ACC_CHASH
    add     x2, sp, #56
    bl      SYM(mako_db_get_code)
    cmp     x0, #0
    csel    x3, x0, xzr, gt
    ldr     x2, [sp, #56]
    csel    x2, x2, xzr, gt
    mov     x0, x22
    mov     x1, x21
    bl      SYM(mako_evm_bridge_copy_acct_in)
    mov     x0, #MAKO_OK
.Lioa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lioa_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_bridge_import_one_acct

/* i64 mako_evm_bridge_import_accts(EvmState *st, const MakoStateDb *db) -> MAKO_OK | FULL. */
FN_BEGIN mako_evm_bridge_import_accts
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    ldr     x21, [x20, #DB_ACC_PTR]
    ldr     x22, [x20, #DB_ACC_LEN]
    mov     x23, #0
.Lia_loop:
    cmp     x23, x22
    b.hs    .Lia_ok
    mov     x0, x19
    mov     x1, x20
    add     x2, x21, x23, lsl #DB_ACC_SHIFT
    bl      SYM(mako_evm_bridge_import_one_acct)
    cbnz    x0, .Lia_ret
    add     x23, x23, #1
    b       .Lia_loop
.Lia_ok:
    mov     x0, #MAKO_OK
.Lia_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_bridge_import_accts

/* void mako_evm_bridge_copy_slot_in(EvmSlotEntry *se, const MakoDbSlot *slot).
 * Copies slot value into both original and current U256 fields and clears warm flag. */
FN_BEGIN mako_evm_bridge_copy_slot_in
    ldp     x9, x10, [x1, #DB_SLOT_VAL]
    ldp     x11, x12, [x1, #(DB_SLOT_VAL + 16)]
    stp     x9, x10, [x0, #EVM_SE_ORIGINAL]
    stp     x11, x12, [x0, #(EVM_SE_ORIGINAL + 16)]
    stp     x9, x10, [x0, #EVM_SE_CURRENT]
    stp     x11, x12, [x0, #(EVM_SE_CURRENT + 16)]
    str     xzr, [x0, #EVM_SE_FLAGS]
    ret
FN_END mako_evm_bridge_copy_slot_in

/* i64 mako_evm_bridge_import_one_slot(EvmState *st, const MakoDbSlot *slot) -> MAKO_OK | FULL. */
FN_BEGIN mako_evm_bridge_import_one_slot
    ldr     w9, [x1, #DB_SLOT_FLAGS]
    tbz     w9, #0, .Lios_ok_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x2, x20, #DB_SLOT_KEY
    add     x3, sp, #32
    bl      SYM(mako_evm_state_get_slot)
    cbnz    x0, .Lios_ret
    ldr     x9, [x19, #EVM_ST_SLOTS_PTR]
    ldr     x10, [sp, #32]
    add     x0, x9, x10, lsl #7
    mov     x1, x20
    bl      SYM(mako_evm_bridge_copy_slot_in)
    mov     x0, #MAKO_OK
.Lios_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lios_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_bridge_import_one_slot

/* i64 mako_evm_bridge_import_slots(EvmState *st, const MakoStateDb *db) -> MAKO_OK | FULL. */
FN_BEGIN mako_evm_bridge_import_slots
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    ldr     x20, [x1, #DB_SLOT_PTR]
    ldr     x21, [x1, #DB_SLOT_LEN]
    mov     x22, #0
.Lis_loop:
    cmp     x22, x21
    b.hs    .Lis_ok
    mov     x0, x19
    add     x1, x20, x22, lsl #DB_SLOT_SHIFT
    bl      SYM(mako_evm_bridge_import_one_slot)
    cbnz    x0, .Lis_ret
    add     x22, x22, #1
    b       .Lis_loop
.Lis_ok:
    mov     x0, #MAKO_OK
.Lis_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_bridge_import_slots

/* i64 mako_evm_bridge_prune_acct(MakoStateDb *db, const u8 addr[20]) -> MAKO_OK | err.
 * Clears balance, nonce, and code of an existing MakoStateDb account (EIP-6780 selfdestruct). */
FN_BEGIN mako_evm_bridge_prune_acct
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lpa_ok
    stp     xzr, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #32
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lpa_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Lpa_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_db_set_account_code)
    b       .Lpa_ret
.Lpa_ok:
    mov     x0, #MAKO_OK
.Lpa_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_bridge_prune_acct

/* i64 mako_evm_bridge_export_one_acct(MakoStateDb *db, const EvmAcctEntry *ae) -> MAKO_OK | err.
 * Syncs one post-tx EvmAcctEntry back into MakoStateDb (creating/updating or pruning). */
FN_BEGIN mako_evm_bridge_export_one_acct
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldr     x9, [x20, #EVM_AE_FLAGS]
    tst     x9, #EVM_AF_EXISTS
    b.eq    .Leoa_prune
    add     x2, x20, #EVM_AE_BALANCE
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Leoa_ret
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [x20, #EVM_AE_NONCE]
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Leoa_ret
    ldp     x2, x3, [x20, #EVM_AE_CODE_PTR]
    cbz     x3, .Leoa_check_cleared
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_set_account_code)
    b       .Leoa_ret
.Leoa_check_cleared:
    add     x0, x20, #EVM_AE_CODE_HASH
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Leoa_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_db_set_account_code)
    b       .Leoa_ret
.Leoa_prune:
    bl      SYM(mako_evm_bridge_prune_acct)
    b       .Leoa_ret
.Leoa_ok:
    mov     x0, #MAKO_OK
.Leoa_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_bridge_export_one_acct

/* i64 mako_evm_bridge_export_accts(MakoStateDb *db, const EvmState *st) -> MAKO_OK | err. */
FN_BEGIN mako_evm_bridge_export_accts
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    ldr     x20, [x1, #EVM_ST_ACCTS_PTR]
    ldr     x21, [x1, #EVM_ST_ACCTS_LEN]
    mov     x22, #0
.Lea_loop:
    cmp     x22, x21
    b.hs    .Lea_ok
    mov     x0, x19
    add     x1, x20, x22, lsl #7
    bl      SYM(mako_evm_bridge_export_one_acct)
    cbnz    x0, .Lea_ret
    add     x22, x22, #1
    b       .Lea_loop
.Lea_ok:
    mov     x0, #MAKO_OK
.Lea_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_bridge_export_accts

/* i64 mako_evm_bridge_export_one_slot(MakoStateDb *db, const EvmSlotEntry *se) -> MAKO_OK | err.
 * Skips allocating a new slot if current==0 and key is absent from db. */
FN_BEGIN mako_evm_bridge_export_one_slot
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x0, x20, #EVM_SE_CURRENT
    bl      SYM(mako_u256_is_zero)
    cbz     x0, .Leos_store
    ldr     x0, [x19, #DB_SLOT_PTR]
    ldr     x1, [x19, #DB_SLOT_LEN]
    mov     x2, x20
    add     x3, x20, #EVM_SE_KEY
    bl      SYM(mako_db_find_slot_entry)
    tbnz    x0, #63, .Leos_ok
.Leos_store:
    mov     x0, x19
    mov     x1, x20
    add     x2, x20, #EVM_SE_KEY
    add     x3, x20, #EVM_SE_CURRENT
    bl      SYM(mako_db_sstore)
    b       .Leos_ret
.Leos_ok:
    mov     x0, #MAKO_OK
.Leos_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_bridge_export_one_slot

/* i64 mako_evm_bridge_export_slots(MakoStateDb *db, const EvmState *st) -> MAKO_OK | err. */
FN_BEGIN mako_evm_bridge_export_slots
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    ldr     x20, [x1, #EVM_ST_SLOTS_PTR]
    ldr     x21, [x1, #EVM_ST_SLOTS_LEN]
    mov     x22, #0
.Les_loop:
    cmp     x22, x21
    b.hs    .Les_ok
    mov     x0, x19
    add     x1, x20, x22, lsl #7
    bl      SYM(mako_evm_bridge_export_one_slot)
    cbnz    x0, .Les_ret
    add     x22, x22, #1
    b       .Les_loop
.Les_ok:
    mov     x0, #MAKO_OK
.Les_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_bridge_export_slots

/* i64 mako_evm_bridge_encode_logs_loop(
 *     const EvmLogEntry *logs_base, u64 count, Slice *w, u8 *scr, u64 scr_cap) -> MAKO_OK | err. */
FN_BEGIN mako_evm_bridge_encode_logs_loop
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, #0
.Lell_loop:
    cmp     x24, x20
    b.hs    .Lell_ok
    mov     x0, x21
    add     x1, x19, x24, lsl #8
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_log_encode)
    cbnz    x0, .Lell_ret
    add     x24, x24, #1
    b       .Lell_loop
.Lell_ok:
    mov     x0, #MAKO_OK
.Lell_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_bridge_encode_logs_loop

/* i64 mako_evm_bridge_encode_logs(
 *     const EvmState *st, u64 log_start, u64 log_count, u8 *buf, u64 cap, Slice *out_sl)
 *     -> MAKO_OK | err.
 * Splits buf[0..cap) into [0..half) output and [half..cap) per-log RLP scratch. */
FN_BEGIN mako_evm_bridge_encode_logs
    cbz     x2, .Lel_empty
    ldr     x9, [x0, #EVM_ST_LOGS_LEN]
    cmp     x1, x9
    b.hi    .Lel_bounds
    sub     x10, x9, x1
    cmp     x2, x10
    b.hi    .Lel_bounds
    lsr     x11, x4, #1
    cbz     x11, .Lel_bounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x3                 /* buf */
    mov     x20, x11                /* half = out_cap */
    mov     x21, x5                 /* out_sl */
    stp     x19, x20, [sp, #48]     /* w = {buf, half} */
    ldr     x9, [x0, #EVM_ST_LOGS_PTR]
    add     x0, x9, x1, lsl #8      /* logs_base */
    mov     x1, x2                  /* count */
    add     x2, sp, #48             /* &w */
    add     x3, x19, x20            /* scr = buf + half */
    sub     x4, x4, x20             /* scr_cap = cap - half */
    bl      SYM(mako_evm_bridge_encode_logs_loop)
    cbnz    x0, .Lel_ret
    ldr     x9, [sp, #56]           /* remaining w.len */
    sub     x9, x20, x9             /* written = half - w.len */
    stp     x19, x9, [x21, #SLICE_PTR]
.Lel_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lel_empty:
    stp     x3, xzr, [x5, #SLICE_PTR]
    mov     x0, #MAKO_OK
    ret
.Lel_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_evm_bridge_encode_logs

/* void mako_evm_bridge_fill_req(
 *     EvmTxExecReq *req, const MakoTx *tx, u64 spec_id, const EvmL1FeeParams *l1p,
 *     u64 data_or_flz).
 * Translates decoded MakoTx into EvmTxExecReq (256B). */
FN_BEGIN mako_evm_bridge_fill_req
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x9, [x20, #TX_TYPE]
    stp     x9, x21, [x19, #EVM_TXR_TX_TYPE]
    ldr     x10, [x20, #TX_FLAGS]
    tst     x10, #TX_FLAGS_HAS_TO
    cset    x11, eq
    ubfx    x12, x10, #2, #1
    stp     x11, x12, [x19, #EVM_TXR_IS_CREATE]
    add     x0, x19, #EVM_TXR_CALLER
    add     x1, x20, #TX_FROM
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #EVM_TXR_TO
    add     x1, x20, #TX_TO
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ldp     x9, x10, [x20, #TX_VALUE]
    stp     x9, x10, [x19, #EVM_TXR_VALUE]
    ldp     x9, x10, [x20, #(TX_VALUE + 16)]
    stp     x9, x10, [x19, #(EVM_TXR_VALUE + 16)]
    ldp     x9, x10, [x20, #TX_MINT_LO]
    stp     x9, x10, [x19, #EVM_TXR_MINT]
    ldp     x9, x10, [x20, #TX_NONCE]
    stp     x9, x10, [x19, #EVM_TXR_NONCE]
    ldr     x9, [x20, #TX_TYPE]
    ldr     x10, [x20, #TX_MAX_FEE]
    ldr     x11, [x20, #TX_MAX_PRIO_FEE]
    cmp     x9, #MAKO_TX_EIP2930
    csel    x11, x10, x11, ls
    stp     x10, x11, [x19, #EVM_TXR_MAX_FEE]
    ldp     x9, x10, [x20, #TX_INPUT]
    stp     x9, x10, [x19, #EVM_TXR_DATA_PTR]
    stp     x22, x23, [x19, #EVM_TXR_L1_PARAMS]
    ldp     x9, x10, [x20, #TX_ACCESS_LIST]
    stp     x9, x10, [x19, #EVM_TXR_AL_PTR]
    ldp     x9, x10, [x20, #TX_AUTH_LIST]
    stp     x9, x10, [x19, #EVM_TXR_AUTH_PTR]
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_bridge_fill_req

/* void mako_evm_bridge_fill_out(
 *     MakoEvmBridgeOut *out, const EvmTxExecRes *txo, const Slice *logs_sl,
 *     u64 base_fee, u64 is_dep, u64 da_fp).
 * Packs settled EvmTxExecRes + RLP logs slice + LogsBloom into MakoEvmBridgeOut (320B). */
FN_BEGIN mako_evm_bridge_fill_out
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ldp     x9, x10, [x20, #EVM_TXO_SUCCESS]
    stp     x9, x10, [x19, #EBO_STATUS]
    ldr     x9, [x20, #EVM_TXO_EFF_GAS_PRICE]
    cmp     x9, x3
    sub     x10, x9, x3
    csel    x10, x10, xzr, hs
    cmp     x4, #0
    csel    x10, xzr, x10, ne
    ldr     x11, [x20, #EVM_TXO_L1_FEE_WEI]
    stp     x10, x11, [x19, #EBO_EFF_TIP]
    ldr     x9, [x20, #EVM_TXO_OP_FEE_WEI]
    stp     x9, x5, [x19, #EBO_OP_FEE]
    ldp     x9, x10, [x2, #SLICE_PTR]
    stp     x9, x10, [x19, #EBO_LOGS_PTR]
    add     x0, x19, #EBO_BLOOM
    add     x1, x20, #EVM_TXO_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_copy)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_bridge_fill_out

/* u64 mako_evm_bridge_calc_da(const MakoEvmBridgeCtx *ctx, u64 flz_or_raw, u64 is_dep).
 * Returns Jovian DA footprint when enabled on non-deposit txs with L1 params, else 0. */
FN_BEGIN mako_evm_bridge_calc_da
    cbnz    x2, .Lda_zero
    ldr     x9, [x0, #EBC_FLAGS]
    tbz     x9, #0, .Lda_zero
    ldr     x10, [x0, #EBC_L1_PARAMS]
    cbz     x10, .Lda_zero
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1
    mov     x0, x10
    bl      SYM(mako_payload_read_da_scalar)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_l1fee_jovian_da_footprint)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lda_zero:
    mov     x0, #0
    ret
FN_END mako_evm_bridge_calc_da

/* u64 mako_evm_bridge_acct_nonce_at(const MakoDbAccount *accs, u64 idx).
 * Reads nonce at account table index if live and not destroyed, else 0. */
FN_BEGIN mako_evm_bridge_acct_nonce_at
    add     x9, x0, x1, lsl #DB_ACC_SHIFT
    ldr     w10, [x9, #DB_ACC_FLAGS]
    tbz     w10, #0, .Lana_zero
    tbnz    w10, #3, .Lana_zero
    ldr     x0, [x9, #DB_ACC_NONCE]
    ret
.Lana_zero:
    mov     x0, #0
    ret
FN_END mako_evm_bridge_acct_nonce_at

/* u64 mako_evm_bridge_read_nonce(const MakoStateDb *db, const u8 addr[20]).
 * Reads existing live non-destroyed account nonce without mutating db (0 if absent). */
FN_BEGIN mako_evm_bridge_read_nonce
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lrn_zero
    mov     x1, x0
    ldr     x0, [x19, #DB_ACC_PTR]
    bl      SYM(mako_evm_bridge_acct_nonce_at)
    b       .Lrn_ret
.Lrn_zero:
    mov     x0, #0
.Lrn_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_bridge_read_nonce

/* i64 mako_evm_bridge_sync_in(const MakoBlockEvmArena *ar, const MakoStateDb *db) -> OK|ERR. */
FN_BEGIN mako_evm_bridge_sync_in
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ldr     x19, [x0, #BEVM_STATE]
    mov     x20, x1
    mov     x0, x19
    bl      SYM(mako_evm_bridge_import_accts)
    cbnz    x0, .Lsi_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_bridge_import_slots)
.Lsi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_bridge_sync_in

/* i64 mako_evm_bridge_sync_out(MakoStateDb *db, const MakoBlockEvmArena *ar) -> OK|ERR. */
FN_BEGIN mako_evm_bridge_sync_out
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    ldr     x20, [x1, #BEVM_STATE]
    mov     x1, x20
    bl      SYM(mako_evm_bridge_export_accts)
    cbnz    x0, .Lso_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_bridge_export_slots)
.Lso_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_bridge_sync_out

/* i64 mako_evm_bridge_prep_l1(
 *     const MakoEvmBridgeCtx *ctx, u64 spec_id, u64 is_dep,
 *     EvmL1FeeParams *dst, u64 *out_data_arg) -> 1 if l1p populated, 0 otherwise. */
FN_BEGIN mako_evm_bridge_prep_l1
    cbnz    x2, .Lpl1_none
    ldr     x9, [x0, #EBC_L1_PARAMS]
    cbz     x9, .Lpl1_none
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x4
    mov     x0, x3
    mov     x1, x9
    bl      SYM(mako_evm_bridge_convert_l1_params)
    ldp     x0, x1, [x19, #EBC_RAW_PTR]
    mov     x2, x20
    ldr     x3, [x19, #EBC_FLZ_HTAB]
    bl      SYM(mako_evm_bridge_l1_data_arg)
    str     x0, [x21]
    mov     x0, #1
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpl1_none:
    str     xzr, [x4]
    mov     x0, #0
    ret
FN_END mako_evm_bridge_prep_l1

/* u64 mako_evm_bridge_hdr_base_fee(const MakoHeader *hdr) -> base_fee_per_gas. */
FN_BEGIN mako_evm_bridge_hdr_base_fee
    ldr     x0, [x0, #HDR_BASE_FEE]
    ret
FN_END mako_evm_bridge_hdr_base_fee

/* i64 mako_evm_bridge_exec_tx_core(
 *     MakoStateDb *db, const MakoTx *tx, const MakoEvmBridgeCtx *ctx,
 *     MakoEvmBridgeOut *out, const MakoBlockEvmArena *ar) -> MAKO_OK or err. */
FN_BEGIN mako_evm_bridge_exec_tx_core
    sub     sp, sp, #848
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80]: data_arg, [sp,#96..111]: logs_sl(16B), [sp,#112..207]: EvmL1FeeParams(88B),
     * [sp,#208..463]: EvmTxExecReq(256B), [sp,#464..847]: EvmTxExecRes(384B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* tx */
    mov     x21, x2                 /* ctx */
    mov     x22, x3                 /* out */
    mov     x23, x4                 /* ar */
    ldr     x0, [x21, #EBC_UPG_ID]
    bl      SYM(mako_evm_bridge_spec_id)
    mov     x24, x0                 /* spec_id */
    mov     x0, x23
    ldr     x1, [x21, #EBC_HDR]
    ldr     x2, [x21, #EBC_CHAIN_ID]
    bl      SYM(mako_evm_bridge_init_host)
    mov     x0, x23
    mov     x1, x19
    bl      SYM(mako_evm_bridge_sync_in)
    cbnz    x0, .Lbet_ret
    ldr     x9, [x20, #TX_TYPE]
    cmp     x9, #MAKO_TX_DEPOSIT
    cset    x25, eq                 /* is_dep */
    mov     x0, x21
    mov     x1, x24
    mov     x2, x25
    add     x3, sp, #112
    add     x4, sp, #80
    bl      SYM(mako_evm_bridge_prep_l1)
    add     x9, sp, #112
    cmp     x0, #0
    csel    x3, x9, xzr, ne
    add     x0, sp, #208
    mov     x1, x20
    mov     x2, x24
    ldr     x4, [sp, #80]
    bl      SYM(mako_evm_bridge_fill_req)
    ldr     x0, [x23, #BEVM_HOST]
    add     x1, sp, #208
    add     x2, sp, #464
    bl      SYM(mako_evm_exec_tx)
    cbnz    x0, .Lbet_ret
    ldr     x0, [x23, #BEVM_STATE]
    add     x9, sp, #464
    ldp     x1, x2, [x9, #EVM_TXO_LOG_START]
    ldp     x3, x4, [x23, #BEVM_LOG_RLP]
    add     x5, sp, #96
    bl      SYM(mako_evm_bridge_encode_logs)
    cbnz    x0, .Lbet_ret
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_evm_bridge_sync_out)
    cbnz    x0, .Lbet_ret
    mov     x0, x21
    ldr     x1, [sp, #80]
    mov     x2, x25
    bl      SYM(mako_evm_bridge_calc_da)
    mov     x26, x0                 /* da_fp */
    ldr     x0, [x21, #EBC_HDR]
    bl      SYM(mako_evm_bridge_hdr_base_fee)
    mov     x3, x0                  /* base_fee */
    mov     x0, x22
    add     x1, sp, #464
    add     x2, sp, #96
    mov     x4, x25
    mov     x5, x26
    bl      SYM(mako_evm_bridge_fill_out)
    mov     x0, #MAKO_OK
.Lbet_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #848
    ret
FN_END mako_evm_bridge_exec_tx_core

/* i64 mako_evm_bridge_exec_tx(
 *     MakoStateDb *db, const MakoTx *tx, const MakoEvmBridgeCtx *ctx,
 *     MakoEvmBridgeOut *out) -> MAKO_OK or err. */
FN_BEGIN mako_evm_bridge_exec_tx
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x4, [x2, #EBC_ARENA]
    bl      SYM(mako_evm_bridge_exec_tx_core)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_bridge_exec_tx

/* void mako_evm_bridge_build_receipt(
 *     MakoReceipt *rcpt, u64 tx_type, u64 cum_gas, const MakoEvmBridgeOut *ebo,
 *     u64 dep_flags, u64 dep_nonce, u64 dep_ver).
 * Builds canonical EIP-2718 or OP Stack deposit receipt carrying status, RLP logs, and bloom. */
FN_BEGIN mako_evm_bridge_build_receipt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    stp     x6, xzr, [sp, #-16]!
    mov     x1, #RECEIPT_SIZE
    bl      SYM(mako_bytes_zero)
    ldp     x6, xzr, [sp], #16
    stp     x20, x23, [x19, #RECEIPT_TX_TYPE]
    ldr     x9, [x22, #EBO_STATUS]
    stp     x9, x21, [x19, #RECEIPT_STATUS]
    stp     x24, x6, [x19, #RECEIPT_DEP_NONCE]
    ldp     x9, x10, [x22, #EBO_LOGS_PTR]
    stp     x9, x10, [x19, #RECEIPT_LOGS]
    add     x0, x19, #RECEIPT_BLOOM
    add     x1, x22, #EBO_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_copy)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_bridge_build_receipt

/* void mako_evm_bridge_dep_rcpt_meta(u64 tx_flags, u64 upg_id, u64 *out_flags, u64 *out_ver).
 * Computes OP Stack deposit receipt flags and version (Regolith+/Canyon+). */
FN_BEGIN mako_evm_bridge_dep_rcpt_meta
    mov     x9, #RECEIPT_FLAG_STATUS
    mov     x10, #0
    tbnz    x0, #2, .Ldrm_store
    cmp     x1, #MAKO_UPG_REGOLITH
    b.lo    .Ldrm_store
    orr     x9, x9, #RECEIPT_FLAG_DEP_NONCE
    cmp     x1, #MAKO_UPG_CANYON
    b.lo    .Ldrm_store
    orr     x9, x9, #RECEIPT_FLAG_DEP_VER
    mov     x10, #1
.Ldrm_store:
    str     x9, [x2]
    str     x10, [x3]
    ret
FN_END mako_evm_bridge_dep_rcpt_meta

/* void mako_evm_bridge_accrue_blk_normal(
 *     MakoBlockOut *out, const MakoHeader *hdr, const MakoEvmBridgeOut *ebo, u64 raw_len).
 * Updates block gas, bytes, DA footprint, user count, and OP Stack revenue accumulators. */
FN_BEGIN mako_evm_bridge_accrue_blk_normal
    ldr     x9, [x2, #EBO_GAS_USED]
    ldr     x10, [x0, #BOUT_CUM_GAS]
    add     x10, x10, x9
    str     x10, [x0, #BOUT_CUM_GAS]
    ldr     x10, [x0, #BOUT_CUM_BYTES]
    add     x10, x10, x3
    str     x10, [x0, #BOUT_CUM_BYTES]
    ldr     x10, [x0, #BOUT_CUM_DA_FOOTPRINT]
    ldr     x11, [x2, #EBO_DA_FOOTPRINT]
    adds    x10, x10, x11
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #BOUT_CUM_DA_FOOTPRINT]
    ldr     x10, [x0, #BOUT_USER_TX_COUNT]
    add     x10, x10, #1
    str     x10, [x0, #BOUT_USER_TX_COUNT]
    ldr     x11, [x2, #EBO_EFF_TIP]
    mul     x12, x9, x11
    ldr     x10, [x0, #BOUT_TOTAL_PRIO_FEES]
    adds    x10, x10, x12
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #BOUT_TOTAL_PRIO_FEES]
    ldr     x11, [x1, #HDR_BASE_FEE]
    mul     x12, x9, x11
    ldr     x10, [x0, #BOUT_TOTAL_BASE_FEES]
    adds    x10, x10, x12
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #BOUT_TOTAL_BASE_FEES]
    ldr     x11, [x2, #EBO_L1_FEE]
    ldr     x10, [x0, #BOUT_TOTAL_L1_FEES]
    adds    x10, x10, x11
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #BOUT_TOTAL_L1_FEES]
    ldr     x11, [x2, #EBO_OP_FEE]
    ldr     x10, [x0, #BOUT_TOTAL_OP_FEES]
    adds    x10, x10, x11
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #BOUT_TOTAL_OP_FEES]
    ret
FN_END mako_evm_bridge_accrue_blk_normal

/* void mako_evm_bridge_fill_ctx_blk(
 *     MakoEvmBridgeCtx *ctx, const MakoHeader *hdr, const MakoBlockCfg *cfg,
 *     const u8 *raw_ptr, u64 raw_len, const MakoPayloadScratch *scr). */
FN_BEGIN mako_evm_bridge_fill_ctx_blk
    str     x1, [x0, #EBC_HDR]
    stp     x3, x4, [x0, #EBC_RAW_PTR]
    ldr     x9, [x2, #BCFG_L1_FEE_PARAMS]
    ldr     x10, [x5, #PSCR_FLZ_HTAB]
    stp     x9, x10, [x0, #EBC_L1_PARAMS]
    ldr     x9, [x2, #BCFG_CHAIN_ID]
    ldr     x10, [x2, #BCFG_UPG_ID]
    stp     x9, x10, [x0, #EBC_CHAIN_ID]
    ldr     x9, [x2, #BCFG_FLAGS]
    ubfx    x9, x9, #2, #1          /* BLK_F_JOVIAN_DA -> EBC_F_JOVIAN_DA */
    ldr     x10, [x2, #BCFG_EVM_ARENA]
    stp     x9, x10, [x0, #EBC_FLAGS]
    str     xzr, [x0, #EBC_RESERVED]
    ret
FN_END mako_evm_bridge_fill_ctx_blk

/* i64 mako_block_exec_normal_evm(
 *     MakoStateDb *db, const MakoHeader *hdr, MakoBlockOut *out, const MakoBlockCfg *cfg,
 *     const Slice *raw_sl, const MakoTx *tx, const MakoPayloadScratch *scr) -> MAKO_OK | err.
 * Full EVM normal-tx execution, fee accrual, and canonical receipt + bloom recording. */
FN_BEGIN mako_block_exec_normal_evm
    sub     sp, sp, #800
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..159]: ctx(80B), [sp,#160..479]: ebo(320B), [sp,#480..799]: rcpt(320B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x4                 /* raw_sl */
    mov     x23, x5                 /* tx */
    mov     x24, x6                 /* scr */
    mov     x25, x3                 /* cfg */
    add     x0, sp, #80
    mov     x1, x20
    mov     x2, x25
    ldp     x3, x4, [x22, #SLICE_PTR]
    mov     x5, x24
    bl      SYM(mako_evm_bridge_fill_ctx_blk)
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #80
    add     x3, sp, #160
    bl      SYM(mako_evm_bridge_exec_tx)
    cbnz    x0, .Lbene_ret
    mov     x0, x21
    mov     x1, x20
    add     x2, sp, #160
    ldr     x3, [x22, #SLICE_LEN]
    bl      SYM(mako_evm_bridge_accrue_blk_normal)
    add     x0, sp, #480
    ldr     x1, [x23, #TX_TYPE]
    ldr     x2, [x21, #BOUT_CUM_GAS]
    add     x3, sp, #160
    mov     x4, #RECEIPT_FLAG_STATUS
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_evm_bridge_build_receipt)
    mov     x0, x21
    add     x1, sp, #480
    mov     x2, x24
    bl      SYM(mako_block_record_receipt)
.Lbene_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #800
    ret
FN_END mako_block_exec_normal_evm

/* i64 mako_block_exec_deposit_evm(
 *     MakoStateDb *db, const MakoHeader *hdr, MakoBlockOut *out, const MakoBlockCfg *cfg,
 *     const MakoTx *tx, u64 raw_len, const MakoPayloadScratch *scr)
 *     -> 0=done, 1=fallback to legacy deposit path, <0=err. */
FN_BEGIN mako_block_exec_deposit_evm
    ldr     x9, [x4, #TX_FLAGS]
    tbz     x9, #2, .Lbede_run
    ldr     x10, [x3, #BCFG_UPG_ID]
    cmp     x10, #MAKO_UPG_REGOLITH
    b.lo    .Lbede_fallback
.Lbede_run:
    sub     sp, sp, #816
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..95]: {dep_flags, dep_ver}, [sp,#96..175]: ctx(80B),
     * [sp,#176..495]: ebo(320B), [sp,#496..815]: rcpt(320B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* cfg */
    mov     x23, x4                 /* tx */
    mov     x24, x5                 /* raw_len */
    mov     x25, x6                 /* scr */
    add     x1, x23, #TX_FROM
    bl      SYM(mako_evm_bridge_read_nonce)
    mov     x26, x0                 /* old_nonce */
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x22
    mov     x3, #0
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_evm_bridge_fill_ctx_blk)
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #96
    add     x3, sp, #176
    bl      SYM(mako_evm_bridge_exec_tx)
    cbnz    x0, .Lbede_ret
    ldr     x9, [sp, #(176 + EBO_GAS_USED)]
    ldr     x10, [x21, #BOUT_CUM_GAS]
    add     x10, x10, x9
    str     x10, [x21, #BOUT_CUM_GAS]
    ldr     x11, [x21, #BOUT_CUM_BYTES]
    add     x11, x11, x24
    str     x11, [x21, #BOUT_CUM_BYTES]
    ldr     x12, [x21, #BOUT_DEP_COUNT]
    add     x12, x12, #1
    str     x12, [x21, #BOUT_DEP_COUNT]
    ldr     x0, [x23, #TX_FLAGS]
    ldr     x1, [x22, #BCFG_UPG_ID]
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_evm_bridge_dep_rcpt_meta)
    add     x0, sp, #496
    mov     x1, #MAKO_TX_DEPOSIT
    ldr     x2, [x21, #BOUT_CUM_GAS]
    add     x3, sp, #176
    ldp     x4, x6, [sp, #80]
    mov     x5, x26
    bl      SYM(mako_evm_bridge_build_receipt)
    mov     x0, x21
    add     x1, sp, #496
    mov     x2, x25
    bl      SYM(mako_block_record_receipt)
.Lbede_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #816
    ret
.Lbede_fallback:
    mov     x0, #1
    ret
FN_END mako_block_exec_deposit_evm

/* void mako_evm_bridge_accrue_pay_pool(
 *     MakoPayloadOut *out, const MakoHeader *hdr, const MakoEvmBridgeOut *ebo, u64 raw_len).
 * Updates payload gas, bytes, DA footprint, pool count, and OP Stack revenue accumulators. */
FN_BEGIN mako_evm_bridge_accrue_pay_pool
    ldr     x9, [x2, #EBO_GAS_USED]
    ldr     x10, [x0, #POUT_CUM_GAS]
    add     x10, x10, x9
    str     x10, [x0, #POUT_CUM_GAS]
    ldr     x10, [x0, #POUT_CUM_BYTES]
    add     x10, x10, x3
    str     x10, [x0, #POUT_CUM_BYTES]
    ldr     x10, [x0, #POUT_CUM_DA_FOOTPRINT]
    ldr     x11, [x2, #EBO_DA_FOOTPRINT]
    adds    x10, x10, x11
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #POUT_CUM_DA_FOOTPRINT]
    ldr     x10, [x0, #POUT_POOL_INCLUDED]
    add     x10, x10, #1
    str     x10, [x0, #POUT_POOL_INCLUDED]
    ldr     x11, [x2, #EBO_EFF_TIP]
    mul     x12, x9, x11
    ldr     x10, [x0, #POUT_TOTAL_PRIO_FEES]
    adds    x10, x10, x12
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #POUT_TOTAL_PRIO_FEES]
    ldr     x11, [x1, #HDR_BASE_FEE]
    mul     x12, x9, x11
    ldr     x10, [x0, #POUT_TOTAL_BASE_FEES]
    adds    x10, x10, x12
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #POUT_TOTAL_BASE_FEES]
    ldr     x11, [x2, #EBO_L1_FEE]
    ldr     x10, [x0, #POUT_TOTAL_L1_FEES]
    adds    x10, x10, x11
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #POUT_TOTAL_L1_FEES]
    ldr     x11, [x2, #EBO_OP_FEE]
    ldr     x10, [x0, #POUT_TOTAL_OP_FEES]
    adds    x10, x10, x11
    csinv   x10, x10, xzr, cc
    str     x10, [x0, #POUT_TOTAL_OP_FEES]
    ret
FN_END mako_evm_bridge_accrue_pay_pool

/* void mako_evm_bridge_fill_ctx_pay(
 *     MakoEvmBridgeCtx *ctx, const MakoHeader *hdr, const MakoPayloadAttrs *attrs,
 *     const u8 *raw_ptr, u64 raw_len, const MakoPayloadScratch *scr). */
FN_BEGIN mako_evm_bridge_fill_ctx_pay
    str     x1, [x0, #EBC_HDR]
    stp     x3, x4, [x0, #EBC_RAW_PTR]
    ldr     x9, [x2, #PATTR_L1_FEE_PARAMS]
    ldr     x10, [x5, #PSCR_FLZ_HTAB]
    stp     x9, x10, [x0, #EBC_L1_PARAMS]
    ldr     x9, [x2, #PATTR_CHAIN_ID]
    ldr     x10, [x2, #PATTR_UPG_ID]
    stp     x9, x10, [x0, #EBC_CHAIN_ID]
    ldr     x9, [x2, #PATTR_FLAGS]
    ubfx    x9, x9, #2, #1          /* PATTR_F_JOVIAN_DA -> EBC_F_JOVIAN_DA */
    ldr     x10, [x2, #PATTR_EVM_ARENA]
    stp     x9, x10, [x0, #EBC_FLAGS]
    str     xzr, [x0, #EBC_RESERVED]
    ret
FN_END mako_evm_bridge_fill_ctx_pay

/* i64 mako_evm_bridge_map_pool_err(i64 err) -> PAYLOAD_TX_SKIP_* or fatal <0 err. */
FN_BEGIN mako_evm_bridge_map_pool_err
    cmn     x0, #(-MAKO_ERR_UNDERFLOW)
    b.eq    .Lmpe_bal
    cmn     x0, #(-MAKO_ERR_OUT_OF_GAS)
    b.eq    .Lmpe_gas
    cmn     x0, #(-MAKO_ERR_INVALID)
    b.eq    .Lmpe_fee
    ret
.Lmpe_bal:
    mov     x0, #PAYLOAD_TX_SKIP_BAL
    ret
.Lmpe_gas:
    mov     x0, #PAYLOAD_TX_SKIP_GAS
    ret
.Lmpe_fee:
    mov     x0, #PAYLOAD_TX_SKIP_FEE
    ret
FN_END mako_evm_bridge_map_pool_err

/* i64 mako_payload_exec_pool_evm(
 *     MakoStateDb *db, MakoHeader *hdr, MakoPayloadOut *out, const MakoPayloadAttrs *attrs,
 *     const MakoTx *tx, const Slice *raw_sl, const MakoPayloadScratch *scr)
 *     -> PAYLOAD_TX_OK | PAYLOAD_TX_SKIP_* | <0 err. */
FN_BEGIN mako_payload_exec_pool_evm
    sub     sp, sp, #800
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..159]: ctx(80B), [sp,#160..479]: ebo(320B), [sp,#480..799]: rcpt(320B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* attrs */
    mov     x23, x4                 /* tx */
    mov     x24, x5                 /* raw_sl */
    mov     x25, x6                 /* scr */
    add     x0, sp, #80
    mov     x1, x20
    mov     x2, x22
    ldp     x3, x4, [x24, #SLICE_PTR]
    mov     x5, x25
    bl      SYM(mako_evm_bridge_fill_ctx_pay)
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #80
    add     x3, sp, #160
    bl      SYM(mako_evm_bridge_exec_tx)
    cbnz    x0, .Lpepe_err
    mov     x0, x21
    mov     x1, x20
    add     x2, sp, #160
    ldr     x3, [x24, #SLICE_LEN]
    bl      SYM(mako_evm_bridge_accrue_pay_pool)
    add     x0, sp, #480
    ldr     x1, [x23, #TX_TYPE]
    ldr     x2, [x21, #POUT_CUM_GAS]
    add     x3, sp, #160
    mov     x4, #RECEIPT_FLAG_STATUS
    mov     x5, #0
    mov     x6, #0
    bl      SYM(mako_evm_bridge_build_receipt)
    mov     x0, x21
    mov     x1, x20
    add     x2, sp, #480
    ldp     x3, x4, [x24, #SLICE_PTR]
    mov     x5, x25
    bl      SYM(mako_payload_record_receipt)
    b       .Lpepe_ret
.Lpepe_err:
    bl      SYM(mako_evm_bridge_map_pool_err)
.Lpepe_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #800
    ret
FN_END mako_payload_exec_pool_evm

/* i64 mako_payload_exec_deposit_evm(
 *     MakoStateDb *db, MakoHeader *hdr, MakoPayloadOut *out, const MakoPayloadAttrs *attrs,
 *     const MakoTx *tx, const Slice *raw_sl, const MakoPayloadScratch *scr)
 *     -> 0=done, 1=fallback to legacy deposit path, <0=err. */
FN_BEGIN mako_payload_exec_deposit_evm
    ldr     x9, [x4, #TX_FLAGS]
    tbz     x9, #2, .Lpede_run
    ldr     x10, [x3, #PATTR_UPG_ID]
    cmp     x10, #MAKO_UPG_REGOLITH
    b.lo    .Lpede_fallback
.Lpede_run:
    sub     sp, sp, #816
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..95]: {dep_flags, dep_ver}, [sp,#96..175]: ctx(80B),
     * [sp,#176..495]: ebo(320B), [sp,#496..815]: rcpt(320B) */
    mov     x19, x0                 /* db */
    mov     x20, x1                 /* hdr */
    mov     x21, x2                 /* out */
    mov     x22, x3                 /* attrs */
    mov     x23, x4                 /* tx */
    mov     x24, x5                 /* raw_sl */
    mov     x25, x6                 /* scr */
    add     x1, x23, #TX_FROM
    bl      SYM(mako_evm_bridge_read_nonce)
    mov     x26, x0                 /* old_nonce */
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x22
    ldp     x3, x4, [x24, #SLICE_PTR]
    mov     x5, x25
    bl      SYM(mako_evm_bridge_fill_ctx_pay)
    mov     x0, x19
    mov     x1, x23
    add     x2, sp, #96
    add     x3, sp, #176
    bl      SYM(mako_evm_bridge_exec_tx)
    cbnz    x0, .Lpede_ret
    ldr     x9, [sp, #(176 + EBO_GAS_USED)]
    ldr     x10, [x21, #POUT_CUM_GAS]
    add     x10, x10, x9
    str     x10, [x21, #POUT_CUM_GAS]
    ldr     x11, [x21, #POUT_CUM_BYTES]
    ldr     x12, [x24, #SLICE_LEN]
    add     x11, x11, x12
    str     x11, [x21, #POUT_CUM_BYTES]
    ldr     x12, [x21, #POUT_DEP_INCLUDED]
    add     x12, x12, #1
    str     x12, [x21, #POUT_DEP_INCLUDED]
    ldr     x0, [x23, #TX_FLAGS]
    ldr     x1, [x22, #PATTR_UPG_ID]
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_evm_bridge_dep_rcpt_meta)
    add     x0, sp, #496
    mov     x1, #MAKO_TX_DEPOSIT
    ldr     x2, [x21, #POUT_CUM_GAS]
    add     x3, sp, #176
    ldp     x4, x6, [sp, #80]
    mov     x5, x26
    bl      SYM(mako_evm_bridge_build_receipt)
    mov     x0, x21
    mov     x1, x20
    add     x2, sp, #496
    ldp     x3, x4, [x24, #SLICE_PTR]
    mov     x5, x25
    bl      SYM(mako_payload_record_receipt)
.Lpede_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #816
    ret
.Lpede_fallback:
    mov     x0, #1
    ret
FN_END mako_payload_exec_deposit_evm
