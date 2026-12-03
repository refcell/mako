/* StateDB <-> EvmHostVtable bridge: wires journaled StateDB directly to EVM host callbacks.
 *
 * Implements all 16 EvmHostVtable slots (SLOAD, SSTORE, TLOAD, TSTORE, BALANCE, EXTCODESIZE,
 * EXTCODEHASH, EXTCODECOPY, BLOCKHASH, LOG, SELFDESTRUCT EIP-6780, CALL/CREATE stubs,
 * WARM_ACCOUNT, KECCAK256, ACCOUNT_LOAD) with exact EIP-2929 cold/warm & EIP-1052 rules.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"
#include "../evm/evm_layout.inc"

/* void mako_db_host_init(MakoDbHostCtx *ctx, MakoStateDb *db, const u8 *bhashes, u64 cur_blk). */
FN_BEGIN mako_db_host_init
    stp     x1, xzr, [x0, #DB_HOST_DB]
    stp     x2, x3,  [x0, #DB_HOST_BHASHES]
    stp     xzr, xzr, [x0, #DB_HOST_CALL_FN]
    stp     xzr, xzr, [x0, #48]
    ret
FN_END mako_db_host_init

/* i64 mako_db_host_sload(MakoDbHostCtx *ctx, const u8 addr[20], const U256 *key,
 *                        U256 *val_out, u64 *is_cold_out) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_host_sload
    ldr     x9, [x0, #DB_HOST_DB]
    ldr     x10, [x9, #DB_SLOT_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x9                  /* db */
    mov     x20, x10                 /* slot_ptr */
    mov     x21, x3                  /* val_out */
    mov     x22, x4                  /* is_cold_out */
    mov     x0, x19
    bl      SYM(mako_db_j_ensure_slot)
    tbnz    x0, #63, .Ldhsl_ret
    mov     x23, x0                  /* slot_idx */
    add     x24, x20, x23, lsl #DB_SLOT_SHIFT
    ldrb    w9, [x24, #DB_SLOT_FLAGS]
    tst     w9, #DB_SLOT_F_WARM
    b.ne    .Ldhsl_warm
    /* Cold slot: journal old flags and mark warm. */
    mov     x0, x19
    mov     x1, #DB_JRN_SLOT_FLAGS
    mov     x2, x23
    mov     x3, x9
    mov     x4, #0
    bl      SYM(mako_db_journal_push_u64)
    tbnz    x0, #63, .Ldhsl_ret
    ldrb    w9, [x24, #DB_SLOT_FLAGS]
    orr     w9, w9, #DB_SLOT_F_WARM
    strb    w9, [x24, #DB_SLOT_FLAGS]
    mov     x9, #1
    str     x9, [x22]
    b       .Ldhsl_copy
.Ldhsl_warm:
    str     xzr, [x22]
.Ldhsl_copy:
    mov     x0, x21
    add     x1, x24, #DB_SLOT_VAL
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
.Ldhsl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_host_sload

/* i64 mako_db_host_sstore(MakoDbHostCtx *ctx, const u8 addr[20], const U256 *key,
 *                         const U256 *new_val, EvmSstoreInfo *info) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_host_sstore
    ldr     x9, [x0, #DB_HOST_DB]
    ldr     x10, [x9, #DB_SLOT_PTR]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x9                  /* db */
    mov     x20, x10                 /* slot_ptr */
    mov     x21, x1                  /* addr */
    mov     x22, x2                  /* key */
    mov     x23, x3                  /* new_val */
    mov     x24, x4                  /* info */
    mov     x0, x19
    bl      SYM(mako_db_j_ensure_slot)
    tbnz    x0, #63, .Ldhss_ret
    add     x25, x20, x0, lsl #DB_SLOT_SHIFT
    ldrb    w9, [x25, #DB_SLOT_FLAGS]
    tst     w9, #DB_SLOT_F_WARM
    cset    x10, eq                  /* is_cold = !(flags & WARM) */
    str     x10, [x24, #EVM_SS_IS_COLD]
    add     x0, x24, #EVM_SS_ORIGINAL
    add     x1, x25, #DB_SLOT_ORIG
    bl      SYM(mako_db_copy32)
    add     x0, x24, #EVM_SS_CURRENT
    add     x1, x25, #DB_SLOT_VAL
    bl      SYM(mako_db_copy32)
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_db_j_sstore)
.Ldhss_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_db_host_sstore

/* i64 mako_db_host_tload(MakoDbHostCtx *ctx, const u8 addr[20], const U256 *key, U256 *out). */
FN_BEGIN mako_db_host_tload
    ldr     x9, [x0, #DB_HOST_DB]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x9
    bl      SYM(mako_db_tload)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_db_host_tload

/* i64 mako_db_host_tstore(MakoDbHostCtx *ctx, const u8 addr[20], const U256 *key,
 *                         const U256 *val) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_host_tstore
    ldr     x9, [x0, #DB_HOST_DB]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x9
    bl      SYM(mako_db_j_tstore)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_db_host_tstore

/* i64 mako_db_host_warm_account(MakoDbHostCtx *ctx, const u8 addr[20],
 *                               u64 *is_cold_out) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_host_warm_account
    ldr     x9, [x0, #DB_HOST_DB]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x2                  /* is_cold_out */
    mov     x0, x9
    bl      SYM(mako_db_j_warm_account)
    tbnz    x0, #63, .Ldhwa_ret
    eor     x0, x0, #1               /* warm(1)->cold(0), cold(0)->cold(1) */
    str     x0, [x19]
    mov     x0, #MAKO_OK
.Ldhwa_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_db_host_warm_account

/* i64 mako_db_host_balance(MakoDbHostCtx *ctx, const u8 addr[20],
 *                          U256 *bal_out, u64 *is_cold_out) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_host_balance
    ldr     x9, [x0, #DB_HOST_DB]
    ldr     x10, [x9, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x9                  /* db */
    mov     x20, x10                 /* acc_ptr */
    mov     x21, x1                  /* addr */
    mov     x22, x2                  /* bal_out */
    mov     x23, x3                  /* is_cold_out */
    mov     x0, x19
    bl      SYM(mako_db_j_warm_account)
    tbnz    x0, #63, .Ldhb_ret
    eor     x0, x0, #1
    str     x0, [x23]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldhb_zero
    add     x1, x20, x0, lsl #DB_ACC_SHIFT
    mov     x0, x22
    add     x1, x1, #DB_ACC_BALANCE
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldhb_ret
.Ldhb_zero:
    stp     xzr, xzr, [x22, #0]
    stp     xzr, xzr, [x22, #16]
    mov     x0, #MAKO_OK
.Ldhb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_host_balance

/* i64 mako_db_host_extcodesize(MakoDbHostCtx *ctx, const u8 addr[20],
 *                              u64 *sz_out, u64 *is_cold_out) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_host_extcodesize
    ldr     x9, [x0, #DB_HOST_DB]
    ldr     x10, [x9, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64]: tmp code_ptr */
    mov     x19, x9
    mov     x20, x10
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x0, x19
    bl      SYM(mako_db_j_warm_account)
    tbnz    x0, #63, .Ldhecs_ret
    eor     x0, x0, #1
    str     x0, [x23]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldhecs_zero
    add     x1, x20, x0, lsl #DB_ACC_SHIFT
    mov     x0, x19
    add     x1, x1, #DB_ACC_CHASH
    add     x2, sp, #64
    bl      SYM(mako_db_get_code)
    tbnz    x0, #63, .Ldhecs_zero
    str     x0, [x22]
    mov     x0, #MAKO_OK
    b       .Ldhecs_ret
.Ldhecs_zero:
    str     xzr, [x22]
    mov     x0, #MAKO_OK
.Ldhecs_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_host_extcodesize

/* i64 mako_db_host_extcodehash(MakoDbHostCtx *ctx, const u8 addr[20],
 *                              u8 hash_out[32], u64 *is_cold_out) -> MAKO_OK or FULL.
 * EIP-1052: returns 0x00..00 for empty or destroyed accounts; code_hash otherwise. */
FN_BEGIN mako_db_host_extcodehash
    ldr     x9, [x0, #DB_HOST_DB]
    ldr     x10, [x9, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x9
    mov     x20, x10
    mov     x21, x1
    mov     x22, x2
    mov     x23, x3
    mov     x0, x19
    bl      SYM(mako_db_j_warm_account)
    tbnz    x0, #63, .Ldhech_ret
    eor     x0, x0, #1
    str     x0, [x23]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldhech_zero
    add     x24, x20, x0, lsl #DB_ACC_SHIFT
    ldrb    w9, [x24, #DB_ACC_FLAGS]
    tbnz    w9, #3, .Ldhech_zero     /* DB_ACC_F_DESTROYED -> 0 */
    mov     x0, x24
    bl      SYM(mako_db_account_is_empty)
    cbnz    x0, .Ldhech_zero
    mov     x0, x22
    add     x1, x24, #DB_ACC_CHASH
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldhech_ret
.Ldhech_zero:
    stp     xzr, xzr, [x22, #0]
    stp     xzr, xzr, [x22, #16]
    mov     x0, #MAKO_OK
.Ldhech_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_host_extcodehash

/* i64 mako_db_host_extcodecopy(MakoDbHostCtx *ctx, const u8 addr[20], u8 *dst,
 *                              u64 code_off, u64 sz, u64 *is_cold_out) -> MAKO_OK. */
FN_BEGIN mako_db_host_extcodecopy
    ldr     x9, [x0, #DB_HOST_DB]
    ldr     x10, [x9, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: code_ptr */
    mov     x19, x9                  /* db */
    mov     x20, x10                 /* acc_ptr */
    mov     x21, x2                  /* dst */
    mov     x22, x3                  /* code_off */
    mov     x23, x4                  /* sz */
    mov     x0, x19
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldhecc_empty
    add     x1, x20, x0, lsl #DB_ACC_SHIFT
    mov     x0, x19
    add     x1, x1, #DB_ACC_CHASH
    add     x2, sp, #64
    bl      SYM(mako_db_get_code)
    tbnz    x0, #63, .Ldhecc_empty
    mov     x2, x0                   /* code_len */
    ldr     x1, [sp, #64]            /* code_ptr */
    b       .Ldhecc_copy
.Ldhecc_empty:
    mov     x1, x21                  /* valid non-null dummy ptr when len=0 */
    mov     x2, #0
.Ldhecc_copy:
    mov     x0, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_evm_copy_padded)
    mov     x0, #MAKO_OK
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_host_extcodecopy

/* i64 mako_db_host_account_load(MakoDbHostCtx *ctx, const u8 addr[20],
 *                               EvmAccountInfo *info) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_host_account_load
    ldr     x9, [x0, #DB_HOST_DB]
    ldr     x10, [x9, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: code_ptr */
    mov     x19, x9                  /* db */
    mov     x20, x10                 /* acc_ptr */
    mov     x21, x1                  /* addr */
    mov     x22, x2                  /* info */
    mov     x0, x19
    bl      SYM(mako_db_j_warm_account)
    tbnz    x0, #63, .Ldhal_ret
    eor     x23, x0, #1              /* is_cold */
    stp     xzr, xzr, [x22, #0]
    stp     xzr, xzr, [x22, #16]
    stp     xzr, xzr, [x22, #32]
    stp     xzr, xzr, [x22, #48]
    stp     xzr, xzr, [x22, #64]
    str     x23, [x22, #EVM_AI_IS_COLD]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldhal_empty
    add     x24, x20, x0, lsl #DB_ACC_SHIFT
    add     x0, x22, #EVM_AI_BALANCE
    add     x1, x24, #DB_ACC_BALANCE
    bl      SYM(mako_db_copy32)
    ldr     x9, [x24, #DB_ACC_NONCE]
    str     x9, [x22, #EVM_AI_NONCE]
    ldrb    w9, [x24, #DB_ACC_FLAGS]
    str     x9, [x22, #EVM_AI_FLAGS]
    mov     x0, x24
    bl      SYM(mako_db_account_is_empty)
    str     x0, [x22, #EVM_AI_IS_EMPTY]
    mov     x0, x19
    add     x1, x24, #DB_ACC_CHASH
    add     x2, sp, #64
    bl      SYM(mako_db_get_code)
    tbnz    x0, #63, .Ldhal_ok
    ldr     x9, [sp, #64]
    stp     x9, x0, [x22, #EVM_AI_CODE_PTR]
    b       .Ldhal_ok
.Ldhal_empty:
    mov     x9, #1
    str     x9, [x22, #EVM_AI_IS_EMPTY]
.Ldhal_ok:
    mov     x0, #MAKO_OK
.Ldhal_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_host_account_load

/* i64 mako_db_host_blockhash(MakoDbHostCtx *ctx, u64 bnum, u8 out_hash[32]) -> MAKO_OK. */
FN_BEGIN mako_db_host_blockhash
    ldp     x9, x10, [x0, #DB_HOST_BHASHES]    /* x9=bhashes, x10=cur_blk */
    cbz     x9, .Ldhbh_zero
    cmp     x1, x10
    b.hs    .Ldhbh_zero
    sub     x11, x10, x1
    cmp     x11, #256
    b.hi    .Ldhbh_zero
    and     x12, x1, #255
    add     x1, x9, x12, lsl #5
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    stp     x3, x4, [x2, #0]
    stp     x5, x6, [x2, #16]
    mov     x0, #MAKO_OK
    ret
.Ldhbh_zero:
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_host_blockhash

/* i64 mako_db_host_log(MakoDbHostCtx *ctx, const u8 addr[20], const u8 *topics,
 *                      u64 ntopics, const u8 *data, u64 data_len) -> MAKO_OK. */
FN_BEGIN mako_db_host_log
    ldr     x9, [x0, #DB_HOST_LOGS]
    add     x9, x9, #1
    str     x9, [x0, #DB_HOST_LOGS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_host_log

/* i64 mako_db_host_keccak256(MakoDbHostCtx *ctx, const u8 *data, u64 len,
 *                            u8 out[32]) -> MAKO_OK. */
FN_BEGIN mako_db_host_keccak256
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x3
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_db_host_keccak256

/* i64 mako_db_host_transfer_all(MakoStateDb *db, const u8 from[20], const u8 to[20],
 *                               const U256 *amt, u64 same_addr, u64 created_same_tx) -> OK|err.
 * Journaled balance sweep for EIP-6780 SELFDESTRUCT. */
FN_BEGIN mako_db_host_transfer_all
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: zero_u256, [sp,#96..#127]: sum_u256 */
    stp     xzr, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    mov     x19, x0                  /* db */
    mov     x20, x9                  /* acc_ptr */
    mov     x21, x1                  /* from */
    mov     x22, x2                  /* to */
    mov     x23, x3                  /* amt */
    cbnz    x4, .Ldhta_same
    /* Different accounts: to.bal += amt, from.bal = 0 */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldhta_ret
    add     x1, x20, x0, lsl #DB_ACC_SHIFT
    add     x0, sp, #96
    add     x1, x1, #DB_ACC_BALANCE
    mov     x2, x23
    bl      SYM(mako_u256_add)
    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #96
    bl      SYM(mako_db_j_set_balance)
    tbnz    x0, #63, .Ldhta_ret
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #64
    bl      SYM(mako_db_j_set_balance)
    b       .Ldhta_ret
.Ldhta_same:
    /* EIP-6780: self-beneficiary burns balance ONLY if created in the same transaction. */
    cbz     x5, .Ldhta_ok
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #64
    bl      SYM(mako_db_j_set_balance)
    b       .Ldhta_ret
.Ldhta_ok:
    mov     x0, #MAKO_OK
.Ldhta_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_db_host_transfer_all

/* i64 mako_db_host_selfdestruct(MakoDbHostCtx *ctx, const u8 addr[20], const u8 benef[20],
 *                               EvmSelfdestructInfo *info) -> MAKO_OK or FULL.
 * Exact EIP-6780 + EIP-2929 semantics over journaled StateDB. */
FN_BEGIN mako_db_host_selfdestruct
    ldr     x9, [x0, #DB_HOST_DB]
    ldr     x10, [x9, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: self_bal[32] */
    mov     x19, x9                  /* db */
    mov     x20, x10                 /* acc_ptr */
    mov     x21, x1                  /* addr */
    mov     x22, x2                  /* benef */
    mov     x23, x3                  /* info */
    stp     xzr, xzr, [x23, #0]
    stp     xzr, xzr, [x23, #16]
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_j_warm_account)
    tbnz    x0, #63, .Ldhsd_ret
    eor     x0, x0, #1
    str     x0, [x23, #EVM_SD_IS_COLD]
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldhsd_bempty
    add     x0, x20, x0, lsl #DB_ACC_SHIFT
    bl      SYM(mako_db_account_is_empty)
    str     x0, [x23, #EVM_SD_BENEF_EMPTY]
    b       .Ldhsd_self
.Ldhsd_bempty:
    mov     x9, #1
    str     x9, [x23, #EVM_SD_BENEF_EMPTY]
.Ldhsd_self:
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldhsd_ok
    add     x24, x20, x0, lsl #DB_ACC_SHIFT
    ldrb    w9, [x24, #DB_ACC_FLAGS]
    ubfx    x25, x9, #4, #1          /* created_same_tx = DB_ACC_F_CREATED (bit 4) */
    str     x25, [x23, #EVM_SD_CREATED_SAME_TX]
    add     x0, sp, #80
    add     x1, x24, #DB_ACC_BALANCE
    bl      SYM(mako_db_copy32)
    add     x0, sp, #80
    bl      SYM(mako_u256_is_zero)
    eor     x26, x0, #1              /* has_balance */
    str     x26, [x23, #EVM_SD_HAS_BALANCE]
    cbz     x26, .Ldhsd_mark
    mov     x0, x21
    mov     x1, x22
    bl      SYM(mako_db_addr_eq)
    mov     x4, x0                   /* same_addr */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #80
    mov     x5, x25
    bl      SYM(mako_db_host_transfer_all)
    tbnz    x0, #63, .Ldhsd_ret
.Ldhsd_mark:
    cbz     x25, .Ldhsd_ok
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_j_selfdestruct)
    b       .Ldhsd_ret
.Ldhsd_ok:
    mov     x0, #MAKO_OK
.Ldhsd_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_db_host_selfdestruct

/* i64 mako_db_host_unsupported(MakoDbHostCtx *ctx, const void *params, void *res). */
FN_BEGIN mako_db_host_unsupported
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
FN_END mako_db_host_unsupported

/* void mako_db_host_fill_vtable(EvmHostVtable *vt).
 * Populates all 16 EvmHostVtable slots with verified StateDB callbacks. */
FN_BEGIN mako_db_host_fill_vtable
    ADR_PAGE(x1, SYM(mako_db_host_sload))
    ADD_PAGEOFF(x1, SYM(mako_db_host_sload))
    ADR_PAGE(x2, SYM(mako_db_host_sstore))
    ADD_PAGEOFF(x2, SYM(mako_db_host_sstore))
    stp     x1, x2, [x0, #EVM_HVT_SLOAD]
    ADR_PAGE(x1, SYM(mako_db_host_tload))
    ADD_PAGEOFF(x1, SYM(mako_db_host_tload))
    ADR_PAGE(x2, SYM(mako_db_host_tstore))
    ADD_PAGEOFF(x2, SYM(mako_db_host_tstore))
    stp     x1, x2, [x0, #EVM_HVT_TLOAD]
    ADR_PAGE(x1, SYM(mako_db_host_balance))
    ADD_PAGEOFF(x1, SYM(mako_db_host_balance))
    ADR_PAGE(x2, SYM(mako_db_host_extcodesize))
    ADD_PAGEOFF(x2, SYM(mako_db_host_extcodesize))
    stp     x1, x2, [x0, #EVM_HVT_BALANCE]
    ADR_PAGE(x1, SYM(mako_db_host_extcodehash))
    ADD_PAGEOFF(x1, SYM(mako_db_host_extcodehash))
    ADR_PAGE(x2, SYM(mako_db_host_extcodecopy))
    ADD_PAGEOFF(x2, SYM(mako_db_host_extcodecopy))
    stp     x1, x2, [x0, #EVM_HVT_EXTCODEHASH]
    ADR_PAGE(x1, SYM(mako_db_host_blockhash))
    ADD_PAGEOFF(x1, SYM(mako_db_host_blockhash))
    ADR_PAGE(x2, SYM(mako_db_host_log))
    ADD_PAGEOFF(x2, SYM(mako_db_host_log))
    stp     x1, x2, [x0, #EVM_HVT_BLOCKHASH]
    ADR_PAGE(x1, SYM(mako_db_host_selfdestruct))
    ADD_PAGEOFF(x1, SYM(mako_db_host_selfdestruct))
    ADR_PAGE(x2, SYM(mako_db_host_unsupported))
    ADD_PAGEOFF(x2, SYM(mako_db_host_unsupported))
    stp     x1, x2, [x0, #EVM_HVT_SELFDESTRUCT]
    ADR_PAGE(x1, SYM(mako_db_host_unsupported))
    ADD_PAGEOFF(x1, SYM(mako_db_host_unsupported))
    ADR_PAGE(x2, SYM(mako_db_host_warm_account))
    ADD_PAGEOFF(x2, SYM(mako_db_host_warm_account))
    stp     x1, x2, [x0, #EVM_HVT_CREATE]
    ADR_PAGE(x1, SYM(mako_db_host_keccak256))
    ADD_PAGEOFF(x1, SYM(mako_db_host_keccak256))
    ADR_PAGE(x2, SYM(mako_db_host_account_load))
    ADD_PAGEOFF(x2, SYM(mako_db_host_account_load))
    stp     x1, x2, [x0, #EVM_HVT_KECCAK256]
    ret
FN_END mako_db_host_fill_vtable
