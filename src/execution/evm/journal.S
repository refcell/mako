/* Static-arena journaled EVM state, EIP-2929 access warming, EIP-1153 transient storage,
 * journaled SLOAD/SSTORE/TLOAD/TSTORE, and checkpoint/revert rollback. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* void mako_evm_u256_copy(U256 *dst, const U256 *src). Alias-safe 32-byte word copy. */
FN_BEGIN mako_evm_u256_copy
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_evm_u256_copy

/* void mako_evm_state_init(
 *     EvmState *st, void *accts, u64 acct_cap, void *slots, u64 slot_cap,
 *     void *trans, u64 trans_cap). */
FN_BEGIN mako_evm_state_init
    stp     x1, xzr, [x0, #0]
    stp     x2, x3,  [x0, #16]
    stp     xzr, x4, [x0, #32]
    stp     x5, xzr, [x0, #48]
    stp     x6, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    ret
FN_END mako_evm_state_init

/* void mako_evm_state_bind_journal(
 *     EvmState *st, void *jrn, u64 jrn_cap, void *logs, u64 log_cap). */
FN_BEGIN mako_evm_state_bind_journal
    stp     x1, xzr, [x0, #72]
    stp     x2, x3,  [x0, #88]
    stp     xzr, x4, [x0, #104]
    ret
FN_END mako_evm_state_bind_journal

/* u64 mako_evm_journal_checkpoint(const EvmState *st) -> current jrn_len. */
FN_BEGIN mako_evm_journal_checkpoint
    ldr     x0, [x0, #EVM_ST_JRN_LEN]
    ret
FN_END mako_evm_journal_checkpoint

/* i64 mako_evm_journal_push(EvmState *st, u64 kind, u64 idx, const U256 *old_val) -> err. */
FN_BEGIN mako_evm_journal_push
    ldr     x4, [x0, #EVM_ST_JRN_LEN]
    ldr     x5, [x0, #EVM_ST_JRN_CAP]
    cmp     x4, x5
    b.hs    .Ljp_full
    ldr     x6, [x0, #EVM_ST_JRN_PTR]
    add     x7, x6, x4, lsl #6
    cbz     x3, .Ljp_zero_val
    ldp     x8, x9, [x3, #0]
    ldp     x10, x11, [x3, #16]
    stp     x1, x2, [x7, #EVM_JE_KIND]
    stp     x8, x9, [x7, #EVM_JE_OLD_U256]
    stp     x10, x11, [x7, #(EVM_JE_OLD_U256 + 16)]
    b       .Ljp_commit
.Ljp_zero_val:
    stp     x1, x2, [x7, #EVM_JE_KIND]
    stp     xzr, xzr, [x7, #EVM_JE_OLD_U256]
    stp     xzr, xzr, [x7, #(EVM_JE_OLD_U256 + 16)]
.Ljp_commit:
    stp     xzr, xzr, [x7, #EVM_JE_AUX]
    add     x4, x4, #1
    str     x4, [x0, #EVM_ST_JRN_LEN]
    mov     x0, #MAKO_OK
    ret
.Ljp_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_evm_journal_push

/* i64 mako_evm_journal_push_u64(EvmState *st, u64 kind, u64 idx, u64 old_v0, u64 old_v1). */
FN_BEGIN mako_evm_journal_push_u64
    ldr     x5, [x0, #EVM_ST_JRN_LEN]
    ldr     x6, [x0, #EVM_ST_JRN_CAP]
    cmp     x5, x6
    b.hs    .Ljpu_full
    ldr     x7, [x0, #EVM_ST_JRN_PTR]
    add     x8, x7, x5, lsl #6
    stp     x1, x2, [x8, #EVM_JE_KIND]
    stp     x3, x4, [x8, #EVM_JE_OLD_U256]
    stp     xzr, xzr, [x8, #(EVM_JE_OLD_U256 + 16)]
    stp     xzr, xzr, [x8, #EVM_JE_AUX]
    add     x5, x5, #1
    str     x5, [x0, #EVM_ST_JRN_LEN]
    mov     x0, #MAKO_OK
    ret
.Ljpu_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_evm_journal_push_u64

/* void mako_evm_journal_undo_acct(EvmAcctEntry *ae, const EvmJournalEntry *je, u64 kind). */
FN_BEGIN mako_evm_journal_undo_acct
    ldp     x3, x4, [x1, #EVM_JE_OLD_U256]
    cmp     x2, #EVM_JK_BALANCE
    b.eq    .Ljua_bal
    cmp     x2, #EVM_JK_NONCE
    b.eq    .Ljua_nonce
    cmp     x2, #EVM_JK_ACCT_FLAGS
    b.eq    .Ljua_flags
    stp     x3, x4, [x0, #EVM_AE_CODE_PTR]
    ret
.Ljua_bal:
    ldp     x5, x6, [x1, #(EVM_JE_OLD_U256 + 16)]
    stp     x3, x4, [x0, #EVM_AE_BALANCE]
    stp     x5, x6, [x0, #(EVM_AE_BALANCE + 16)]
    ret
.Ljua_nonce:
    str     x3, [x0, #EVM_AE_NONCE]
    ret
.Ljua_flags:
    str     x3, [x0, #EVM_AE_FLAGS]
    ret
FN_END mako_evm_journal_undo_acct

/* void mako_evm_journal_undo_slot(EvmSlotEntry *se, const EvmJournalEntry *je, u64 kind). */
FN_BEGIN mako_evm_journal_undo_slot
    cmp     x2, #EVM_JK_SLOT_WARM
    b.eq    .Ljus_warm
    ldp     x3, x4, [x1, #EVM_JE_OLD_U256]
    ldp     x5, x6, [x1, #(EVM_JE_OLD_U256 + 16)]
    stp     x3, x4, [x0, #EVM_SE_CURRENT]
    stp     x5, x6, [x0, #(EVM_SE_CURRENT + 16)]
    ret
.Ljus_warm:
    str     xzr, [x0, #EVM_SE_FLAGS]
    ret
FN_END mako_evm_journal_undo_slot

/* void mako_evm_journal_undo_one(EvmState *st, const EvmJournalEntry *je). */
FN_BEGIN mako_evm_journal_undo_one
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldp     x2, x3, [x1, #EVM_JE_KIND]       // x2=kind, x3=idx
    cmp     x2, #EVM_JK_ACCT_CODE
    b.ls    .Lju_acct
    cmp     x2, #EVM_JK_SLOT_WARM
    b.ls    .Lju_slot
    cmp     x2, #EVM_JK_TSTORAGE
    b.eq    .Lju_trans
    cmp     x2, #EVM_JK_LOG_LEN
    b.ne    .Lju_done
    ldr     x4, [x1, #EVM_JE_OLD_U256]
    ldp     x29, x30, [sp], #16
    str     x4, [x0, #EVM_ST_LOGS_LEN]
    ret
.Lju_acct:
    cbz     x2, .Lju_done
    ldr     x4, [x0, #EVM_ST_ACCTS_LEN]
    cmp     x3, x4
    b.hs    .Lju_done
    ldr     x5, [x0, #EVM_ST_ACCTS_PTR]
    add     x0, x5, x3, lsl #7
    bl      SYM(mako_evm_journal_undo_acct)
    b       .Lju_done
.Lju_slot:
    ldr     x4, [x0, #EVM_ST_SLOTS_LEN]
    cmp     x3, x4
    b.hs    .Lju_done
    ldr     x5, [x0, #EVM_ST_SLOTS_PTR]
    add     x0, x5, x3, lsl #7
    bl      SYM(mako_evm_journal_undo_slot)
    b       .Lju_done
.Lju_trans:
    ldr     x4, [x0, #EVM_ST_TRANS_LEN]
    cmp     x3, x4
    b.hs    .Lju_done
    ldr     x5, [x0, #EVM_ST_TRANS_PTR]
    add     x0, x5, x3, lsl #7
    add     x0, x0, #EVM_TE_VAL
    add     x1, x1, #EVM_JE_OLD_U256
    bl      SYM(mako_evm_u256_copy)
.Lju_done:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_evm_journal_undo_one

/* i64 mako_evm_journal_revert(EvmState *st, u64 checkpoint) -> MAKO_OK / INVALID. */
FN_BEGIN mako_evm_journal_revert
    ldr     x2, [x0, #EVM_ST_JRN_LEN]
    cmp     x1, x2
    b.hi    .Ljr_invalid
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
.Ljr_loop:
    cmp     x21, x20
    b.ls    .Ljr_done
    sub     x21, x21, #1
    ldr     x3, [x19, #EVM_ST_JRN_PTR]
    add     x1, x3, x21, lsl #6
    mov     x0, x19
    bl      SYM(mako_evm_journal_undo_one)
    b       .Ljr_loop
.Ljr_done:
    mov     x0, x19
    mov     x1, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x0, #EVM_ST_JRN_LEN]
    mov     x0, #MAKO_OK
    ret
.Ljr_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_journal_revert

/* i64 mako_evm_state_find_acct(const EvmState *st, const u8 addr[20]) -> idx / NOT_FOUND. */
FN_BEGIN mako_evm_state_find_acct
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ldr     x19, [x0, #EVM_ST_ACCTS_PTR]
    ldr     x20, [x0, #EVM_ST_ACCTS_LEN]
    mov     x21, x1
    mov     x22, #0
.Lfa_loop:
    cmp     x22, x20
    b.hs    .Lfa_none
    add     x0, x19, x22, lsl #7
    mov     x1, x21
    bl      SYM(mako_addr_eq)
    cbnz    x0, .Lfa_found
    add     x22, x22, #1
    b       .Lfa_loop
.Lfa_found:
    mov     x0, x22
    b       .Lfa_done
.Lfa_none:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfa_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_find_acct

/* i64 mako_evm_state_get_acct(EvmState *st, const u8 addr[20], u64 *idx_out). */
FN_BEGIN mako_evm_state_get_acct
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_evm_state_find_acct)
    cmp     x0, #0
    b.ge    .Lga_found
    ldr     x2, [x19, #EVM_ST_ACCTS_LEN]
    ldr     x3, [x19, #EVM_ST_ACCTS_CAP]
    cmp     x2, x3
    b.hs    .Lga_full
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x4, x2, lsl #7
    mov     x1, #EVM_AE_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x2, [x19, #EVM_ST_ACCTS_LEN]
    ldr     x4, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x4, x2, lsl #7
    mov     x1, x20
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ldr     x2, [x19, #EVM_ST_ACCTS_LEN]
    add     x3, x2, #1
    mov     x4, x19
    mov     x5, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x3, [x4, #EVM_ST_ACCTS_LEN]
    str     x2, [x5]
    mov     x0, #MAKO_OK
    ret
.Lga_found:
    mov     x1, x0
    mov     x2, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lga_full:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_evm_state_get_acct

/* u64 mako_evm_acct_set_warm(EvmAcctEntry *ae) -> old_flags (sets WARM bit). */
FN_BEGIN mako_evm_acct_set_warm
    ldr     x1, [x0, #EVM_AE_FLAGS]
    orr     x2, x1, #EVM_AF_WARM
    str     x2, [x0, #EVM_AE_FLAGS]
    mov     x0, x1
    ret
FN_END mako_evm_acct_set_warm

/* i64 mako_evm_state_warm_acct(EvmState *st, const u8 addr[20], u64 *is_cold_out). */
FN_BEGIN mako_evm_state_warm_acct
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    add     x2, sp, #48
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lwa_err
    ldr     x21, [sp, #48]
    ldr     x3, [x19, #EVM_ST_ACCTS_PTR]
    add     x0, x3, x21, lsl #7
    bl      SYM(mako_evm_acct_set_warm)      // x0 = old_flags
    tst     x0, #EVM_AF_WARM
    b.ne    .Lwa_was_warm
    mov     x3, x0
    mov     x0, x19
    mov     x1, #EVM_JK_ACCT_FLAGS
    mov     x2, x21
    mov     x4, #0
    bl      SYM(mako_evm_journal_push_u64)
    cbnz    x0, .Lwa_err
    mov     x1, #1
    b       .Lwa_ok
.Lwa_was_warm:
    mov     x1, #0
.Lwa_ok:
    mov     x2, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lwa_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_warm_acct

/* i64 mako_evm_state_find_slot(const EvmState *st, const u8 addr[20], const U256 *key). */
FN_BEGIN mako_evm_state_find_slot
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    ldr     x19, [x0, #EVM_ST_SLOTS_PTR]
    ldr     x20, [x0, #EVM_ST_SLOTS_LEN]
    mov     x21, x1
    mov     x22, x2
    mov     x23, #0
.Lfs_loop:
    cmp     x23, x20
    b.hs    .Lfs_none
    add     x0, x19, x23, lsl #7
    mov     x1, x21
    bl      SYM(mako_addr_eq)
    cbz     x0, .Lfs_next
    add     x0, x19, x23, lsl #7
    add     x0, x0, #EVM_SE_KEY
    mov     x1, x22
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Lfs_found
.Lfs_next:
    add     x23, x23, #1
    b       .Lfs_loop
.Lfs_found:
    mov     x0, x23
    b       .Lfs_done
.Lfs_none:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfs_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_find_slot

/* i64 mako_evm_state_get_slot(
 *     EvmState *st, const u8 addr[20], const U256 *key, u64 *idx_out). */
FN_BEGIN mako_evm_state_get_slot
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      SYM(mako_evm_state_find_slot)
    cmp     x0, #0
    b.ge    .Lgs_found
    ldr     x2, [x19, #EVM_ST_SLOTS_LEN]
    ldr     x3, [x19, #EVM_ST_SLOTS_CAP]
    cmp     x2, x3
    b.hs    .Lgs_full
    ldr     x4, [x19, #EVM_ST_SLOTS_PTR]
    add     x0, x4, x2, lsl #7
    mov     x1, #EVM_SE_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x2, [x19, #EVM_ST_SLOTS_LEN]
    ldr     x4, [x19, #EVM_ST_SLOTS_PTR]
    add     x0, x4, x2, lsl #7
    mov     x1, x20
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ldr     x2, [x19, #EVM_ST_SLOTS_LEN]
    ldr     x4, [x19, #EVM_ST_SLOTS_PTR]
    add     x0, x4, x2, lsl #7
    add     x0, x0, #EVM_SE_KEY
    mov     x1, x21
    bl      SYM(mako_evm_u256_copy)
    ldr     x2, [x19, #EVM_ST_SLOTS_LEN]
    add     x3, x2, #1
    mov     x4, x19
    mov     x5, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x3, [x4, #EVM_ST_SLOTS_LEN]
    str     x2, [x5]
    mov     x0, #MAKO_OK
    ret
.Lgs_found:
    mov     x1, x0
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lgs_full:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_evm_state_get_slot

/* u64 mako_evm_slot_read_and_warm(EvmSlotEntry *se, U256 *val_out) -> is_cold (0 or 1). */
FN_BEGIN mako_evm_slot_read_and_warm
    ldr     x2, [x0, #EVM_SE_FLAGS]
    tst     x2, #EVM_SF_WARM
    cset    x3, eq
    mov     x4, #EVM_SF_WARM
    str     x4, [x0, #EVM_SE_FLAGS]
    ldp     x5, x6, [x0, #EVM_SE_CURRENT]
    ldp     x7, x8, [x0, #(EVM_SE_CURRENT + 16)]
    stp     x5, x6, [x1, #0]
    stp     x7, x8, [x1, #16]
    mov     x0, x3
    ret
FN_END mako_evm_slot_read_and_warm

/* u64 mako_evm_slot_commit(
 *     EvmSlotEntry *se, const U256 *new_v, EvmSstoreInfo *info_out) -> is_cold (0 or 1).
 * Populates info_out {orig, curr, is_cold}, sets WARM, and writes se->current = new_v. */
FN_BEGIN mako_evm_slot_commit
    ldr     x3, [x0, #EVM_SE_FLAGS]
    tst     x3, #EVM_SF_WARM
    cset    x4, eq
    mov     x5, #EVM_SF_WARM
    str     x5, [x0, #EVM_SE_FLAGS]
    ldp     x5, x6, [x0, #EVM_SE_ORIGINAL]
    ldp     x7, x8, [x0, #(EVM_SE_ORIGINAL + 16)]
    stp     x5, x6, [x2, #EVM_SS_ORIGINAL]
    stp     x7, x8, [x2, #(EVM_SS_ORIGINAL + 16)]
    ldp     x5, x6, [x0, #EVM_SE_CURRENT]
    ldp     x7, x8, [x0, #(EVM_SE_CURRENT + 16)]
    stp     x5, x6, [x2, #EVM_SS_CURRENT]
    stp     x7, x8, [x2, #(EVM_SS_CURRENT + 16)]
    str     x4, [x2, #EVM_SS_IS_COLD]
    ldp     x5, x6, [x1, #0]
    ldp     x7, x8, [x1, #16]
    stp     x5, x6, [x0, #EVM_SE_CURRENT]
    stp     x7, x8, [x0, #(EVM_SE_CURRENT + 16)]
    mov     x0, x4
    ret
FN_END mako_evm_slot_commit

/* i64 mako_evm_state_sload(
 *     EvmState *st, const u8 addr[20], const U256 *key, U256 *val_out, u64 *is_cold_out). */
FN_BEGIN mako_evm_state_sload
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    add     x3, sp, #48
    bl      SYM(mako_evm_state_get_slot)
    cbnz    x0, .Lsl_err
    ldr     x22, [sp, #48]
    ldr     x3, [x19, #EVM_ST_SLOTS_PTR]
    add     x0, x3, x22, lsl #7
    mov     x1, x20
    bl      SYM(mako_evm_slot_read_and_warm) // x0 = is_cold
    mov     x20, x0
    cbz     x20, .Lsl_ok
    mov     x0, x19
    mov     x1, #EVM_JK_SLOT_WARM
    mov     x2, x22
    mov     x3, #0
    bl      SYM(mako_evm_journal_push)
    cbnz    x0, .Lsl_err
.Lsl_ok:
    mov     x1, x20
    mov     x2, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lsl_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_state_sload

/* i64 mako_evm_state_sstore(
 *     EvmState *st, const u8 addr[20], const U256 *key, const U256 *new_val,
 *     EvmSstoreInfo *info_out). */
FN_BEGIN mako_evm_state_sstore
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    add     x3, sp, #64
    bl      SYM(mako_evm_state_get_slot)
    cbnz    x0, .Lss_err
    ldr     x22, [sp, #64]
    ldr     x3, [x19, #EVM_ST_SLOTS_PTR]
    add     x0, x3, x22, lsl #7
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_evm_slot_commit)        // x0 = is_cold, info_out filled!
    cbz     x0, .Lss_jval
    mov     x0, x19
    mov     x1, #EVM_JK_SLOT_WARM
    mov     x2, x22
    mov     x3, #0
    bl      SYM(mako_evm_journal_push)
    cbnz    x0, .Lss_err
.Lss_jval:
    mov     x0, x19
    mov     x1, #EVM_JK_STORAGE
    mov     x2, x22
    add     x3, x21, #EVM_SS_CURRENT         // old current value saved in info_out!
    bl      SYM(mako_evm_journal_push)
.Lss_err:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_evm_state_sstore

/* i64 mako_evm_state_find_trans(const EvmState *st, const u8 addr[20], const U256 *key). */
FN_BEGIN mako_evm_state_find_trans
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    ldr     x19, [x0, #EVM_ST_TRANS_PTR]
    ldr     x20, [x0, #EVM_ST_TRANS_LEN]
    mov     x21, x1
    mov     x22, x2
    mov     x23, #0
.Lft_loop:
    cmp     x23, x20
    b.hs    .Lft_none
    add     x0, x19, x23, lsl #7
    mov     x1, x21
    bl      SYM(mako_addr_eq)
    cbz     x0, .Lft_next
    add     x0, x19, x23, lsl #7
    add     x0, x0, #EVM_TE_KEY
    mov     x1, x22
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Lft_found
.Lft_next:
    add     x23, x23, #1
    b       .Lft_loop
.Lft_found:
    mov     x0, x23
    b       .Lft_done
.Lft_none:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lft_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_find_trans

/* i64 mako_evm_state_tload(
 *     EvmState *st, const u8 addr[20], const U256 *key, U256 *val_out). */
FN_BEGIN mako_evm_state_tload
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_evm_state_find_trans)
    cmp     x0, #0
    b.lt    .Ltl_zero
    ldr     x3, [x19, #EVM_ST_TRANS_PTR]
    add     x1, x3, x0, lsl #7
    add     x1, x1, #EVM_TE_VAL
    mov     x0, x20
    bl      SYM(mako_evm_u256_copy)
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ltl_zero:
    mov     x9, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    stp     xzr, xzr, [x9, #0]
    stp     xzr, xzr, [x9, #16]
    mov     x0, #MAKO_OK
    ret
FN_END mako_evm_state_tload

/* i64 mako_evm_state_tstore(
 *     EvmState *st, const u8 addr[20], const U256 *key, const U256 *val). */
FN_BEGIN mako_evm_state_tstore
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    bl      SYM(mako_evm_state_find_trans)
    cmp     x0, #0
    b.ge    .Lts_have
    ldr     x23, [x19, #EVM_ST_TRANS_LEN]
    ldr     x3, [x19, #EVM_ST_TRANS_CAP]
    cmp     x23, x3
    b.hs    .Lts_full
    ldr     x4, [x19, #EVM_ST_TRANS_PTR]
    add     x0, x4, x23, lsl #7
    mov     x1, #EVM_TE_SIZE
    bl      SYM(mako_bytes_zero)
    ldr     x4, [x19, #EVM_ST_TRANS_PTR]
    add     x0, x4, x23, lsl #7
    mov     x1, x20
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bytes_copy)
    ldr     x4, [x19, #EVM_ST_TRANS_PTR]
    add     x0, x4, x23, lsl #7
    add     x0, x0, #EVM_TE_KEY
    mov     x1, x21
    bl      SYM(mako_evm_u256_copy)
    add     x3, x23, #1
    str     x3, [x19, #EVM_ST_TRANS_LEN]
    b       .Lts_jrn
.Lts_have:
    mov     x23, x0
.Lts_jrn:
    ldr     x4, [x19, #EVM_ST_TRANS_PTR]
    add     x5, x4, x23, lsl #7
    mov     x0, x19
    mov     x1, #EVM_JK_TSTORAGE
    mov     x2, x23
    add     x3, x5, #EVM_TE_VAL
    bl      SYM(mako_evm_journal_push)
    cbnz    x0, .Lts_err
    ldr     x4, [x19, #EVM_ST_TRANS_PTR]
    add     x0, x4, x23, lsl #7
    add     x0, x0, #EVM_TE_VAL
    mov     x1, x22
    bl      SYM(mako_evm_u256_copy)
    mov     x0, #MAKO_OK
    b       .Lts_err
.Lts_full:
    mov     x0, #MAKO_ERR_FULL
.Lts_err:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_evm_state_tstore
