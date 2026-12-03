/* Per-transaction & per-block StateDB lifecycle (EIP-1153/2929/2200/161/6780 + table compaction).
 *
 * - mako_db_end_tx: clears EIP-1153 transient storage, commits journal, wipes EIP-6780
 *   destroyed accounts & their storage slots, prunes EIP-161 touched-empty accounts, clears
 *   EIP-2929 warm/created/touched flags, and syncs EIP-2200 slot orig_value = value.
 * - mako_db_finalize_block: runs end_tx then stably compacts accounts and non-zero slots
 *   in place (preserving exact Ethereum state_root with zero heap allocation across blocks).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "db.inc"

.text

/* void mako_db_clear_tstore(MakoStateDb *db).
 * Resets EIP-1153 transient storage table length to 0 at transaction end. */
FN_BEGIN mako_db_clear_tstore
    str     xzr, [x0, #DB_TS_LEN]
    ret
FN_END mako_db_clear_tstore

/* void mako_db_clear_journal(MakoStateDb *db).
 * Commits all pending changes by resetting journal length and snapshot depth to 0. */
FN_BEGIN mako_db_clear_journal
    stp     xzr, xzr, [x0, #DB_JRN_LEN]
    ret
FN_END mako_db_clear_journal

/* void mako_db_purge_addr_slots(MakoStateDb *db, const u8 addr[20]).
 * Marks all live storage slots owned by addr as dead (used for EIP-6780 SELFDESTRUCT). */
FN_BEGIN mako_db_purge_addr_slots
    ldr     x9, [x0, #DB_SLOT_PTR]
    ldr     x10, [x0, #DB_SLOT_LEN]
    cbz     x10, .Lpas_done_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x9                  /* slots */
    mov     x20, x10                 /* slot_len */
    mov     x21, x1                  /* addr */
    mov     x22, #0                  /* i */
.Lpas_loop:
    cmp     x22, x20
    b.hs    .Lpas_ret
    lsl     x9, x22, #DB_SLOT_SHIFT
    add     x9, x19, x9
    ldrb    w10, [x9, #DB_SLOT_FLAGS]
    tst     w10, #DB_SLOT_F_LIVE
    b.eq    .Lpas_next
    mov     x0, x9                   /* slot->addr (+0) */
    mov     x1, x21
    bl      SYM(mako_db_addr_eq)
    cbz     x0, .Lpas_next
    lsl     x9, x22, #DB_SLOT_SHIFT
    add     x9, x19, x9
    strb    wzr, [x9, #DB_SLOT_FLAGS]
.Lpas_next:
    add     x22, x22, #1
    b       .Lpas_loop
.Lpas_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
.Lpas_done_fast:
    ret
FN_END mako_db_purge_addr_slots

/* void mako_db_sync_slots_tx(MakoStateDb *db).
 * Clears EIP-2929 WARM + DIRTY flags and syncs EIP-2200 orig_value = value on live slots. */
FN_BEGIN mako_db_sync_slots_tx
    ldr     x9, [x0, #DB_SLOT_PTR]
    ldr     x10, [x0, #DB_SLOT_LEN]
    cbz     x10, .Lsst_done_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x9                  /* slots */
    mov     x20, x10                 /* slot_len */
    mov     x21, #0                  /* i */
.Lsst_loop:
    cmp     x21, x20
    b.hs    .Lsst_ret
    lsl     x9, x21, #DB_SLOT_SHIFT
    add     x9, x19, x9
    ldrb    w10, [x9, #DB_SLOT_FLAGS]
    tst     w10, #DB_SLOT_F_LIVE
    b.eq    .Lsst_next
    mov     w11, #DB_SLOT_F_LIVE
    strb    w11, [x9, #DB_SLOT_FLAGS]
    add     x0, x9, #DB_SLOT_ORIG
    add     x1, x9, #DB_SLOT_VAL
    bl      SYM(mako_db_copy32)
.Lsst_next:
    add     x21, x21, #1
    b       .Lsst_loop
.Lsst_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lsst_done_fast:
    ret
FN_END mako_db_sync_slots_tx

/* void mako_db_finalize_accounts_tx(MakoStateDb *db).
 * Applies EIP-6780 SELFDESTRUCT slot purge, EIP-161 touched-empty pruning, and EIP-2929 warm
 * clear on all accounts in db. */
FN_BEGIN mako_db_finalize_accounts_tx
    ldr     x9, [x0, #DB_ACC_PTR]
    ldr     x10, [x0, #DB_ACC_LEN]
    cbz     x10, .Lfat_done_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* db */
    mov     x20, x9                  /* accs */
    mov     x21, x10                 /* acc_len */
    mov     x22, #0                  /* i */
.Lfat_loop:
    cmp     x22, x21
    b.hs    .Lfat_ret
    lsl     x9, x22, #DB_ACC_SHIFT
    add     x9, x20, x9
    ldrb    w10, [x9, #DB_ACC_FLAGS]
    tst     w10, #DB_ACC_F_LIVE
    b.eq    .Lfat_next
    tst     w10, #DB_ACC_F_DESTROYED
    b.ne    .Lfat_destroy
    tst     w10, #DB_ACC_F_TOUCHED
    b.eq    .Lfat_keep
    mov     x0, x9
    bl      SYM(mako_db_account_is_empty)
    lsl     x9, x22, #DB_ACC_SHIFT
    add     x9, x20, x9
    cbnz    x0, .Lfat_kill
.Lfat_keep:
    mov     w11, #DB_ACC_F_LIVE
    strb    w11, [x9, #DB_ACC_FLAGS]
    b       .Lfat_next
.Lfat_destroy:
    mov     x0, x19
    mov     x1, x9                   /* acc->addr (+0) */
    bl      SYM(mako_db_purge_addr_slots)
    lsl     x9, x22, #DB_ACC_SHIFT
    add     x9, x20, x9
.Lfat_kill:
    strb    wzr, [x9, #DB_ACC_FLAGS]
.Lfat_next:
    add     x22, x22, #1
    b       .Lfat_loop
.Lfat_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
.Lfat_done_fast:
    ret
FN_END mako_db_finalize_accounts_tx

/* void mako_db_end_tx(MakoStateDb *db).
 * Complete Ethereum per-transaction StateDB teardown (EIP-1153/2929/2200/161/6780). */
FN_BEGIN mako_db_end_tx
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_db_clear_tstore)
    mov     x0, x19
    bl      SYM(mako_db_clear_journal)
    mov     x0, x19
    bl      SYM(mako_db_finalize_accounts_tx)
    mov     x0, x19
    bl      SYM(mako_db_sync_slots_tx)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_db_end_tx

/* u64 mako_db_compact_accounts(MakoStateDb *db) -> new_acc_len.
 * Stably compacts live non-destroyed accounts in place and updates db->acc_len. */
FN_BEGIN mako_db_compact_accounts
    ldr     x9, [x0, #DB_ACC_PTR]
    ldr     x10, [x0, #DB_ACC_LEN]
    cbz     x10, .Lca_zero_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* db */
    mov     x20, x9                  /* accs */
    mov     x21, x10                 /* acc_len */
    mov     x22, #0                  /* read_idx */
    mov     x23, #0                  /* write_idx */
.Lca_loop:
    cmp     x22, x21
    b.hs    .Lca_done
    lsl     x9, x22, #DB_ACC_SHIFT
    add     x9, x20, x9
    ldrb    w10, [x9, #DB_ACC_FLAGS]
    tst     w10, #DB_ACC_F_LIVE
    b.eq    .Lca_next
    tst     w10, #DB_ACC_F_DESTROYED
    b.ne    .Lca_next
    cmp     x23, x22
    b.eq    .Lca_inc_w
    lsl     x0, x23, #DB_ACC_SHIFT
    add     x0, x20, x0
    mov     x1, x9
    mov     x2, #DB_ACC_SIZE
    bl      SYM(mako_trie_memcpy)
.Lca_inc_w:
    add     x23, x23, #1
.Lca_next:
    add     x22, x22, #1
    b       .Lca_loop
.Lca_done:
    mov     x0, x23
    mov     x1, x19
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x0, [x1, #DB_ACC_LEN]
    ret
.Lca_zero_fast:
    mov     x0, #0
    ret
FN_END mako_db_compact_accounts

/* u64 mako_db_compact_slots(MakoStateDb *db) -> new_slot_len.
 * Stably compacts live non-zero storage slots in place and updates db->slot_len. */
FN_BEGIN mako_db_compact_slots
    ldr     x9, [x0, #DB_SLOT_PTR]
    ldr     x10, [x0, #DB_SLOT_LEN]
    cbz     x10, .Lcs_zero_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* db */
    mov     x20, x9                  /* slots */
    mov     x21, x10                 /* slot_len */
    mov     x22, #0                  /* read_idx */
    mov     x23, #0                  /* write_idx */
.Lcs_loop:
    cmp     x22, x21
    b.hs    .Lcs_done
    lsl     x9, x22, #DB_SLOT_SHIFT
    add     x9, x20, x9
    ldrb    w10, [x9, #DB_SLOT_FLAGS]
    tst     w10, #DB_SLOT_F_LIVE
    b.eq    .Lcs_next
    add     x0, x9, #DB_SLOT_VAL
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Lcs_next
    cmp     x23, x22
    b.eq    .Lcs_inc_w
    lsl     x0, x23, #DB_SLOT_SHIFT
    add     x0, x20, x0
    lsl     x1, x22, #DB_SLOT_SHIFT
    add     x1, x20, x1
    mov     x2, #DB_SLOT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lcs_inc_w:
    add     x23, x23, #1
.Lcs_next:
    add     x22, x22, #1
    b       .Lcs_loop
.Lcs_done:
    mov     x0, x23
    mov     x1, x19
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x0, [x1, #DB_SLOT_LEN]
    ret
.Lcs_zero_fast:
    mov     x0, #0
    ret
FN_END mako_db_compact_slots

/* void mako_db_finalize_block(MakoStateDb *db).
 * End-of-block teardown + arena compaction preserving exact Ethereum state_root. */
FN_BEGIN mako_db_finalize_block
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_db_end_tx)
    mov     x0, x19
    bl      SYM(mako_db_compact_accounts)
    mov     x0, x19
    bl      SYM(mako_db_compact_slots)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_db_finalize_block
