/* Nested snapshot/revert/commit undo journal for mako StateDB.
 *
 * Pure AArch64, zero-heap LIFO undo log supporting arbitrary snapshot nesting for
 * EVM CALL/DELEGATECALL/CREATE reverts across accounts, balances, nonces, code hashes,
 * EIP-2929 warm flags, EIP-6780 selfdestruct, storage slots, and EIP-1153 transient storage.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* u64 mako_db_snapshot(MakoStateDb *db) -> snap_id (current jrn_len). */
FN_BEGIN mako_db_snapshot
    ldp     x1, x2, [x0, #DB_JRN_LEN]         /* x1=jrn_len, x2=snap_depth */
    add     x2, x2, #1
    str     x2, [x0, #DB_SNAP_DEPTH]
    mov     x0, x1
    ret
FN_END mako_db_snapshot

/* i64 mako_db_commit(MakoStateDb *db) -> MAKO_OK or MAKO_ERR_INVALID.
 * Decrements snap_depth; clears journal (jrn_len=0) when top-level snapshot commits. */
FN_BEGIN mako_db_commit
    ldp     x1, x2, [x0, #DB_JRN_LEN]
    cbz     x2, .Ldc_invalid
    sub     x2, x2, #1
    cmp     x2, #0
    csel    x1, xzr, x1, eq
    stp     x1, x2, [x0, #DB_JRN_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldc_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_commit

/* void mako_db_write_jrn_u64(MakoDbJournalEntry *ent, u64 kind, u64 idx, u64 p1, u64 p2). */
FN_BEGIN mako_db_write_jrn_u64
    stp     x1, x2, [x0, #DB_JRN_KIND]
    stp     x3, x4, [x0, #DB_JRN_PREV_U64]
    ret
FN_END mako_db_write_jrn_u64

/* void mako_db_write_jrn_w32(MakoDbJournalEntry *ent, u64 kind, u64 idx, u64 p1, const u8 *w). */
FN_BEGIN mako_db_write_jrn_w32
    ldp     x5, x6, [x4, #0]
    ldp     x7, x8, [x4, #16]
    stp     x1, x2, [x0, #DB_JRN_KIND]
    stp     x3, xzr, [x0, #DB_JRN_PREV_U64]
    stp     x5, x6, [x0, #(DB_JRN_PREV_W0 + 0)]
    stp     x7, x8, [x0, #(DB_JRN_PREV_W0 + 16)]
    ret
FN_END mako_db_write_jrn_w32

/* i64 mako_db_journal_push_u64(MakoStateDb *db, u64 kind, u64 idx, u64 prev1, u64 prev2). */
FN_BEGIN mako_db_journal_push_u64
    ldp     x5, x6, [x0, #DB_JRN_PTR]         /* x5=jrn_ptr, x6=jrn_cap */
    ldr     x7, [x0, #DB_JRN_LEN]
    cmp     x7, x6
    b.hs    .Ldpu_full
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    add     x20, x7, #1
    add     x0, x5, x7, lsl #DB_JRN_SHIFT
    bl      SYM(mako_db_write_jrn_u64)
    mov     x1, x19
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x2, [x1, #DB_JRN_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldpu_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_db_journal_push_u64

/* i64 mako_db_journal_push_w32(MakoStateDb *db, u64 kind, u64 idx,
 *                              u64 prev_u64, const u8 prev_w[32]) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_journal_push_w32
    ldp     x5, x6, [x0, #DB_JRN_PTR]
    ldr     x7, [x0, #DB_JRN_LEN]
    cmp     x7, x6
    b.hs    .Ldpw_full
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    add     x20, x7, #1
    add     x0, x5, x7, lsl #DB_JRN_SHIFT
    bl      SYM(mako_db_write_jrn_w32)
    mov     x1, x19
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x2, [x1, #DB_JRN_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldpw_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_db_journal_push_w32

/* void mako_db_journal_apply_acc_undo(MakoStateDb *db, const MakoDbJournalEntry *ent).
 * Applies account undo kinds 1..5 (CREATE, NONCE, BALANCE, CODE, FLAGS). */
FN_BEGIN mako_db_journal_apply_acc_undo
    ldp     x2, x3, [x1, #DB_JRN_KIND]        /* x2=kind, x3=idx */
    ldp     x4, x5, [x1, #DB_JRN_PREV_U64]    /* x4=prev1, x5=prev2 */
    cmp     x2, #DB_JRN_ACC_CREATE
    b.eq    .Ldau_create
    ldp     x6, x7, [x0, #DB_ACC_PTR]         /* x6=acc_ptr, x7=acc_cap */
    cmp     x3, x7
    b.hs    .Ldau_done
    add     x8, x6, x3, lsl #DB_ACC_SHIFT     /* acc ptr */
    cmp     x2, #DB_JRN_ACC_NONCE
    b.eq    .Ldau_nonce
    cmp     x2, #DB_JRN_ACC_BALANCE
    b.eq    .Ldau_bal
    cmp     x2, #DB_JRN_ACC_CODE
    b.eq    .Ldau_code
    cmp     x2, #DB_JRN_ACC_FLAGS
    b.ne    .Ldau_done
    strb    w4, [x8, #DB_ACC_FLAGS]
    ret
.Ldau_create:
    str     x4, [x0, #DB_ACC_LEN]
    ret
.Ldau_nonce:
    str     x4, [x8, #DB_ACC_NONCE]
    strb    w5, [x8, #DB_ACC_FLAGS]
    ret
.Ldau_bal:
    ldp     x9, x10, [x1, #(DB_JRN_PREV_W0 + 0)]
    ldp     x11, x12, [x1, #(DB_JRN_PREV_W0 + 16)]
    stp     x9, x10, [x8, #(DB_ACC_BALANCE + 0)]
    stp     x11, x12, [x8, #(DB_ACC_BALANCE + 16)]
    strb    w4, [x8, #DB_ACC_FLAGS]
    ret
.Ldau_code:
    ldp     x9, x10, [x1, #(DB_JRN_PREV_W0 + 0)]
    ldp     x11, x12, [x1, #(DB_JRN_PREV_W0 + 16)]
    stp     x9, x10, [x8, #(DB_ACC_CHASH + 0)]
    stp     x11, x12, [x8, #(DB_ACC_CHASH + 16)]
    strb    w4, [x8, #DB_ACC_FLAGS]
.Ldau_done:
    ret
FN_END mako_db_journal_apply_acc_undo

/* void mako_db_journal_apply_slot_undo(MakoStateDb *db, const MakoDbJournalEntry *ent).
 * Applies storage & transient storage undo kinds 6..10. */
FN_BEGIN mako_db_journal_apply_slot_undo
    ldp     x2, x3, [x1, #DB_JRN_KIND]        /* x2=kind, x3=idx */
    ldr     x4, [x1, #DB_JRN_PREV_U64]        /* x4=prev1 */
    cmp     x2, #DB_JRN_SLOT_CREATE
    b.eq    .Ldsu_sc
    cmp     x2, #DB_JRN_TSTORE_CREATE
    b.eq    .Ldsu_tc
    cmp     x2, #DB_JRN_TSTORE_VAL
    b.eq    .Ldsu_tv
    ldp     x6, x7, [x0, #DB_SLOT_PTR]        /* x6=slot_ptr, x7=slot_cap */
    cmp     x3, x7
    b.hs    .Ldsu_done
    add     x8, x6, x3, lsl #DB_SLOT_SHIFT
    cmp     x2, #DB_JRN_SLOT_VAL
    b.eq    .Ldsu_sv
    cmp     x2, #DB_JRN_SLOT_FLAGS
    b.ne    .Ldsu_done
    strb    w4, [x8, #DB_SLOT_FLAGS]
    ret
.Ldsu_sc:
    str     x4, [x0, #DB_SLOT_LEN]
    ret
.Ldsu_tc:
    str     x4, [x0, #DB_TS_LEN]
    ret
.Ldsu_sv:
    ldp     x9, x10, [x1, #(DB_JRN_PREV_W0 + 0)]
    ldp     x11, x12, [x1, #(DB_JRN_PREV_W0 + 16)]
    stp     x9, x10, [x8, #(DB_SLOT_VAL + 0)]
    stp     x11, x12, [x8, #(DB_SLOT_VAL + 16)]
    strb    w4, [x8, #DB_SLOT_FLAGS]
    ret
.Ldsu_tv:
    ldp     x6, x7, [x0, #DB_TS_PTR]
    cmp     x3, x7
    b.hs    .Ldsu_done
    add     x8, x6, x3, lsl #DB_TS_SHIFT
    ldp     x9, x10, [x1, #(DB_JRN_PREV_W0 + 0)]
    ldp     x11, x12, [x1, #(DB_JRN_PREV_W0 + 16)]
    stp     x9, x10, [x8, #(DB_TS_VAL + 0)]
    stp     x11, x12, [x8, #(DB_TS_VAL + 16)]
.Ldsu_done:
    ret
FN_END mako_db_journal_apply_slot_undo

/* void mako_db_journal_apply_undo(MakoStateDb *db, const MakoDbJournalEntry *ent).
 * Dispatches one undo record to account (1..5) or slot/tstore (6..10) undo handler. */
FN_BEGIN mako_db_journal_apply_undo
    ldr     x2, [x1, #DB_JRN_KIND]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x2, #DB_JRN_ACC_FLAGS
    b.hi    .Ldau_disp_slot
    bl      SYM(mako_db_journal_apply_acc_undo)
    ldp     x29, x30, [sp], #16
    ret
.Ldau_disp_slot:
    bl      SYM(mako_db_journal_apply_slot_undo)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_db_journal_apply_undo

/* i64 mako_db_revert(MakoStateDb *db, u64 snap_id) -> MAKO_OK or MAKO_ERR_INVALID.
 * Replays journal entries LIFO from jrn_len-1 down to snap_id and truncates jrn_len=snap_id. */
FN_BEGIN mako_db_revert
    ldr     x9, [x0, #DB_JRN_PTR]
    ldp     x10, x11, [x0, #DB_JRN_LEN]       /* x10=jrn_len, x11=snap_depth */
    cmp     x1, x10
    b.hi    .Ldr_invalid_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* snap_id */
    mov     x21, x9                  /* jrn_ptr */
    mov     x22, x10                 /* cur_len */
    mov     x23, x11                 /* snap_depth */
.Ldr_loop:
    cmp     x22, x20
    b.ls    .Ldr_done
    sub     x22, x22, #1
    mov     x0, x19
    add     x1, x21, x22, lsl #DB_JRN_SHIFT
    bl      SYM(mako_db_journal_apply_undo)
    b       .Ldr_loop
.Ldr_done:
    mov     x1, x19
    mov     x2, x20
    mov     x3, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    cmp     x3, #0
    cset    x4, ne
    sub     x3, x3, x4
    stp     x2, x3, [x1, #DB_JRN_LEN]
    mov     x0, #MAKO_OK
    ret
.Ldr_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_revert

/* i64 mako_db_j_ensure_account(MakoStateDb *db, const u8 addr[20]) -> idx or FULL.
 * Finds or creates account, pushing DB_JRN_ACC_CREATE if newly created. */
FN_BEGIN mako_db_j_ensure_account
    ldr     x9, [x0, #DB_ACC_LEN]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                  /* db */
    mov     x20, x9                  /* old_acc_len */
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Ldjea_ret
    mov     x21, x0                  /* idx */
    cmp     x21, x20
    b.lo    .Ldjea_ok                /* already existed */
    mov     x0, x19
    mov     x1, #DB_JRN_ACC_CREATE
    mov     x2, x21
    mov     x3, x20                  /* prev_len */
    mov     x4, #0
    bl      SYM(mako_db_journal_push_u64)
    tbnz    x0, #63, .Ldjea_rollback
.Ldjea_ok:
    mov     x0, x21
    b       .Ldjea_ret
.Ldjea_rollback:
    mov     x1, x19
    mov     x2, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x2, [x1, #DB_ACC_LEN]
    ret
.Ldjea_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_j_ensure_account

/* i64 mako_db_j_set_nonce(MakoStateDb *db, const u8 addr[20], u64 nonce) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_j_set_nonce
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* db */
    mov     x20, x9                  /* acc_ptr */
    mov     x21, x2                  /* new_nonce */
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldjsn_ret
    mov     x2, x0                   /* idx */
    add     x22, x20, x2, lsl #DB_ACC_SHIFT
    ldr     x3, [x22, #DB_ACC_NONCE]
    ldrb    w4, [x22, #DB_ACC_FLAGS]
    mov     x0, x19
    mov     x1, #DB_JRN_ACC_NONCE
    bl      SYM(mako_db_journal_push_u64)
    tbnz    x0, #63, .Ldjsn_ret
    mov     x1, x22
    mov     x2, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1, #DB_ACC_NONCE]
    ldrb    w3, [x1, #DB_ACC_FLAGS]
    orr     w3, w3, #DB_ACC_F_TOUCHED
    strb    w3, [x1, #DB_ACC_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldjsn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_j_set_nonce

/* i64 mako_db_j_set_balance(MakoStateDb *db, const u8 addr[20], const U256 *bal) -> OK|FULL. */
FN_BEGIN mako_db_j_set_balance
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* db */
    mov     x20, x9                  /* acc_ptr */
    mov     x21, x2                  /* new_bal */
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldjsb_ret
    mov     x2, x0                   /* idx */
    add     x22, x20, x2, lsl #DB_ACC_SHIFT
    ldrb    w3, [x22, #DB_ACC_FLAGS]
    add     x4, x22, #DB_ACC_BALANCE
    mov     x0, x19
    mov     x1, #DB_JRN_ACC_BALANCE
    bl      SYM(mako_db_journal_push_w32)
    tbnz    x0, #63, .Ldjsb_ret
    add     x0, x22, #DB_ACC_BALANCE
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    mov     x1, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ldrb    w2, [x1, #DB_ACC_FLAGS]
    orr     w2, w2, #DB_ACC_F_TOUCHED
    strb    w2, [x1, #DB_ACC_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldjsb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_j_set_balance

/* i64 mako_db_j_warm_account(MakoStateDb *db, const u8 addr[20]) -> 1 warm, 0 cold, <0 err. */
FN_BEGIN mako_db_j_warm_account
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x9
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldjwa_ret
    mov     x2, x0
    add     x21, x20, x2, lsl #DB_ACC_SHIFT
    ldrb    w22, [x21, #DB_ACC_FLAGS]
    tbnz    w22, #2, .Ldjwa_already
    mov     x0, x19
    mov     x1, #DB_JRN_ACC_FLAGS
    mov     x3, x22
    mov     x4, #0
    bl      SYM(mako_db_journal_push_u64)
    tbnz    x0, #63, .Ldjwa_ret
    mov     x1, x21
    mov     w2, w22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    orr     w2, w2, #DB_ACC_F_WARM
    strb    w2, [x1, #DB_ACC_FLAGS]
    mov     x0, #0
    ret
.Ldjwa_already:
    mov     x0, #1
.Ldjwa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_j_warm_account

/* i64 mako_db_j_selfdestruct(MakoStateDb *db, const u8 addr[20]) -> MAKO_OK or FULL. */
FN_BEGIN mako_db_j_selfdestruct
    ldr     x9, [x0, #DB_ACC_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x9
    bl      SYM(mako_db_j_ensure_account)
    tbnz    x0, #63, .Ldjsd_ret
    mov     x2, x0
    add     x21, x20, x2, lsl #DB_ACC_SHIFT
    ldrb    w22, [x21, #DB_ACC_FLAGS]
    mov     x0, x19
    mov     x1, #DB_JRN_ACC_FLAGS
    mov     x3, x22
    mov     x4, #0
    bl      SYM(mako_db_journal_push_u64)
    tbnz    x0, #63, .Ldjsd_ret
    mov     x1, x21
    mov     w2, w22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     w3, #(DB_ACC_F_DESTROYED | DB_ACC_F_TOUCHED)
    orr     w2, w2, w3
    strb    w2, [x1, #DB_ACC_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldjsd_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_j_selfdestruct

/* i64 mako_db_j_ensure_slot(MakoStateDb *db, const u8 addr[20], const U256 *key) -> idx|FULL. */
FN_BEGIN mako_db_j_ensure_slot
    ldr     x9, [x0, #DB_SLOT_LEN]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x9                  /* old_slot_len */
    bl      SYM(mako_db_get_or_create_slot)
    tbnz    x0, #63, .Ldjes_ret
    mov     x21, x0
    cmp     x21, x20
    b.lo    .Ldjes_ok
    mov     x0, x19
    mov     x1, #DB_JRN_SLOT_CREATE
    mov     x2, x21
    mov     x3, x20
    mov     x4, #0
    bl      SYM(mako_db_journal_push_u64)
    tbnz    x0, #63, .Ldjes_rollback
.Ldjes_ok:
    mov     x0, x21
    b       .Ldjes_ret
.Ldjes_rollback:
    mov     x1, x19
    mov     x2, x20
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x2, [x1, #DB_SLOT_LEN]
    ret
.Ldjes_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_j_ensure_slot

/* i64 mako_db_j_sstore(MakoStateDb *db, const u8 addr[20], const U256 *key, const U256 *val). */
FN_BEGIN mako_db_j_sstore
    ldr     x9, [x0, #DB_SLOT_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* db */
    mov     x20, x9                  /* slot_ptr */
    mov     x21, x3                  /* new_val */
    bl      SYM(mako_db_j_ensure_slot)
    tbnz    x0, #63, .Ldjss_ret
    mov     x2, x0                   /* idx */
    add     x22, x20, x2, lsl #DB_SLOT_SHIFT
    ldrb    w3, [x22, #DB_SLOT_FLAGS]
    add     x4, x22, #DB_SLOT_VAL
    mov     x0, x19
    mov     x1, #DB_JRN_SLOT_VAL
    bl      SYM(mako_db_journal_push_w32)
    tbnz    x0, #63, .Ldjss_ret
    add     x0, x22, #DB_SLOT_VAL
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    mov     x1, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ldrb    w2, [x1, #DB_SLOT_FLAGS]
    orr     w2, w2, #(DB_SLOT_F_WARM | DB_SLOT_F_DIRTY)
    strb    w2, [x1, #DB_SLOT_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Ldjss_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_j_sstore

/* i64 mako_db_j_tstore(MakoStateDb *db, const u8 addr[20], const U256 *key, const U256 *val). */
FN_BEGIN mako_db_j_tstore
    ldp     x9, x10, [x0, #DB_TS_PTR]         /* x9=ts_ptr, x10=ts_cap */
    ldr     x11, [x0, #DB_TS_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* db */
    mov     x20, x1                  /* addr */
    mov     x21, x2                  /* key */
    mov     x22, x3                  /* val */
    mov     x23, x9                  /* ts_ptr */
    mov     x24, x11                 /* old_ts_len */
    mov     x0, x23
    mov     x1, x24
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_db_find_slot_entry)
    tbnz    x0, #63, .Ldjts_create
    mov     x2, x0                   /* idx */
    add     x25, x23, x2, lsl #DB_TS_SHIFT
    mov     x0, x19
    mov     x1, #DB_JRN_TSTORE_VAL
    mov     x3, #0
    add     x4, x25, #DB_TS_VAL
    bl      SYM(mako_db_journal_push_w32)
    tbnz    x0, #63, .Ldjts_ret
    add     x0, x25, #DB_TS_VAL
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldjts_ret
.Ldjts_create:
    mov     x0, x19
    mov     x1, #DB_JRN_TSTORE_CREATE
    mov     x2, x24
    mov     x3, x24
    mov     x4, #0
    bl      SYM(mako_db_journal_push_u64)
    tbnz    x0, #63, .Ldjts_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_db_tstore)
.Ldjts_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_j_tstore
