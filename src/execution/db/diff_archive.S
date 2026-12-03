/* Reorg-safe StateDB -> MakoProofHistory block diff archival, historical lookup & unwind.
 *
 * Bridges execution StateDB (db.inc) to Base Proof History (history.S):
 *   - Account key: 'A'||addr[20] (21B) -> nonce(8)||bal(32)||sroot(32)||chash(32) (104B)
 *   - Slot key:    'S' || addr[20] || slot[32] (53B) -> val[32] (or 0B tombstone on delete/zero)
 *   - mako_db_hist_unwind_above(h, keep_block): reorg-safe truncation of blocks > keep_block.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "db.inc"

.text

/* i64 mako_db_hist_archive_account(MakoProofHistory *h, u64 block_num,
 *                                  const MakoDbAccount *acc) -> MAKO_OK or err.
 * Appends live account snapshot (104B) or deletion tombstone (0B if DESTROYED) at block_num. */
FN_BEGIN mako_db_hist_archive_account
    ldrb    w9, [x2, #DB_ACC_FLAGS]
    tst     w9, #DB_ACC_F_LIVE
    b.eq    .Lhaa_ok_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: key[21] = 'A' || addr[20] */
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* block_num */
    mov     x21, x2                  /* acc */
    mov     w22, w9                  /* flags */
    mov     w10, #DB_P_TAG_ACC
    strb    w10, [sp, #48]
    add     x0, sp, #49
    mov     x1, x21                  /* acc->addr (+0) */
    bl      SYM(mako_db_copy20)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    mov     x3, #DB_P_ACC_KLEN
    tst     w22, #DB_ACC_F_DESTROYED
    b.ne    .Lhaa_tomb
    add     x4, x21, #DB_ACC_NONCE
    mov     x5, #DB_P_ACC_VLEN
    bl      SYM(mako_hist_append)
    b       .Lhaa_ret
.Lhaa_tomb:
    add     x4, sp, #48
    mov     x5, #0
    bl      SYM(mako_hist_append)
.Lhaa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lhaa_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_hist_archive_account

/* i64 mako_db_hist_archive_slot(MakoProofHistory *h, u64 block_num,
 *                               const MakoDbSlot *slot) -> MAKO_OK or err.
 * Appends live non-zero slot value (32B) or deletion tombstone (0B if zero) at block_num. */
FN_BEGIN mako_db_hist_archive_slot
    ldrb    w9, [x2, #DB_SLOT_FLAGS]
    tst     w9, #DB_SLOT_F_LIVE
    b.eq    .Lhas_ok_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#111]: key[53] = 'S' || addr[20] || slot_key[32] */
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* block_num */
    mov     x21, x2                  /* slot */
    mov     w10, #DB_P_TAG_SLOT
    strb    w10, [sp, #48]
    add     x0, sp, #49
    mov     x1, x21                  /* slot->addr (+0) */
    bl      SYM(mako_db_copy20)
    add     x0, sp, #69
    add     x1, x21, #DB_SLOT_KEY
    bl      SYM(mako_db_copy32)
    add     x0, x21, #DB_SLOT_VAL
    bl      SYM(mako_u256_is_zero)
    mov     x9, x0                   /* 1 if zero -> tombstone */
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    mov     x3, #DB_P_SLOT_KLEN
    cbnz    x9, .Lhas_tomb
    add     x4, x21, #DB_SLOT_VAL
    mov     x5, #DB_P_SLOT_VLEN
    bl      SYM(mako_hist_append)
    b       .Lhas_ret
.Lhas_tomb:
    add     x4, sp, #48
    mov     x5, #0
    bl      SYM(mako_hist_append)
.Lhas_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lhas_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_hist_archive_slot

/* i64 mako_db_hist_archive_accounts(MakoProofHistory *h, u64 block_num,
 *                                   const MakoStateDb *db, u64 dirty_only) -> MAKO_OK or err. */
FN_BEGIN mako_db_hist_archive_accounts
    ldr     x9, [x2, #DB_ACC_PTR]
    ldr     x10, [x2, #DB_ACC_LEN]
    cbz     x10, .Lhaas_ok_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* block_num */
    mov     x21, x9                  /* accs */
    mov     x22, x10                 /* acc_len */
    mov     x23, x3                  /* dirty_only */
    mov     x24, #0                  /* i */
.Lhaas_loop:
    cmp     x24, x22
    b.hs    .Lhaas_ok
    lsl     x9, x24, #DB_ACC_SHIFT
    add     x9, x21, x9
    cbz     x23, .Lhaas_emit
    ldrb    w10, [x9, #DB_ACC_FLAGS]
    mov     w11, #(DB_ACC_F_TOUCHED | DB_ACC_F_DESTROYED | DB_ACC_F_CREATED)
    tst     w10, w11
    b.eq    .Lhaas_next
.Lhaas_emit:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x9
    bl      SYM(mako_db_hist_archive_account)
    tbnz    x0, #63, .Lhaas_ret
.Lhaas_next:
    add     x24, x24, #1
    b       .Lhaas_loop
.Lhaas_ok:
    mov     x0, #MAKO_OK
.Lhaas_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lhaas_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_hist_archive_accounts

/* i64 mako_db_hist_archive_slots(MakoProofHistory *h, u64 block_num,
 *                                const MakoStateDb *db, u64 dirty_only) -> MAKO_OK or err. */
FN_BEGIN mako_db_hist_archive_slots
    ldr     x9, [x2, #DB_SLOT_PTR]
    ldr     x10, [x2, #DB_SLOT_LEN]
    cbz     x10, .Lhass_ok_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* block_num */
    mov     x21, x9                  /* slots */
    mov     x22, x10                 /* slot_len */
    mov     x23, x3                  /* dirty_only */
    mov     x24, #0                  /* i */
.Lhass_loop:
    cmp     x24, x22
    b.hs    .Lhass_ok
    lsl     x9, x24, #DB_SLOT_SHIFT
    add     x9, x21, x9
    cbz     x23, .Lhass_emit
    ldrb    w10, [x9, #DB_SLOT_FLAGS]
    tst     w10, #DB_SLOT_F_DIRTY
    b.eq    .Lhass_next
.Lhass_emit:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x9
    bl      SYM(mako_db_hist_archive_slot)
    tbnz    x0, #63, .Lhass_ret
.Lhass_next:
    add     x24, x24, #1
    b       .Lhass_loop
.Lhass_ok:
    mov     x0, #MAKO_OK
.Lhass_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lhass_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_hist_archive_slots

/* i64 mako_db_hist_archive_block(MakoProofHistory *h, u64 block_num,
 *                                const MakoStateDb *db, u64 dirty_only) -> MAKO_OK or err. */
FN_BEGIN mako_db_hist_archive_block
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* block_num */
    mov     x21, x2                  /* db */
    mov     x22, x3                  /* dirty_only */
    bl      SYM(mako_db_hist_archive_accounts)
    tbnz    x0, #63, .Lhab_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_db_hist_archive_slots)
.Lhab_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_hist_archive_block

/* i64 mako_db_hist_get_account_at(const MakoProofHistory *h, u64 block_num,
 *                                 const u8 addr[20], u8 out_body[104]) -> 1, 0, or err.
 * Returns 1 if account existed at block_num (wrote 104B body), 0 if absent/deleted, <0 on err. */
FN_BEGIN mako_db_hist_get_account_at
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#79]: key[21] */
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* block_num */
    mov     x21, x3                  /* out_body */
    mov     w9, #DB_P_TAG_ACC
    strb    w9, [sp, #48]
    add     x0, sp, #49
    mov     x1, x2                   /* addr */
    bl      SYM(mako_db_copy20)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    mov     x3, #DB_P_ACC_KLEN
    mov     x4, x21
    mov     x5, #DB_P_ACC_VLEN
    bl      SYM(mako_hist_get_at)
    cmp     x0, #DB_P_ACC_VLEN
    b.eq    .Lhgaa_found
    cbz     x0, .Lhgaa_absent
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lhgaa_absent
    tbnz    x0, #63, .Lhgaa_ret
    mov     x0, #MAKO_ERR_INVALID
    b       .Lhgaa_ret
.Lhgaa_found:
    mov     x0, #1
    b       .Lhgaa_ret
.Lhgaa_absent:
    mov     x0, #0
.Lhgaa_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_hist_get_account_at

/* i64 mako_db_hist_get_slot_at(const MakoProofHistory *h, u64 block_num,
 *                              const u8 addr[20], const u8 slot_key[32],
 *                              u8 out_val[32]) -> 1, 0, or err.
 * Returns 1 if non-zero slot existed at block_num, 0 (and zeros out_val) if absent/deleted. */
FN_BEGIN mako_db_hist_get_slot_at
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#111]: key[53] */
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* block_num */
    mov     x21, x3                  /* slot_key */
    mov     x22, x4                  /* out_val */
    mov     w9, #DB_P_TAG_SLOT
    strb    w9, [sp, #48]
    add     x0, sp, #49
    mov     x1, x2                   /* addr */
    bl      SYM(mako_db_copy20)
    add     x0, sp, #69
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    mov     x3, #DB_P_SLOT_KLEN
    mov     x4, x22
    mov     x5, #DB_P_SLOT_VLEN
    bl      SYM(mako_hist_get_at)
    cmp     x0, #DB_P_SLOT_VLEN
    b.eq    .Lhgsa_found
    cbz     x0, .Lhgsa_absent
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lhgsa_absent
    tbnz    x0, #63, .Lhgsa_ret
    mov     x0, #MAKO_ERR_INVALID
    b       .Lhgsa_ret
.Lhgsa_found:
    mov     x0, #1
    b       .Lhgsa_ret
.Lhgsa_absent:
    stp     xzr, xzr, [x22, #0]
    stp     xzr, xzr, [x22, #16]
    mov     x0, #0
.Lhgsa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_db_hist_get_slot_at

/* u64 mako_db_hist_unwind_above(MakoProofHistory *h, u64 keep_block) -> removed_count.
 * Reorg-safe truncation: discards all history entries with block > keep_block in place,
 * recomputes latest_block / has_win, and returns the exact count of unwound entries. */
FN_BEGIN mako_db_hist_unwind_above
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_LEN]
    cbz     x10, .Lhua_zero_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* keep_block */
    mov     x21, x9                  /* entries */
    mov     x22, x10                 /* old_len */
    mov     x23, #0                  /* read_idx */
    mov     x24, #0                  /* write_idx */
    mov     x25, #0                  /* new_latest */
    mov     x26, #0                  /* new_earliest */
.Lhua_loop:
    cmp     x23, x22
    b.hs    .Lhua_done
    lsl     x9, x23, #HIST_ENT_SHIFT
    add     x9, x21, x9
    ldr     x10, [x9, #HIST_ENT_BLOCK]
    cmp     x10, x20
    b.hi    .Lhua_next               /* drop reorged entry: block > keep_block */
    cbnz    x24, .Lhua_chk_bounds
    mov     x26, x10                 /* first kept -> earliest & latest */
    mov     x25, x10
    b       .Lhua_copy
.Lhua_chk_bounds:
    cmp     x10, x26
    csel    x26, x10, x26, lo        /* new_earliest = min */
    cmp     x10, x25
    csel    x25, x10, x25, hi        /* new_latest = max */
.Lhua_copy:
    cmp     x24, x23
    b.eq    .Lhua_inc_w
    lsl     x0, x24, #HIST_ENT_SHIFT
    add     x0, x21, x0
    mov     x1, x9
    mov     x2, #HIST_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lhua_inc_w:
    add     x24, x24, #1
.Lhua_next:
    add     x23, x23, #1
    b       .Lhua_loop
.Lhua_done:
    sub     x0, x22, x24             /* removed = old_len - write_idx */
    mov     x1, x19                  /* h */
    mov     x2, x24                  /* new_len */
    mov     x3, x26                  /* new_earliest */
    mov     x4, x25                  /* new_latest */
    cmp     x24, #0
    cset    x5, ne                   /* new_has_win */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x2, x3, [x1, #HIST_LEN]
    stp     x4, x5, [x1, #HIST_LATEST]
    ret
.Lhua_zero_fast:
    str     xzr, [x0, #HIST_EARLIEST]
    stp     xzr, xzr, [x0, #HIST_LATEST]
    mov     x0, #0
    ret
FN_END mako_db_hist_unwind_above
