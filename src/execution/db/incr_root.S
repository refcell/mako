/* Incremental dirty-delta StateDB state-root engine (matches base/base live.rs semantics).
 *
 * Maintains a persistent account MakoMpt and a fixed pool of 128B per-account MakoIncrStor
 * headers (sharing one 5552B MakoMpt scratch workspace) backed by pre-partitioned node slabs.
 * Across 200ms L2 blocks, only dirty slots (DB_SLOT_F_DIRTY) and touched/destroyed/slot-dirtied
 * accounts are updated in the persistent tries, yielding bit-for-bit parity with full
 * mako_db_compute_state_root while hashing only dirty root-to-leaf paths.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

.text

/* void mako_db_incr_copy96(u8 *dst, const u8 *src).
 * Copies the 96-byte persistent header prefix of MakoMpt (6 x 16B aligned pairs). */
FN_BEGIN mako_db_incr_copy96
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    ldp     x6, x7, [x1, #32]
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    stp     x6, x7, [x0, #32]
    ldp     x2, x3, [x1, #48]
    ldp     x4, x5, [x1, #64]
    ldp     x6, x7, [x1, #80]
    stp     x2, x3, [x0, #48]
    stp     x4, x5, [x0, #64]
    stp     x6, x7, [x0, #80]
    ret
FN_END mako_db_incr_copy96

/* void mako_db_incr_init(MakoIncrStateTrie *incr, MakoMpt *acct_mpt, MakoMptNode *acct_nodes,
 *                        u64 acct_max, MakoMpt *stor_scratch).
 * Initializes header fields and resets the persistent account MPT. */
FN_BEGIN mako_db_incr_init
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x1, x4, [x0, #DB_INCR_ACCT_MPT]
    stp     xzr, xzr, [x0, #DB_INCR_STORS]
    stp     xzr, xzr, [x0, #DB_INCR_STOR_LEN]
    stp     xzr, xzr, [x0, #DB_INCR_STOR_NPER]
    mov     x0, x1
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_mpt_init)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_db_incr_init

/* void mako_db_incr_bind_stor(MakoIncrStateTrie *incr, MakoIncrStor *stors, u64 stor_cap,
 *                             MakoMptNode *stor_nodes, u64 stor_nodes_per).
 * Binds the per-account storage header table and pre-partitioned node slab. */
FN_BEGIN mako_db_incr_bind_stor
    stp     x1, x2, [x0, #DB_INCR_STORS]
    stp     xzr, x3, [x0, #DB_INCR_STOR_LEN]
    str     x4, [x0, #DB_INCR_STOR_NPER]
    ret
FN_END mako_db_incr_bind_stor

/* i64 mako_db_incr_find_stor(const MakoIncrStateTrie *incr, const u8 addr[20]).
 * Returns live storage header index in [0, stor_len) or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_db_incr_find_stor
    ldr     x9, [x0, #DB_INCR_STORS]
    ldr     x10, [x0, #DB_INCR_STOR_LEN]
    cbz     x10, .Ldifs_nf_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x9                  /* stors */
    mov     x20, x10                 /* stor_len */
    mov     x21, x1                  /* addr */
    mov     x22, #0                  /* i */
.Ldifs_loop:
    cmp     x22, x20
    b.hs    .Ldifs_nf
    add     x9, x19, x22, lsl #DB_INCR_S_SHIFT
    ldrb    w10, [x9, #DB_INCR_S_FLAGS]
    tst     w10, #DB_INCR_SF_LIVE
    b.eq    .Ldifs_next
    mov     x0, x9                   /* stors[i].addr (+0) */
    mov     x1, x21
    bl      SYM(mako_db_addr_eq)
    cbnz    x0, .Ldifs_found
.Ldifs_next:
    add     x22, x22, #1
    b       .Ldifs_loop
.Ldifs_found:
    mov     x0, x22
    b       .Ldifs_ret
.Ldifs_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ldifs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ldifs_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_db_incr_find_stor

/* i64 mako_db_incr_find_free_stor(const MakoIncrStateTrie *incr).
 * Returns index of a dead (reusable) storage slot in [0, stor_len) or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_db_incr_find_free_stor
    ldr     x9, [x0, #DB_INCR_STORS]
    ldr     x10, [x0, #DB_INCR_STOR_LEN]
    mov     x11, #0
.Ldiff_loop:
    cmp     x11, x10
    b.hs    .Ldiff_nf
    add     x12, x9, x11, lsl #DB_INCR_S_SHIFT
    ldrb    w13, [x12, #DB_INCR_S_FLAGS]
    tst     w13, #DB_INCR_SF_LIVE
    b.eq    .Ldiff_found
    add     x11, x11, #1
    b       .Ldiff_loop
.Ldiff_found:
    mov     x0, x11
    ret
.Ldiff_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_db_incr_find_free_stor

/* i64 mako_db_incr_get_or_alloc_stor(MakoIncrStateTrie *incr, const u8 addr[20]).
 * Finds or allocates a live MakoIncrStor for addr, initializing its empty MakoMpt slab. */
FN_BEGIN mako_db_incr_get_or_alloc_stor
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* incr */
    mov     x20, x1                  /* addr */
    bl      SYM(mako_db_incr_find_stor)
    tbz     x0, #63, .Ldigo_ret
    mov     x0, x19
    bl      SYM(mako_db_incr_find_free_stor)
    tbz     x0, #63, .Ldigo_have_idx
    ldp     x9, x10, [x19, #DB_INCR_STOR_CAP]
    cmp     x10, x9
    b.hs    .Ldigo_full
    mov     x0, x10
    add     x10, x10, #1
    str     x10, [x19, #DB_INCR_STOR_LEN]
.Ldigo_have_idx:
    mov     x21, x0                  /* idx */
    ldr     x9, [x19, #DB_INCR_STORS]
    add     x22, x9, x21, lsl #DB_INCR_S_SHIFT   /* ent ptr */
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_db_copy20)
    mov     w9, #DB_INCR_SF_LIVE
    strb    w9, [x22, #DB_INCR_S_FLAGS]
    ldr     x23, [x19, #DB_INCR_STOR_SCR]        /* stor_scratch */
    ldp     x9, x10, [x19, #DB_INCR_STOR_NODES]  /* stor_nodes, nper */
    mul     x11, x21, x10
    lsl     x11, x11, #9                         /* idx * nper * 512 */
    add     x1, x9, x11
    mov     x0, x23
    mov     x2, x10
    bl      SYM(mako_mpt_init)
    add     x0, x23, #64                         /* MPT_CACHED_ROOT */
    bl      SYM(mako_trie_empty_root)
    add     x0, x22, #DB_INCR_S_MPT
    mov     x1, x23
    bl      SYM(mako_db_incr_copy96)
    mov     x0, x21
    b       .Ldigo_ret
.Ldigo_full:
    mov     x0, #MAKO_ERR_FULL
.Ldigo_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_incr_get_or_alloc_stor

/* void mako_db_incr_drop_stor(MakoIncrStateTrie *incr, const u8 addr[20]).
 * Clears LIVE/DIRTY flags on addr's storage trie header (used on EIP-6780 SELFDESTRUCT). */
FN_BEGIN mako_db_incr_drop_stor
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                  /* incr */
    bl      SYM(mako_db_incr_find_stor)
    tbnz    x0, #63, .Ldids_ret
    ldr     x9, [x19, #DB_INCR_STORS]
    add     x9, x9, x0, lsl #DB_INCR_S_SHIFT
    strb    wzr, [x9, #DB_INCR_S_FLAGS]
.Ldids_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_db_incr_drop_stor

/* i64 mako_db_incr_apply_slot(MakoIncrStateTrie *incr, const MakoDbSlot *slot).
 * Applies one live storage slot delta (delete if zero, else insert rlp_u256(val)) into the
 * owning account's persistent storage trie and marks that header DIRTY. */
FN_BEGIN mako_db_incr_apply_slot
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: key_be[32], [sp,#96..#127]: key_hash[32], [sp,#128..#175]: rlp_val[48] */
    mov     x19, x0                  /* incr */
    mov     x20, x1                  /* slot */
    add     x0, x20, #DB_SLOT_VAL
    bl      SYM(mako_u256_is_zero)
    mov     x24, x0                  /* is_zero */
    mov     x0, x19
    mov     x1, x20                  /* slot->addr (+0) */
    cbz     x24, .Ldias_alloc
    bl      SYM(mako_db_incr_find_stor)
    tbnz    x0, #63, .Ldias_ok
    b       .Ldias_have_stor
.Ldias_alloc:
    bl      SYM(mako_db_incr_get_or_alloc_stor)
    tbnz    x0, #63, .Ldias_ret
.Ldias_have_stor:
    ldr     x9, [x19, #DB_INCR_STORS]
    add     x21, x9, x0, lsl #DB_INCR_S_SHIFT   /* ent ptr */
    ldr     x22, [x19, #DB_INCR_STOR_SCR]        /* stor_scratch */
    mov     x0, x22
    add     x1, x21, #DB_INCR_S_MPT
    bl      SYM(mako_db_incr_copy96)
    add     x0, sp, #64
    add     x1, x20, #DB_SLOT_KEY
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #96
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_keccak256)
    cbnz    x24, .Ldias_del
    add     x0, sp, #128
    mov     x1, #48
    add     x2, x20, #DB_SLOT_VAL
    bl      SYM(mako_rlp_encode_u256)
    tbnz    x0, #63, .Ldias_ret
    mov     x4, x0
    mov     x0, x22
    add     x1, sp, #96
    mov     x2, #32
    add     x3, sp, #128
    bl      SYM(mako_mpt_insert)
    b       .Ldias_save
.Ldias_del:
    mov     x0, x22
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_mpt_delete)
.Ldias_save:
    mov     x23, x0                  /* rc */
    add     x0, x21, #DB_INCR_S_MPT
    mov     x1, x22
    bl      SYM(mako_db_incr_copy96)
    tbnz    x23, #63, .Ldias_err
    mov     w9, #(DB_INCR_SF_LIVE | DB_INCR_SF_DIRTY)
    strb    w9, [x21, #DB_INCR_S_FLAGS]
    ldr     x9, [x19, #DB_INCR_UPDATES]
    add     x9, x9, #1
    str     x9, [x19, #DB_INCR_UPDATES]
.Ldias_ok:
    mov     x0, #MAKO_OK
    b       .Ldias_ret
.Ldias_err:
    mov     x0, x23
.Ldias_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_db_incr_apply_slot

/* i64 mako_db_incr_flush_stor_root(MakoIncrStateTrie *incr, const u8 addr[20], u8 out_root[32]).
 * Recomputes addr's storage root only if its header is DIRTY; else copies cached root in O(1). */
FN_BEGIN mako_db_incr_flush_stor_root
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* incr */
    mov     x20, x2                  /* out_root */
    bl      SYM(mako_db_incr_find_stor)
    tbnz    x0, #63, .Ldifr_empty
    ldr     x9, [x19, #DB_INCR_STORS]
    add     x21, x9, x0, lsl #DB_INCR_S_SHIFT   /* ent ptr */
    ldrb    w9, [x21, #DB_INCR_S_FLAGS]
    tst     w9, #DB_INCR_SF_DIRTY
    b.eq    .Ldifr_cached
    ldr     x22, [x19, #DB_INCR_STOR_SCR]
    mov     x0, x22
    add     x1, x21, #DB_INCR_S_MPT
    bl      SYM(mako_db_incr_copy96)
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_mpt_root)
    mov     x23, x0
    add     x0, x21, #DB_INCR_S_MPT
    mov     x1, x22
    bl      SYM(mako_db_incr_copy96)
    tbnz    x23, #63, .Ldifr_err
    mov     w9, #DB_INCR_SF_LIVE
    strb    w9, [x21, #DB_INCR_S_FLAGS]
    mov     x0, #MAKO_OK
    b       .Ldifr_ret
.Ldifr_cached:
    mov     x0, x20
    add     x1, x21, #DB_INCR_S_ROOT
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldifr_ret
.Ldifr_empty:
    mov     x0, x20
    bl      SYM(mako_trie_empty_root)
    mov     x0, #MAKO_OK
    b       .Ldifr_ret
.Ldifr_err:
    mov     x0, x23
.Ldifr_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_incr_flush_stor_root

/* i64 mako_db_incr_apply_account(MakoIncrStateTrie *incr, MakoDbAccount *acc).
 * Updates or deletes acc in incr->acct_mpt matching Ethereum EIP-161 / EIP-6780 rules. */
FN_BEGIN mako_db_incr_apply_account
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#79]: addr_hash[32], [sp,#80..#207]: acct_rlp[128] */
    mov     x19, x0                  /* incr */
    mov     x20, x1                  /* acc */
    ldr     x21, [x19, #DB_INCR_ACCT_MPT]
    add     x0, sp, #48
    mov     x1, x20                  /* acc->addr (+0) */
    mov     x2, #20
    bl      SYM(mako_keccak256)
    ldrb    w9, [x20, #DB_ACC_FLAGS]
    tst     w9, #DB_ACC_F_LIVE
    b.eq    .Ldiaa_del
    tst     w9, #DB_ACC_F_DESTROYED
    b.ne    .Ldiaa_drop_del
    mov     x0, x20
    bl      SYM(mako_db_account_is_empty)
    cbnz    x0, .Ldiaa_del
    mov     x0, x19
    mov     x1, x20                  /* acc->addr */
    add     x2, x20, #DB_ACC_SROOT
    bl      SYM(mako_db_incr_flush_stor_root)
    tbnz    x0, #63, .Ldiaa_ret
    mov     x0, x20
    add     x1, sp, #80
    mov     x2, #128
    bl      SYM(mako_db_encode_account_rlp)
    tbnz    x0, #63, .Ldiaa_ret
    mov     x4, x0                   /* rlp_len */
    mov     x0, x21
    add     x1, sp, #48
    mov     x2, #32
    add     x3, sp, #80
    bl      SYM(mako_mpt_insert)
    b       .Ldiaa_done
.Ldiaa_drop_del:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_incr_drop_stor)
.Ldiaa_del:
    mov     x0, x21
    add     x1, sp, #48
    mov     x2, #32
    bl      SYM(mako_mpt_delete)
.Ldiaa_done:
    tbnz    x0, #63, .Ldiaa_ret
    ldr     x9, [x19, #DB_INCR_UPDATES]
    add     x9, x9, #1
    str     x9, [x19, #DB_INCR_UPDATES]
.Ldiaa_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_db_incr_apply_account

/* i64 mako_db_incr_apply_dirty_slots(MakoIncrStateTrie *incr, const MakoStateDb *db,
 *                                    u64 full_mode).
 * Applies all live dirty slots (or all live slots when full_mode != 0). */
FN_BEGIN mako_db_incr_apply_dirty_slots
    ldr     x9, [x1, #DB_SLOT_PTR]
    ldr     x10, [x1, #DB_SLOT_LEN]
    cbz     x10, .Ldids2_ok_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* incr */
    mov     x20, x9                  /* slots */
    mov     x21, x10                 /* slot_len */
    mov     x22, x2                  /* full_mode */
    mov     x23, #0                  /* i */
.Ldids2_loop:
    cmp     x23, x21
    b.hs    .Ldids2_ok
    add     x1, x20, x23, lsl #DB_SLOT_SHIFT
    ldrb    w9, [x1, #DB_SLOT_FLAGS]
    tst     w9, #DB_SLOT_F_LIVE
    b.eq    .Ldids2_next
    cbnz    x22, .Ldids2_apply
    tst     w9, #DB_SLOT_F_DIRTY
    b.eq    .Ldids2_next
.Ldids2_apply:
    mov     x0, x19
    bl      SYM(mako_db_incr_apply_slot)
    tbnz    x0, #63, .Ldids2_ret
.Ldids2_next:
    add     x23, x23, #1
    b       .Ldids2_loop
.Ldids2_ok:
    mov     x0, #MAKO_OK
.Ldids2_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ldids2_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_incr_apply_dirty_slots

/* i64 mako_db_incr_apply_dirty_accounts(MakoIncrStateTrie *incr, MakoStateDb *db,
 *                                       u64 full_mode).
 * Applies all touched/destroyed/created/dead/slot-dirtied accounts (or all when full_mode != 0). */
FN_BEGIN mako_db_incr_apply_dirty_accounts
    ldr     x9, [x1, #DB_ACC_PTR]
    ldr     x10, [x1, #DB_ACC_LEN]
    cbz     x10, .Ldida_ok_fast
    ldr     x11, [x0, #DB_INCR_STORS]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* incr */
    mov     x20, x9                  /* accs */
    mov     x21, x10                 /* acc_len */
    mov     x22, x2                  /* full_mode */
    mov     x23, #0                  /* i */
    mov     x25, x1                  /* db */
    mov     x26, x11                 /* stors */
.Ldida_loop:
    cmp     x23, x21
    b.hs    .Ldida_ok
    add     x24, x20, x23, lsl #DB_ACC_SHIFT
    ldrb    w9, [x24, #DB_ACC_FLAGS]
    tst     w9, #DB_ACC_F_LIVE
    b.eq    .Ldida_dead
    cbnz    x22, .Ldida_apply
    mov     w10, #(DB_ACC_F_TOUCHED | DB_ACC_F_DESTROYED | DB_ACC_F_CREATED)
    tst     w9, w10
    b.ne    .Ldida_apply
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_db_incr_find_stor)
    tbnz    x0, #63, .Ldida_next
    add     x9, x26, x0, lsl #DB_INCR_S_SHIFT
    ldrb    w10, [x9, #DB_INCR_S_FLAGS]
    tst     w10, #DB_INCR_SF_DIRTY
    b.eq    .Ldida_next
    b       .Ldida_apply
.Ldida_dead:
    /* Skip dead tombstone if a live recreated account exists for the same addr. */
    cbnz    x22, .Ldida_next
    mov     x0, x25
    mov     x1, x24
    bl      SYM(mako_db_find_account)
    tbz     x0, #63, .Ldida_next
.Ldida_apply:
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_db_incr_apply_account)
    tbnz    x0, #63, .Ldida_ret
.Ldida_next:
    add     x23, x23, #1
    b       .Ldida_loop
.Ldida_ok:
    mov     x0, #MAKO_OK
.Ldida_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ldida_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_incr_apply_dirty_accounts

/* i64 mako_db_incr_sync_root(MakoIncrStateTrie *incr, MakoStateDb *db, u64 full_mode,
 *                            u8 out_root[32]).
 * Syncs dirty (or full when full_mode != 0) StateDB deltas into persistent MPTs and outputs
 * the exact Ethereum state_root. */
FN_BEGIN mako_db_incr_sync_root
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* incr */
    mov     x20, x1                  /* db */
    mov     x21, x2                  /* full_mode */
    mov     x22, x3                  /* out_root */
    cbz     x21, .Ldisr_slots
    str     xzr, [x19, #DB_INCR_STOR_LEN]
    ldr     x0, [x19, #DB_INCR_ACCT_MPT]
    ldp     x1, x2, [x0, #0]         /* acct_mpt->nodes_ptr, max_nodes */
    bl      SYM(mako_mpt_init)
.Ldisr_slots:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_db_incr_apply_dirty_slots)
    tbnz    x0, #63, .Ldisr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_db_incr_apply_dirty_accounts)
    tbnz    x0, #63, .Ldisr_ret
    ldr     x0, [x19, #DB_INCR_ACCT_MPT]
    mov     x1, x22
    bl      SYM(mako_mpt_root)
.Ldisr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_incr_sync_root
