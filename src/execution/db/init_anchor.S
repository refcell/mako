/* Resumable InitialStateAnchor snapshot importer (mirrors base/base execution/trie initialize.rs).
 *
 * Pure AArch64, zero dynamic alloc, zero direct OS syscalls (100% DST-compatible via IoVtable).
 * Provides crash-resumable, strictly idempotent chunked snapshot bootstrap across accounts,
 * storage slots, EIP-170 contract bytecodes, and BranchNodeCompact trie history entries with
 * persistent "INIT" anchor checkpoints (NotStarted | InProgress | Completed), fail-closed
 * block/root verification, ProofWindow sealing, and seamless LiveTrieCollector handoff.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "db.inc"

.text

/* ---------------------------------------------------------------------------
 * 1. void mako_db_init_anchor_reset(MakoInitAnchor *a)
 * Zeroes all 256 bytes of MakoInitAnchor (status = DB_INIT_ST_NOT_STARTED).
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_anchor_reset
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    stp     xzr, xzr, [x0, #128]
    stp     xzr, xzr, [x0, #144]
    stp     xzr, xzr, [x0, #160]
    stp     xzr, xzr, [x0, #176]
    stp     xzr, xzr, [x0, #192]
    stp     xzr, xzr, [x0, #208]
    stp     xzr, xzr, [x0, #224]
    stp     xzr, xzr, [x0, #240]
    ret
FN_END mako_db_init_anchor_reset

/* ---------------------------------------------------------------------------
 * 2. i64 mako_db_init_save_anchor(MakoKvStore *kv, const MakoInitAnchor *a) -> OK|err.
 * Persists "INIT" (4B) -> MakoInitAnchor[256] to the Keccak-256 checksummed WAL.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_save_anchor
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    /* [sp,#16..#19]: "INIT" */
    movz    w9, #0x4e49                      /* "IN" LE */
    movk    w9, #0x5449, lsl #16             /* "IT" LE */
    str     w9, [sp, #16]
    mov     x3, x1                           /* val = a */
    add     x1, sp, #16                      /* key = "INIT" */
    mov     x2, #DB_INIT_KV_KLEN
    mov     x4, #DB_INIT_KV_VLEN
    bl      SYM(mako_kv_put)
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_db_init_save_anchor

/* ---------------------------------------------------------------------------
 * 3. i64 mako_db_init_load_anchor(const MakoKvStore *kv, MakoInitAnchor *a) -> OK|INV|err.
 * Reads "INIT" from WAL. NOT_FOUND resets a to NotStarted and returns MAKO_OK.
 * Fails closed with MAKO_ERR_INVALID on length/status/stage_mask corruption.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_load_anchor
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..#35]: "INIT"; [sp,#48..#303]: buf[256] */
    mov     x19, x1                          /* a */
    movz    w9, #0x4e49
    movk    w9, #0x5449, lsl #16
    str     w9, [sp, #32]
    add     x1, sp, #32
    mov     x2, #DB_INIT_KV_KLEN
    add     x3, sp, #48
    mov     x4, #DB_INIT_KV_VLEN
    bl      SYM(mako_kv_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Ldial_not_found
    tbnz    x0, #63, .Ldial_ret
    cmp     x0, #DB_INIT_KV_VLEN
    b.ne    .Ldial_inv
    ldr     x9, [sp, #(48 + DB_INIT_STATUS)]
    cmp     x9, #DB_INIT_ST_COMPLETED
    b.hi    .Ldial_inv
    ldr     x10, [sp, #(48 + DB_INIT_STAGE_MASK)]
    bic     x11, x10, #DB_INIT_STAGE_ALL
    cbnz    x11, .Ldial_inv
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_INIT_KV_VLEN
    bl      SYM(mako_trie_memcpy)
    mov     x0, #MAKO_OK
    b       .Ldial_ret
.Ldial_not_found:
    mov     x0, x19
    bl      SYM(mako_db_init_anchor_reset)
    mov     x0, #MAKO_OK
    b       .Ldial_ret
.Ldial_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldial_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_db_init_load_anchor

/* ---------------------------------------------------------------------------
 * 4. i64 mako_db_init_validate_block(const MakoInitAnchor *a, u64 blk_num,
 *                                    const u8 blk_hash[32]) -> MAKO_OK | MAKO_ERR_INVALID.
 * Mirrors base/base InitializationJob::validate_anchor_block.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_validate_block
    ldr     x9, [x0, #DB_INIT_BLKNUM]
    cmp     x9, x1
    b.ne    .Ldivb_inv_fast
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #DB_INIT_BLKHASH
    mov     x1, x2
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Ldivb_inv
    mov     x0, #MAKO_OK
    b       .Ldivb_ret
.Ldivb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldivb_ret:
    ldp     x29, x30, [sp], #16
    ret
.Ldivb_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_init_validate_block

/* ---------------------------------------------------------------------------
 * 5. i64 mako_db_init_begin(MakoInitAnchor *a, MakoKvStore *kv, u64 blk_num,
 *                           const u8 blk_hash[32], const u8 exp_root[32],
 *                           u64 flags) -> MAKO_OK | INVALID | err.
 * Loads persisted anchor (if kv != 0); creates InProgress anchor on NotStarted,
 * validates block/root match on InProgress (resuming cursors) or Completed (idempotent).
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_begin
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* a */
    mov     x20, x1                          /* kv (nullable) */
    mov     x21, x2                          /* blk_num */
    mov     x22, x3                          /* blk_hash */
    mov     x23, x4                          /* exp_root */
    mov     x24, x5                          /* flags */
    cbz     x20, .Ldib_chk_st
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_db_init_load_anchor)
    cbnz    x0, .Ldib_ret
.Ldib_chk_st:
    ldr     x9, [x19, #DB_INIT_STATUS]
    cmp     x9, #DB_INIT_ST_NOT_STARTED
    b.eq    .Ldib_start_new
    cmp     x9, #DB_INIT_ST_COMPLETED
    b.hi    .Ldib_inv
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_db_init_validate_block)
    cbnz    x0, .Ldib_ret
    ldr     x9, [x19, #DB_INIT_STATUS]
    cmp     x9, #DB_INIT_ST_COMPLETED
    b.eq    .Ldib_ok
    tbz     x24, #0, .Ldib_ok                /* !DB_INIT_F_VERIFY_ROOT */
    add     x0, x19, #DB_INIT_EXPROOT
    mov     x1, x23
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Ldib_inv
    b       .Ldib_ok
.Ldib_start_new:
    mov     x0, x19
    bl      SYM(mako_db_init_anchor_reset)
    mov     x9, #DB_INIT_ST_IN_PROGRESS
    stp     x9, x21, [x19, #DB_INIT_STATUS]
    str     x24, [x19, #DB_INIT_FLAGS]
    add     x0, x19, #DB_INIT_BLKHASH
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    add     x0, x19, #DB_INIT_EXPROOT
    mov     x1, x23
    bl      SYM(mako_db_copy32)
    cbz     x20, .Ldib_ok
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_db_init_save_anchor)
    b       .Ldib_ret
.Ldib_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ldib_ret
.Ldib_ok:
    mov     x0, #MAKO_OK
.Ldib_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_init_begin

/* ---------------------------------------------------------------------------
 * 6. void mako_db_init_set_totals(MakoInitAnchor *a, u64 acct_tot, u64 slot_tot,
 *                                 u64 code_tot, u64 branch_tot)
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_set_totals
    str     x1, [x0, #DB_INIT_ACCT_TOT]
    str     x2, [x0, #DB_INIT_SLOT_TOT]
    str     x3, [x0, #DB_INIT_CODE_TOT]
    str     x4, [x0, #DB_INIT_BRANCH_TOT]
    ret
FN_END mako_db_init_set_totals

/* ---------------------------------------------------------------------------
 * 7. u64 mako_db_init_progress_bps(const MakoInitAnchor *a) -> 0..10000
 * Overflow-safe integer basis-point completion estimate across all 4 tables.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_progress_bps
    ldr     x9, [x0, #DB_INIT_STATUS]
    cmp     x9, #DB_INIT_ST_COMPLETED
    b.eq    .Ldip_full
    ldp     x1, x2, [x0, #DB_INIT_ACCT_CUR]  /* x1=ac, x2=at */
    ldp     x3, x4, [x0, #DB_INIT_SLOT_CUR]  /* x3=sc, x4=st */
    ldp     x5, x6, [x0, #DB_INIT_CODE_CUR]  /* x5=cc, x6=ct */
    ldp     x7, x8, [x0, #DB_INIT_BRANCH_CUR]/* x7=bc, x8=bt */
    adds    x9, x1, x3
    csinv   x9, x9, xzr, cc
    adds    x9, x9, x5
    csinv   x9, x9, xzr, cc
    adds    x9, x9, x7
    csinv   x9, x9, xzr, cc                  /* x9 = sat_sum(done) */
    adds    x10, x2, x4
    csinv   x10, x10, xzr, cc
    adds    x10, x10, x6
    csinv   x10, x10, xzr, cc
    adds    x10, x10, x8
    csinv   x10, x10, xzr, cc                /* x10 = sat_sum(total) */
    cbz     x10, .Ldip_zero
    cmp     x9, x10
    b.hs    .Ldip_full
    lsr     x11, x9, #48
    cbz     x11, .Ldip_div
    lsr     x9, x9, #16
    lsr     x10, x10, #16
.Ldip_div:
    mov     x12, #10000
    mul     x9, x9, x12
    udiv    x0, x9, x10
    cmp     x0, x12
    csel    x0, x0, x12, ls
    ret
.Ldip_zero:
    mov     x0, #0
    ret
.Ldip_full:
    mov     x0, #10000
    ret
FN_END mako_db_init_progress_bps

/* ---------------------------------------------------------------------------
 * 8. i64 mako_db_init_hist_upsert(MakoProofHistory *h, MakoKvStore *kv,
 *                                 u64 blk_num, const u8 *key, u64 klen,
 *                                 const u8 *val, u64 vlen) -> MAKO_OK | err.
 * Strictly idempotent history write at blk_num: updates existing entry at blk_num
 * in place (preventing duplicates across crash restarts), else appends, and persists 'V'.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_hist_upsert
    cbz     x4, .Ldihu_inv_fast
    cmp     x4, #HIST_ENT_MAX_KEY
    b.hi    .Ldihu_inv_fast
    cmp     x6, #HIST_ENT_MAX_VAL
    b.hi    .Ldihu_bnd_fast
    ldp     x9, x10, [x0, #HIST_ENTRIES]     /* x9=entries, x10=cap */
    ldr     x11, [x0, #HIST_LEN]             /* x11=old_len */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* kv (nullable) */
    mov     x21, x2                          /* blk_num */
    mov     x22, x3                          /* key */
    mov     x23, x4                          /* klen */
    mov     x24, x5                          /* val */
    mov     x25, x6                          /* vlen */
    mov     x26, x9                          /* entries */
    mov     x27, x10                         /* cap */
    mov     x28, x11                         /* old_len */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_hist_find_latest_le)
    tbnz    x0, #63, .Ldihu_append
    cmp     x0, x27
    b.hs    .Ldihu_bnd
    add     x28, x26, x0, lsl #HIST_ENT_SHIFT /* ent ptr */
    ldr     x9, [x28, #HIST_ENT_BLOCK]
    cmp     x9, x21
    b.ne    .Ldihu_append_reload
    str     x25, [x28, #HIST_ENT_VLEN]
    add     x0, x28, #HIST_ENT_VAL
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_trie_memcpy)
    b       .Ldihu_persist
.Ldihu_append_reload:
    ldr     x28, [x19, #HIST_LEN]
.Ldihu_append:
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_hist_append)
    cbnz    x0, .Ldihu_ret
    cmp     x28, x27
    b.hs    .Ldihu_bnd
    add     x28, x26, x28, lsl #HIST_ENT_SHIFT
.Ldihu_persist:
    cbz     x20, .Ldihu_ok
    mov     x0, x20
    mov     x1, x28
    bl      SYM(mako_db_hist_save_entry)
    b       .Ldihu_ret
.Ldihu_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Ldihu_ret
.Ldihu_ok:
    mov     x0, #MAKO_OK
.Ldihu_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ldihu_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldihu_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_init_hist_upsert

/* ---------------------------------------------------------------------------
 * 9. i64 mako_db_init_apply_account(MakoStateDb *dst_db, MakoProofHistory *dst_hist,
 *                                   MakoKvStore *kv, u64 blk_num,
 *                                   const MakoDbAccount *src_acc) -> MAKO_OK | err.
 * Imports one live account into dst_db, WAL ('A'), and idempotently dst_hist ('V').
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_apply_account
    ldrb    w9, [x4, #DB_ACC_FLAGS]
    tbz     w9, #0, .Ldiaa_ok_fast           /* !DB_ACC_F_LIVE -> skip */
    ldp     x10, x11, [x0, #DB_ACC_PTR]      /* x10=acc_ptr, x11=acc_cap */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#100]: key[21] = 'A' || addr[20] */
    mov     x19, x0                          /* dst_db */
    mov     x20, x1                          /* dst_hist (nullable) */
    mov     x21, x2                          /* kv (nullable) */
    mov     x22, x3                          /* blk_num */
    mov     x23, x4                          /* src_acc */
    mov     x24, x9                          /* src_flags */
    mov     x25, x10                         /* dst acc_ptr */
    mov     x26, x11                         /* dst acc_cap */
    tbnz    x24, #3, .Ldiaa_destroyed        /* DB_ACC_F_DESTROYED */
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Ldiaa_ret
    cmp     x0, x26
    b.hs    .Ldiaa_bnd
    add     x9, x25, x0, lsl #DB_ACC_SHIFT
    mov     w10, #(DB_ACC_F_LIVE | DB_ACC_F_TOUCHED)
    strb    w10, [x9, #DB_ACC_FLAGS]
    add     x0, x9, #DB_ACC_NONCE
    add     x1, x23, #DB_ACC_NONCE
    mov     x2, #DB_P_ACC_VLEN
    bl      SYM(mako_trie_memcpy)
    b       .Ldiaa_kv
.Ldiaa_destroyed:
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Ldiaa_kv
    cmp     x0, x26
    b.hs    .Ldiaa_bnd
    add     x9, x25, x0, lsl #DB_ACC_SHIFT
    mov     w10, #(DB_ACC_F_LIVE | DB_ACC_F_TOUCHED | DB_ACC_F_DESTROYED)
    strb    w10, [x9, #DB_ACC_FLAGS]
.Ldiaa_kv:
    cbz     x21, .Ldiaa_hist
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_db_persist_save_account)
    cbnz    x0, .Ldiaa_ret
.Ldiaa_hist:
    cbz     x20, .Ldiaa_ok
    mov     w9, #DB_P_TAG_ACC
    strb    w9, [sp, #80]
    add     x0, sp, #81
    mov     x1, x23
    bl      SYM(mako_db_copy20)
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #80
    mov     x4, #DB_P_ACC_KLEN
    add     x5, x23, #DB_ACC_NONCE
    mov     x6, #DB_P_ACC_VLEN
    tst     x24, #DB_ACC_F_DESTROYED
    csel    x6, xzr, x6, ne
    bl      SYM(mako_db_init_hist_upsert)
    b       .Ldiaa_ret
.Ldiaa_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Ldiaa_ret
.Ldiaa_ok:
    mov     x0, #MAKO_OK
.Ldiaa_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ldiaa_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_init_apply_account

/* ---------------------------------------------------------------------------
 * 10. i64 mako_db_init_apply_slot(MakoStateDb *dst_db, MakoProofHistory *dst_hist,
 *                                 MakoKvStore *kv, u64 blk_num,
 *                                 const MakoDbSlot *src_slot) -> MAKO_OK | err.
 * Imports one live storage slot into dst_db, WAL ('S'), and idempotently dst_hist ('V').
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_apply_slot
    ldrb    w9, [x4, #DB_SLOT_FLAGS]
    tbz     w9, #0, .Ldias_ok_fast           /* !DB_SLOT_F_LIVE -> skip */
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#116]: key[53] = 'S' || addr[20] || slot_key[32] */
    mov     x19, x0                          /* dst_db */
    mov     x20, x1                          /* dst_hist (nullable) */
    mov     x21, x2                          /* kv (nullable) */
    mov     x22, x3                          /* blk_num */
    mov     x23, x4                          /* src_slot */
    mov     x0, x19
    mov     x1, x23
    add     x2, x23, #DB_SLOT_KEY
    add     x3, x23, #DB_SLOT_VAL
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Ldias_ret
    cbz     x21, .Ldias_hist
    mov     x0, x21
    mov     x1, x23
    bl      SYM(mako_db_persist_save_slot)
    cbnz    x0, .Ldias_ret
.Ldias_hist:
    cbz     x20, .Ldias_ok
    add     x0, x23, #DB_SLOT_VAL
    bl      SYM(mako_u256_is_zero)
    mov     x24, x0                          /* 1 if zero -> tombstone */
    mov     w9, #DB_P_TAG_SLOT
    strb    w9, [sp, #64]
    add     x0, sp, #65
    mov     x1, x23
    bl      SYM(mako_db_copy20)
    add     x0, sp, #85
    add     x1, x23, #DB_SLOT_KEY
    bl      SYM(mako_db_copy32)
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #64
    mov     x4, #DB_P_SLOT_KLEN
    add     x5, x23, #DB_SLOT_VAL
    mov     x6, #DB_P_SLOT_VLEN
    cmp     x24, #0
    csel    x6, xzr, x6, ne
    bl      SYM(mako_db_init_hist_upsert)
    b       .Ldias_ret
.Ldias_ok:
    mov     x0, #MAKO_OK
.Ldias_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Ldias_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_init_apply_slot

/* ---------------------------------------------------------------------------
 * 11. i64 mako_db_init_apply_code(MakoStateDb *dst_db, MakoKvStore *kv,
 *                                 const MakoStateDb *src_db, u64 code_idx) -> OK|err.
 * Copies one contract bytecode from src_db[code_idx] to dst_db, verifies Keccak-256 hash,
 * and persists <=4096B as 'C' or >4096B EIP-170 via chunked 'K'/'H' WAL records.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_apply_code
    ldr     x9, [x2, #DB_CODE_PTR]
    ldr     x10, [x2, #DB_CODE_LEN_F]
    ldr     x11, [x2, #DB_CODE_BUF]
    ldr     x12, [x2, #DB_CODE_BUF_LEN]
    cmp     x3, x10
    b.hs    .Ldiac_bnd_fast
    add     x13, x9, x3, lsl #DB_CODE_SHIFT  /* ce */
    ldp     x14, x15, [x13, #DB_CODE_OFF]    /* x14=off, x15=clen */
    cmp     x15, #DB_MAX_CODE_SIZE
    b.hi    .Ldiac_bnd_fast
    cmp     x14, x12
    b.hi    .Ldiac_bnd_fast
    sub     x16, x12, x14
    cmp     x15, x16
    b.hi    .Ldiac_bnd_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: got_hash[32] */
    mov     x19, x1                          /* kv (nullable) */
    mov     x20, x13                         /* ce */
    mov     x21, x11                         /* code_buf */
    mov     x22, x12                         /* buf_len */
    add     x23, x11, x14                    /* code_ptr */
    mov     x24, x15                         /* clen */
    mov     x1, x23
    mov     x2, x24
    add     x3, sp, #64
    bl      SYM(mako_db_put_code)
    cbnz    x0, .Ldiac_ret
    add     x0, sp, #64
    mov     x1, x20                          /* ce->hash (+0) */
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Ldiac_crypto
    cbz     x19, .Ldiac_ok
    cmp     x24, #KV_MAX_VAL
    b.hi    .Ldiac_chunked
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_db_persist_save_code)
    b       .Ldiac_ret
.Ldiac_chunked:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_db_code_save_chunked)
    b       .Ldiac_ret
.Ldiac_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Ldiac_ret
.Ldiac_ok:
    mov     x0, #MAKO_OK
.Ldiac_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ldiac_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_init_apply_code

/* ---------------------------------------------------------------------------
 * 12. i64 mako_db_init_apply_branch(MakoProofHistory *dst_hist, MakoKvStore *kv,
 *                                   u64 blk_num, const MakoHistEntry *src_ent) -> OK|err.
 * Imports one BranchNodeCompact / trie-history entry at blk_num idempotently.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_apply_branch
    cbz     x0, .Ldiab_ok_fast
    ldr     x9, [x3, #HIST_ENT_KLEN]
    ldr     x10, [x3, #HIST_ENT_VLEN]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x5, x3, #HIST_ENT_VAL
    add     x3, x3, #HIST_ENT_KEY
    mov     x4, x9
    mov     x6, x10
    bl      SYM(mako_db_init_hist_upsert)
    ldp     x29, x30, [sp], #16
    ret
.Ldiab_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_init_apply_branch

/* ---------------------------------------------------------------------------
 * 12b. void mako_db_init_bump_chunk(MakoInitAnchor *a, u64 cur_off, u64 new_cur,
 *                                   u64 total, u64 cnt, u64 stage_bit)
 * Pure leaf helper: updates stage cursor/total, chunks/entries counters, and stage_mask.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_bump_chunk
    add     x9, x0, x1
    ldp     x10, x11, [x0, #DB_INIT_CHUNKS]
    ldr     x12, [x0, #DB_INIT_STAGE_MASK]
    cbz     x4, .Ldibc_empty
    stp     x2, x3, [x9]                     /* cursor = new_cur, total = total */
    add     x10, x10, #1
    add     x11, x11, x4
    stp     x10, x11, [x0, #DB_INIT_CHUNKS]
    cmp     x2, x3
    b.lo    .Ldibc_done
.Ldibc_mark:
    orr     x12, x12, x5
    str     x12, [x0, #DB_INIT_STAGE_MASK]
.Ldibc_done:
    ret
.Ldibc_empty:
    str     x3, [x9, #8]                     /* total = total */
    b       .Ldibc_mark
FN_END mako_db_init_bump_chunk

/* ---------------------------------------------------------------------------
 * 13. i64 mako_db_init_ingest_accounts_chunk(MakoInitAnchor *a, MakoStateDb *dst_db,
 *                                            MakoProofHistory *dst_hist, MakoKvStore *kv,
 *                                            const MakoDbAccount *src_accs, u64 src_len,
 *                                            u64 batch_max) -> ingested_count | err.
 * Resumes from a->acct_cursor, ingests up to batch_max accounts, updates cursor +
 * last_acct_hash + chunks_committed, and persists "INIT" LAST as chunk commit marker.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_ingest_accounts_chunk
    cbz     x6, .Ldiac_inv_fast
    ldp     x9, x10, [x0, #DB_INIT_STATUS]   /* x9=status, x10=blk_num */
    cmp     x9, #DB_INIT_ST_IN_PROGRESS
    b.ne    .Ldiac_inv_fast
    ldr     x11, [x0, #DB_INIT_ACCT_CUR]     /* x11=start */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* a */
    mov     x20, x1                          /* dst_db */
    mov     x21, x2                          /* dst_hist */
    mov     x22, x3                          /* kv */
    mov     x23, x4                          /* src_accs */
    mov     x24, x5                          /* src_len */
    mov     x25, x10                         /* blk_num */
    mov     x26, x11                         /* i = start */
    cmp     x11, x5
    b.hs    .Ldia_empty
    sub     x12, x5, x11                     /* rem */
    cmp     x12, x6
    csel    x28, x12, x6, ls                 /* cnt = min(rem, batch_max) */
    add     x27, x11, x28                    /* end = start + cnt */
.Ldia_loop:
    cmp     x26, x27
    b.hs    .Ldia_commit
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x25
    add     x4, x23, x26, lsl #DB_ACC_SHIFT
    bl      SYM(mako_db_init_apply_account)
    cbnz    x0, .Ldia_ret
    add     x26, x26, #1
    b       .Ldia_loop
.Ldia_commit:
    sub     x9, x27, #1
    add     x0, x19, #DB_INIT_LAST_ACCT
    add     x1, x23, x9, lsl #DB_ACC_SHIFT   /* last_acc->addr */
    mov     x2, #20
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, #DB_INIT_ACCT_CUR
    mov     x2, x27
    mov     x3, x24
    mov     x4, x28
    mov     x5, #DB_INIT_STAGE_ACCTS
    bl      SYM(mako_db_init_bump_chunk)
.Ldia_save:
    cbz     x22, .Ldia_done
    mov     x0, x22
    mov     x1, x19
    bl      SYM(mako_db_init_save_anchor)
    cbnz    x0, .Ldia_ret
.Ldia_done:
    mov     x0, x28
    b       .Ldia_ret
.Ldia_empty:
    mov     x0, x19
    mov     x1, #DB_INIT_ACCT_CUR
    mov     x2, x26
    mov     x3, x24
    mov     x4, #0
    mov     x5, #DB_INIT_STAGE_ACCTS
    bl      SYM(mako_db_init_bump_chunk)
    mov     x28, #0
    b       .Ldia_save
.Ldia_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ldiac_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_init_ingest_accounts_chunk

/* ---------------------------------------------------------------------------
 * 14. i64 mako_db_init_ingest_slots_chunk(MakoInitAnchor *a, MakoStateDb *dst_db,
 *                                         MakoProofHistory *dst_hist, MakoKvStore *kv,
 *                                         const MakoDbSlot *src_slots, u64 src_len,
 *                                         u64 batch_max) -> ingested_count | err.
 * Resumes from a->slot_cursor, ingests up to batch_max slots, updates cursor +
 * last_slot_hash + chunks_committed, and persists "INIT" LAST as chunk commit marker.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_ingest_slots_chunk
    cbz     x6, .Ldisc_inv_fast
    ldp     x9, x10, [x0, #DB_INIT_STATUS]
    cmp     x9, #DB_INIT_ST_IN_PROGRESS
    b.ne    .Ldisc_inv_fast
    ldr     x11, [x0, #DB_INIT_SLOT_CUR]
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#147]: hash_in[52] = addr[20] || slot_key[32] */
    mov     x19, x0                          /* a */
    mov     x20, x1                          /* dst_db */
    mov     x21, x2                          /* dst_hist */
    mov     x22, x3                          /* kv */
    mov     x23, x4                          /* src_slots */
    mov     x24, x5                          /* src_len */
    mov     x25, x10                         /* blk_num */
    mov     x26, x11                         /* i = start */
    cmp     x11, x5
    b.hs    .Ldis_empty
    sub     x12, x5, x11
    cmp     x12, x6
    csel    x28, x12, x6, ls                 /* cnt */
    add     x27, x11, x28                    /* end */
.Ldis_loop:
    cmp     x26, x27
    b.hs    .Ldis_commit
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x25
    add     x4, x23, x26, lsl #DB_SLOT_SHIFT
    bl      SYM(mako_db_init_apply_slot)
    cbnz    x0, .Ldis_ret
    add     x26, x26, #1
    b       .Ldis_loop
.Ldis_commit:
    sub     x9, x27, #1
    add     x26, x23, x9, lsl #DB_SLOT_SHIFT /* last_slot */
    add     x0, sp, #96
    mov     x1, x26
    bl      SYM(mako_db_copy20)
    add     x0, sp, #116
    add     x1, x26, #DB_SLOT_KEY
    bl      SYM(mako_db_copy32)
    add     x0, x19, #DB_INIT_LAST_SLOT
    add     x1, sp, #96
    mov     x2, #52
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, #DB_INIT_SLOT_CUR
    mov     x2, x27
    mov     x3, x24
    mov     x4, x28
    mov     x5, #DB_INIT_STAGE_SLOTS
    bl      SYM(mako_db_init_bump_chunk)
.Ldis_save:
    cbz     x22, .Ldis_done
    mov     x0, x22
    mov     x1, x19
    bl      SYM(mako_db_init_save_anchor)
    cbnz    x0, .Ldis_ret
.Ldis_done:
    mov     x0, x28
    b       .Ldis_ret
.Ldis_empty:
    mov     x0, x19
    mov     x1, #DB_INIT_SLOT_CUR
    mov     x2, x26
    mov     x3, x24
    mov     x4, #0
    mov     x5, #DB_INIT_STAGE_SLOTS
    bl      SYM(mako_db_init_bump_chunk)
    mov     x28, #0
    b       .Ldis_save
.Ldis_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Ldisc_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_init_ingest_slots_chunk

/* ---------------------------------------------------------------------------
 * 15. i64 mako_db_init_ingest_codes_chunk(MakoInitAnchor *a, MakoStateDb *dst_db,
 *                                         MakoKvStore *kv, const MakoStateDb *src_db,
 *                                         u64 batch_max) -> ingested_count | err.
 * Resumes from a->code_cursor, ingests up to batch_max bytecodes, persists "INIT" LAST.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_ingest_codes_chunk
    cbz     x4, .Ldicc_inv_fast
    ldr     x9, [x0, #DB_INIT_STATUS]
    cmp     x9, #DB_INIT_ST_IN_PROGRESS
    b.ne    .Ldicc_inv_fast
    ldr     x10, [x0, #DB_INIT_CODE_CUR]
    ldr     x11, [x3, #DB_CODE_LEN_F]        /* src_len */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* a */
    mov     x20, x1                          /* dst_db */
    mov     x21, x2                          /* kv */
    mov     x22, x3                          /* src_db */
    mov     x23, x11                         /* src_len */
    mov     x24, x10                         /* i = start */
    cmp     x10, x11
    b.hs    .Ldic_empty
    sub     x12, x11, x10
    cmp     x12, x4
    csel    x26, x12, x4, ls                 /* cnt */
    add     x25, x10, x26                    /* end */
.Ldic_loop:
    cmp     x24, x25
    b.hs    .Ldic_commit
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x24
    bl      SYM(mako_db_init_apply_code)
    cbnz    x0, .Ldic_ret
    add     x24, x24, #1
    b       .Ldic_loop
.Ldic_commit:
    mov     x0, x19
    mov     x1, #DB_INIT_CODE_CUR
    mov     x2, x25
    mov     x3, x23
    mov     x4, x26
    mov     x5, #DB_INIT_STAGE_CODES
    bl      SYM(mako_db_init_bump_chunk)
.Ldic_save:
    cbz     x21, .Ldic_done
    mov     x0, x21
    mov     x1, x19
    bl      SYM(mako_db_init_save_anchor)
    cbnz    x0, .Ldic_ret
.Ldic_done:
    mov     x0, x26
    b       .Ldic_ret
.Ldic_empty:
    mov     x0, x19
    mov     x1, #DB_INIT_CODE_CUR
    mov     x2, x24
    mov     x3, x23
    mov     x4, #0
    mov     x5, #DB_INIT_STAGE_CODES
    bl      SYM(mako_db_init_bump_chunk)
    mov     x26, #0
    b       .Ldic_save
.Ldic_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ldicc_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_init_ingest_codes_chunk

/* ---------------------------------------------------------------------------
 * 16. i64 mako_db_init_ingest_branches_chunk(MakoInitAnchor *a, MakoProofHistory *dst_hist,
 *                                            MakoKvStore *kv, const MakoHistEntry *src_ents,
 *                                            u64 src_len, u64 batch_max) -> count | err.
 * Resumes from a->branch_cursor, ingests up to batch_max branch/trie-history entries,
 * updates anchor progress, and persists "INIT" LAST.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_ingest_branches_chunk
    cbz     x5, .Ldibc_inv_fast
    ldp     x9, x10, [x0, #DB_INIT_STATUS]   /* x9=status, x10=blk_num */
    cmp     x9, #DB_INIT_ST_IN_PROGRESS
    b.ne    .Ldibc_inv_fast
    ldr     x11, [x0, #DB_INIT_BRANCH_CUR]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                          /* a */
    mov     x20, x1                          /* dst_hist */
    mov     x21, x2                          /* kv */
    mov     x22, x3                          /* src_ents */
    mov     x23, x4                          /* src_len */
    mov     x24, x10                         /* blk_num */
    mov     x25, x11                         /* i = start */
    cmp     x11, x4
    b.hs    .Ldib_empty
    sub     x12, x4, x11
    cmp     x12, x5
    csel    x27, x12, x5, ls                 /* cnt */
    add     x26, x11, x27                    /* end */
.Ldib_loop:
    cmp     x25, x26
    b.hs    .Ldib_commit
    mov     x0, x20
    mov     x1, x21
    mov     x2, x24
    add     x3, x22, x25, lsl #HIST_ENT_SHIFT
    bl      SYM(mako_db_init_apply_branch)
    cbnz    x0, .Ldib_ret_b
    add     x25, x25, #1
    b       .Ldib_loop
.Ldib_commit:
    mov     x0, x19
    mov     x1, #DB_INIT_BRANCH_CUR
    mov     x2, x26
    mov     x3, x23
    mov     x4, x27
    mov     x5, #DB_INIT_STAGE_BRANCHES
    bl      SYM(mako_db_init_bump_chunk)
.Ldib_save:
    cbz     x21, .Ldib_done
    mov     x0, x21
    mov     x1, x19
    bl      SYM(mako_db_init_save_anchor)
    cbnz    x0, .Ldib_ret_b
.Ldib_done:
    mov     x0, x27
    b       .Ldib_ret_b
.Ldib_empty:
    mov     x0, x19
    mov     x1, #DB_INIT_BRANCH_CUR
    mov     x2, x25
    mov     x3, x23
    mov     x4, #0
    mov     x5, #DB_INIT_STAGE_BRANCHES
    bl      SYM(mako_db_init_bump_chunk)
    mov     x27, #0
    b       .Ldib_save
.Ldib_ret_b:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ldibc_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_init_ingest_branches_chunk

/* ---------------------------------------------------------------------------
 * 17. i64 mako_db_init_reload_chunked_codes(const MakoKvStore *kv, MakoStateDb *dst_db,
 *                                           u8 *scratch, u64 scratch_cap) -> OK|err.
 * Scans kv->idx for live EIP-170 'H' headers and loads verified chunked codes into dst_db.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_reload_chunked_codes
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    cbz     x10, .Ldircc_ok_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* dst_db */
    mov     x21, x2                          /* scratch */
    mov     x22, x3                          /* scratch_cap */
    mov     x23, x9                          /* idx_ptr */
    mov     x24, x10                         /* idx_len */
    mov     x25, #0                          /* i */
.Ldircc_loop:
    cmp     x25, x24
    b.hs    .Ldircc_ok
    add     x9, x23, x25, lsl #KV_IDX_SHIFT
    ldr     x10, [x9, #KV_IDX_FLAGS]
    tbz     x10, #0, .Ldircc_next
    ldr     x11, [x9, #KV_IDX_KLEN]
    cmp     x11, #DB_CC_HDR_KLEN
    b.ne    .Ldircc_next
    ldrb    w12, [x9, #KV_IDX_KEY]
    cmp     w12, #DB_CC_TAG_HDR
    b.ne    .Ldircc_next
    mov     x0, x20
    mov     x1, x19
    add     x2, x9, #(KV_IDX_KEY + 1)
    mov     x3, x21
    mov     x4, x22
    bl      SYM(mako_db_code_load_to_db)
    tbnz    x0, #63, .Ldircc_ret
.Ldircc_next:
    add     x25, x25, #1
    b       .Ldircc_loop
.Ldircc_ok:
    mov     x0, #MAKO_OK
.Ldircc_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ldircc_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_init_reload_chunked_codes

/* ---------------------------------------------------------------------------
 * 18. i64 mako_db_init_reload_partial(const MakoKvStore *kv, MakoStateDb *dst_db,
 *                                     MakoProofHistory *dst_hist, const MakoInitAnchor *a,
 *                                     u8 *scratch, u64 scratch_cap) -> OK|BOUNDS|err.
 * Rehydrates already-persisted StateDB ('A','S','C','H'/'K') and ProofHistory ('V')
 * up to anchor->block_number after a mid-bootstrap crash before resuming chunk ingestion.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_reload_partial
    cmp     x5, #KV_MAX_VAL
    b.lo    .Ldirp_bnd_fast
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    ldp     x11, x12, [x3, #DB_INIT_STATUS]  /* x11=status, x12=blk_num */
    str     xzr, [x1, #DB_ACC_LEN]
    str     xzr, [x1, #DB_SLOT_LEN]
    str     xzr, [x1, #DB_TS_LEN]
    str     xzr, [x1, #DB_CODE_LEN_F]
    str     xzr, [x1, #DB_CODE_BUF_LEN]
    stp     xzr, xzr, [x1, #DB_JRN_LEN]      /* jrn_len=0, snap_depth=0 */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* dst_db */
    mov     x21, x2                          /* dst_hist (nullable) */
    mov     x22, x4                          /* scratch */
    mov     x23, x5                          /* scratch_cap */
    mov     x24, x9                          /* idx_ptr */
    mov     x25, x10                         /* idx_len */
    mov     x26, x11                         /* status */
    mov     x27, x12                         /* blk_num */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_db_checkpoint_load)
    cbnz    x0, .Ldirp_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_db_init_reload_chunked_codes)
    cbnz    x0, .Ldirp_ret
    cbz     x21, .Ldirp_ok
    stp     xzr, xzr, [x21, #HIST_LEN]
    stp     xzr, xzr, [x21, #HIST_LATEST]
    str     xzr, [x21, #HIST_PRUNED]
    mov     x28, #0                          /* i */
.Ldirp_hloop:
    cmp     x28, x25
    b.hs    .Ldirp_hsort
    mov     x0, x19
    add     x1, x24, x28, lsl #KV_IDX_SHIFT
    mov     x2, x21
    mov     x3, x27
    bl      SYM(mako_db_hist_load_kv_entry)
    tbnz    x0, #63, .Ldirp_ret
    add     x28, x28, #1
    b       .Ldirp_hloop
.Ldirp_hsort:
    mov     x0, x21
    bl      SYM(mako_db_hist_sort_entries)
    cmp     x26, #DB_INIT_ST_COMPLETED
    b.ne    .Ldirp_ok
    mov     x9, #1
    str     x27, [x21, #HIST_EARLIEST]
    stp     x27, x9, [x21, #HIST_LATEST]
.Ldirp_ok:
    mov     x0, #MAKO_OK
.Ldirp_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ldirp_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_init_reload_partial

/* ---------------------------------------------------------------------------
 * 19. i64 mako_db_init_seal_window(MakoProofHistory *dst_hist, MakoKvStore *kv,
 *                                  u64 blk_num) -> MAKO_OK | err.
 * Seals ProofWindow to [blk_num, blk_num] and persists "HWIN" if kv != 0.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_seal_window
    mov     x9, #1
    str     x2, [x0, #HIST_EARLIEST]
    stp     x2, x9, [x0, #HIST_LATEST]
    cbz     x1, .Ldisw_ok_fast
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x10, x0
    mov     x0, x1
    mov     x1, x10
    bl      SYM(mako_db_hist_save_window)
    ldp     x29, x30, [sp], #16
    ret
.Ldisw_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_init_seal_window

/* ---------------------------------------------------------------------------
 * 20. i64 mako_db_init_seal_live_head(MakoLiveCollector *lc, MakoKvStore *kv,
 *                                     const MakoInitAnchor *a,
 *                                     const u8 root[32]) -> MAKO_OK | err.
 * Initializes LiveTrieCollector head at anchor block and persists "LHED" if kv != 0.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_seal_live_head
    ldr     x9, [x2, #DB_INIT_BLKNUM]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* lc */
    mov     x20, x1                          /* kv (nullable) */
    mov     x21, x3                          /* root */
    mov     x22, x9                          /* blk_num */
    add     x0, x19, #DB_LIVE_HEAD_HASH
    add     x1, x2, #DB_INIT_BLKHASH
    bl      SYM(mako_db_copy32)
    add     x0, x19, #DB_LIVE_HEAD_ROOT
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    mov     x9, #1
    stp     x9, x22, [x19, #DB_LIVE_HAS_HEAD]
    cbz     x20, .Ldisl_ok
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_db_live_save_head)
    b       .Ldisl_ret
.Ldisl_ok:
    mov     x0, #MAKO_OK
.Ldisl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_init_seal_live_head

/* ---------------------------------------------------------------------------
 * 20b. i64 mako_db_init_seal_outputs(MakoInitAnchor *a, MakoProofHistory *dst_hist,
 *                                    MakoKvStore *kv, MakoLiveCollector *lc_opt,
 *                                    u64 blk_num, const u8 calc_root[32]) -> OK|err.
 * Seals ProofWindow ("HWIN"), persists StateDB "META", and seals LiveTrieCollector "LHED".
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_seal_outputs
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* a */
    mov     x20, x1                          /* dst_hist (nullable) */
    mov     x21, x2                          /* kv (nullable) */
    mov     x22, x3                          /* lc_opt (nullable) */
    mov     x23, x4                          /* blk_num */
    mov     x24, x5                          /* calc_root */
    cbz     x20, .Ldiso_meta
    mov     x0, x20
    mov     x1, x21
    mov     x2, x23
    bl      SYM(mako_db_init_seal_window)
    cbnz    x0, .Ldiso_ret
.Ldiso_meta:
    cbz     x21, .Ldiso_live
    mov     x0, x21
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_db_persist_save_meta)
    cbnz    x0, .Ldiso_ret
.Ldiso_live:
    cbz     x22, .Ldiso_ok
    mov     x0, x22
    mov     x1, x21
    mov     x2, x19
    mov     x3, x24
    bl      SYM(mako_db_init_seal_live_head)
    b       .Ldiso_ret
.Ldiso_ok:
    mov     x0, #MAKO_OK
.Ldiso_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_init_seal_outputs

/* ---------------------------------------------------------------------------
 * 20c. i64 mako_db_init_finalize_anchor(MakoInitAnchor *a, MakoKvStore *kv_opt) -> OK|err.
 * Marks anchor Completed and persists "INIT" LAST; rolls back status to InProgress on err.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_finalize_anchor
    mov     x9, #DB_INIT_ST_COMPLETED
    str     x9, [x0, #DB_INIT_STATUS]
    mov     x10, #DB_INIT_STAGE_ALL
    str     x10, [x0, #DB_INIT_STAGE_MASK]
    cbz     x1, .Ldifn_ok_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    mov     x1, x19
    bl      SYM(mako_db_init_save_anchor)
    cbz     x0, .Ldifn_ret
    mov     x9, #DB_INIT_ST_IN_PROGRESS
    str     x9, [x19, #DB_INIT_STATUS]
.Ldifn_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ldifn_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_db_init_finalize_anchor

/* ---------------------------------------------------------------------------
 * 21. i64 mako_db_init_commit(MakoInitAnchor *a, MakoStateDb *dst_db,
 *                             MakoIncrStateTrie *incr, MakoProofHistory *dst_hist,
 *                             MakoKvStore *kv, MakoLiveCollector *lc_opt,
 *                             u8 out_root[32]) -> MAKO_OK | INVALID | CRYPTO | err.
 * Atomically finalizes initial state: computes & verifies state_root (fail-closed),
 * seals ProofWindow ("HWIN"), persists StateDB "META" & LiveTrieCollector "LHED",
 * and commits "INIT" (Completed) LAST.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_init_commit
    ldp     x9, x10, [x0, #DB_INIT_STATUS]   /* x9=status, x10=blk_num */
    ldr     x11, [x0, #DB_INIT_FLAGS]        /* x11=flags */
    cmp     x9, #DB_INIT_ST_NOT_STARTED
    b.eq    .Ldicm_inv_fast
    cmp     x9, #DB_INIT_ST_COMPLETED
    b.hi    .Ldicm_inv_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#111]: calc_root[32] */
    mov     x19, x0                          /* a */
    mov     x20, x3                          /* dst_hist (nullable) */
    mov     x21, x4                          /* kv (nullable) */
    mov     x22, x5                          /* lc_opt (nullable) */
    mov     x23, x6                          /* out_root */
    mov     x24, x10                         /* blk_num */
    mov     x25, x11                         /* flags */
    cmp     x9, #DB_INIT_ST_COMPLETED
    b.eq    .Ldicm_already_done
    mov     x0, x2                           /* incr; x1 = dst_db */
    mov     x2, #1                           /* full_mode = 1 */
    add     x3, sp, #80
    bl      SYM(mako_db_incr_sync_root)
    cbnz    x0, .Ldicm_ret
    tbz     x25, #0, .Ldicm_root_ok          /* !DB_INIT_F_VERIFY_ROOT */
    add     x0, sp, #80
    add     x1, x19, #DB_INIT_EXPROOT
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    b.ne    .Ldicm_crypto
.Ldicm_root_ok:
    mov     x0, x23
    add     x1, sp, #80
    bl      SYM(mako_db_copy32)
    add     x0, x19, #DB_INIT_EXPROOT
    add     x1, sp, #80
    bl      SYM(mako_db_copy32)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    add     x5, sp, #80
    bl      SYM(mako_db_init_seal_outputs)
    cbnz    x0, .Ldicm_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_init_finalize_anchor)
    b       .Ldicm_ret
.Ldicm_already_done:
    mov     x0, x23
    add     x1, x19, #DB_INIT_EXPROOT
    bl      SYM(mako_db_copy32)
.Ldicm_ok:
    mov     x0, #MAKO_OK
    b       .Ldicm_ret
.Ldicm_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Ldicm_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ldicm_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_init_commit
