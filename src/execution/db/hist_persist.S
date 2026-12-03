/* Crash-safe persistent MakoProofHistory <-> MakoKvStore WAL backing & disk-level pruner.
 *
 * Pure AArch64, zero dynamic allocation, zero direct OS syscalls (100% DST-compatible).
 * Schema in MakoKvStore (disjoint from StateDB checkpoint tags 'A','S','C','H','K',"META"):
 *   - Entry:  'V' || block_num(u64 BE) || keccak256(key)[32]  (klen = 41)
 *             -> klen(u64 LE) || vlen(u64 LE) || key[klen] || val[vlen]  (16..208B)
 *   - Window: "HWIN"  (klen = 4)
 *             -> earliest_block(8) || latest_block(8) || has_window(8) || total_pruned(8)  (32B)
 *
 * Crash-safety contract:
 *   - "HWIN" is always persisted LAST as the atomic commit marker.
 *   - Reload reads "HWIN" first, ignores any uncommitted 'V' records with block > latest_block,
 *     verifies keccak256(key) == kv_key[9..41] (fails closed with MAKO_ERR_CRYPTO), and sorts
 *     entries stably by block_number ascending so monotonic invariants hold after WAL compaction.
 *   - Disk pruning deletes only (block, key) records strictly superseded at a larger block <= min.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* i64 mako_db_hist_make_kv_key(u8 out_key[41], u64 block_num, const u8 *key, u64 klen) -> OK|INV.
 * Encodes 'V' || be64(block_num) || keccak256(key[0..klen]). */
FN_BEGIN mako_db_hist_make_kv_key
    cbz     x3, .Ldhmk_inv_fast
    cmp     x3, #HIST_ENT_MAX_KEY
    b.hi    .Ldhmk_inv_fast
    mov     w9, #DB_HP_TAG_ENT
    strb    w9, [x0, #0]
    rev     x10, x1
    str     x10, [x0, #1]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #9
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Ldhmk_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_hist_make_kv_key

/* i64 mako_db_hist_save_window(MakoKvStore *kv, const MakoProofHistory *h) -> MAKO_OK or err. */
FN_BEGIN mako_db_hist_save_window
    ldp     x9, x10, [x1, #HIST_EARLIEST]    /* x9=earliest, x10=latest */
    ldp     x11, x12, [x1, #HIST_HAS_WIN]    /* x11=has_win, x12=pruned */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    /* [sp,#32..#35]: "HWIN"; [sp,#48..#79]: val[32] */
    movz    w13, #0x5748                     /* "HW" LE */
    movk    w13, #0x4e49, lsl #16            /* "IN" LE */
    str     w13, [sp, #32]
    stp     x9, x10, [sp, #48]
    stp     x11, x12, [sp, #64]
    add     x1, sp, #32
    mov     x2, #DB_HP_WIN_KLEN
    add     x3, sp, #48
    mov     x4, #DB_HP_WIN_VLEN
    bl      SYM(mako_kv_put)
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_hist_save_window

/* i64 mako_db_hist_load_window(const MakoKvStore *kv, u64 out_win[4]) -> OK|NOT_FOUND|INV|err.
 * Validates has_window <= 1 and (has_window == 1 => earliest <= latest). */
FN_BEGIN mako_db_hist_load_window
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..#35]: "HWIN"; [sp,#48..#79]: val[32] */
    mov     x19, x1                          /* out_win */
    movz    w9, #0x5748
    movk    w9, #0x4e49, lsl #16
    str     w9, [sp, #32]
    add     x1, sp, #32
    mov     x2, #DB_HP_WIN_KLEN
    add     x3, sp, #48
    mov     x4, #DB_HP_WIN_VLEN
    bl      SYM(mako_kv_get)
    tbnz    x0, #63, .Ldhlw_ret
    cmp     x0, #DB_HP_WIN_VLEN
    b.ne    .Ldhlw_inv
    ldp     x9, x10, [sp, #48]               /* earliest, latest */
    ldp     x11, x12, [sp, #64]              /* has_win, pruned */
    cmp     x11, #1
    b.hi    .Ldhlw_inv
    cbz     x11, .Ldhlw_store
    cmp     x9, x10
    b.hi    .Ldhlw_inv
.Ldhlw_store:
    stp     x9, x10, [x19, #0]
    stp     x11, x12, [x19, #16]
    mov     x0, #MAKO_OK
    b       .Ldhlw_ret
.Ldhlw_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldhlw_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_hist_load_window

/* i64 mako_db_hist_save_entry(MakoKvStore *kv, const MakoHistEntry *ent) -> OK|INV|BOUNDS|err. */
FN_BEGIN mako_db_hist_save_entry
    ldp     x9, x10, [x1, #HIST_ENT_BLOCK]   /* x9=block, x10=klen */
    ldr     x11, [x1, #HIST_ENT_VLEN]        /* x11=vlen */
    cbz     x10, .Ldhse_inv_fast
    cmp     x10, #HIST_ENT_MAX_KEY
    b.hi    .Ldhse_inv_fast
    cmp     x11, #HIST_ENT_MAX_VAL
    b.hi    .Ldhse_bounds_fast
    stp     x29, x30, [sp, #-304]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#88]: kv_key[41]; [sp,#96..#303]: val_buf[208] */
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* ent */
    mov     x21, x10                         /* klen */
    mov     x22, x11                         /* vlen */
    add     x0, sp, #48
    mov     x1, x9                           /* block */
    add     x2, x20, #HIST_ENT_KEY
    mov     x3, x21
    bl      SYM(mako_db_hist_make_kv_key)
    cbnz    x0, .Ldhse_ret
    stp     x21, x22, [sp, #96]              /* hdr: klen || vlen */
    add     x0, sp, #112
    add     x1, x20, #HIST_ENT_KEY
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    cbz     x22, .Ldhse_put
    add     x0, sp, #112
    add     x0, x0, x21
    add     x1, x20, #HIST_ENT_VAL
    mov     x2, x22
    bl      SYM(mako_trie_memcpy)
.Ldhse_put:
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, #DB_HP_ENT_KLEN
    add     x3, sp, #96
    add     x4, x21, x22
    add     x4, x4, #DB_HP_ENT_HDR
    bl      SYM(mako_kv_put)
.Ldhse_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #304
    ret
.Ldhse_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldhse_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_hist_save_entry

/* i64 mako_db_hist_persist_save(MakoKvStore *kv, const MakoProofHistory *h) -> MAKO_OK or err.
 * Writes all versioned history entries and commits "HWIN" last as the atomic window marker. */
FN_BEGIN mako_db_hist_persist_save
    ldr     x9, [x1, #HIST_ENTRIES]
    ldr     x10, [x1, #HIST_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* h */
    mov     x21, x9                          /* entries */
    mov     x22, x10                         /* len */
    mov     x23, #0                          /* i */
.Ldhps_loop:
    cmp     x23, x22
    b.hs    .Ldhps_win
    mov     x0, x19
    add     x1, x21, x23, lsl #HIST_ENT_SHIFT
    bl      SYM(mako_db_hist_save_entry)
    cbnz    x0, .Ldhps_ret
    add     x23, x23, #1
    b       .Ldhps_loop
.Ldhps_win:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_hist_save_window)
.Ldhps_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_hist_persist_save

/* i64 mako_db_hist_persist_append(MakoKvStore *kv, MakoProofHistory *h, u64 block_num,
 *                                 const u8 *key, u64 klen, const u8 *val, u64 vlen) -> OK|err.
 * Appends to in-memory ProofHistory, persists entry to WAL, and atomically updates "HWIN". */
FN_BEGIN mako_db_hist_persist_append
    ldr     x9, [x1, #HIST_ENTRIES]
    ldr     x10, [x1, #HIST_LEN]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* h */
    add     x21, x9, x10, lsl #HIST_ENT_SHIFT /* new entry slot ptr */
    mov     x0, x1                           /* h */
    mov     x1, x2                           /* block_num */
    mov     x2, x3                           /* key */
    mov     x3, x4                           /* klen */
    mov     x4, x5                           /* val */
    mov     x5, x6                           /* vlen */
    bl      SYM(mako_hist_append)
    cbnz    x0, .Ldhpa_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_hist_save_entry)
    cbnz    x0, .Ldhpa_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_hist_save_window)
.Ldhpa_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_db_hist_persist_append

/* i64 mako_db_hist_decode_entry_val(const u8 *val_buf, u64 val_len, const u8 exp_hash[32],
 *                                   MakoHistEntry *dst, u64 block_num) -> OK|INVALID|CRYPTO.
 * Validates klen/vlen/total_len, verifies keccak256(key) == exp_hash, and populates dst entry. */
FN_BEGIN mako_db_hist_decode_entry_val
    cmp     x1, #DB_HP_ENT_HDR
    b.lo    .Ldhdv_inv_fast
    cmp     x1, #DB_HP_ENT_MAX_VLEN
    b.hi    .Ldhdv_inv_fast
    ldp     x9, x10, [x0, #0]                /* x9=klen, x10=vlen */
    cbz     x9, .Ldhdv_inv_fast
    cmp     x9, #HIST_ENT_MAX_KEY
    b.hi    .Ldhdv_inv_fast
    cmp     x10, #HIST_ENT_MAX_VAL
    b.hi    .Ldhdv_inv_fast
    add     x11, x9, x10
    add     x11, x11, #DB_HP_ENT_HDR
    cmp     x11, x1
    b.ne    .Ldhdv_inv_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#111]: got_hash[32] */
    mov     x19, x0                          /* val_buf */
    mov     x20, x2                          /* exp_hash */
    mov     x21, x3                          /* dst */
    mov     x22, x4                          /* block_num */
    mov     x23, x9                          /* klen */
    mov     x24, x10                         /* vlen */
    add     x0, sp, #80
    add     x1, x19, #DB_HP_ENT_HDR
    mov     x2, x23
    bl      SYM(mako_keccak256)
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.ne    .Ldhdv_crypto
    add     x0, x21, #HIST_ENT_KEY
    add     x1, x19, #DB_HP_ENT_HDR
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
    cbz     x24, .Ldhdv_commit
    add     x0, x21, #HIST_ENT_VAL
    add     x1, x19, #DB_HP_ENT_HDR
    add     x1, x1, x23
    mov     x2, x24
    bl      SYM(mako_trie_memcpy)
.Ldhdv_commit:
    mov     x0, x21
    mov     x1, x22                          /* block_num */
    mov     x2, x23                          /* klen */
    mov     x3, x24                          /* vlen */
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x4, #1
    stp     x1, x2, [x0, #HIST_ENT_BLOCK]
    stp     x3, x4, [x0, #HIST_ENT_VLEN]
    mov     x0, #MAKO_OK
    ret
.Ldhdv_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ldhdv_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_hist_decode_entry_val

/* i64 mako_db_hist_load_kv_entry(const MakoKvStore *kv, const MakoKvIdxEntry *idx,
 *                                MakoProofHistory *h, u64 max_block) -> 1(load)|0(skip)|<0(err).
 * Skips tombstones, non-'V' keys, and uncommitted entries > max_block; verifies keccak256(key). */
FN_BEGIN mako_db_hist_load_kv_entry
    ldr     x9, [x1, #KV_IDX_FLAGS]
    tbz     x9, #0, .Ldhlk_skip_fast
    ldr     x10, [x1, #KV_IDX_KLEN]
    cmp     x10, #DB_HP_ENT_KLEN
    b.ne    .Ldhlk_skip_fast
    ldrb    w11, [x1, #KV_IDX_KEY]
    cmp     w11, #DB_HP_TAG_ENT
    b.ne    .Ldhlk_skip_fast
    ldr     x12, [x1, #(KV_IDX_KEY + 1)]
    rev     x12, x12                         /* blk = be64(key[1..8]) */
    cmp     x12, x3
    b.hi    .Ldhlk_skip_fast                 /* uncommitted future-block residue */
    ldp     x13, x14, [x1, #KV_IDX_VAL_OFF]  /* x13=val_off, x14=val_len */
    cmp     x14, #DB_HP_ENT_HDR
    b.lo    .Ldhlk_inv_fast
    cmp     x14, #DB_HP_ENT_MAX_VLEN
    b.hi    .Ldhlk_inv_fast
    ldp     x15, x16, [x2, #HIST_ENTRIES]    /* x15=entries, x16=cap */
    ldr     x17, [x2, #HIST_LEN]             /* x17=len */
    cmp     x17, x16
    b.hs    .Ldhlk_full_fast
    ldr     x4, [x0, #KV_VT]                 /* x4=vt */
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#271]: val_buf[208] */
    mov     x19, x1                          /* idx */
    mov     x20, x2                          /* h */
    mov     x21, x12                         /* blk */
    mov     x22, x14                         /* val_len */
    add     x23, x15, x17, lsl #HIST_ENT_SHIFT /* dst entry */
    mov     x24, x17                         /* old len */
    mov     x0, x4                           /* vt */
    mov     x1, x13                          /* val_off */
    add     x2, sp, #64
    mov     x3, x22
    bl      SYM(mako_io_disk_read)
    cmp     x0, x22
    b.ne    .Ldhlk_io
    add     x0, sp, #64
    mov     x1, x22
    add     x2, x19, #(KV_IDX_KEY + 9)
    mov     x3, x23
    mov     x4, x21
    bl      SYM(mako_db_hist_decode_entry_val)
    cbnz    x0, .Ldhlk_err_ret
    mov     x0, x20                          /* h */
    add     x1, x24, #1                      /* new len */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    str     x1, [x0, #HIST_LEN]
    mov     x0, #1
    ret
.Ldhlk_io:
    mov     x0, #MAKO_ERR_IO
.Ldhlk_err_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
.Ldhlk_skip_fast:
    mov     x0, #0
    ret
.Ldhlk_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldhlk_full_fast:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_db_hist_load_kv_entry

/* void mako_db_hist_insert_sorted(MakoHistEntry *entries, u64 idx).
 * Inserts entries[idx] into sorted prefix entries[0..idx) by block_number ascending (stable). */
FN_BEGIN mako_db_hist_insert_sorted
    cbz     x1, .Ldhis_fast
    add     x9, x0, x1, lsl #HIST_ENT_SHIFT
    sub     x10, x1, #1
    add     x11, x0, x10, lsl #HIST_ENT_SHIFT
    ldr     x12, [x9, #HIST_ENT_BLOCK]       /* cur_blk */
    ldr     x13, [x11, #HIST_ENT_BLOCK]      /* prev_blk */
    cmp     x12, x13
    b.hs    .Ldhis_fast                      /* already in order */
    stp     x29, x30, [sp, #-304]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#303]: tmp[256] */
    mov     x19, x0                          /* entries */
    mov     x20, x1                          /* j = idx */
    mov     x21, x12                         /* cur_blk */
    add     x0, sp, #48
    mov     x1, x9
    mov     x2, #HIST_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Ldhis_loop:
    cbz     x20, .Ldhis_place
    sub     x9, x20, #1
    add     x10, x19, x9, lsl #HIST_ENT_SHIFT
    ldr     x11, [x10, #HIST_ENT_BLOCK]
    cmp     x11, x21
    b.ls    .Ldhis_place
    add     x0, x19, x20, lsl #HIST_ENT_SHIFT
    mov     x1, x10
    mov     x2, #HIST_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
    sub     x20, x20, #1
    b       .Ldhis_loop
.Ldhis_place:
    add     x0, x19, x20, lsl #HIST_ENT_SHIFT
    add     x1, sp, #48
    mov     x2, #HIST_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #304
.Ldhis_fast:
    ret
FN_END mako_db_hist_insert_sorted

/* void mako_db_hist_sort_entries(MakoProofHistory *h).
 * Sorts h->entries[0..h->len) in-place by block_number ascending (O(N) on already-sorted WAL). */
FN_BEGIN mako_db_hist_sort_entries
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_LEN]
    cmp     x10, #2
    b.lo    .Ldhse_sort_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x9                          /* entries */
    mov     x20, x10                         /* len */
    mov     x21, #1                          /* i = 1 */
.Ldhse_sort_loop:
    cmp     x21, x20
    b.hs    .Ldhse_sort_done
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_db_hist_insert_sorted)
    add     x21, x21, #1
    b       .Ldhse_sort_loop
.Ldhse_sort_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
.Ldhse_sort_fast:
    ret
FN_END mako_db_hist_sort_entries

/* i64 mako_db_hist_persist_load(const MakoKvStore *kv, MakoProofHistory *h) -> MAKO_OK or err.
 * Resets h (preserving entries/cap), reads committed "HWIN", loads verified 'V' entries <= latest,
 * sorts monotonically by block_number, and restores ProofWindow metadata. */
FN_BEGIN mako_db_hist_persist_load
    stp     xzr, xzr, [x1, #HIST_LEN]        /* len=0, earliest=0 */
    stp     xzr, xzr, [x1, #HIST_LATEST]     /* latest=0, has_win=0 */
    str     xzr, [x1, #HIST_PRUNED]          /* pruned=0 */
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: win[4] = earliest, latest, has_win, pruned */
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* h */
    mov     x21, x9                          /* idx_ptr */
    mov     x22, x10                         /* idx_len */
    add     x1, sp, #80
    bl      SYM(mako_db_hist_load_window)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Ldhpl_empty
    tbnz    x0, #63, .Ldhpl_ret
    ldp     x23, x24, [sp, #80]              /* x23=earliest, x24=latest */
    ldp     x25, x26, [sp, #96]              /* x25=has_win, x26=pruned */
    cbz     x25, .Ldhpl_commit_empty
    mov     x25, #0                          /* reuse x25 = i (has_win is 1) */
.Ldhpl_loop:
    cmp     x25, x22
    b.hs    .Ldhpl_sort
    mov     x0, x19
    add     x1, x21, x25, lsl #KV_IDX_SHIFT
    mov     x2, x20
    mov     x3, x24                          /* max_block = committed latest */
    bl      SYM(mako_db_hist_load_kv_entry)
    tbnz    x0, #63, .Ldhpl_ret
    add     x25, x25, #1
    b       .Ldhpl_loop
.Ldhpl_sort:
    mov     x0, x20
    bl      SYM(mako_db_hist_sort_entries)
    mov     x0, x20                          /* h */
    mov     x1, x23                          /* earliest */
    mov     x2, x24                          /* latest */
    mov     x3, #1                           /* has_win */
    mov     x4, x26                          /* pruned */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x1, [x0, #HIST_EARLIEST]
    stp     x2, x3, [x0, #HIST_LATEST]
    str     x4, [x0, #HIST_PRUNED]
    mov     x0, #MAKO_OK
    ret
.Ldhpl_commit_empty:
    mov     x0, x20
    mov     x1, x26
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    str     x1, [x0, #HIST_PRUNED]
    mov     x0, #MAKO_OK
    ret
.Ldhpl_empty:
    mov     x0, #MAKO_OK
.Ldhpl_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_db_hist_persist_load

/* u64 mako_db_hist_entry_disk_obsolete(const MakoProofHistory *h, u64 idx, u64 min_block) -> 1|0.
 * Returns 1 iff entries[idx].block < min_block AND there exists j > idx for the same key with
 * entries[idx].block < entries[j].block <= min_block (safe to delete from WAL without erasing a
 * same-block baseline duplicate). */
FN_BEGIN mako_db_hist_entry_disk_obsolete
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_LEN]
    add     x11, x9, x1, lsl #HIST_ENT_SHIFT
    ldp     x12, x13, [x11, #HIST_ENT_BLOCK] /* x12=blk_i, x13=klen_i */
    cmp     x12, x2
    b.hs    .Ldhdo_no_fast
    cmp     x13, #HIST_ENT_MAX_KEY
    b.hi    .Ldhdo_no_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x9                          /* entries */
    mov     x20, x10                         /* len */
    mov     x21, x2                          /* min_block */
    add     x22, x11, #HIST_ENT_KEY          /* key_i */
    mov     x23, x13                         /* klen_i */
    add     x24, x1, #1                      /* j = idx + 1 */
    mov     x26, x12                         /* blk_i */
.Ldhdo_loop:
    cmp     x24, x20
    b.hs    .Ldhdo_no
    add     x25, x19, x24, lsl #HIST_ENT_SHIFT
    ldp     x9, x10, [x25, #HIST_ENT_BLOCK]  /* x9=blk_j, x10=klen_j */
    cmp     x9, x21
    b.hi    .Ldhdo_no                        /* monotonic: blk_j > min_block -> done */
    cmp     x9, x26
    b.ls    .Ldhdo_next                      /* same block -> shares disk key, keep */
    cmp     x10, x23
    b.ne    .Ldhdo_next
    mov     x0, x22
    add     x1, x25, #HIST_ENT_KEY
    mov     x2, x23
    bl      SYM(mako_kv_bytes_eq)
    cbnz    x0, .Ldhdo_yes
.Ldhdo_next:
    add     x24, x24, #1
    b       .Ldhdo_loop
.Ldhdo_yes:
    mov     x0, #1
    b       .Ldhdo_ret
.Ldhdo_no:
    mov     x0, #0
.Ldhdo_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ldhdo_no_fast:
    mov     x0, #0
    ret
FN_END mako_db_hist_entry_disk_obsolete

/* i64 mako_db_hist_persist_prune_before(MakoKvStore *kv, MakoProofHistory *h,
 *                                       u64 min_block) -> pruned_count or err.
 * Deletes strictly superseded WAL entries, compacts in-memory history, and updates "HWIN". */
FN_BEGIN mako_db_hist_persist_prune_before
    ldr     x9, [x1, #HIST_ENTRIES]
    ldp     x10, x11, [x1, #HIST_LEN]        /* x10=len, x11=earliest */
    ldp     x12, x13, [x1, #HIST_LATEST]     /* x12=latest, x13=has_win */
    cbz     x13, .Ldhpp_inv_fast
    cmp     x2, x12
    b.hi    .Ldhpp_inv_fast
    cmp     x2, x11
    b.ls    .Ldhpp_noop_fast
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#120]: kv_key[41] */
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* h */
    mov     x21, x2                          /* min_block */
    mov     x22, x9                          /* entries */
    mov     x23, x10                         /* old_len */
    mov     x24, #0                          /* i */
.Ldhpp_loop:
    cmp     x24, x23
    b.hs    .Ldhpp_mem_prune
    mov     x0, x20
    mov     x1, x24
    mov     x2, x21
    bl      SYM(mako_db_hist_entry_disk_obsolete)
    cbz     x0, .Ldhpp_next
    add     x25, x22, x24, lsl #HIST_ENT_SHIFT
    ldp     x1, x3, [x25, #HIST_ENT_BLOCK]   /* x1=blk, x3=klen */
    add     x0, sp, #80
    add     x2, x25, #HIST_ENT_KEY
    bl      SYM(mako_db_hist_make_kv_key)
    cbnz    x0, .Ldhpp_ret
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, #DB_HP_ENT_KLEN
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Ldhpp_ret
.Ldhpp_next:
    add     x24, x24, #1
    b       .Ldhpp_loop
.Ldhpp_mem_prune:
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_hist_prune_before)
    tbnz    x0, #63, .Ldhpp_ret
    mov     x26, x0                          /* pruned_count */
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_hist_save_window)
    cbnz    x0, .Ldhpp_ret
    mov     x0, x26
.Ldhpp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Ldhpp_noop_fast:
    mov     x0, #0
    ret
.Ldhpp_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_hist_persist_prune_before

/* void mako_db_hist_clamp_window_floor(MakoProofHistory *h, u64 floor_blk, u64 keep_blk).
 * Preserves previously pruned earliest_block floor after reorg unwind (never widens past prune). */
FN_BEGIN mako_db_hist_clamp_window_floor
    cmp     x1, x2
    b.hi    .Ldhcw_done
    ldr     x9, [x0, #HIST_HAS_WIN]
    cbz     x9, .Ldhcw_done
    ldp     x10, x11, [x0, #HIST_EARLIEST]   /* x10=earliest, x11=latest */
    cmp     x10, x1
    b.hs    .Ldhcw_done
    str     x1, [x0, #HIST_EARLIEST]
    cmp     x11, x1
    b.hs    .Ldhcw_done
    str     x1, [x0, #HIST_LATEST]
.Ldhcw_done:
    ret
FN_END mako_db_hist_clamp_window_floor

/* i64 mako_db_hist_persist_unwind_above(MakoKvStore *kv, MakoProofHistory *h,
 *                                       u64 keep_block) -> removed_count or err.
 * Reorg-safe unwind: deletes all WAL 'V' entries > keep_block, unwinds h, and persists "HWIN". */
FN_BEGIN mako_db_hist_persist_unwind_above
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    ldr     x11, [x1, #HIST_EARLIEST]
    ldr     x12, [x1, #HIST_HAS_WIN]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#136]: kv_key[41] */
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* h */
    mov     x21, x2                          /* keep_block */
    mov     x22, x9                          /* idx_ptr */
    mov     x23, x10                         /* idx_len */
    mov     x24, #0                          /* i */
    mov     x25, x11                         /* old_earliest */
    mov     x26, x12                         /* old_has_win */
.Ldhpu_loop:
    cmp     x24, x23
    b.hs    .Ldhpu_mem
    add     x27, x22, x24, lsl #KV_IDX_SHIFT
    ldr     x9, [x27, #KV_IDX_FLAGS]
    tbz     x9, #0, .Ldhpu_next
    ldr     x10, [x27, #KV_IDX_KLEN]
    cmp     x10, #DB_HP_ENT_KLEN
    b.ne    .Ldhpu_next
    ldrb    w11, [x27, #KV_IDX_KEY]
    cmp     w11, #DB_HP_TAG_ENT
    b.ne    .Ldhpu_next
    ldr     x12, [x27, #(KV_IDX_KEY + 1)]
    rev     x12, x12
    cmp     x12, x21
    b.ls    .Ldhpu_next
    add     x0, sp, #96
    add     x1, x27, #KV_IDX_KEY
    mov     x2, #DB_HP_ENT_KLEN
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    add     x1, sp, #96
    mov     x2, #DB_HP_ENT_KLEN
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Ldhpu_ret
.Ldhpu_next:
    add     x24, x24, #1
    b       .Ldhpu_loop
.Ldhpu_mem:
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_db_hist_unwind_above)
    mov     x28, x0                          /* removed_count */
    cbz     x26, .Ldhpu_win
    mov     x0, x20
    mov     x1, x25                          /* old_earliest */
    mov     x2, x21                          /* keep_block */
    bl      SYM(mako_db_hist_clamp_window_floor)
.Ldhpu_win:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_hist_save_window)
    cbnz    x0, .Ldhpu_ret
    mov     x0, x28
.Ldhpu_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_db_hist_persist_unwind_above
