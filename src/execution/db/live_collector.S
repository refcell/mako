/* LiveTrieCollector block-stream driver (mirrors base/base execution/trie/src/live.rs & prune).
 *
 * Pure AArch64, zero dynamic alloc, zero direct OS syscalls (100% DST-compatible via IoVtable).
 * Orchestrates end-to-end canonical Base L2 block ingestion, incremental state-root verification,
 * versioned ProofHistory archival, atomic WAL persistence ("LHED" committed last), L2 reorg unwind
 * with bit-for-bit StateDB & InrStateTrie reconstruction, retention-window pruning, and WAL
 * compaction with verified bidirectional equivalence.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "db.inc"

.text

/* ---------------------------------------------------------------------------
 * 1. u64 mako_db_live_eq32(const u8 a[32], const u8 b[32]) -> 1 if equal else 0.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_eq32
    ldp     x9, x10, [x0, #0]
    ldp     x11, x12, [x1, #0]
    eor     x9, x9, x11
    eor     x10, x10, x12
    orr     x13, x9, x10
    ldp     x9, x10, [x0, #16]
    ldp     x11, x12, [x1, #16]
    eor     x9, x9, x11
    eor     x10, x10, x12
    orr     x13, x13, x9
    orr     x13, x13, x10
    cmp     x13, #0
    cset    x0, eq
    ret
FN_END mako_db_live_eq32

/* ---------------------------------------------------------------------------
 * 2. i64 mako_db_live_init(MakoLiveCollector *lc, MakoStateDb *db,
 *                          MakoIncrStateTrie *incr, MakoProofHistory *hist,
 *                          MakoKvStore *kv, u64 retention_blocks,
 *                          u64 compact_threshold) -> MAKO_OK | MAKO_ERR_INVALID.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_init
    cbz     x1, .Ldli_inv
    cbz     x2, .Ldli_inv
    cbz     x3, .Ldli_inv
    stp     x1, x2, [x0, #DB_LIVE_DB]
    stp     x3, x4, [x0, #DB_LIVE_HIST]
    stp     x5, x6, [x0, #DB_LIVE_RETENTION]
    stp     xzr, xzr, [x0, #DB_LIVE_HAS_HEAD]
    stp     xzr, xzr, [x0, #DB_LIVE_HEAD_HASH]
    stp     xzr, xzr, [x0, #(DB_LIVE_HEAD_HASH + 16)]
    stp     xzr, xzr, [x0, #DB_LIVE_HEAD_ROOT]
    stp     xzr, xzr, [x0, #(DB_LIVE_HEAD_ROOT + 16)]
    mov     x0, #MAKO_OK
    ret
.Ldli_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_live_init

/* ---------------------------------------------------------------------------
 * 3. i64 mako_db_live_save_head(MakoKvStore *kv, const MakoLiveCollector *lc) -> OK|err.
 * Persists "LHED" -> head_block(8) || head_hash(32) || head_root(32) (72B) as atomic commit.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_save_head
    ldr     x9, [x1, #DB_LIVE_HEAD_BLK]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#35]: "LHED"; [sp,#48..#119]: val[72] */
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* lc */
    movz    w10, #0x484c                     /* "LH" LE */
    movk    w10, #0x4445, lsl #16            /* "ED" LE */
    str     w10, [sp, #32]
    str     x9, [sp, #48]
    add     x0, sp, #56
    add     x1, x20, #DB_LIVE_HEAD_HASH
    bl      SYM(mako_db_copy32)
    add     x0, sp, #88
    add     x1, x20, #DB_LIVE_HEAD_ROOT
    bl      SYM(mako_db_copy32)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #DB_LIVE_HEAD_KLEN
    add     x3, sp, #48
    mov     x4, #DB_LIVE_HEAD_VLEN
    bl      SYM(mako_kv_put)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_db_live_save_head

/* ---------------------------------------------------------------------------
 * 4. i64 mako_db_live_load_head(const MakoKvStore *kv, u64 *out_blk,
 *                               u8 out_hash[32], u8 out_root[32]) -> OK|NOT_FOUND|INV|err.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_load_head
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#51]: "LHED"; [sp,#64..#135]: val[72] */
    mov     x19, x1                          /* out_blk */
    mov     x20, x2                          /* out_hash */
    mov     x21, x3                          /* out_root */
    movz    w9, #0x484c
    movk    w9, #0x4445, lsl #16
    str     w9, [sp, #48]
    add     x1, sp, #48
    mov     x2, #DB_LIVE_HEAD_KLEN
    add     x3, sp, #64
    mov     x4, #DB_LIVE_HEAD_VLEN
    bl      SYM(mako_kv_get)
    tbnz    x0, #63, .Ldllh_ret
    cmp     x0, #DB_LIVE_HEAD_VLEN
    b.ne    .Ldllh_inv
    ldr     x9, [sp, #64]
    str     x9, [x19, #0]
    mov     x0, x20
    add     x1, sp, #72
    bl      SYM(mako_db_copy32)
    mov     x0, x21
    add     x1, sp, #104
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldllh_ret
.Ldllh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldllh_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_db_live_load_head

/* ---------------------------------------------------------------------------
 * 5. i64 mako_db_live_persist_range(MakoKvStore *kv, const MakoProofHistory *hist,
 *                                   u64 start_idx) -> MAKO_OK or err.
 * Persists newly appended entries[start_idx..len) and updates "HWIN" atomically last.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_persist_range
    ldr     x9, [x1, #HIST_ENTRIES]
    ldr     x10, [x1, #HIST_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          /* kv */
    mov     x20, x1                          /* hist */
    mov     x21, x9                          /* entries */
    mov     x22, x10                         /* len */
    cmp     x2, x10
    csel    x23, x10, x2, hi                 /* i = min(start_idx, len) */
.Ldlpr_loop:
    cmp     x23, x22
    b.hs    .Ldlpr_win
    mov     x0, x19
    add     x1, x21, x23, lsl #HIST_ENT_SHIFT
    bl      SYM(mako_db_hist_save_entry)
    cbnz    x0, .Ldlpr_ret
    add     x23, x23, #1
    b       .Ldlpr_loop
.Ldlpr_win:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_db_hist_save_window)
.Ldlpr_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_db_live_persist_range

/* ---------------------------------------------------------------------------
 * 6. i64 mako_db_live_validate_next(const MakoLiveCollector *lc,
 *                                   const MakoLiveBlockMeta *meta) -> OK|INV|BOUNDS|OVERFLOW.
 * Enforces bootstrapped head, contiguous block_number == head_block + 1, and parent_hash match.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_validate_next
    ldp     x9, x10, [x0, #DB_LIVE_HAS_HEAD] /* x9=has_head, x10=head_blk */
    ldr     x11, [x1, #DB_LMETA_BLKNUM]      /* x11=meta->block_number */
    cbz     x9, .Ldlvn_inv_fast
    adds    x12, x10, #1
    b.cs    .Ldlvn_ovf_fast
    cmp     x11, x12
    b.ne    .Ldlvn_bnd_fast
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #DB_LIVE_HEAD_HASH
    add     x1, x1, #DB_LMETA_PARENT
    bl      SYM(mako_db_live_eq32)
    cmp     x0, #1
    mov     x9, #MAKO_OK
    mov     x10, #MAKO_ERR_INVALID
    csel    x0, x9, x10, eq
    ldp     x29, x30, [sp], #16
    ret
.Ldlvn_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldlvn_ovf_fast:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Ldlvn_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_live_validate_next

/* ---------------------------------------------------------------------------
 * 7. i64 mako_db_live_prune(MakoLiveCollector *lc) -> pruned_count (>=0) | <0 err.
 * Prunes history strictly superseded before (head_block - retention_blocks) when retention > 0.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_prune
    ldp     x9, x10, [x0, #DB_LIVE_HIST]     /* x9=hist, x10=kv */
    ldr     x11, [x0, #DB_LIVE_RETENTION]    /* x11=retention */
    ldp     x12, x13, [x0, #DB_LIVE_HAS_HEAD]/* x12=has_head, x13=head_blk */
    cbz     x12, .Ldlpn_zero
    cbz     x11, .Ldlpn_zero
    cmp     x13, x11
    b.ls    .Ldlpn_zero
    sub     x14, x13, x11                    /* min_block = head_blk - retention */
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x10, .Ldlpn_mem
    mov     x0, x10                          /* kv */
    mov     x1, x9                           /* hist */
    mov     x2, x14                          /* min_block */
    bl      SYM(mako_db_hist_persist_prune_before)
    b       .Ldlpn_ret
.Ldlpn_mem:
    mov     x0, x9                           /* hist */
    mov     x1, x14                          /* min_block */
    bl      SYM(mako_hist_prune_before)
.Ldlpn_ret:
    ldp     x29, x30, [sp], #16
    ret
.Ldlpn_zero:
    mov     x0, #0
    ret
FN_END mako_db_live_prune

/* ---------------------------------------------------------------------------
 * 8. u64 mako_db_live_needs_compact(const MakoLiveCollector *lc) -> 1 if dead >= thr else 0.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_needs_compact
    ldr     x9, [x0, #DB_LIVE_KV]
    ldr     x10, [x0, #DB_LIVE_COMPACT_THR]
    cbz     x9, .Ldlnc_no
    cbz     x10, .Ldlnc_no
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x10                         /* compact_thr */
    mov     x0, x9                           /* kv */
    bl      SYM(mako_kv_dead_bytes)
    cmp     x0, x19
    cset    x0, hs
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ldlnc_no:
    mov     x0, #0
    ret
FN_END mako_db_live_needs_compact

/* ---------------------------------------------------------------------------
 * 9. i64 mako_db_live_compact(MakoLiveCollector *lc, MakoKvStore *dst_kv,
 *                             u8 *buf_a, u8 *buf_b, u64 buf_cap) -> live_cnt (>=0) | <0 err.
 * Compacts lc->kv into dst_kv, verifies full bidirectional equivalence, then swaps lc->kv.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_compact
    ldr     x9, [x0, #DB_LIVE_KV]            /* src_kv */
    cbz     x9, .Ldlcm_inv_fast
    cbz     x1, .Ldlcm_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                          /* lc */
    mov     x20, x9                          /* src_kv */
    mov     x21, x1                          /* dst_kv */
    mov     x22, x2                          /* buf_a */
    mov     x23, x3                          /* buf_b */
    mov     x24, x4                          /* buf_cap */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x24
    bl      SYM(mako_kv_compact)
    tbnz    x0, #63, .Ldlcm_err
    mov     x25, x0                          /* live_count */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x24
    bl      SYM(mako_kv_verify_eq)
    tbnz    x0, #63, .Ldlcm_err
    cmp     x0, #1
    b.ne    .Ldlcm_crypto
    mov     x9, x19                          /* lc */
    mov     x10, x21                         /* dst_kv */
    mov     x0, x25                          /* live_count */
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x10, [x9, #DB_LIVE_KV]
    ret
.Ldlcm_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Ldlcm_err:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ldlcm_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_live_compact

/* ---------------------------------------------------------------------------
 * 10. i64 mako_db_live_bootstrap_genesis(MakoLiveCollector *lc, u64 genesis_block,
 *                                        const u8 genesis_hash[32], u8 out_root[32]) -> OK|err.
 * Cold-syncs incremental trie, archives full baseline, persists WAL (optional), sets head.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_bootstrap_genesis
    ldr     x9, [x0, #DB_LIVE_HAS_HEAD]
    cbnz    x9, .Ldlbg_inv_fast
    ldp     x10, x11, [x0, #DB_LIVE_DB]      /* x10=db, x11=incr */
    ldp     x12, x13, [x0, #DB_LIVE_HIST]    /* x12=hist, x13=kv */
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    /* [sp,#96..#127]: computed_root[32] */
    mov     x19, x0                          /* lc */
    mov     x20, x1                          /* genesis_block */
    mov     x21, x2                          /* genesis_hash */
    mov     x22, x3                          /* out_root */
    mov     x23, x10                         /* db */
    mov     x24, x11                         /* incr */
    mov     x25, x12                         /* hist */
    mov     x26, x13                         /* kv */
    mov     x0, x24
    mov     x1, x23
    mov     x2, #1                           /* full_mode = 1 */
    add     x3, sp, #96
    bl      SYM(mako_db_incr_sync_root)
    cbnz    x0, .Ldlbg_ret
    mov     x0, x25
    mov     x1, x20
    mov     x2, x23
    mov     x3, #0                           /* dirty_only = 0 (full baseline) */
    bl      SYM(mako_db_hist_archive_block)
    cbnz    x0, .Ldlbg_ret
    cbz     x26, .Ldlbg_fin
    mov     x0, x26
    mov     x1, x25
    bl      SYM(mako_db_hist_persist_save)
    cbnz    x0, .Ldlbg_ret
    mov     x0, x26
    mov     x1, x23
    mov     x2, x20
    add     x3, sp, #96
    bl      SYM(mako_db_checkpoint_save)
    cbnz    x0, .Ldlbg_ret
.Ldlbg_fin:
    mov     x0, x23
    bl      SYM(mako_db_finalize_block)
    mov     x27, #1
    stp     x27, x20, [x19, #DB_LIVE_HAS_HEAD]
    add     x0, x19, #DB_LIVE_HEAD_HASH
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    add     x0, x19, #DB_LIVE_HEAD_ROOT
    add     x1, sp, #96
    bl      SYM(mako_db_copy32)
    mov     x0, x22
    add     x1, sp, #96
    bl      SYM(mako_db_copy32)
    cbz     x26, .Ldlbg_ok
    mov     x0, x26
    mov     x1, x19
    bl      SYM(mako_db_live_save_head)
    b       .Ldlbg_ret
.Ldlbg_ok:
    mov     x0, #MAKO_OK
.Ldlbg_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Ldlbg_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_live_bootstrap_genesis

/* ---------------------------------------------------------------------------
 * 11a. i64 mako_db_live_commit_persist(MakoLiveCollector *lc, const MakoLiveBlockMeta *meta,
 *                                      u64 hist_start, const u8 root[32]) -> MAKO_OK | err.
 * Persists history diff + checkpoint, finalizes StateDB, updates lc head, commits "LHED", prunes.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_commit_persist
    ldp     x9, x10, [x0, #DB_LIVE_DB]       /* x9=db, x10=incr */
    ldp     x11, x12, [x0, #DB_LIVE_HIST]    /* x11=hist, x12=kv */
    ldp     x13, x14, [x1, #DB_LMETA_BLKNUM] /* x13=blk_num, x14=flags */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* lc */
    mov     x20, x1                          /* meta */
    mov     x21, x2                          /* hist_start */
    mov     x22, x3                          /* root */
    mov     x23, x9                          /* db */
    mov     x24, x11                         /* hist */
    mov     x25, x12                         /* kv */
    mov     x26, x13                         /* blk_num */
    mov     x27, x14                         /* flags */
    cbz     x25, .Ldlcp_fin
    mov     x0, x25
    mov     x1, x24
    mov     x2, x21
    bl      SYM(mako_db_live_persist_range)
    cbnz    x0, .Ldlcp_ret
    mov     x0, x25
    mov     x1, x23
    mov     x2, x26
    mov     x3, x22
    bl      SYM(mako_db_checkpoint_save)
    cbnz    x0, .Ldlcp_ret
.Ldlcp_fin:
    tst     x27, #DB_LIVE_F_SKIP_FINAL
    b.ne    .Ldlcp_head
    mov     x0, x23
    bl      SYM(mako_db_finalize_block)
.Ldlcp_head:
    mov     x28, #1
    stp     x28, x26, [x19, #DB_LIVE_HAS_HEAD]
    add     x0, x19, #DB_LIVE_HEAD_HASH
    add     x1, x20, #DB_LMETA_HASH
    bl      SYM(mako_db_copy32)
    add     x0, x19, #DB_LIVE_HEAD_ROOT
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    cbz     x25, .Ldlcp_prune
    mov     x0, x25
    mov     x1, x19
    bl      SYM(mako_db_live_save_head)
    cbnz    x0, .Ldlcp_ret
.Ldlcp_prune:
    mov     x0, x19
    bl      SYM(mako_db_live_prune)
    tbnz    x0, #63, .Ldlcp_ret
    mov     x0, #MAKO_OK
.Ldlcp_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_db_live_commit_persist

/* ---------------------------------------------------------------------------
 * 11b. i64 mako_db_live_commit_block(MakoLiveCollector *lc, const MakoLiveBlockMeta *meta,
 *                                    u8 out_root[32]) -> MAKO_OK | err.
 * Validates parent continuity, computes incremental state_root (fail-closed if VERIFY_ROOT set),
 * archives dirty/full diff, persists & finalizes block, updates head, and auto-prunes retention.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_commit_block
    ldp     x9, x10, [x0, #DB_LIVE_DB]       /* x9=db, x10=incr */
    ldr     x11, [x0, #DB_LIVE_HIST]         /* x11=hist */
    ldp     x12, x13, [x1, #DB_LMETA_BLKNUM] /* x12=blk_num, x13=flags */
    ldr     x14, [x11, #HIST_LEN]            /* x14=hist_start before append */
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#127]: computed_root[32] */
    mov     x19, x0                          /* lc */
    mov     x20, x1                          /* meta */
    mov     x21, x2                          /* out_root */
    mov     x22, x9                          /* db */
    mov     x23, x10                         /* incr */
    mov     x24, x11                         /* hist */
    mov     x25, x12                         /* blk_num */
    mov     x26, x13                         /* flags */
    mov     x27, x14                         /* hist_start */
    bl      SYM(mako_db_live_validate_next)
    cbnz    x0, .Ldlcb_ret
    mov     x0, x23
    mov     x1, x22
    mov     x2, #0                           /* full_mode = 0 (incremental dirty-delta) */
    add     x3, sp, #96
    bl      SYM(mako_db_incr_sync_root)
    cbnz    x0, .Ldlcb_ret
    tst     x26, #DB_LIVE_F_VERIFY_ROOT
    b.eq    .Ldlcb_arch
    add     x0, sp, #96
    add     x1, x20, #DB_LMETA_ROOT
    bl      SYM(mako_db_live_eq32)
    cbz     x0, .Ldlcb_crypto
.Ldlcb_arch:
    tst     x26, #DB_LIVE_F_FULL_ARCHIVE
    cset    x28, eq                          /* dirty_only = 1 unless FULL_ARCHIVE set */
    mov     x0, x24
    mov     x1, x25
    mov     x2, x22
    mov     x3, x28
    bl      SYM(mako_db_hist_archive_block)
    cbnz    x0, .Ldlcb_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x27
    add     x3, sp, #96
    bl      SYM(mako_db_live_commit_persist)
    cbnz    x0, .Ldlcb_ret
    mov     x0, x21
    add     x1, sp, #96
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldlcb_ret
.Ldlcb_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Ldlcb_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_db_live_commit_block

/* ---------------------------------------------------------------------------
 * 12. i64 mako_db_live_restore_acc(MakoStateDb *db, const MakoProofHistory *hist,
 *                                  u64 target_blk, const u8 addr[20]) -> MAKO_OK | err.
 * Deduplicated account restoration from ProofHistory at target_blk into StateDB.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_restore_acc
    ldp     x9, x10, [x0, #DB_ACC_PTR]       /* x9=acc_ptr, x10=acc_cap */
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#183]: body[104] */
    mov     x19, x0                          /* db */
    mov     x20, x1                          /* hist */
    mov     x21, x2                          /* target_blk */
    mov     x22, x3                          /* addr */
    mov     x23, x9                          /* acc_ptr */
    mov     x24, x10                         /* acc_cap */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_find_account)
    tbz     x0, #63, .Ldlra_ok               /* >=0 => already restored */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #80
    bl      SYM(mako_db_hist_get_account_at)
    tbnz    x0, #63, .Ldlra_ret
    cbz     x0, .Ldlra_ok                    /* absent or deleted at target_blk */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_db_get_or_create_account)
    tbnz    x0, #63, .Ldlra_ret
    cmp     x0, x24
    b.hs    .Ldlra_bnd
    add     x25, x23, x0, lsl #DB_ACC_SHIFT
    mov     w9, #DB_ACC_F_LIVE
    strb    w9, [x25, #DB_ACC_FLAGS]
    add     x0, x25, #DB_ACC_NONCE
    add     x1, sp, #80
    mov     x2, #DB_P_ACC_VLEN
    bl      SYM(mako_trie_memcpy)
.Ldlra_ok:
    mov     x0, #MAKO_OK
    b       .Ldlra_ret
.Ldlra_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Ldlra_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_db_live_restore_acc

/* ---------------------------------------------------------------------------
 * 13. i64 mako_db_live_restore_slot(MakoStateDb *db, const MakoProofHistory *hist,
 *                                   u64 target_blk, const u8 addr[20],
 *                                   const u8 slot[32]) -> MAKO_OK | err.
 * Deduplicated non-zero slot restoration from ProofHistory at target_blk into StateDB.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_restore_slot
    ldp     x9, x10, [x0, #DB_SLOT_PTR]      /* x9=slot_ptr, x10=slot_cap */
    ldr     x11, [x0, #DB_SLOT_LEN]          /* x11=slot_len */
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: val[32] */
    mov     x19, x0                          /* db */
    mov     x20, x1                          /* hist */
    mov     x21, x2                          /* target_blk */
    mov     x22, x3                          /* addr */
    mov     x23, x4                          /* slot */
    mov     x24, x9                          /* slot_ptr */
    mov     x25, x10                         /* slot_cap */
    mov     x0, x9
    mov     x1, x11
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_db_find_slot_entry)
    tbz     x0, #63, .Ldlrs_ok               /* >=0 => already restored */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    add     x4, sp, #80
    bl      SYM(mako_db_hist_get_slot_at)
    tbnz    x0, #63, .Ldlrs_ret
    cbz     x0, .Ldlrs_ok
    add     x0, sp, #80
    bl      SYM(mako_u256_is_zero)
    cbnz    x0, .Ldlrs_ok
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_db_get_or_create_slot)
    tbnz    x0, #63, .Ldlrs_ret
    cmp     x0, x25
    b.hs    .Ldlrs_bnd
    add     x26, x24, x0, lsl #DB_SLOT_SHIFT
    mov     w9, #DB_SLOT_F_LIVE
    strb    w9, [x26, #DB_SLOT_FLAGS]
    add     x0, x26, #DB_SLOT_VAL
    add     x1, sp, #80
    bl      SYM(mako_db_copy32)
    add     x0, x26, #DB_SLOT_ORIG
    add     x1, sp, #80
    bl      SYM(mako_db_copy32)
.Ldlrs_ok:
    mov     x0, #MAKO_OK
    b       .Ldlrs_ret
.Ldlrs_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Ldlrs_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_db_live_restore_slot

/* ---------------------------------------------------------------------------
 * 14. i64 mako_db_live_materialize_db(MakoStateDb *db, const MakoProofHistory *hist,
 *                                     u64 target_blk) -> MAKO_OK | err.
 * Clears account/slot/tstore/journal tables (preserving deployed bytecodes) and reconstructs
 * exact StateDB state at target_blk from ProofHistory.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_materialize_db
    ldr     x9, [x1, #HIST_ENTRIES]
    ldr     x10, [x1, #HIST_LEN]
    str     xzr, [x0, #DB_ACC_LEN]
    str     xzr, [x0, #DB_SLOT_LEN]
    str     xzr, [x0, #DB_TS_LEN]
    stp     xzr, xzr, [x0, #DB_JRN_LEN]      /* jrn_len = 0, snap_depth = 0 */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                          /* db */
    mov     x20, x1                          /* hist */
    mov     x21, x2                          /* target_blk */
    mov     x22, x9                          /* entries */
    mov     x23, x10                         /* len */
    mov     x24, #0                          /* i */
.Ldlmd_loop:
    cmp     x24, x23
    b.hs    .Ldlmd_ok
    add     x25, x22, x24, lsl #HIST_ENT_SHIFT
    ldr     x11, [x25, #HIST_ENT_KLEN]
    ldrb    w12, [x25, #HIST_ENT_KEY]
    cmp     x11, #DB_P_ACC_KLEN
    b.ne    .Ldlmd_chk_slot
    cmp     w12, #DB_P_TAG_ACC
    b.ne    .Ldlmd_next
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x25, #(HIST_ENT_KEY + 1)
    bl      SYM(mako_db_live_restore_acc)
    cbnz    x0, .Ldlmd_ret
    b       .Ldlmd_next
.Ldlmd_chk_slot:
    cmp     x11, #DB_P_SLOT_KLEN
    b.ne    .Ldlmd_next
    cmp     w12, #DB_P_TAG_SLOT
    b.ne    .Ldlmd_next
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x25, #(HIST_ENT_KEY + 1)
    add     x4, x25, #(HIST_ENT_KEY + 21)
    bl      SYM(mako_db_live_restore_slot)
    cbnz    x0, .Ldlmd_ret
.Ldlmd_next:
    add     x24, x24, #1
    b       .Ldlmd_loop
.Ldlmd_ok:
    mov     x0, #MAKO_OK
.Ldlmd_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_db_live_materialize_db

/* ---------------------------------------------------------------------------
 * 15. i64 mako_db_live_purge_kv_state(MakoKvStore *kv) -> MAKO_OK | err.
 * Deletes all live 'A' (21B) and 'S' (53B) StateDB records in kv (preserving codes & history).
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_purge_kv_state
    ldr     x9, [x0, #KV_IDX_PTR]
    ldr     x10, [x0, #KV_IDX_LEN]
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#127]: key_copy[64] */
    mov     x19, x0                          /* kv */
    mov     x20, x9                          /* idx_ptr */
    mov     x21, x10                         /* idx_len */
    mov     x22, #0                          /* i */
.Ldlpk_loop:
    cmp     x22, x21
    b.hs    .Ldlpk_ok
    add     x23, x20, x22, lsl #KV_IDX_SHIFT
    ldr     x11, [x23, #KV_IDX_FLAGS]
    tst     x11, #KV_IDX_F_LIVE
    b.eq    .Ldlpk_next
    ldr     x24, [x23, #KV_IDX_KLEN]
    ldrb    w12, [x23, #KV_IDX_KEY]
    cmp     x24, #DB_P_ACC_KLEN
    b.ne    .Ldlpk_chk_s
    cmp     w12, #DB_P_TAG_ACC
    b.eq    .Ldlpk_del
    b       .Ldlpk_next
.Ldlpk_chk_s:
    cmp     x24, #DB_P_SLOT_KLEN
    b.ne    .Ldlpk_next
    cmp     w12, #DB_P_TAG_SLOT
    b.ne    .Ldlpk_next
.Ldlpk_del:
    add     x0, sp, #64
    add     x1, x23, #KV_IDX_KEY
    mov     x2, x24
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x24
    bl      SYM(mako_kv_delete)
    cbnz    x0, .Ldlpk_ret
.Ldlpk_next:
    add     x22, x22, #1
    b       .Ldlpk_loop
.Ldlpk_ok:
    mov     x0, #MAKO_OK
.Ldlpk_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_db_live_purge_kv_state

/* ---------------------------------------------------------------------------
 * 16. i64 mako_db_live_unwind(MakoLiveCollector *lc, u64 keep_block,
 *                             const u8 keep_hash[32], u8 out_root[32]) -> MAKO_OK | err.
 * Reorg-safe unwind to keep_block: truncates history & WAL > keep_block, reconstructs exact
 * StateDB & InrStateTrie at keep_block, refreshes WAL checkpoint & "LHED", updates head.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_unwind
    ldp     x9, x10, [x0, #DB_LIVE_HAS_HEAD] /* x9=has_head, x10=head_blk */
    ldp     x11, x12, [x0, #DB_LIVE_DB]      /* x11=db, x12=incr */
    ldp     x13, x14, [x0, #DB_LIVE_HIST]    /* x13=hist, x14=kv */
    cbz     x9, .Ldluw_inv_fast
    cmp     x1, x10
    b.hi    .Ldluw_bnd_fast
    ldr     x15, [x13, #HIST_HAS_WIN]
    ldr     x16, [x13, #HIST_EARLIEST]
    cbz     x15, .Ldluw_inv_fast
    cmp     x1, x16
    b.lo    .Ldluw_bnd_fast
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#96..#127]: new_root[32] */
    mov     x19, x0                          /* lc */
    mov     x20, x1                          /* keep_block */
    mov     x21, x2                          /* keep_hash */
    mov     x22, x3                          /* out_root */
    mov     x23, x11                         /* db */
    mov     x24, x12                         /* incr */
    mov     x25, x13                         /* hist */
    mov     x26, x14                         /* kv */
    cbz     x26, .Ldluw_mem_uw
    mov     x0, x26
    mov     x1, x25
    mov     x2, x20
    bl      SYM(mako_db_hist_persist_unwind_above)
    tbnz    x0, #63, .Ldluw_ret
    b       .Ldluw_mat
.Ldluw_mem_uw:
    mov     x0, x25
    mov     x1, x20
    bl      SYM(mako_db_hist_unwind_above)
    tbnz    x0, #63, .Ldluw_ret
.Ldluw_mat:
    mov     x0, x23
    mov     x1, x25
    mov     x2, x20
    bl      SYM(mako_db_live_materialize_db)
    cbnz    x0, .Ldluw_ret
    mov     x0, x24
    mov     x1, x23
    mov     x2, #1                           /* full_mode = 1 */
    add     x3, sp, #96
    bl      SYM(mako_db_incr_sync_root)
    cbnz    x0, .Ldluw_ret
    cbz     x26, .Ldluw_head
    mov     x0, x26
    bl      SYM(mako_db_live_purge_kv_state)
    cbnz    x0, .Ldluw_ret
    mov     x0, x26
    mov     x1, x23
    mov     x2, x20
    add     x3, sp, #96
    bl      SYM(mako_db_checkpoint_save)
    cbnz    x0, .Ldluw_ret
.Ldluw_head:
    str     x20, [x19, #DB_LIVE_HEAD_BLK]
    add     x0, x19, #DB_LIVE_HEAD_HASH
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    add     x0, x19, #DB_LIVE_HEAD_ROOT
    add     x1, sp, #96
    bl      SYM(mako_db_copy32)
    mov     x0, x22
    add     x1, sp, #96
    bl      SYM(mako_db_copy32)
    cbz     x26, .Ldluw_ok
    mov     x0, x26
    mov     x1, x19
    bl      SYM(mako_db_live_save_head)
    b       .Ldluw_ret
.Ldluw_ok:
    mov     x0, #MAKO_OK
.Ldluw_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Ldluw_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ldluw_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_db_live_unwind

/* ---------------------------------------------------------------------------
 * 17. i64 mako_db_live_recover(MakoLiveCollector *lc, u8 scratch[4096]) -> MAKO_OK | err.
 * Crash-recovery from WAL: loads "LHED", verifies "META" & StateDB checkpoint, reloads
 * ProofHistory window, cold-resyncs InrStateTrie, and fails closed if state_root mismatches.
 * --------------------------------------------------------------------------- */
FN_BEGIN mako_db_live_recover
    ldp     x9, x10, [x0, #DB_LIVE_DB]       /* x9=db, x10=incr */
    ldp     x11, x12, [x0, #DB_LIVE_HIST]    /* x11=hist, x12=kv */
    cbz     x12, .Ldlrc_inv_fast
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]: head_blk; [sp,#72]: meta_blk;
     * [sp,#80..#111]: head_hash; [sp,#112..#143]: head_root;
     * [sp,#144..#175]: meta_root; [sp,#176..#207]: calc_root */
    mov     x19, x0                          /* lc */
    mov     x20, x1                          /* scratch */
    mov     x21, x9                          /* db */
    mov     x22, x10                         /* incr */
    mov     x23, x11                         /* hist */
    mov     x24, x12                         /* kv */
    mov     x0, x24
    add     x1, sp, #64
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_live_load_head)
    cbnz    x0, .Ldlrc_ret
    mov     x0, x24
    add     x1, sp, #72
    add     x2, sp, #144
    bl      SYM(mako_db_persist_load_meta)
    cbnz    x0, .Ldlrc_ret
    ldr     x9, [sp, #64]
    ldr     x10, [sp, #72]
    cmp     x9, x10
    b.ne    .Ldlrc_crypto
    add     x0, sp, #112
    add     x1, sp, #144
    bl      SYM(mako_db_live_eq32)
    cbz     x0, .Ldlrc_crypto
    mov     x0, x24
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_db_checkpoint_load)
    cbnz    x0, .Ldlrc_ret
    mov     x0, x24
    mov     x1, x23
    bl      SYM(mako_db_hist_persist_load)
    cbnz    x0, .Ldlrc_ret
    ldr     x9, [x23, #HIST_HAS_WIN]
    ldr     x10, [x23, #HIST_LATEST]
    ldr     x11, [sp, #64]
    cbz     x9, .Ldlrc_inv
    cmp     x10, x11
    b.ne    .Ldlrc_inv
    mov     x0, x22
    mov     x1, x21
    mov     x2, #1                           /* full_mode = 1 */
    add     x3, sp, #176
    bl      SYM(mako_db_incr_sync_root)
    cbnz    x0, .Ldlrc_ret
    add     x0, sp, #112
    add     x1, sp, #176
    bl      SYM(mako_db_live_eq32)
    cbz     x0, .Ldlrc_crypto
    mov     x9, #1
    ldr     x10, [sp, #64]
    stp     x9, x10, [x19, #DB_LIVE_HAS_HEAD]
    add     x0, x19, #DB_LIVE_HEAD_HASH
    add     x1, sp, #80
    bl      SYM(mako_db_copy32)
    add     x0, x19, #DB_LIVE_HEAD_ROOT
    add     x1, sp, #112
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Ldlrc_ret
.Ldlrc_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Ldlrc_ret
.Ldlrc_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldlrc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
.Ldlrc_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_db_live_recover
