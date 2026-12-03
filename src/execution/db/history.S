/* Base Proof History versioned store (VersionedValue, MaybeDeleted, ProofWindow, pruning).
 *
 * Implements the versioned append-only history model from base/base crates/execution/trie:
 *   - VersionedValue wire codec: u64 BE block_number || MaybeDeleted (empty = tombstone)
 *   - Historical reads selecting highest block_number <= target_block within ProofWindow
 *   - Baseline-preserving range pruning (prune_before) retaining latest version <= min_block.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "db.inc"

/* void mako_hist_init(MakoProofHistory *h, MakoHistEntry *entries, u64 cap). */
FN_BEGIN mako_hist_init
    stp     x1, x2, [x0, #HIST_ENTRIES]
    stp     xzr, xzr, [x0, #HIST_LEN]
    stp     xzr, xzr, [x0, #HIST_LATEST]
    stp     xzr, xzr, [x0, #HIST_PRUNED]
    ret
FN_END mako_hist_init

/* i64 mako_hist_encode_versioned(u8 *dst, u64 cap, u64 block_num,
 *                                const u8 *val, u64 val_len) -> 8 + val_len or BOUNDS.
 * Wire encoding: block_num (u64 big-endian) || val[0..val_len) (len 0 = MaybeDeleted::None). */
FN_BEGIN mako_hist_encode_versioned
    cmp     x4, #HIST_ENT_MAX_VAL
    b.hi    .Lhev_bounds_fast
    add     x5, x4, #8
    cmp     x1, x5
    b.lo    .Lhev_bounds_fast
    rev     x6, x2                   /* big-endian u64 block_number */
    str     x6, [x0, #0]
    cbz     x4, .Lhev_empty
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x5                  /* total = 8 + val_len */
    add     x0, x0, #8
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lhev_empty:
    mov     x0, #8
    ret
.Lhev_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_hist_encode_versioned

/* i64 mako_hist_decode_versioned(const u8 *src, u64 src_len,
 *                                u64 *out_block, const u8 **out_val) -> val_len or INVALID.
 * Decodes u64 BE block_number and zero-copy value slice (0 = MaybeDeleted::None tombstone). */
FN_BEGIN mako_hist_decode_versioned
    cmp     x1, #8
    b.lo    .Lhdv_invalid
    ldr     x4, [x0, #0]
    rev     x4, x4
    str     x4, [x2]
    add     x5, x0, #8
    str     x5, [x3]
    sub     x0, x1, #8
    ret
.Lhdv_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_hist_decode_versioned

/* i64 mako_hist_append(MakoProofHistory *h, u64 block_num, const u8 *key, u64 klen,
 *                      const u8 *val, u64 vlen) -> MAKO_OK or INVALID / BOUNDS / FULL.
 * Appends versioned entry (vlen=0 encodes deletion tombstone) and advances ProofWindow. */
FN_BEGIN mako_hist_append
    cbz     x3, .Lha_invalid_fast
    cmp     x3, #HIST_ENT_MAX_KEY
    b.hi    .Lha_invalid_fast
    cmp     x5, #HIST_ENT_MAX_VAL
    b.hi    .Lha_bounds_fast
    ldp     x9, x10, [x0, #HIST_ENTRIES]      /* x9=entries, x10=cap */
    ldp     x11, x12, [x0, #HIST_LEN]         /* x11=len, x12=earliest */
    ldp     x13, x14, [x0, #HIST_LATEST]      /* x13=latest, x14=has_win */
    cmp     x11, x10
    b.hs    .Lha_full_fast
    cbz     x14, .Lha_win_ok
    cmp     x1, x13
    b.lo    .Lha_invalid_fast        /* monotonic block_number required */
.Lha_win_ok:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* block_num */
    mov     x21, x3                  /* klen */
    mov     x22, x4                  /* val */
    mov     x23, x5                  /* vlen */
    mov     x24, x11                 /* idx = old len */
    add     x25, x9, x11, lsl #HIST_ENT_SHIFT /* ent ptr */
    mov     x26, x14                 /* has_win */
    add     x0, x25, #HIST_ENT_KEY
    mov     x1, x2                   /* key */
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    add     x0, x25, #HIST_ENT_VAL
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20                  /* block_num */
    mov     x3, x21                  /* klen */
    mov     x4, x23                  /* vlen */
    add     x5, x24, #1              /* new len */
    mov     x6, x26                  /* old has_win */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x7, #1
    stp     x2, x3, [x1, #HIST_ENT_BLOCK]
    stp     x4, x7, [x1, #HIST_ENT_VLEN]
    str     x5, [x0, #HIST_LEN]
    cbnz    x6, .Lha_upd_latest
    str     x2, [x0, #HIST_EARLIEST]
.Lha_upd_latest:
    stp     x2, x7, [x0, #HIST_LATEST]
    mov     x0, #MAKO_OK
    ret
.Lha_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lha_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lha_full_fast:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_hist_append

/* i64 mako_hist_find_latest_le(const MakoProofHistory *h, u64 target_block,
 *                              const u8 *key, u64 klen) -> best_idx or NOT_FOUND.
 * Scans entries for matching key with maximal block_number <= target_block (latest tiebreak). */
FN_BEGIN mako_hist_find_latest_le
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x9                  /* entries */
    mov     x20, x10                 /* len */
    mov     x21, x1                  /* target_block */
    mov     x22, x2                  /* key */
    mov     x23, x3                  /* klen */
    mov     x24, #0                  /* i */
    mov     x25, #MAKO_ERR_NOT_FOUND /* best_idx */
    mov     x26, #0                  /* best_block */
.Lhfll_loop:
    cmp     x24, x20
    b.hs    .Lhfll_done
    add     x27, x19, x24, lsl #HIST_ENT_SHIFT
    ldp     x28, x9, [x27, #HIST_ENT_BLOCK]   /* x28=blk, x9=eklen */
    cmp     x9, x23
    b.ne    .Lhfll_next
    cmp     x28, x21
    b.hi    .Lhfll_next              /* blk > target_block */
    tbnz    x25, #63, .Lhfll_cmp     /* no candidate yet */
    cmp     x28, x26
    b.lo    .Lhfll_next              /* blk < best_block */
.Lhfll_cmp:
    add     x0, x27, #HIST_ENT_KEY
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_kv_bytes_eq)
    cbz     x0, .Lhfll_next
    mov     x25, x24
    mov     x26, x28
.Lhfll_next:
    add     x24, x24, #1
    b       .Lhfll_loop
.Lhfll_done:
    mov     x0, x25
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_hist_find_latest_le

/* i64 mako_hist_get_at(const MakoProofHistory *h, u64 target_block, const u8 *key, u64 klen,
 *                      u8 *out_val, u64 out_cap) -> val_len (>0), 0 (deleted), or err.
 * Checks ProofWindow bounds [earliest_block..latest_block] before versioned lookup. */
FN_BEGIN mako_hist_get_at
    cbz     x3, .Lhga_invalid_fast
    cmp     x3, #HIST_ENT_MAX_KEY
    b.hi    .Lhga_invalid_fast
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_EARLIEST]
    ldp     x11, x12, [x0, #HIST_LATEST]      /* x11=latest, x12=has_win */
    cbz     x12, .Lhga_bounds_fast
    cmp     x1, x10
    b.lo    .Lhga_bounds_fast
    cmp     x1, x11
    b.hi    .Lhga_bounds_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x9                  /* entries */
    mov     x20, x4                  /* out_val */
    mov     x21, x5                  /* out_cap */
    bl      SYM(mako_hist_find_latest_le)
    tbnz    x0, #63, .Lhga_ret
    add     x9, x19, x0, lsl #HIST_ENT_SHIFT
    ldr     x10, [x9, #HIST_ENT_VLEN]
    cbz     x10, .Lhga_deleted
    cmp     x10, #HIST_ENT_MAX_VAL
    b.hi    .Lhga_invalid
    cmp     x21, x10
    b.lo    .Lhga_bounds
    mov     x0, x20
    add     x1, x9, #HIST_ENT_VAL
    mov     x2, x10
    bl      SYM(mako_trie_memcpy)
    b       .Lhga_ret
.Lhga_deleted:
    mov     x0, #0
    b       .Lhga_ret
.Lhga_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lhga_ret
.Lhga_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lhga_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lhga_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lhga_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_hist_get_at

/* u64 mako_hist_entry_superseded(const MakoProofHistory *h, u64 idx, u64 min_block) -> 1 or 0.
 * Returns 1 iff entries[idx].block < min_block AND there exists j > idx for the same key with
 * entries[j].block <= min_block (so idx is strictly superseded before the proof window floor). */
FN_BEGIN mako_hist_entry_superseded
    ldr     x9, [x0, #HIST_ENTRIES]
    ldr     x10, [x0, #HIST_LEN]
    add     x11, x9, x1, lsl #HIST_ENT_SHIFT  /* ent_i */
    ldp     x12, x13, [x11, #HIST_ENT_BLOCK]  /* x12=blk_i, x13=klen_i */
    cmp     x12, x2
    b.hs    .Lhes_no_fast            /* blk_i >= min_block -> keep */
    cmp     x13, #HIST_ENT_MAX_KEY
    b.hi    .Lhes_no_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x9                  /* entries */
    mov     x20, x10                 /* len */
    mov     x21, x2                  /* min_block */
    add     x22, x11, #HIST_ENT_KEY  /* key_i ptr */
    mov     x23, x13                 /* klen_i */
    add     x24, x1, #1              /* j = idx + 1 */
.Lhes_loop:
    cmp     x24, x20
    b.hs    .Lhes_no
    add     x25, x19, x24, lsl #HIST_ENT_SHIFT
    ldp     x9, x10, [x25, #HIST_ENT_BLOCK]   /* x9=blk_j, x10=klen_j */
    cmp     x9, x21
    b.hi    .Lhes_no                 /* entries are monotonic: blk_j > min_block -> done! */
    cmp     x10, x23
    b.ne    .Lhes_next
    mov     x0, x22
    add     x1, x25, #HIST_ENT_KEY
    mov     x2, x23
    bl      SYM(mako_kv_bytes_eq)
    cbnz    x0, .Lhes_yes
.Lhes_next:
    add     x24, x24, #1
    b       .Lhes_loop
.Lhes_yes:
    mov     x0, #1
    b       .Lhes_ret
.Lhes_no:
    mov     x0, #0
.Lhes_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lhes_no_fast:
    mov     x0, #0
    ret
FN_END mako_hist_entry_superseded

/* i64 mako_hist_prune_before(MakoProofHistory *h, u64 min_block) -> pruned_count or INVALID.
 * Baseline-preserving in-place compaction removing only versions strictly superseded <= min_block
 * and advancing ProofWindow::EarliestBlock to min_block. */
FN_BEGIN mako_hist_prune_before
    ldr     x9, [x0, #HIST_ENTRIES]
    ldp     x10, x11, [x0, #HIST_LEN]         /* x10=len, x11=earliest */
    ldp     x12, x13, [x0, #HIST_LATEST]      /* x12=latest, x13=has_win */
    cbz     x13, .Lhpb_invalid_fast
    cmp     x1, x12
    b.hi    .Lhpb_invalid_fast       /* cannot prune past latest_block */
    cmp     x1, x11
    b.ls    .Lhpb_noop_fast          /* min_block <= earliest -> 0 pruned */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                  /* h */
    mov     x20, x1                  /* min_block */
    mov     x21, x9                  /* entries */
    mov     x22, x10                 /* old_len */
    mov     x23, #0                  /* read_idx */
    mov     x24, #0                  /* write_idx */
.Lhpb_loop:
    cmp     x23, x22
    b.hs    .Lhpb_done
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    bl      SYM(mako_hist_entry_superseded)
    cbnz    x0, .Lhpb_next           /* drop superseded entry */
    cmp     x24, x23
    b.eq    .Lhpb_keep
    add     x0, x21, x24, lsl #HIST_ENT_SHIFT
    add     x1, x21, x23, lsl #HIST_ENT_SHIFT
    mov     x2, #HIST_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lhpb_keep:
    add     x24, x24, #1
.Lhpb_next:
    add     x23, x23, #1
    b       .Lhpb_loop
.Lhpb_done:
    sub     x25, x22, x24            /* pruned = old_len - write_idx */
    mov     x0, x25
    mov     x1, x19
    mov     x2, x24                  /* new len */
    mov     x3, x20                  /* new earliest */
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x2, x3, [x1, #HIST_LEN]
    ldr     x4, [x1, #HIST_PRUNED]
    add     x4, x4, x0
    str     x4, [x1, #HIST_PRUNED]
    ret
.Lhpb_noop_fast:
    mov     x0, #0
    ret
.Lhpb_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_hist_prune_before
