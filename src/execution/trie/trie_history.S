/* Versioned AccountTrieHistory & StorageTrieHistory over BranchNodeCompact (Phase 5.1).
 *
 * Matches base/base crates/execution/trie/src/db/schema.md sections 1, 2, and 6:
 *   - VersionedValue<BranchNodeCompact> wire codec: block_num(BE64) || MaybeDeleted<BranchCompact>
 *   - Append-only versioned AccountTrieHistory & StorageTrieHistory with explicit ProofWindow
 *   - Minimal cache-diff archival (emits only changed/inserted branches + deletion tombstones)
 *   - Point-in-time MakoBranchCache materialization at any target_block inside ProofWindow
 *   - Reorg-safe unwind_above(keep_block) and baseline-preserving range prune_before(min_block).
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

.text

/* void mako_trie_hist_init(MakoTrieHistory *h, MakoTrieHistEntry *entries, u64 cap). */
FN_BEGIN mako_trie_hist_init
    stp     x1, x2, [x0, #THIST_ENTRIES]
    stp     xzr, xzr, [x0, #THIST_LEN]
    stp     xzr, xzr, [x0, #THIST_LATEST]
    stp     xzr, xzr, [x0, #THIST_PRUNED]
    ret
FN_END mako_trie_hist_init

/* u64 mako_trie_bnode_eq(const MakoBranchCompact *a, const MakoBranchCompact *b) -> 0|1.
 * Structural equality over masks, has_root_hash, hash_count (<=16), root_hash, and hashes[]. */
FN_BEGIN mako_trie_bnode_eq
    ldr     x2, [x0, #BNODE_STATE_MASK]
    ldr     x3, [x1, #BNODE_STATE_MASK]
    cmp     x2, x3
    b.ne    .Lbneq_no_fast
    ubfx    x4, x2, #48, #8                  /* has_root_hash */
    ubfx    x5, x2, #56, #8                  /* hash_count */
    cmp     x4, #1
    b.hi    .Lbneq_no_fast
    cmp     x5, #16
    b.hi    .Lbneq_no_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* a */
    mov     x20, x1                          /* b */
    mov     x21, x4                          /* has_root */
    mov     x22, x5                          /* hash_count */
    cbz     x21, .Lbneq_hashes
    add     x0, x19, #BNODE_ROOT_HASH
    mov     x1, #32
    add     x2, x20, #BNODE_ROOT_HASH
    mov     x3, #32
    bl      SYM(mako_trie_nib_cmp)
    cbnz    x0, .Lbneq_no
.Lbneq_hashes:
    cbz     x22, .Lbneq_yes
    lsl     x9, x22, #5                      /* hash_count * 32 */
    add     x0, x19, #BNODE_HASHES
    mov     x1, x9
    add     x2, x20, #BNODE_HASHES
    mov     x3, x9
    bl      SYM(mako_trie_nib_cmp)
    cbnz    x0, .Lbneq_no
.Lbneq_yes:
    mov     x0, #1
    b       .Lbneq_ret
.Lbneq_no:
    mov     x0, #0
.Lbneq_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbneq_no_fast:
    mov     x0, #0
    ret
FN_END mako_trie_bnode_eq

/* i64 mako_trie_hist_encode_versioned(u8 *dst, u64 cap, u64 block_num,
 *                                     const MakoBranchCompact *node_or_null) -> 8..558 or err.
 * Reth wire format: u64 BE block_number || (empty if NULL tombstone else BranchNodeCompact). */
FN_BEGIN mako_trie_hist_encode_versioned
    cmp     x1, #THIST_VER_HDR
    b.lo    .Lthev_bounds_fast
    rev     x9, x2
    str     x9, [x0, #0]
    cbz     x3, .Lthev_tomb_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    add     x9, x0, #THIST_VER_HDR
    sub     x10, x1, #THIST_VER_HDR
    mov     x0, x3                           /* node */
    mov     x1, x9                           /* dst + 8 */
    mov     x2, x10                          /* cap - 8 */
    bl      SYM(mako_trie_bnode_encode)
    tbnz    x0, #63, .Lthev_ret
    add     x0, x0, #THIST_VER_HDR
.Lthev_ret:
    ldp     x29, x30, [sp], #32
    ret
.Lthev_tomb_fast:
    mov     x0, #THIST_VER_HDR
    ret
.Lthev_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_hist_encode_versioned

/* i64 mako_trie_hist_decode_versioned(const u8 *src, u64 src_len, u64 *out_block,
 *                                     u64 *out_deleted, MakoBranchCompact *out_node) -> ok|err. */
FN_BEGIN mako_trie_hist_decode_versioned
    cmp     x1, #THIST_VER_HDR
    b.lo    .Lthdv_inv_fast
    ldr     x9, [x0, #0]
    rev     x9, x9
    str     x9, [x2]
    cmp     x1, #THIST_VER_HDR
    b.eq    .Lthdv_tomb_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x3                          /* out_deleted */
    add     x0, x0, #THIST_VER_HDR
    sub     x1, x1, #THIST_VER_HDR
    mov     x2, x4                           /* out_node */
    bl      SYM(mako_trie_bnode_decode)
    tbnz    x0, #63, .Lthdv_ret
    str     xzr, [x19]
    mov     x0, #MAKO_OK
.Lthdv_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lthdv_tomb_fast:
    mov     x10, #1
    str     x10, [x3]
    mov     x0, #MAKO_OK
    ret
.Lthdv_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_hist_decode_versioned

/* u64 mako_trie_hist_key_eq(const MakoTrieHistEntry *e, u64 is_stor, const u8 *addr,
 *                           const u8 *path, u64 plen) -> 0|1. */
FN_BEGIN mako_trie_hist_key_eq
    ldp     x9, x10, [x0, #THIST_ENT_PLEN]   /* x9=e->plen, x10=e->flags */
    cmp     x9, x4
    b.ne    .Lthke_no_fast
    cmp     x4, #TRIE_MAX_NIBBLES
    b.hi    .Lthke_no_fast
    lsr     x10, x10, #1
    and     x10, x10, #1
    cmp     x1, #0
    cset    x11, ne                          /* norm is_stor */
    cmp     x10, x11
    b.ne    .Lthke_no_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* e */
    mov     x20, x3                          /* path */
    mov     x21, x4                          /* plen */
    mov     x22, x11                         /* norm is_stor */
    cbz     x22, .Lthke_path
    add     x0, x19, #THIST_ENT_ADDR
    mov     x1, #32
    mov     x3, #32
    bl      SYM(mako_trie_nib_cmp)
    cbnz    x0, .Lthke_no
.Lthke_path:
    cbz     x21, .Lthke_yes
    add     x0, x19, #THIST_ENT_PATH
    mov     x1, x21
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_trie_nib_cmp)
    cbnz    x0, .Lthke_no
.Lthke_yes:
    mov     x0, #1
    b       .Lthke_ret
.Lthke_no:
    mov     x0, #0
.Lthke_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lthke_no_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hist_key_eq

/* void mako_trie_hist_write_entry(MakoTrieHistEntry *dst, u64 block_num, u64 is_stor,
 *                                 const u8 *addr, const u8 *path, u64 plen,
 *                                 const MakoBranchCompact *node_or_null). */
FN_BEGIN mako_trie_hist_write_entry
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                          /* dst */
    mov     x20, x1                          /* block_num */
    mov     x21, x2                          /* is_stor */
    mov     x22, x4                          /* path */
    mov     x23, x5                          /* plen */
    mov     x24, x6                          /* node_or_null */
    mov     x25, #THIST_ENT_F_LIVE
    cbz     x21, .Lthwe_zero_addr
    orr     x25, x25, #THIST_ENT_F_STORAGE
    add     x0, x19, #THIST_ENT_ADDR
    mov     x1, x3
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    b       .Lthwe_path
.Lthwe_zero_addr:
    stp     xzr, xzr, [x19, #(THIST_ENT_ADDR + 0)]
    stp     xzr, xzr, [x19, #(THIST_ENT_ADDR + 16)]
.Lthwe_path:
    cbz     x23, .Lthwe_node
    add     x0, x19, #THIST_ENT_PATH
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
.Lthwe_node:
    cbz     x24, .Lthwe_deleted
    add     x0, x19, #THIST_ENT_NODE
    mov     x1, x24
    mov     x2, #BNODE_SIZE
    bl      SYM(mako_trie_memcpy)
    b       .Lthwe_hdr
.Lthwe_deleted:
    orr     x25, x25, #THIST_ENT_F_DELETED
.Lthwe_hdr:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x25
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x1, x2, [x0, #THIST_ENT_BLOCK]
    stp     x3, xzr, [x0, #THIST_ENT_FLAGS]
    ret
FN_END mako_trie_hist_write_entry

/* i64 mako_trie_hist_append(MakoTrieHistory *h, u64 block_num, u64 is_stor, const u8 *addr,
 *                           const u8 *path, u64 plen,
 *                           const MakoBranchCompact *node_or_null) -> MAKO_OK or err. */
FN_BEGIN mako_trie_hist_append
    cmp     x5, #TRIE_MAX_NIBBLES
    b.hi    .Ltha_inv_fast
    ldp     x9, x10, [x0, #THIST_ENTRIES]    /* x9=entries, x10=cap */
    ldp     x11, x12, [x0, #THIST_LEN]       /* x11=len, x12=earliest */
    ldp     x13, x14, [x0, #THIST_LATEST]    /* x13=latest, x14=has_win */
    cmp     x11, x10
    b.hs    .Ltha_full_fast
    cbz     x14, .Ltha_win_ok
    cmp     x1, x13
    b.lo    .Ltha_inv_fast                   /* monotonic block_number required */
.Ltha_win_ok:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* block_num */
    mov     x21, x2                          /* is_stor */
    mov     x22, x3                          /* addr */
    mov     x23, x4                          /* path */
    mov     x24, x5                          /* plen */
    mov     x25, x6                          /* node_or_null */
    add     x26, x9, x11, lsl #THIST_ENT_SHIFT
    mov     x27, x11                         /* old len */
    mov     x28, x14                         /* old has_win */
    cbz     x25, .Ltha_write
    mov     x0, x25
    bl      SYM(mako_trie_bnode_validate)
    tbnz    x0, #63, .Ltha_err
.Ltha_write:
    mov     x0, x26
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_trie_hist_write_entry)
    mov     x0, x19
    mov     x1, x20                          /* block_num */
    add     x2, x27, #1                      /* new len */
    mov     x3, x28                          /* old has_win */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x0, #THIST_LEN]
    cbnz    x3, .Ltha_upd_lat
    str     x1, [x0, #THIST_EARLIEST]
.Ltha_upd_lat:
    mov     x4, #1
    stp     x1, x4, [x0, #THIST_LATEST]
    mov     x0, #MAKO_OK
    ret
.Ltha_err:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ltha_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Ltha_full_fast:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_trie_hist_append

/* i64 mako_trie_hist_find_latest_le(const MakoTrieHistory *h, u64 target_block, u64 is_stor,
 *                                   const u8 *addr, const u8 *path, u64 plen) -> idx|NOT_FOUND. */
FN_BEGIN mako_trie_hist_find_latest_le
    ldr     x9, [x0, #THIST_ENTRIES]
    ldr     x10, [x0, #THIST_LEN]
    cbz     x10, .Lthf_nf_fast
    cmp     x5, #TRIE_MAX_NIBBLES
    b.hi    .Lthf_nf_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    str     x5, [sp, #96]                    /* plen */
    mov     x19, x9                          /* entries */
    mov     x20, x10                         /* len */
    mov     x21, x1                          /* target_block */
    mov     x22, x2                          /* is_stor */
    mov     x23, x3                          /* addr */
    mov     x24, x4                          /* path */
    mov     x25, #0                          /* i */
    mov     x26, #MAKO_ERR_NOT_FOUND         /* best_idx */
    mov     x27, #0                          /* best_block */
.Lthf_loop:
    cmp     x25, x20
    b.hs    .Lthf_done
    add     x28, x19, x25, lsl #THIST_ENT_SHIFT
    ldr     x9, [x28, #THIST_ENT_BLOCK]
    cmp     x9, x21
    b.hi    .Lthf_next
    tbnz    x26, #63, .Lthf_chk
    cmp     x9, x27
    b.lo    .Lthf_next
.Lthf_chk:
    str     x9, [sp, #104]                   /* cur_blk */
    mov     x0, x28
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    ldr     x4, [sp, #96]
    bl      SYM(mako_trie_hist_key_eq)
    cbz     x0, .Lthf_next
    mov     x26, x25
    ldr     x27, [sp, #104]
.Lthf_next:
    add     x25, x25, #1
    b       .Lthf_loop
.Lthf_done:
    mov     x0, x26
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lthf_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_trie_hist_find_latest_le

/* i64 mako_trie_hist_get_at(const MakoTrieHistory *h, u64 target_block, u64 is_stor,
 *                           const u8 *addr, const u8 *path, u64 plen,
 *                           MakoBranchCompact *out_node) -> 1 (present), 0 (deleted), or err. */
FN_BEGIN mako_trie_hist_get_at
    cmp     x5, #TRIE_MAX_NIBBLES
    b.hi    .Lthga_inv_fast
    ldr     x9, [x0, #THIST_ENTRIES]
    ldr     x10, [x0, #THIST_EARLIEST]
    ldp     x11, x12, [x0, #THIST_LATEST]    /* x11=latest, x12=has_win */
    cbz     x12, .Lthga_bounds_fast
    cmp     x1, x10
    b.lo    .Lthga_bounds_fast
    cmp     x1, x11
    b.hi    .Lthga_bounds_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x9                          /* entries */
    mov     x20, x6                          /* out_node */
    bl      SYM(mako_trie_hist_find_latest_le)
    tbnz    x0, #63, .Lthga_ret
    add     x9, x19, x0, lsl #THIST_ENT_SHIFT
    ldr     x10, [x9, #THIST_ENT_FLAGS]
    tst     x10, #THIST_ENT_F_DELETED
    b.ne    .Lthga_del
    mov     x0, x20
    add     x1, x9, #THIST_ENT_NODE
    mov     x2, #BNODE_SIZE
    bl      SYM(mako_trie_memcpy)
    mov     x0, #1
    b       .Lthga_ret
.Lthga_del:
    mov     x0, #0
.Lthga_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lthga_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lthga_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_hist_get_at

/* u64 mako_trie_hist_bcache_has_same(const MakoBranchCache *prev,
 *                                    const MakoBranchCacheEntry *e) -> 0|1.
 * Returns 1 iff prev has e's exact (is_stor, addr, path) key with an identical BranchCompact. */
FN_BEGIN mako_trie_hist_bcache_has_same
    ldr     x9, [x0, #BC_ENTRIES]
    ldr     x10, [x0, #BC_LEN]
    cbz     x10, .Lthbs_no_fast
    ldp     x11, x12, [x1, #BC_ENT_PLEN]     /* x11=plen, x12=flags */
    cmp     x11, #TRIE_MAX_NIBBLES
    b.hi    .Lthbs_no_fast
    lsr     x12, x12, #1
    and     x12, x12, #1                     /* is_stor */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x9                          /* prev->entries */
    mov     x20, x10                         /* prev->len */
    mov     x21, x1                          /* e */
    mov     x23, x11                         /* plen */
    mov     x24, x12                         /* is_stor */
    mov     x1, x24
    add     x2, x21, #BC_ENT_ADDR
    add     x3, x21, #BC_ENT_PATH
    mov     x4, x23
    bl      SYM(mako_trie_bcache_lower_bound)
    cmp     x0, x20
    b.hs    .Lthbs_no
    add     x22, x19, x0, lsl #BC_ENT_SHIFT  /* prev_ent */
    mov     x0, x22
    mov     x1, x24
    add     x2, x21, #BC_ENT_ADDR
    add     x3, x21, #BC_ENT_PATH
    mov     x4, x23
    bl      SYM(mako_trie_bcache_entry_cmp)
    cbnz    x0, .Lthbs_no
    add     x0, x22, #BC_ENT_NODE
    add     x1, x21, #BC_ENT_NODE
    bl      SYM(mako_trie_bnode_eq)
    b       .Lthbs_ret
.Lthbs_no:
    mov     x0, #0
.Lthbs_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lthbs_no_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hist_bcache_has_same

/* i64 mako_trie_hist_store_diff_upserts(MakoTrieHistory *h, u64 block_num,
 *                                       const MakoBranchCache *prev_or_null,
 *                                       const MakoBranchCache *next) -> upserted_cnt or err. */
FN_BEGIN mako_trie_hist_store_diff_upserts
    ldr     x9, [x3, #BC_ENTRIES]
    ldr     x10, [x3, #BC_LEN]
    cbz     x10, .Lthdu_zero_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* block_num */
    mov     x21, x2                          /* prev_or_null */
    mov     x22, x9                          /* next->entries */
    mov     x23, x10                         /* next->len */
    mov     x24, #0                          /* i */
    mov     x25, #0                          /* emitted */
.Lthdu_loop:
    cmp     x24, x23
    b.hs    .Lthdu_ok
    add     x26, x22, x24, lsl #BC_ENT_SHIFT /* cur entry */
    cbz     x21, .Lthdu_emit
    mov     x0, x21
    mov     x1, x26
    bl      SYM(mako_trie_hist_bcache_has_same)
    cbnz    x0, .Lthdu_next
.Lthdu_emit:
    ldp     x5, x2, [x26, #BC_ENT_PLEN]      /* x5=plen, x2=flags */
    lsr     x2, x2, #1
    and     x2, x2, #1                       /* is_stor */
    mov     x0, x19
    mov     x1, x20
    add     x3, x26, #BC_ENT_ADDR
    add     x4, x26, #BC_ENT_PATH
    add     x6, x26, #BC_ENT_NODE
    bl      SYM(mako_trie_hist_append)
    tbnz    x0, #63, .Lthdu_ret
    add     x25, x25, #1
.Lthdu_next:
    add     x24, x24, #1
    b       .Lthdu_loop
.Lthdu_ok:
    mov     x0, x25
.Lthdu_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lthdu_zero_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hist_store_diff_upserts

/* i64 mako_trie_hist_store_diff_deletes(MakoTrieHistory *h, u64 block_num,
 *                                       const MakoBranchCache *prev,
 *                                       const MakoBranchCache *next) -> deleted_cnt or err. */
FN_BEGIN mako_trie_hist_store_diff_deletes
    ldr     x9, [x2, #BC_ENTRIES]
    ldr     x10, [x2, #BC_LEN]
    cbz     x10, .Lthdd_zero_fast
    ldr     x11, [x3, #BC_ENTRIES]
    ldr     x12, [x3, #BC_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* block_num */
    mov     x21, x9                          /* prev->entries */
    mov     x22, x10                         /* prev->len */
    mov     x23, x3                          /* next */
    mov     x24, x11                         /* next->entries */
    mov     x25, x12                         /* next->len */
    mov     x26, #0                          /* i */
    mov     x27, #0                          /* emitted */
.Lthdd_loop:
    cmp     x26, x22
    b.hs    .Lthdd_ok
    add     x28, x21, x26, lsl #BC_ENT_SHIFT
    ldp     x9, x10, [x28, #BC_ENT_PLEN]
    cmp     x9, #TRIE_MAX_NIBBLES
    b.hi    .Lthdd_next
    lsr     x10, x10, #1
    and     x10, x10, #1
    mov     x0, x23
    mov     x1, x10
    add     x2, x28, #BC_ENT_ADDR
    add     x3, x28, #BC_ENT_PATH
    mov     x4, x9
    bl      SYM(mako_trie_bcache_lower_bound)
    cmp     x0, x25
    b.hs    .Lthdd_emit
    add     x0, x24, x0, lsl #BC_ENT_SHIFT
    ldp     x9, x10, [x28, #BC_ENT_PLEN]
    cmp     x9, #TRIE_MAX_NIBBLES
    b.hi    .Lthdd_next
    lsr     x10, x10, #1
    and     x10, x10, #1
    mov     x1, x10
    add     x2, x28, #BC_ENT_ADDR
    add     x3, x28, #BC_ENT_PATH
    mov     x4, x9
    bl      SYM(mako_trie_bcache_entry_cmp)
    cbz     x0, .Lthdd_next                  /* still present in next */
.Lthdd_emit:
    ldp     x5, x2, [x28, #BC_ENT_PLEN]
    lsr     x2, x2, #1
    and     x2, x2, #1
    mov     x0, x19
    mov     x1, x20
    add     x3, x28, #BC_ENT_ADDR
    add     x4, x28, #BC_ENT_PATH
    mov     x6, #0                           /* NULL -> tombstone */
    bl      SYM(mako_trie_hist_append)
    tbnz    x0, #63, .Lthdd_ret
    add     x27, x27, #1
.Lthdd_next:
    add     x26, x26, #1
    b       .Lthdd_loop
.Lthdd_ok:
    mov     x0, x27
.Lthdd_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lthdd_zero_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hist_store_diff_deletes

/* i64 mako_trie_hist_store_cache_diff(MakoTrieHistory *h, u64 block_num,
 *                                     const MakoBranchCache *prev_or_null,
 *                                     const MakoBranchCache *next) -> total_diffs or err.
 * Emits minimal upserts + deletion tombstones between prev and next, advancing ProofWindow. */
FN_BEGIN mako_trie_hist_store_cache_diff
    ldp     x9, x10, [x0, #THIST_LATEST]     /* x9=latest, x10=has_win */
    cbz     x10, .Lthcd_ok_blk
    cmp     x1, x9
    b.lo    .Lthcd_inv_fast
.Lthcd_ok_blk:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* block_num */
    mov     x21, x2                          /* prev_or_null */
    mov     x22, x3                          /* next */
    mov     x24, x10                         /* old has_win */
    bl      SYM(mako_trie_hist_store_diff_upserts)
    tbnz    x0, #63, .Lthcd_err
    mov     x23, x0                          /* upserted_cnt */
    cbz     x21, .Lthcd_win
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_trie_hist_store_diff_deletes)
    tbnz    x0, #63, .Lthcd_err
    add     x23, x23, x0
.Lthcd_win:
    mov     x0, x23                          /* total_diffs */
    mov     x1, x19                          /* h */
    mov     x2, x20                          /* block_num */
    mov     x3, x24                          /* old has_win */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    cbnz    x3, .Lthcd_set_lat
    str     x2, [x1, #THIST_EARLIEST]
.Lthcd_set_lat:
    mov     x4, #1
    stp     x2, x4, [x1, #THIST_LATEST]
    ret
.Lthcd_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lthcd_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_hist_store_cache_diff

/* i64 mako_trie_hist_materialize_at(const MakoTrieHistory *h, u64 target_block,
 *                                   MakoBranchCache *out_cache) -> live_count or err.
 * Reconstructs exact sorted MakoBranchCache at target_block inside ProofWindow. */
FN_BEGIN mako_trie_hist_materialize_at
    ldr     x9, [x0, #THIST_ENTRIES]
    ldp     x10, x11, [x0, #THIST_LEN]       /* x10=len, x11=earliest */
    ldp     x12, x13, [x0, #THIST_LATEST]    /* x12=latest, x13=has_win */
    cbz     x13, .Lthma_bounds_fast
    cmp     x1, x11
    b.lo    .Lthma_bounds_fast
    cmp     x1, x12
    b.hi    .Lthma_bounds_fast
    str     xzr, [x2, #BC_LEN]               /* reset out_cache */
    cbz     x10, .Lthma_zero_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* target_block */
    mov     x21, x2                          /* out_cache */
    mov     x22, x9                          /* entries */
    mov     x23, x10                         /* len */
    mov     x24, #0                          /* i */
    mov     x25, #0                          /* live_cnt */
.Lthma_loop:
    cmp     x24, x23
    b.hs    .Lthma_ok
    add     x26, x22, x24, lsl #THIST_ENT_SHIFT
    ldr     x9, [x26, #THIST_ENT_BLOCK]
    cmp     x9, x20
    b.hi    .Lthma_next
    ldp     x10, x11, [x26, #THIST_ENT_PLEN] /* x10=plen, x11=flags */
    cmp     x10, #TRIE_MAX_NIBBLES
    b.hi    .Lthma_next
    lsr     x12, x11, #1
    and     x12, x12, #1                     /* is_stor */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x12
    add     x3, x26, #THIST_ENT_ADDR
    add     x4, x26, #THIST_ENT_PATH
    mov     x5, x10
    bl      SYM(mako_trie_hist_find_latest_le)
    cmp     x0, x24
    b.ne    .Lthma_next                      /* superseded by another index */
    ldp     x10, x11, [x26, #THIST_ENT_PLEN]
    cmp     x10, #TRIE_MAX_NIBBLES
    b.hi    .Lthma_next
    tst     x11, #THIST_ENT_F_DELETED
    b.ne    .Lthma_next                      /* deleted as of target_block */
    lsr     x1, x11, #1
    and     x1, x1, #1
    mov     x0, x21
    add     x2, x26, #THIST_ENT_ADDR
    add     x3, x26, #THIST_ENT_PATH
    mov     x4, x10
    add     x5, x26, #THIST_ENT_NODE
    bl      SYM(mako_trie_bcache_upsert)
    tbnz    x0, #63, .Lthma_ret
    add     x25, x25, #1
.Lthma_next:
    add     x24, x24, #1
    b       .Lthma_loop
.Lthma_ok:
    mov     x0, x25
.Lthma_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lthma_zero_fast:
    mov     x0, #0
    ret
.Lthma_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_hist_materialize_at

/* u64 mako_trie_hist_unwind_above(MakoTrieHistory *h, u64 keep_block) -> removed_count.
 * Reorg-safe truncation discarding all entries with block_number > keep_block. */
FN_BEGIN mako_trie_hist_unwind_above
    ldr     x9, [x0, #THIST_ENTRIES]
    ldp     x10, x11, [x0, #THIST_LEN]       /* x10=len, x11=earliest */
    ldp     x12, x13, [x0, #THIST_LATEST]    /* x12=latest, x13=has_win */
    cbz     x10, .Lthu_empty_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* keep_block */
    mov     x21, x9                          /* entries */
    mov     x22, x10                         /* old_len */
    mov     x23, #0                          /* read_idx */
    mov     x24, #0                          /* write_idx */
    mov     x25, x12                         /* old_latest */
    mov     x26, x11                         /* old_earliest */
.Lthu_loop:
    cmp     x23, x22
    b.hs    .Lthu_done
    add     x9, x21, x23, lsl #THIST_ENT_SHIFT
    ldr     x10, [x9, #THIST_ENT_BLOCK]
    cmp     x10, x20
    b.hi    .Lthu_next                       /* drop block > keep_block */
    cmp     x24, x23
    b.eq    .Lthu_keep
    add     x0, x21, x24, lsl #THIST_ENT_SHIFT
    mov     x1, x9
    mov     x2, #THIST_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lthu_keep:
    add     x24, x24, #1
.Lthu_next:
    add     x23, x23, #1
    b       .Lthu_loop
.Lthu_done:
    sub     x0, x22, x24                     /* removed_count */
    mov     x1, x19                          /* h */
    mov     x2, x24                          /* write_idx */
    mov     x3, x20                          /* keep_block */
    mov     x4, x25                          /* old_latest */
    mov     x5, x26                          /* old_earliest */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1, #THIST_LEN]
    cbz     x2, .Lthu_clear_win
    cmp     x3, x5
    b.lo    .Lthu_clear_win
    cmp     x4, x3
    csel    x6, x3, x4, hi                   /* min(old_latest, keep_block) */
    mov     x7, #1
    stp     x6, x7, [x1, #THIST_LATEST]
    ret
.Lthu_clear_win:
    str     xzr, [x1, #THIST_EARLIEST]
    stp     xzr, xzr, [x1, #THIST_LATEST]
    ret
.Lthu_empty_fast:
    cbz     x13, .Lthu_ret0
    cmp     x1, x11
    b.lo    .Lthu_empty_clr
    cmp     x12, x1
    csel    x14, x1, x12, hi
    str     x14, [x0, #THIST_LATEST]
    mov     x0, #0
    ret
.Lthu_empty_clr:
    str     xzr, [x0, #THIST_EARLIEST]
    stp     xzr, xzr, [x0, #THIST_LATEST]
.Lthu_ret0:
    mov     x0, #0
    ret
FN_END mako_trie_hist_unwind_above

/* u64 mako_trie_hist_entry_superseded(const MakoTrieHistory *h, u64 idx, u64 min_block) -> 0|1.
 * Returns 1 iff entries[idx].block < min_block AND some j > idx has same key with block <= min. */
FN_BEGIN mako_trie_hist_entry_superseded
    ldr     x9, [x0, #THIST_ENTRIES]
    ldr     x10, [x0, #THIST_LEN]
    cmp     x1, x10
    b.hs    .Lthes_no_fast
    add     x11, x9, x1, lsl #THIST_ENT_SHIFT
    ldr     x12, [x11, #THIST_ENT_BLOCK]
    cmp     x12, x2
    b.hs    .Lthes_no_fast
    ldp     x13, x14, [x11, #THIST_ENT_PLEN] /* x13=plen, x14=flags */
    cmp     x13, #TRIE_MAX_NIBBLES
    b.hi    .Lthes_no_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x9                          /* entries */
    mov     x20, x10                         /* len */
    mov     x21, x2                          /* min_block */
    lsr     x22, x14, #1
    and     x22, x22, #1                     /* is_stor */
    add     x23, x11, #THIST_ENT_ADDR        /* addr_i */
    add     x24, x11, #THIST_ENT_PATH        /* path_i */
    mov     x25, x13                         /* plen_i */
    add     x26, x1, #1                      /* j = idx + 1 */
.Lthes_loop:
    cmp     x26, x20
    b.hs    .Lthes_no
    add     x27, x19, x26, lsl #THIST_ENT_SHIFT
    ldr     x9, [x27, #THIST_ENT_BLOCK]
    cmp     x9, x21
    b.hi    .Lthes_no                        /* monotonic: no further entry <= min_block */
    mov     x0, x27
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_trie_hist_key_eq)
    cbnz    x0, .Lthes_yes
    add     x26, x26, #1
    b       .Lthes_loop
.Lthes_yes:
    mov     x0, #1
    b       .Lthes_ret
.Lthes_no:
    mov     x0, #0
.Lthes_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lthes_no_fast:
    mov     x0, #0
    ret
FN_END mako_trie_hist_entry_superseded

/* i64 mako_trie_hist_prune_before(MakoTrieHistory *h, u64 min_block) -> pruned_cnt or INVALID.
 * Baseline-preserving single-pass compaction advancing ProofWindow::EarliestBlock to min_block. */
FN_BEGIN mako_trie_hist_prune_before
    ldr     x9, [x0, #THIST_ENTRIES]
    ldp     x10, x11, [x0, #THIST_LEN]       /* x10=len, x11=earliest */
    ldp     x12, x13, [x0, #THIST_LATEST]    /* x12=latest, x13=has_win */
    ldr     x14, [x0, #THIST_PRUNED]
    cbz     x13, .Lthpb_inv_fast
    cmp     x1, x12
    b.hi    .Lthpb_inv_fast                  /* cannot prune past latest_block */
    cmp     x1, x11
    b.ls    .Lthpb_noop_fast                 /* min_block <= earliest -> 0 pruned */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* h */
    mov     x20, x1                          /* min_block */
    mov     x21, x9                          /* entries */
    mov     x22, x10                         /* old_len */
    mov     x23, #0                          /* read_idx */
    mov     x24, #0                          /* write_idx */
    mov     x25, x14                         /* old total_pruned */
.Lthpb_loop:
    cmp     x23, x22
    b.hs    .Lthpb_done
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    bl      SYM(mako_trie_hist_entry_superseded)
    cbnz    x0, .Lthpb_next
    cmp     x24, x23
    b.eq    .Lthpb_keep
    add     x0, x21, x24, lsl #THIST_ENT_SHIFT
    add     x1, x21, x23, lsl #THIST_ENT_SHIFT
    mov     x2, #THIST_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lthpb_keep:
    add     x24, x24, #1
.Lthpb_next:
    add     x23, x23, #1
    b       .Lthpb_loop
.Lthpb_done:
    sub     x0, x22, x24                     /* pruned_cnt */
    add     x4, x25, x0                      /* new total_pruned */
    mov     x1, x19                          /* h */
    mov     x2, x24                          /* new len */
    mov     x3, x20                          /* new earliest */
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x2, x3, [x1, #THIST_LEN]         /* len, earliest */
    str     x4, [x1, #THIST_PRUNED]
    ret
.Lthpb_noop_fast:
    mov     x0, #0
    ret
.Lthpb_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_hist_prune_before
