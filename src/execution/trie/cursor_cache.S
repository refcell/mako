/*
 * mako — Block-Bound Cursor Cache & Trie/Hashed Cursor Factory (AArch64)
 *
 * Mirrors base/base crates/execution/trie/src/{cursor_cache.rs,cursor_factory.rs}:
 *   - Request-scoped MakoCursorCache memoizing TrieCursor (seek, seek_exact, next),
 *     HashedAccountCursor (seek, next), HashedStorageCursor (seek, next, is_empty)
 *     in caller-owned bounded arenas with deterministic FIFO ring eviction.
 *   - Block-bound MakoCursorFactory pinned to one target_block (optionally
 *     materializing MakoBranchCache from MakoTrieHistory) preventing cross-block
 *     cache pollution.
 *   - Cached cursor wrappers implementing lazy inner-cursor synchronization
 *     (has_pos + pending_op) so sequential cache hits skip inner seeks while
 *     remaining observationally identical to uncached cursors.
 */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

/* ============================================================================
 * Section 1: MakoCursorCache lifecycle, buffer binding, reset, and flush
 * ============================================================================ */

/* i64 mako_trie_ccache_init(MakoCursorCache *cc, u64 target_block) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_init
    cbz     x0, .Lcci_inv
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    stp     xzr, xzr, [x0, #64]
    stp     xzr, xzr, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    stp     xzr, xzr, [x0, #144]
    stp     xzr, xzr, [x0, #160]
    stp     xzr, xzr, [x0, #176]
    mov     x10, #1
    stp     x1, x10, [x0, #CC_TARGET_BLK]
    mov     x0, #MAKO_OK
    ret
.Lcci_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_init

/* i64 mako_trie_ccache_bind_trie_buf(MakoCursorCache *cc,
 *                                    MakoCcTrieEnt *ents, u64 cap) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_bind_trie_buf
    cbz     x0, .Lccbt_inv
    cbz     x2, .Lccbt_ok
    cbz     x1, .Lccbt_inv
.Lccbt_ok:
    stp     x1, x2, [x0, #CC_T_ENTS]
    stp     xzr, xzr, [x0, #CC_T_LEN]
    mov     x0, #MAKO_OK
    ret
.Lccbt_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_bind_trie_buf

/* i64 mako_trie_ccache_bind_acc_buf(MakoCursorCache *cc,
 *                                   MakoCcAccEnt *ents, u64 cap) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_bind_acc_buf
    cbz     x0, .Lccba_inv
    cbz     x2, .Lccba_ok
    cbz     x1, .Lccba_inv
.Lccba_ok:
    stp     x1, x2, [x0, #CC_A_ENTS]
    stp     xzr, xzr, [x0, #CC_A_LEN]
    mov     x0, #MAKO_OK
    ret
.Lccba_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_bind_acc_buf

/* i64 mako_trie_ccache_bind_stor_buf(MakoCursorCache *cc,
 *                                    MakoCcStorEnt *ents, u64 cap) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_bind_stor_buf
    cbz     x0, .Lccbs_inv
    cbz     x2, .Lccbs_ok
    cbz     x1, .Lccbs_inv
.Lccbs_ok:
    stp     x1, x2, [x0, #CC_S_ENTS]
    stp     xzr, xzr, [x0, #CC_S_LEN]
    mov     x0, #MAKO_OK
    ret
.Lccbs_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_bind_stor_buf

/* i64 mako_trie_ccache_bind_empty_buf(MakoCursorCache *cc,
 *                                     MakoCcEmptyEnt *ents, u64 cap) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_bind_empty_buf
    cbz     x0, .Lccbe_inv
    cbz     x2, .Lccbe_ok
    cbz     x1, .Lccbe_inv
.Lccbe_ok:
    stp     x1, x2, [x0, #CC_E_ENTS]
    stp     xzr, xzr, [x0, #CC_E_LEN]
    mov     x0, #MAKO_OK
    ret
.Lccbe_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_bind_empty_buf

/* i64 mako_trie_ccache_reset(MakoCursorCache *cc, u64 new_target_block) -> OK|INVALID
 * Clears all entry lengths, eviction cursors, and stats while retaining arena buffers. */
FN_BEGIN mako_trie_ccache_reset
    cbz     x0, .Lccr_inv
    stp     xzr, xzr, [x0, #CC_T_LEN]
    stp     xzr, xzr, [x0, #CC_A_LEN]
    stp     xzr, xzr, [x0, #CC_S_LEN]
    stp     xzr, xzr, [x0, #CC_E_LEN]
    mov     x9, #1
    stp     x1, x9, [x0, #CC_TARGET_BLK]
    stp     xzr, xzr, [x0, #CC_HITS]
    stp     xzr, xzr, [x0, #CC_EVICTIONS]
    mov     x0, #MAKO_OK
    ret
.Lccr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_reset

/* i64 mako_trie_ccache_flush_counts(MakoCursorCache *cc, u64 hits, u64 misses) -> OK|INVALID
 * Saturating-adds cursor-local hit/miss counters into shared cache metrics. */
FN_BEGIN mako_trie_ccache_flush_counts
    cbz     x0, .Lccf_inv
    ldp     x9, x10, [x0, #CC_HITS]
    ldr     x11, [x0, #CC_FLUSHES]
    mov     x12, #-1
    adds    x9, x9, x1
    csel    x9, x12, x9, cs
    adds    x10, x10, x2
    csel    x10, x12, x10, cs
    adds    x11, x11, #1
    csel    x11, x12, x11, cs
    stp     x9, x10, [x0, #CC_HITS]
    str     x11, [x0, #CC_FLUSHES]
    mov     x0, #MAKO_OK
    ret
.Lccf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_flush_counts

/* ============================================================================
 * Section 2: Trie-node result cache lookup, write, read, and bounded put
 * ============================================================================ */

/* i64 mako_trie_ccache_trie_find(const MakoCursorCache *cc, u64 op, u64 is_stor,
 *                                const u8 *addr, const u8 *path, u64 plen) -> idx | -1 */
FN_BEGIN mako_trie_ccache_trie_find
    cbz     x0, .Lcctf_miss_fast
    cmp     x5, #TRIE_MAX_NIBBLES
    b.hi    .Lcctf_miss_fast
    cbz     x2, .Lcctf_chk_path
    cbz     x3, .Lcctf_miss_fast
.Lcctf_chk_path:
    cbz     x5, .Lcctf_load
    cbz     x4, .Lcctf_miss_fast
.Lcctf_load:
    ldr     x9, [x0, #CC_T_ENTS]
    ldr     x10, [x0, #CC_T_LEN]
    cbz     x9, .Lcctf_miss_fast
    cbz     x10, .Lcctf_miss_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x9                          /* t_ents */
    mov     x20, x10                         /* t_len */
    mov     x21, x1                          /* op */
    mov     x22, x2                          /* is_stor */
    mov     x23, x3                          /* addr */
    mov     x24, x4                          /* path */
    mov     x25, x5                          /* plen */
    mov     x26, #0                          /* i */
.Lcctf_loop:
    cmp     x26, x20
    b.hs    .Lcctf_miss
    add     x27, x19, x26, lsl #CC_TENT_SHIFT
    ldr     x11, [x27, #CC_TENT_FLAGS]
    cmp     x11, #CC_ENT_F_LIVE
    b.ne    .Lcctf_next
    ldp     x11, x12, [x27, #CC_TENT_OP]
    cmp     x11, x21
    b.ne    .Lcctf_next
    cmp     x12, x22
    b.ne    .Lcctf_next
    ldr     x13, [x27, #CC_TENT_IN_PLEN]
    cmp     x13, x25
    b.ne    .Lcctf_next
    cbz     x22, .Lcctf_path
    add     x0, x27, #CC_TENT_ADDR
    mov     x1, x23
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lcctf_next
.Lcctf_path:
    add     x0, x27, #CC_TENT_IN_PATH
    mov     x1, x25
    mov     x2, x24
    mov     x3, x25
    bl      SYM(mako_trie_nib_cmp)
    cbnz    x0, .Lcctf_next
    mov     x0, x26
    b       .Lcctf_ret
.Lcctf_next:
    add     x26, x26, #1
    b       .Lcctf_loop
.Lcctf_miss:
    mov     x0, #-1
.Lcctf_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lcctf_miss_fast:
    mov     x0, #-1
    ret
FN_END mako_trie_ccache_trie_find

/* void mako_trie_ccache_trie_write_slot(MakoCcTrieEnt *dst, u64 op, u64 is_stor,
 *                                       const u8 *addr, const u8 *in_path,
 *                                       u64 in_plen, const MakoBranchCacheEntry *ent) */
FN_BEGIN mako_trie_ccache_trie_write_slot
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                          /* dst */
    mov     x20, x2                          /* is_stor */
    mov     x21, x3                          /* addr */
    mov     x22, x4                          /* in_path */
    mov     x23, x5                          /* in_plen */
    mov     x24, x6                          /* ent_or_null */
    stp     x1, x2, [x19, #CC_TENT_OP]
    cmp     x24, #0
    cset    x25, ne                          /* found */
    stp     x23, x25, [x19, #CC_TENT_IN_PLEN]
    mov     x9, #CC_ENT_F_LIVE
    str     x9, [x19, #CC_TENT_FLAGS]
    stp     xzr, xzr, [x19, #CC_TENT_ADDR]
    stp     xzr, xzr, [x19, #(CC_TENT_ADDR + 16)]
    cbz     x20, .Lcctw_inpath
    cbz     x21, .Lcctw_inpath
    add     x0, x19, #CC_TENT_ADDR
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lcctw_inpath:
    cbz     x23, .Lcctw_val
    add     x0, x19, #CC_TENT_IN_PATH
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
.Lcctw_val:
    cbz     x24, .Lcctw_none
    ldr     x25, [x24, #BC_ENT_PLEN]
    str     x25, [x19, #CC_TENT_OUT_PLEN]
    cbz     x25, .Lcctw_node
    add     x0, x19, #CC_TENT_OUT_PATH
    add     x1, x24, #BC_ENT_PATH
    mov     x2, x25
    bl      SYM(mako_trie_memcpy)
.Lcctw_node:
    add     x0, x19, #CC_TENT_NODE
    add     x1, x24, #BC_ENT_NODE
    mov     x2, #BNODE_SIZE
    bl      SYM(mako_trie_memcpy)
    b       .Lcctw_ret
.Lcctw_none:
    str     xzr, [x19, #CC_TENT_OUT_PLEN]
.Lcctw_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_trie_ccache_trie_write_slot

/* void mako_trie_ccache_trie_read_ent(const MakoCcTrieEnt *src,
 *                                     MakoBranchCacheEntry *dst) */
FN_BEGIN mako_trie_ccache_trie_read_ent
    ldr     x9, [x0, #CC_TENT_OUT_PLEN]
    ldr     x10, [x0, #CC_TENT_IS_STOR]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          /* src */
    mov     x20, x1                          /* dst */
    mov     x21, x9                          /* out_plen */
    mov     x11, #BC_ENT_FLAG_LIVE
    cmp     x10, #0
    mov     x12, #(BC_ENT_FLAG_LIVE | BC_ENT_FLAG_STORAGE)
    csel    x11, x12, x11, ne
    stp     x21, x11, [x20, #BC_ENT_PLEN]
    add     x0, x20, #BC_ENT_ADDR
    add     x1, x19, #CC_TENT_ADDR
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    cbz     x21, .Lcctr_node
    add     x0, x20, #BC_ENT_PATH
    add     x1, x19, #CC_TENT_OUT_PATH
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
.Lcctr_node:
    add     x0, x20, #BC_ENT_NODE
    add     x1, x19, #CC_TENT_NODE
    mov     x2, #BNODE_SIZE
    bl      SYM(mako_trie_memcpy)
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_ccache_trie_read_ent

/* i64 mako_trie_ccache_trie_put(MakoCursorCache *cc, u64 op, u64 is_stor,
 *                               const u8 *addr, const u8 *in_path, u64 in_plen,
 *                               const MakoBranchCacheEntry *ent_or_null) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_trie_put
    cbz     x0, .Lcctp_inv_fast
    cmp     x5, #TRIE_MAX_NIBBLES
    b.hi    .Lcctp_inv_fast
    cbz     x2, .Lcctp_chk_path
    cbz     x3, .Lcctp_inv_fast
.Lcctp_chk_path:
    cbz     x5, .Lcctp_load
    cbz     x4, .Lcctp_inv_fast
.Lcctp_load:
    ldp     x9, x10, [x0, #CC_T_ENTS]        /* x9=ents, x10=cap */
    cbz     x9, .Lcctp_ok_fast
    cbz     x10, .Lcctp_ok_fast
    ldp     x11, x12, [x0, #CC_T_LEN]        /* x11=len, x12=evict */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* cc */
    mov     x20, x1                          /* op */
    mov     x21, x2                          /* is_stor */
    mov     x22, x3                          /* addr */
    mov     x23, x4                          /* in_path */
    mov     x24, x5                          /* in_plen */
    mov     x25, x6                          /* ent_or_null */
    mov     x26, x9                          /* ents */
    mov     x27, x10                         /* cap */
    mov     x28, x11                         /* len */
    bl      SYM(mako_trie_ccache_trie_find)
    cmp     x0, #0
    b.ge    .Lcctp_write
    cmp     x28, x27
    b.hs    .Lcctp_evict
    mov     x0, x28
    add     x9, x28, #1
    str     x9, [x19, #CC_T_LEN]
    b       .Lcctp_write
.Lcctp_evict:
    ldr     x0, [x19, #CC_T_EVICT]
    cmp     x0, x27
    csel    x0, xzr, x0, hs
    add     x9, x0, #1
    cmp     x9, x27
    csel    x9, xzr, x9, hs
    str     x9, [x19, #CC_T_EVICT]
    ldr     x10, [x19, #CC_EVICTIONS]
    add     x10, x10, #1
    str     x10, [x19, #CC_EVICTIONS]
.Lcctp_write:
    add     x0, x26, x0, lsl #CC_TENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_trie_ccache_trie_write_slot)
    mov     x0, #MAKO_OK
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lcctp_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lcctp_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_trie_put

/* ============================================================================
 * Section 3: Hashed-account, hashed-storage, and empty-storage cache helpers
 * ============================================================================ */

/* i64 mako_trie_ccache_acc_find(const MakoCursorCache *cc, u64 op,
 *                               const u8 key[32]) -> idx | -1 */
FN_BEGIN mako_trie_ccache_acc_find
    cbz     x0, .Lccaf_miss_fast
    cbz     x2, .Lccaf_miss_fast
    ldr     x9, [x0, #CC_A_ENTS]
    ldr     x10, [x0, #CC_A_LEN]
    cbz     x9, .Lccaf_miss_fast
    cbz     x10, .Lccaf_miss_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x9                          /* a_ents */
    mov     x20, x10                         /* a_len */
    mov     x21, x1                          /* op */
    mov     x22, x2                          /* key */
    mov     x23, #0                          /* i */
.Lccaf_loop:
    cmp     x23, x20
    b.hs    .Lccaf_miss
    add     x24, x19, x23, lsl #CC_AENT_SHIFT
    ldr     x11, [x24, #CC_AENT_FLAGS]
    cmp     x11, #CC_ENT_F_LIVE
    b.ne    .Lccaf_next
    ldr     x12, [x24, #CC_AENT_OP]
    cmp     x12, x21
    b.ne    .Lccaf_next
    add     x0, x24, #CC_AENT_IN_KEY
    mov     x1, x22
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lccaf_next
    mov     x0, x23
    b       .Lccaf_ret
.Lccaf_next:
    add     x23, x23, #1
    b       .Lccaf_loop
.Lccaf_miss:
    mov     x0, #-1
.Lccaf_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lccaf_miss_fast:
    mov     x0, #-1
    ret
FN_END mako_trie_ccache_acc_find

/* void mako_trie_ccache_acc_write_slot(MakoCcAccEnt *dst, u64 op, const u8 key[32],
 *                                      u64 found, const MakoHashedAccEntry *val) */
FN_BEGIN mako_trie_ccache_acc_write_slot
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          /* dst */
    mov     x20, x3                          /* found */
    mov     x21, x4                          /* val */
    stp     x1, x3, [x19, #CC_AENT_OP]
    mov     x9, #CC_ENT_F_LIVE
    str     x9, [x19, #CC_AENT_FLAGS]
    add     x0, x19, #CC_AENT_IN_KEY
    mov     x1, x2
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    cbz     x20, .Lccaw_done
    cbz     x21, .Lccaw_done
    add     x0, x19, #CC_AENT_VAL
    mov     x1, x21
    mov     x2, #HACC_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lccaw_done:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_ccache_acc_write_slot

/* i64 mako_trie_ccache_acc_put(MakoCursorCache *cc, u64 op, const u8 in_key[32],
 *                              u64 found, const MakoHashedAccEntry *val) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_acc_put
    cbz     x0, .Lccap_inv_fast
    cbz     x2, .Lccap_inv_fast
    ldp     x9, x10, [x0, #CC_A_ENTS]
    cbz     x9, .Lccap_ok_fast
    cbz     x10, .Lccap_ok_fast
    ldr     x11, [x0, #CC_A_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                          /* cc */
    mov     x20, x1                          /* op */
    mov     x21, x2                          /* in_key */
    mov     x22, x3                          /* found */
    mov     x23, x4                          /* val */
    mov     x24, x9                          /* a_ents */
    mov     x25, x10                         /* a_cap */
    mov     x26, x11                         /* a_len */
    bl      SYM(mako_trie_ccache_acc_find)
    cmp     x0, #0
    b.ge    .Lccap_write
    cmp     x26, x25
    b.hs    .Lccap_evict
    mov     x0, x26
    add     x9, x26, #1
    str     x9, [x19, #CC_A_LEN]
    b       .Lccap_write
.Lccap_evict:
    ldr     x0, [x19, #CC_A_EVICT]
    cmp     x0, x25
    csel    x0, xzr, x0, hs
    add     x9, x0, #1
    cmp     x9, x25
    csel    x9, xzr, x9, hs
    str     x9, [x19, #CC_A_EVICT]
    ldr     x10, [x19, #CC_EVICTIONS]
    add     x10, x10, #1
    str     x10, [x19, #CC_EVICTIONS]
.Lccap_write:
    add     x0, x24, x0, lsl #CC_AENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_trie_ccache_acc_write_slot)
    mov     x0, #MAKO_OK
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lccap_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lccap_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_acc_put

/* i64 mako_trie_ccache_stor_find(const MakoCursorCache *cc, u64 op,
 *                                const u8 addr[32], const u8 slot[32]) -> idx | -1 */
FN_BEGIN mako_trie_ccache_stor_find
    cbz     x0, .Lccsf_miss_fast
    cbz     x2, .Lccsf_miss_fast
    cbz     x3, .Lccsf_miss_fast
    ldr     x9, [x0, #CC_S_ENTS]
    ldr     x10, [x0, #CC_S_LEN]
    cbz     x9, .Lccsf_miss_fast
    cbz     x10, .Lccsf_miss_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x9                          /* s_ents */
    mov     x20, x10                         /* s_len */
    mov     x21, x1                          /* op */
    mov     x22, x2                          /* addr */
    mov     x23, x3                          /* slot */
    mov     x24, #0                          /* i */
.Lccsf_loop:
    cmp     x24, x20
    b.hs    .Lccsf_miss
    add     x25, x19, x24, lsl #CC_SENT_SHIFT
    ldr     x11, [x25, #CC_SENT_FLAGS]
    cmp     x11, #CC_ENT_F_LIVE
    b.ne    .Lccsf_next
    ldr     x12, [x25, #CC_SENT_OP]
    cmp     x12, x21
    b.ne    .Lccsf_next
    add     x0, x25, #CC_SENT_ADDR
    mov     x1, x22
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lccsf_next
    add     x0, x25, #CC_SENT_IN_SLOT
    mov     x1, x23
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lccsf_next
    mov     x0, x24
    b       .Lccsf_ret
.Lccsf_next:
    add     x24, x24, #1
    b       .Lccsf_loop
.Lccsf_miss:
    mov     x0, #-1
.Lccsf_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lccsf_miss_fast:
    mov     x0, #-1
    ret
FN_END mako_trie_ccache_stor_find

/* void mako_trie_ccache_stor_write_slot(MakoCcStorEnt *dst, u64 op, const u8 addr[32],
 *                                       const u8 slot[32], u64 found,
 *                                       const MakoHashedStorEntry *val) */
FN_BEGIN mako_trie_ccache_stor_write_slot
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          /* dst */
    mov     x20, x2                          /* addr */
    mov     x21, x3                          /* slot */
    mov     x22, x4                          /* found */
    mov     x23, x5                          /* val */
    stp     x1, x4, [x19, #CC_SENT_OP]
    mov     x9, #CC_ENT_F_LIVE
    str     x9, [x19, #CC_SENT_FLAGS]
    add     x0, x19, #CC_SENT_ADDR
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x0, x19, #CC_SENT_IN_SLOT
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    cbz     x22, .Lccsw_ret
    cbz     x23, .Lccsw_ret
    add     x0, x19, #CC_SENT_VAL
    mov     x1, x23
    mov     x2, #HSTOR_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lccsw_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_ccache_stor_write_slot

/* i64 mako_trie_ccache_stor_put(MakoCursorCache *cc, u64 op, const u8 addr[32],
 *                               const u8 slot[32], u64 found,
 *                               const MakoHashedStorEntry *val) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_stor_put
    cbz     x0, .Lccsp_inv_fast
    cbz     x2, .Lccsp_inv_fast
    cbz     x3, .Lccsp_inv_fast
    ldp     x9, x10, [x0, #CC_S_ENTS]
    cbz     x9, .Lccsp_ok_fast
    cbz     x10, .Lccsp_ok_fast
    ldr     x11, [x0, #CC_S_LEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* cc */
    mov     x20, x1                          /* op */
    mov     x21, x2                          /* addr */
    mov     x22, x3                          /* slot */
    mov     x23, x4                          /* found */
    mov     x24, x5                          /* val */
    mov     x25, x9                          /* s_ents */
    mov     x26, x10                         /* s_cap */
    mov     x27, x11                         /* s_len */
    bl      SYM(mako_trie_ccache_stor_find)
    cmp     x0, #0
    b.ge    .Lccsp_write
    cmp     x27, x26
    b.hs    .Lccsp_evict
    mov     x0, x27
    add     x9, x27, #1
    str     x9, [x19, #CC_S_LEN]
    b       .Lccsp_write
.Lccsp_evict:
    ldr     x0, [x19, #CC_S_EVICT]
    cmp     x0, x26
    csel    x0, xzr, x0, hs
    add     x9, x0, #1
    cmp     x9, x26
    csel    x9, xzr, x9, hs
    str     x9, [x19, #CC_S_EVICT]
    ldr     x10, [x19, #CC_EVICTIONS]
    add     x10, x10, #1
    str     x10, [x19, #CC_EVICTIONS]
.Lccsp_write:
    add     x0, x25, x0, lsl #CC_SENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_trie_ccache_stor_write_slot)
    mov     x0, #MAKO_OK
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lccsp_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lccsp_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_stor_put

/* i64 mako_trie_ccache_empty_find(const MakoCursorCache *cc, const u8 addr[32]) -> idx | -1 */
FN_BEGIN mako_trie_ccache_empty_find
    cbz     x0, .Lccef_miss_fast
    cbz     x1, .Lccef_miss_fast
    ldr     x9, [x0, #CC_E_ENTS]
    ldr     x10, [x0, #CC_E_LEN]
    cbz     x9, .Lccef_miss_fast
    cbz     x10, .Lccef_miss_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x9                          /* e_ents */
    mov     x20, x10                         /* e_len */
    mov     x21, x1                          /* addr */
    mov     x22, #0                          /* i */
.Lccef_loop:
    cmp     x22, x20
    b.hs    .Lccef_miss
    add     x23, x19, x22, lsl #CC_EENT_SHIFT
    ldr     x11, [x23, #CC_EENT_FLAGS]
    cmp     x11, #CC_ENT_F_LIVE
    b.ne    .Lccef_next
    mov     x0, x23
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lccef_next
    mov     x0, x22
    b       .Lccef_ret
.Lccef_next:
    add     x22, x22, #1
    b       .Lccef_loop
.Lccef_miss:
    mov     x0, #-1
.Lccef_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lccef_miss_fast:
    mov     x0, #-1
    ret
FN_END mako_trie_ccache_empty_find

/* i64 mako_trie_ccache_empty_put(MakoCursorCache *cc, const u8 addr[32],
 *                                u64 is_empty) -> OK|INVALID */
FN_BEGIN mako_trie_ccache_empty_put
    cbz     x0, .Lccep_inv_fast
    cbz     x1, .Lccep_inv_fast
    ldp     x9, x10, [x0, #CC_E_ENTS]
    cbz     x9, .Lccep_ok_fast
    cbz     x10, .Lccep_ok_fast
    ldr     x11, [x0, #CC_E_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                          /* cc */
    mov     x20, x1                          /* addr */
    cmp     x2, #0
    cset    x21, ne                          /* is_empty normalized 0|1 */
    mov     x22, x9                          /* e_ents */
    mov     x23, x10                         /* e_cap */
    mov     x24, x11                         /* e_len */
    bl      SYM(mako_trie_ccache_empty_find)
    cmp     x0, #0
    b.ge    .Lccep_write
    cmp     x24, x23
    b.hs    .Lccep_evict
    mov     x0, x24
    add     x9, x24, #1
    str     x9, [x19, #CC_E_LEN]
    b       .Lccep_write
.Lccep_evict:
    ldr     x0, [x19, #CC_E_EVICT]
    cmp     x0, x23
    csel    x0, xzr, x0, hs
    add     x9, x0, #1
    cmp     x9, x23
    csel    x9, xzr, x9, hs
    str     x9, [x19, #CC_E_EVICT]
    ldr     x10, [x19, #CC_EVICTIONS]
    add     x10, x10, #1
    str     x10, [x19, #CC_EVICTIONS]
.Lccep_write:
    add     x25, x22, x0, lsl #CC_EENT_SHIFT
    mov     x0, x25
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x9, #CC_ENT_F_LIVE
    stp     x21, x9, [x25, #CC_EENT_EMPTY]
    mov     x0, #MAKO_OK
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lccep_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lccep_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccache_empty_put

/* ============================================================================
 * Section 4: Block-bound MakoCursorFactory
 * ============================================================================ */

/* i64 mako_trie_cfac_init(MakoCursorFactory *fac, u64 target_block,
 *                         const MakoBranchCache *bcache,
 *                         const MakoHashedState *hbase,
 *                         const MakoHashedState *hoverlay,
 *                         MakoCursorCache *cache) -> OK|INVALID */
FN_BEGIN mako_trie_cfac_init
    cbz     x0, .Lcfai_inv
    orr     x9, x2, x3
    orr     x9, x9, x4
    cbz     x9, .Lcfai_inv
    cbz     x5, .Lcfai_store
    ldp     x10, x11, [x5, #CC_TARGET_BLK]   /* x10=cc.target_block, x11=cc.bound */
    cbz     x11, .Lcfai_bind_cc
    cmp     x10, x1
    b.ne    .Lcfai_inv                       /* reject cross-block cache reuse */
    b       .Lcfai_store
.Lcfai_bind_cc:
    mov     x12, #1
    stp     x1, x12, [x5, #CC_TARGET_BLK]
.Lcfai_store:
    mov     x13, #CFAC_F_BOUND
    cmp     x2, #0
    orr     x14, x13, #CFAC_F_HAS_TRIE
    csel    x13, x14, x13, ne
    orr     x15, x3, x4
    cmp     x15, #0
    orr     x14, x13, #CFAC_F_HAS_HASHED
    csel    x13, x14, x13, ne
    stp     x1, x2, [x0, #CFAC_TARGET_BLK]
    stp     x3, x4, [x0, #CFAC_HBASE]
    stp     x5, x13, [x0, #CFAC_CACHE]
    stp     xzr, xzr, [x0, #CFAC_OPENED]
    mov     x0, #MAKO_OK
    ret
.Lcfai_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_cfac_init

/* i64 mako_trie_cfac_bind_history(MakoCursorFactory *fac, const MakoTrieHistory *thist,
 *                                 u64 target_block, MakoBranchCache *bcache_out,
 *                                 const MakoHashedState *hbase,
 *                                 const MakoHashedState *hoverlay,
 *                                 MakoCursorCache *cache) -> OK|err */
FN_BEGIN mako_trie_cfac_bind_history
    cbz     x0, .Lcfabh_inv_fast
    cbz     x1, .Lcfabh_inv_fast
    cbz     x3, .Lcfabh_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                          /* fac */
    mov     x20, x2                          /* target_block */
    mov     x21, x3                          /* bcache_out */
    mov     x22, x4                          /* hbase */
    mov     x23, x5                          /* hoverlay */
    mov     x24, x6                          /* cache */
    mov     x0, x1                           /* thist */
    mov     x1, x20                          /* target_block */
    mov     x2, x21                          /* bcache_out */
    bl      SYM(mako_trie_hist_materialize_at)
    cmp     x0, #0
    b.lt    .Lcfabh_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_trie_cfac_init)
.Lcfabh_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lcfabh_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_cfac_bind_history

/* i64 mako_trie_cfac_account_trie_cursor(MakoCursorFactory *fac,
 *                                        MakoCachedTrieCursor *out_cur) -> OK|INVALID */
FN_BEGIN mako_trie_cfac_account_trie_cursor
    cbz     x0, .Lcfat_inv_fast
    cbz     x1, .Lcfat_inv_fast
    ldr     x9, [x0, #CFAC_BCACHE]
    ldr     x10, [x0, #CFAC_CACHE]
    ldr     x11, [x0, #CFAC_FLAGS]
    ldr     x12, [x0, #CFAC_OPENED]
    tst     x11, #CFAC_F_HAS_TRIE
    b.eq    .Lcfat_inv_fast
    cbz     x9, .Lcfat_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* fac */
    mov     x20, x1                          /* out_cur */
    mov     x21, x10                         /* cache */
    mov     x22, x12                         /* opened */
    mov     x0, x20
    mov     x1, x9
    mov     x2, #0                           /* is_storage=0 */
    mov     x3, #0                           /* addr=NULL */
    bl      SYM(mako_trie_cursor_init)
    stp     x21, xzr, [x20, #CTCUR_CACHE]    /* cache, has_pos=0 */
    stp     xzr, xzr, [x20, #CTCUR_POS_PLEN] /* pos_plen=0, pend_op=0 */
    stp     xzr, xzr, [x20, #CTCUR_PEND_PLEN]
    stp     xzr, xzr, [x20, #CTCUR_MISSES]
    add     x22, x22, #1
    str     x22, [x19, #CFAC_OPENED]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lcfat_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_cfac_account_trie_cursor

/* i64 mako_trie_cfac_storage_trie_cursor(MakoCursorFactory *fac, const u8 addr[32],
 *                                        MakoCachedTrieCursor *out_cur) -> OK|INVALID */
FN_BEGIN mako_trie_cfac_storage_trie_cursor
    cbz     x0, .Lcfst_inv_fast
    cbz     x1, .Lcfst_inv_fast
    cbz     x2, .Lcfst_inv_fast
    ldr     x9, [x0, #CFAC_BCACHE]
    ldr     x10, [x0, #CFAC_CACHE]
    ldr     x11, [x0, #CFAC_FLAGS]
    ldr     x12, [x0, #CFAC_OPENED]
    tst     x11, #CFAC_F_HAS_TRIE
    b.eq    .Lcfst_inv_fast
    cbz     x9, .Lcfst_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* fac */
    mov     x20, x2                          /* out_cur */
    mov     x21, x10                         /* cache */
    mov     x22, x12                         /* opened */
    mov     x0, x20
    mov     x3, x1                           /* addr */
    mov     x1, x9                           /* bcache */
    mov     x2, #1                           /* is_storage=1 */
    bl      SYM(mako_trie_cursor_init)
    stp     x21, xzr, [x20, #CTCUR_CACHE]
    stp     xzr, xzr, [x20, #CTCUR_POS_PLEN]
    stp     xzr, xzr, [x20, #CTCUR_PEND_PLEN]
    stp     xzr, xzr, [x20, #CTCUR_MISSES]
    add     x22, x22, #1
    str     x22, [x19, #CFAC_OPENED]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lcfst_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_cfac_storage_trie_cursor

/* i64 mako_trie_cfac_hashed_account_cursor(MakoCursorFactory *fac,
 *                                          MakoCachedHashedAccCursor *out_cur) -> OK|INVALID */
FN_BEGIN mako_trie_cfac_hashed_account_cursor
    cbz     x0, .Lcfha_inv_fast
    cbz     x1, .Lcfha_inv_fast
    ldp     x9, x10, [x0, #CFAC_HBASE]       /* x9=hbase, x10=hoverlay */
    ldp     x11, x12, [x0, #CFAC_CACHE]      /* x11=cache, x12=flags */
    ldr     x13, [x0, #CFAC_OPENED]
    tst     x12, #CFAC_F_HAS_HASHED
    b.eq    .Lcfha_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* fac */
    mov     x20, x1                          /* out_cur */
    mov     x21, x11                         /* cache */
    mov     x22, x13                         /* opened */
    mov     x0, x20
    mov     x1, x9
    mov     x2, x10
    bl      SYM(mako_trie_hcur_acc_init)
    stp     x21, xzr, [x20, #CHACUR_CACHE]   /* cache, has_pos=0 */
    stp     xzr, xzr, [x20, #CHACUR_PEND_OP] /* pending_op=0, hits=0 */
    stp     xzr, xzr, [x20, #CHACUR_MISSES]
    add     x22, x22, #1
    str     x22, [x19, #CFAC_OPENED]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lcfha_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_cfac_hashed_account_cursor

/* i64 mako_trie_cfac_hashed_storage_cursor(MakoCursorFactory *fac, const u8 addr[32],
 *                                          MakoCachedHashedStorCursor *out_cur) -> OK|INVALID */
FN_BEGIN mako_trie_cfac_hashed_storage_cursor
    cbz     x0, .Lcfhs_inv_fast
    cbz     x1, .Lcfhs_inv_fast
    cbz     x2, .Lcfhs_inv_fast
    ldp     x9, x10, [x0, #CFAC_HBASE]
    ldp     x11, x12, [x0, #CFAC_CACHE]
    ldr     x13, [x0, #CFAC_OPENED]
    tst     x12, #CFAC_F_HAS_HASHED
    b.eq    .Lcfhs_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* fac */
    mov     x20, x2                          /* out_cur */
    mov     x21, x11                         /* cache */
    mov     x22, x13                         /* opened */
    mov     x0, x20
    mov     x3, x1                           /* addr */
    mov     x1, x9                           /* hbase */
    mov     x2, x10                          /* hoverlay */
    bl      SYM(mako_trie_hcur_stor_init)
    stp     x21, xzr, [x20, #CHSCUR_CACHE]
    stp     xzr, xzr, [x20, #CHSCUR_PEND_OP]
    stp     xzr, xzr, [x20, #CHSCUR_MISSES]
    add     x22, x22, #1
    str     x22, [x19, #CFAC_OPENED]
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lcfhs_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_cfac_hashed_storage_cursor

/* ============================================================================
 * Section 5: MakoCachedTrieCursor (sync, seek, seek_exact, next, reset, flush)
 * ============================================================================ */

/* i64 mako_trie_ccur_trie_sync(MakoCachedTrieCursor *cur) -> OK|err
 * Applies deferred pending_op on cur->inner so inner matches logical cursor position. */
FN_BEGIN mako_trie_ccur_trie_sync
    cbz     x0, .Lcts_inv_fast
    ldp     x9, x10, [x0, #CTCUR_PEND_OP]    /* x9=pend_op, x10=pend_plen */
    cbz     x9, .Lcts_ok_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp, #32]: const MakoBranchCacheEntry *tmp_ent */
    mov     x19, x0                          /* cur */
    mov     x20, x9                          /* pend_op */
    str     xzr, [x19, #CTCUR_PEND_OP]
    cmp     x20, #CC_OP_SEEK_EXACT
    b.eq    .Lcts_exact
    add     x1, x19, #CTCUR_PEND_PATH
    mov     x2, x10
    add     x3, sp, #32
    bl      SYM(mako_trie_cursor_seek)
    cmp     x0, #0
    b.lt    .Lcts_ret
    cmp     x20, #CC_OP_NEXT
    b.ne    .Lcts_ok
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_trie_cursor_next)
    b       .Lcts_ok
.Lcts_exact:
    add     x1, x19, #CTCUR_PEND_PATH
    mov     x2, x10
    add     x3, sp, #32
    bl      SYM(mako_trie_cursor_seek_exact)
    cmp     x0, #0
    b.lt    .Lcts_ret
.Lcts_ok:
    mov     x0, #MAKO_OK
.Lcts_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lcts_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lcts_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_trie_sync

/* void mako_trie_ccur_trie_set_pos(MakoCachedTrieCursor *cur, u64 found,
 *                                  const MakoBranchCacheEntry *ent) */
FN_BEGIN mako_trie_ccur_trie_set_pos
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          /* cur */
    mov     x20, x2                          /* ent */
    cbz     x1, .Lctsp_clear
    ldr     x9, [x20, #BC_ENT_PLEN]
    mov     x10, #1
    stp     x10, x9, [x19, #CTCUR_HAS_POS]
    cbz     x9, .Lctsp_ret
    add     x0, x19, #CTCUR_POS_PATH
    add     x1, x20, #BC_ENT_PATH
    mov     x2, x9
    bl      SYM(mako_trie_memcpy)
    b       .Lctsp_ret
.Lctsp_clear:
    stp     xzr, xzr, [x19, #CTCUR_HAS_POS]
.Lctsp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_trie_ccur_trie_set_pos

/* u64 mako_trie_ccur_trie_apply_hit(MakoCachedTrieCursor *cur, const MakoCcTrieEnt *hit,
 *                                   u64 op, const u8 *pend_path, u64 pend_plen,
 *                                   MakoBranchCacheEntry *out_ent) -> found (0|1) */
FN_BEGIN mako_trie_ccur_trie_apply_hit
    ldr     x9, [x0, #CTCUR_HITS]
    ldr     x10, [x1, #CC_TENT_FOUND]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* hit */
    mov     x21, x5                          /* out_ent */
    mov     x22, x10                         /* found */
    add     x9, x9, #1
    str     x9, [x19, #CTCUR_HITS]
    stp     x2, x4, [x19, #CTCUR_PEND_OP]
    cbz     x4, .Lctah_val
    add     x0, x19, #CTCUR_PEND_PATH
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_trie_memcpy)
.Lctah_val:
    cbz     x22, .Lctah_pos
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_trie_ccache_trie_read_ent)
.Lctah_pos:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x21
    bl      SYM(mako_trie_ccur_trie_set_pos)
    mov     x0, x22
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_ccur_trie_apply_hit

/* i64 mako_trie_ccur_trie_seek_op(MakoCachedTrieCursor *cur, u64 op,
 *                                 const u8 *path, u64 plen,
 *                                 MakoBranchCacheEntry *out_ent) -> 1|0|err */
FN_BEGIN mako_trie_ccur_trie_seek_op
    cbz     x0, .Lctso_inv_fast
    cbz     x4, .Lctso_inv_fast
    cmp     x3, #TRIE_MAX_NIBBLES
    b.hi    .Lctso_inv_fast
    ldr     x9, [x0, #CTCUR_CACHE]
    ldr     x10, [x0, #TCUR_IS_STORAGE]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp, #80]: const MakoBranchCacheEntry *tmp_ptr */
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* op */
    mov     x21, x2                          /* path */
    mov     x22, x3                          /* plen */
    mov     x23, x4                          /* out_ent */
    mov     x24, x9                          /* cache */
    mov     x25, x10                         /* is_stor */
    cbz     x24, .Lctso_miss
    mov     x0, x24
    mov     x1, x20
    mov     x2, x25
    add     x3, x19, #TCUR_ADDR
    mov     x4, x21
    mov     x5, x22
    bl      SYM(mako_trie_ccache_trie_find)
    cmp     x0, #0
    b.lt    .Lctso_miss
    ldr     x10, [x24, #CC_T_ENTS]
    add     x1, x10, x0, lsl #CC_TENT_SHIFT
    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_trie_ccur_trie_apply_hit)
    b       .Lctso_ret
.Lctso_miss:
    str     xzr, [x19, #CTCUR_PEND_OP]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #80
    cmp     x20, #CC_OP_SEEK_EXACT
    b.eq    .Lctso_call_exact
    bl      SYM(mako_trie_cursor_seek)
    b       .Lctso_after_inner
.Lctso_call_exact:
    bl      SYM(mako_trie_cursor_seek_exact)
.Lctso_after_inner:
    cmp     x0, #0
    b.lt    .Lctso_ret
    mov     x26, x0                          /* found 0|1 */
    cbz     x26, .Lctso_cache_miss
    mov     x0, x23
    ldr     x1, [sp, #80]
    mov     x2, #BC_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lctso_cache_miss:
    cbz     x24, .Lctso_miss_pos
    ldr     x9, [x19, #CTCUR_MISSES]
    add     x9, x9, #1
    str     x9, [x19, #CTCUR_MISSES]
    mov     x0, x24
    mov     x1, x20
    mov     x2, x25
    add     x3, x19, #TCUR_ADDR
    mov     x4, x21
    mov     x5, x22
    cmp     x26, #0
    csel    x6, x23, xzr, ne
    bl      SYM(mako_trie_ccache_trie_put)
.Lctso_miss_pos:
    mov     x0, x19
    mov     x1, x26
    mov     x2, x23
    bl      SYM(mako_trie_ccur_trie_set_pos)
    mov     x0, x26
.Lctso_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lctso_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_trie_seek_op

/* i64 mako_trie_ccur_trie_seek(MakoCachedTrieCursor *cur, const u8 *path,
 *                              u64 plen, MakoBranchCacheEntry *out_ent) -> 1|0|err */
FN_BEGIN mako_trie_ccur_trie_seek
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x1, #CC_OP_SEEK
    bl      SYM(mako_trie_ccur_trie_seek_op)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_ccur_trie_seek

/* i64 mako_trie_ccur_trie_seek_exact(MakoCachedTrieCursor *cur, const u8 *path,
 *                                    u64 plen, MakoBranchCacheEntry *out_ent) -> 1|0|err */
FN_BEGIN mako_trie_ccur_trie_seek_exact
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x1, #CC_OP_SEEK_EXACT
    bl      SYM(mako_trie_ccur_trie_seek_op)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_ccur_trie_seek_exact

/* i64 mako_trie_ccur_trie_next_unpos(MakoCachedTrieCursor *cur,
 *                                    MakoBranchCacheEntry *out_ent) -> 1|0|err
 * Unpositioned next(): syncs any pending op and calls inner.next directly (uncached). */
FN_BEGIN mako_trie_ccur_trie_next_unpos
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp, #48]: const MakoBranchCacheEntry *tmp_ptr */
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* out_ent */
    bl      SYM(mako_trie_ccur_trie_sync)
    cmp     x0, #0
    b.lt    .Lctnu_ret
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_trie_cursor_next)
    mov     x21, x0
    cbz     x21, .Lctnu_pos
    mov     x0, x20
    ldr     x1, [sp, #48]
    mov     x2, #BC_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lctnu_pos:
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_trie_ccur_trie_set_pos)
    mov     x0, x21
.Lctnu_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_ccur_trie_next_unpos

/* i64 mako_trie_ccur_trie_next_miss(MakoCachedTrieCursor *cur, MakoCursorCache *cache,
 *                                   u64 is_stor, const u8 *old_path, u64 old_plen,
 *                                   u64 old_pend_op, MakoBranchCacheEntry *out_ent) -> 1|0|err */
FN_BEGIN mako_trie_ccur_trie_next_miss
    ldr     x9, [x0, #CTCUR_MISSES]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp, #80]: const MakoBranchCacheEntry *tmp_ptr */
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* cache */
    mov     x21, x2                          /* is_stor */
    mov     x22, x3                          /* old_path */
    mov     x23, x4                          /* old_plen */
    mov     x24, x6                          /* out_ent */
    add     x9, x9, #1
    str     x9, [x19, #CTCUR_MISSES]
    cbz     x5, .Lctnm_inner
    str     xzr, [x19, #CTCUR_PEND_OP]
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    add     x3, sp, #80
    bl      SYM(mako_trie_cursor_seek)
    cmp     x0, #0
    b.lt    .Lctnm_ret
.Lctnm_inner:
    mov     x0, x19
    add     x1, sp, #80
    bl      SYM(mako_trie_cursor_next)
    mov     x25, x0                          /* found */
    cbz     x25, .Lctnm_put
    mov     x0, x24
    ldr     x1, [sp, #80]
    mov     x2, #BC_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
.Lctnm_put:
    mov     x0, x20
    mov     x1, #CC_OP_NEXT
    mov     x2, x21
    add     x3, x19, #TCUR_ADDR
    mov     x4, x22
    mov     x5, x23
    cmp     x25, #0
    csel    x6, x24, xzr, ne
    bl      SYM(mako_trie_ccache_trie_put)
    mov     x0, x19
    mov     x1, x25
    mov     x2, x24
    bl      SYM(mako_trie_ccur_trie_set_pos)
    mov     x0, x25
.Lctnm_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_ccur_trie_next_miss

/* i64 mako_trie_ccur_trie_next(MakoCachedTrieCursor *cur,
 *                              MakoBranchCacheEntry *out_ent) -> 1|0|err */
FN_BEGIN mako_trie_ccur_trie_next
    cbz     x0, .Lctn_inv_fast
    cbz     x1, .Lctn_inv_fast
    ldp     x9, x10, [x0, #CTCUR_CACHE]      /* x9=cache, x10=has_pos */
    ldp     x11, x12, [x0, #CTCUR_POS_PLEN]  /* x11=pos_plen, x12=pend_op */
    ldr     x13, [x0, #TCUR_IS_STORAGE]
    sub     sp, sp, #144
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..#127]: old_pos_path[64] */
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* out_ent */
    mov     x21, x9                          /* cache */
    mov     x22, x11                         /* old_plen */
    mov     x23, x12                         /* old_pend_op */
    mov     x24, x13                         /* is_stor */
    cbz     x10, .Lctn_unpos
    cbz     x21, .Lctn_unpos
    cbz     x22, .Lctn_lookup
    add     x0, sp, #64
    add     x1, x19, #CTCUR_POS_PATH
    mov     x2, x22
    bl      SYM(mako_trie_memcpy)
.Lctn_lookup:
    mov     x0, x21
    mov     x1, #CC_OP_NEXT
    mov     x2, x24
    add     x3, x19, #TCUR_ADDR
    add     x4, sp, #64
    mov     x5, x22
    bl      SYM(mako_trie_ccache_trie_find)
    cmp     x0, #0
    b.lt    .Lctn_miss
    ldr     x10, [x21, #CC_T_ENTS]
    add     x1, x10, x0, lsl #CC_TENT_SHIFT
    mov     x0, x19
    mov     x2, #CC_OP_NEXT
    add     x3, sp, #64
    mov     x4, x22
    mov     x5, x20
    bl      SYM(mako_trie_ccur_trie_apply_hit)
    b       .Lctn_ret
.Lctn_miss:
    mov     x0, x19
    mov     x1, x21
    mov     x2, x24
    add     x3, sp, #64
    mov     x4, x22
    mov     x5, x23
    mov     x6, x20
    bl      SYM(mako_trie_ccur_trie_next_miss)
    b       .Lctn_ret
.Lctn_unpos:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_ccur_trie_next_unpos)
.Lctn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #144
    ret
.Lctn_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_trie_next

/* i64 mako_trie_ccur_trie_reset(MakoCachedTrieCursor *cur) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_trie_reset
    cbz     x0, .Lctr_inv
    str     xzr, [x0, #TCUR_POS]
    str     xzr, [x0, #CTCUR_HAS_POS]
    stp     xzr, xzr, [x0, #CTCUR_POS_PLEN]
    str     xzr, [x0, #CTCUR_PEND_PLEN]
    mov     x0, #MAKO_OK
    ret
.Lctr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_trie_reset

/* i64 mako_trie_ccur_trie_set_addr(MakoCachedTrieCursor *cur,
 *                                  const u8 addr[32]) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_trie_set_addr
    cbz     x0, .Lctsa_inv_fast
    cbz     x1, .Lctsa_inv_fast
    ldr     x9, [x0, #TCUR_CACHE]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x3, x1
    mov     x1, x9
    mov     x2, #1
    bl      SYM(mako_trie_cursor_init)
    str     xzr, [x19, #CTCUR_HAS_POS]
    stp     xzr, xzr, [x19, #CTCUR_POS_PLEN]
    str     xzr, [x19, #CTCUR_PEND_PLEN]
    mov     x0, #MAKO_OK
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lctsa_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_trie_set_addr

/* i64 mako_trie_ccur_trie_flush(MakoCachedTrieCursor *cur) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_trie_flush
    cbz     x0, .Lctfl_inv_fast
    ldr     x9, [x0, #CTCUR_CACHE]
    cbz     x9, .Lctfl_ok_fast
    ldp     x10, x11, [x0, #CTCUR_HITS]
    stp     xzr, xzr, [x0, #CTCUR_HITS]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x9
    mov     x1, x10
    mov     x2, x11
    bl      SYM(mako_trie_ccache_flush_counts)
    ldp     x29, x30, [sp], #16
    ret
.Lctfl_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lctfl_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_trie_flush

/* ============================================================================
 * Section 6: MakoCachedHashedAccCursor (sync, seek, next, reset, flush)
 * ============================================================================ */

/* i64 mako_trie_ccur_hacc_sync(MakoCachedHashedAccCursor *cur) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_hacc_sync
    cbz     x0, .Lchas_inv_fast
    ldr     x9, [x0, #CHACUR_PEND_OP]
    cbz     x9, .Lchas_ok_fast
    sub     sp, sp, #160
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp, #32..#159]: MakoHashedAccEntry tmp(128) */
    mov     x19, x0
    mov     x20, x9
    str     xzr, [x19, #CHACUR_PEND_OP]
    add     x1, x19, #CHACUR_PEND_KEY
    add     x2, sp, #32
    bl      SYM(mako_trie_hcur_acc_seek)
    cmp     x20, #CC_OP_NEXT
    b.ne    .Lchas_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_trie_hcur_acc_next)
.Lchas_done:
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #160
    ret
.Lchas_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lchas_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hacc_sync

/* u64 mako_trie_ccur_hacc_apply_hit(MakoCachedHashedAccCursor *cur, const MakoCcAccEnt *hit,
 *                                   u64 op, const u8 pend_key[32],
 *                                   MakoHashedAccEntry *out_ent) -> found (0|1) */
FN_BEGIN mako_trie_ccur_hacc_apply_hit
    ldr     x9, [x0, #CHACUR_HITS]
    ldr     x10, [x1, #CC_AENT_FOUND]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* hit */
    mov     x21, x4                          /* out_ent */
    mov     x22, x10                         /* found */
    add     x9, x9, #1
    str     x9, [x19, #CHACUR_HITS]
    stp     x22, x2, [x19, #CHACUR_HAS_POS]  /* has_pos=found, pending_op=op */
    add     x0, x19, #CHACUR_PEND_KEY
    mov     x1, x3
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    cbz     x22, .Lchah_ret
    mov     x0, x21
    add     x1, x20, #CC_AENT_VAL
    mov     x2, #HACC_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
    add     x0, x19, #CHACUR_POS_KEY
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lchah_ret:
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_ccur_hacc_apply_hit

/* i64 mako_trie_ccur_hacc_seek(MakoCachedHashedAccCursor *cur, const u8 key[32],
 *                              MakoHashedAccEntry *out_ent) -> 1|0|INVALID */
FN_BEGIN mako_trie_ccur_hacc_seek
    cbz     x0, .Lchask_inv_fast
    cbz     x1, .Lchask_inv_fast
    cbz     x2, .Lchask_inv_fast
    ldr     x9, [x0, #CHACUR_CACHE]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* key */
    mov     x21, x2                          /* out_ent */
    mov     x22, x9                          /* cache */
    cbz     x22, .Lchask_miss
    mov     x0, x22
    mov     x1, #CC_OP_SEEK
    mov     x2, x20
    bl      SYM(mako_trie_ccache_acc_find)
    cmp     x0, #0
    b.lt    .Lchask_miss
    ldr     x10, [x22, #CC_A_ENTS]
    add     x1, x10, x0, lsl #CC_AENT_SHIFT
    mov     x0, x19
    mov     x2, #CC_OP_SEEK
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_trie_ccur_hacc_apply_hit)
    b       .Lchask_ret
.Lchask_miss:
    str     xzr, [x19, #CHACUR_PEND_OP]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_hcur_acc_seek)
    mov     x23, x0
    str     x23, [x19, #CHACUR_HAS_POS]
    cbz     x23, .Lchask_cache_put
    add     x0, x19, #CHACUR_POS_KEY
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lchask_cache_put:
    cbz     x22, .Lchask_ret_miss
    ldr     x9, [x19, #CHACUR_MISSES]
    add     x9, x9, #1
    str     x9, [x19, #CHACUR_MISSES]
    mov     x0, x22
    mov     x1, #CC_OP_SEEK
    mov     x2, x20
    mov     x3, x23
    mov     x4, x21
    bl      SYM(mako_trie_ccache_acc_put)
.Lchask_ret_miss:
    mov     x0, x23
.Lchask_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lchask_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hacc_seek

/* i64 mako_trie_ccur_hacc_next_unpos(MakoCachedHashedAccCursor *cur,
 *                                    MakoHashedAccEntry *out_ent) -> 1|0 */
FN_BEGIN mako_trie_ccur_hacc_next_unpos
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_trie_ccur_hacc_sync)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_hcur_acc_next)
    mov     x21, x0
    str     x21, [x19, #CHACUR_HAS_POS]
    cbz     x21, .Lchanu_ret
    add     x0, x19, #CHACUR_POS_KEY
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lchanu_ret:
    mov     x0, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_ccur_hacc_next_unpos

/* i64 mako_trie_ccur_hacc_next(MakoCachedHashedAccCursor *cur,
 *                              MakoHashedAccEntry *out_ent) -> 1|0|INVALID */
FN_BEGIN mako_trie_ccur_hacc_next
    cbz     x0, .Lchan_inv_fast
    cbz     x1, .Lchan_inv_fast
    ldp     x9, x10, [x0, #CHACUR_CACHE]     /* x9=cache, x10=has_pos */
    ldr     x11, [x0, #CHACUR_PEND_OP]
    sub     sp, sp, #224
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64..#95]: old_key[32], [sp, #96..#223]: MakoHashedAccEntry tmp(128) */
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* out_ent */
    mov     x21, x9                          /* cache */
    mov     x22, x11                         /* old_pend_op */
    cbz     x10, .Lchan_unpos
    cbz     x21, .Lchan_unpos
    add     x0, sp, #64
    add     x1, x19, #CHACUR_POS_KEY
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, x21
    mov     x1, #CC_OP_NEXT
    add     x2, sp, #64
    bl      SYM(mako_trie_ccache_acc_find)
    cmp     x0, #0
    b.lt    .Lchan_miss
    ldr     x10, [x21, #CC_A_ENTS]
    add     x1, x10, x0, lsl #CC_AENT_SHIFT
    mov     x0, x19
    mov     x2, #CC_OP_NEXT
    add     x3, sp, #64
    mov     x4, x20
    bl      SYM(mako_trie_ccur_hacc_apply_hit)
    b       .Lchan_ret
.Lchan_miss:
    ldr     x9, [x19, #CHACUR_MISSES]
    add     x9, x9, #1
    str     x9, [x19, #CHACUR_MISSES]
    cbz     x22, .Lchan_inner
    str     xzr, [x19, #CHACUR_PEND_OP]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_trie_hcur_acc_seek)
.Lchan_inner:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_hcur_acc_next)
    mov     x23, x0
    str     x23, [x19, #CHACUR_HAS_POS]
    cbz     x23, .Lchan_put
    add     x0, x19, #CHACUR_POS_KEY
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lchan_put:
    mov     x0, x21
    mov     x1, #CC_OP_NEXT
    add     x2, sp, #64
    mov     x3, x23
    mov     x4, x20
    bl      SYM(mako_trie_ccache_acc_put)
    mov     x0, x23
    b       .Lchan_ret
.Lchan_unpos:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_ccur_hacc_next_unpos)
.Lchan_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #224
    ret
.Lchan_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hacc_next

/* i64 mako_trie_ccur_hacc_reset(MakoCachedHashedAccCursor *cur) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_hacc_reset
    cbz     x0, .Lchar_inv
    stp     xzr, xzr, [x0, #HACUR_BASE_POS]
    stp     xzr, xzr, [x0, #CHACUR_HAS_POS]
    mov     x0, #MAKO_OK
    ret
.Lchar_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hacc_reset

/* i64 mako_trie_ccur_hacc_flush(MakoCachedHashedAccCursor *cur) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_hacc_flush
    cbz     x0, .Lchaf_inv_fast
    ldr     x9, [x0, #CHACUR_CACHE]
    cbz     x9, .Lchaf_ok_fast
    ldp     x10, x11, [x0, #CHACUR_HITS]
    stp     xzr, xzr, [x0, #CHACUR_HITS]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x9
    mov     x1, x10
    mov     x2, x11
    bl      SYM(mako_trie_ccache_flush_counts)
    ldp     x29, x30, [sp], #16
    ret
.Lchaf_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lchaf_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hacc_flush

/* ============================================================================
 * Section 7: MakoCachedHashedStorCursor (sync, seek, next, is_empty, set_addr)
 * ============================================================================ */

/* i64 mako_trie_ccur_hstor_sync(MakoCachedHashedStorCursor *cur) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_hstor_sync
    cbz     x0, .Lchss_inv_fast
    ldr     x9, [x0, #CHSCUR_PEND_OP]
    cbz     x9, .Lchss_ok_fast
    sub     sp, sp, #160
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp, #32..#159]: MakoHashedStorEntry tmp(128) */
    mov     x19, x0
    mov     x20, x9
    str     xzr, [x19, #CHSCUR_PEND_OP]
    add     x1, x19, #CHSCUR_PEND_SLOT
    add     x2, sp, #32
    bl      SYM(mako_trie_hcur_stor_seek)
    cmp     x20, #CC_OP_NEXT
    b.ne    .Lchss_done
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_trie_hcur_stor_next)
.Lchss_done:
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #160
    ret
.Lchss_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lchss_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hstor_sync

/* u64 mako_trie_ccur_hstor_apply_hit(MakoCachedHashedStorCursor *cur, const MakoCcStorEnt *hit,
 *                                    u64 op, const u8 pend_slot[32],
 *                                    MakoHashedStorEntry *out_ent) -> found (0|1) */
FN_BEGIN mako_trie_ccur_hstor_apply_hit
    ldr     x9, [x0, #CHSCUR_HITS]
    ldr     x10, [x1, #CC_SENT_FOUND]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* hit */
    mov     x21, x4                          /* out_ent */
    mov     x22, x10                         /* found */
    add     x9, x9, #1
    str     x9, [x19, #CHSCUR_HITS]
    stp     x22, x2, [x19, #CHSCUR_HAS_POS]  /* has_pos=found, pending_op=op */
    add     x0, x19, #CHSCUR_PEND_SLOT
    mov     x1, x3
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    cbz     x22, .Lchsh_ret
    mov     x0, x21
    add     x1, x20, #CC_SENT_VAL
    mov     x2, #HSTOR_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
    add     x0, x19, #CHSCUR_POS_SLOT
    add     x1, x21, #HSTOR_ENT_SLOT
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lchsh_ret:
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_ccur_hstor_apply_hit

/* i64 mako_trie_ccur_hstor_seek(MakoCachedHashedStorCursor *cur, const u8 slot[32],
 *                               MakoHashedStorEntry *out_ent) -> 1|0|INVALID */
FN_BEGIN mako_trie_ccur_hstor_seek
    cbz     x0, .Lchssk_inv_fast
    cbz     x1, .Lchssk_inv_fast
    cbz     x2, .Lchssk_inv_fast
    ldr     x9, [x0, #CHSCUR_CACHE]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* slot */
    mov     x21, x2                          /* out_ent */
    mov     x22, x9                          /* cache */
    cbz     x22, .Lchssk_miss
    mov     x0, x22
    mov     x1, #CC_OP_SEEK
    add     x2, x19, #HSCUR_ADDR
    mov     x3, x20
    bl      SYM(mako_trie_ccache_stor_find)
    cmp     x0, #0
    b.lt    .Lchssk_miss
    ldr     x10, [x22, #CC_S_ENTS]
    add     x1, x10, x0, lsl #CC_SENT_SHIFT
    mov     x0, x19
    mov     x2, #CC_OP_SEEK
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_trie_ccur_hstor_apply_hit)
    b       .Lchssk_ret
.Lchssk_miss:
    str     xzr, [x19, #CHSCUR_PEND_OP]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_hcur_stor_seek)
    mov     x23, x0
    str     x23, [x19, #CHSCUR_HAS_POS]
    cbz     x23, .Lchssk_put
    add     x0, x19, #CHSCUR_POS_SLOT
    add     x1, x21, #HSTOR_ENT_SLOT
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lchssk_put:
    cbz     x22, .Lchssk_ret_miss
    ldr     x9, [x19, #CHSCUR_MISSES]
    add     x9, x9, #1
    str     x9, [x19, #CHSCUR_MISSES]
    mov     x0, x22
    mov     x1, #CC_OP_SEEK
    add     x2, x19, #HSCUR_ADDR
    mov     x3, x20
    mov     x4, x23
    mov     x5, x21
    bl      SYM(mako_trie_ccache_stor_put)
.Lchssk_ret_miss:
    mov     x0, x23
.Lchssk_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lchssk_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hstor_seek

/* i64 mako_trie_ccur_hstor_next_unpos(MakoCachedHashedStorCursor *cur,
 *                                     MakoHashedStorEntry *out_ent) -> 1|0 */
FN_BEGIN mako_trie_ccur_hstor_next_unpos
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_trie_ccur_hstor_sync)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_hcur_stor_next)
    mov     x21, x0
    str     x21, [x19, #CHSCUR_HAS_POS]
    cbz     x21, .Lchsnu_ret
    add     x0, x19, #CHSCUR_POS_SLOT
    add     x1, x20, #HSTOR_ENT_SLOT
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lchsnu_ret:
    mov     x0, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_ccur_hstor_next_unpos

/* i64 mako_trie_ccur_hstor_next(MakoCachedHashedStorCursor *cur,
 *                               MakoHashedStorEntry *out_ent) -> 1|0|INVALID */
FN_BEGIN mako_trie_ccur_hstor_next
    cbz     x0, .Lchsn_inv_fast
    cbz     x1, .Lchsn_inv_fast
    ldp     x9, x10, [x0, #CHSCUR_CACHE]     /* x9=cache, x10=has_pos */
    ldr     x11, [x0, #CHSCUR_PEND_OP]
    sub     sp, sp, #224
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64..#95]: old_slot[32], [sp, #96..#223]: MakoHashedStorEntry tmp(128) */
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* out_ent */
    mov     x21, x9                          /* cache */
    mov     x22, x11                         /* old_pend_op */
    cbz     x10, .Lchsn_unpos
    cbz     x21, .Lchsn_unpos
    add     x0, sp, #64
    add     x1, x19, #CHSCUR_POS_SLOT
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, x21
    mov     x1, #CC_OP_NEXT
    add     x2, x19, #HSCUR_ADDR
    add     x3, sp, #64
    bl      SYM(mako_trie_ccache_stor_find)
    cmp     x0, #0
    b.lt    .Lchsn_miss
    ldr     x10, [x21, #CC_S_ENTS]
    add     x1, x10, x0, lsl #CC_SENT_SHIFT
    mov     x0, x19
    mov     x2, #CC_OP_NEXT
    add     x3, sp, #64
    mov     x4, x20
    bl      SYM(mako_trie_ccur_hstor_apply_hit)
    b       .Lchsn_ret
.Lchsn_miss:
    ldr     x9, [x19, #CHSCUR_MISSES]
    add     x9, x9, #1
    str     x9, [x19, #CHSCUR_MISSES]
    cbz     x22, .Lchsn_inner
    str     xzr, [x19, #CHSCUR_PEND_OP]
    mov     x0, x19
    add     x1, sp, #64
    add     x2, sp, #96
    bl      SYM(mako_trie_hcur_stor_seek)
.Lchsn_inner:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_hcur_stor_next)
    mov     x23, x0
    str     x23, [x19, #CHSCUR_HAS_POS]
    cbz     x23, .Lchsn_put
    add     x0, x19, #CHSCUR_POS_SLOT
    add     x1, x20, #HSTOR_ENT_SLOT
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
.Lchsn_put:
    mov     x0, x21
    mov     x1, #CC_OP_NEXT
    add     x2, x19, #HSCUR_ADDR
    add     x3, sp, #64
    mov     x4, x23
    mov     x5, x20
    bl      SYM(mako_trie_ccache_stor_put)
    mov     x0, x23
    b       .Lchsn_ret
.Lchsn_unpos:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_ccur_hstor_next_unpos)
.Lchsn_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #224
    ret
.Lchsn_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hstor_next

/* i64 mako_trie_ccur_hstor_is_empty(MakoCachedHashedStorCursor *cur) -> 1|0|INVALID */
FN_BEGIN mako_trie_ccur_hstor_is_empty
    cbz     x0, .Lchse_inv_fast
    ldr     x9, [x0, #CHSCUR_CACHE]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                          /* cur */
    mov     x20, x9                          /* cache */
    cbz     x20, .Lchse_miss
    mov     x0, x20
    add     x1, x19, #HSCUR_ADDR
    bl      SYM(mako_trie_ccache_empty_find)
    cmp     x0, #0
    b.lt    .Lchse_miss
    ldr     x9, [x19, #CHSCUR_HITS]
    add     x9, x9, #1
    str     x9, [x19, #CHSCUR_HITS]
    ldr     x10, [x20, #CC_E_ENTS]
    add     x11, x10, x0, lsl #CC_EENT_SHIFT
    ldr     x0, [x11, #CC_EENT_EMPTY]
    b       .Lchse_ret
.Lchse_miss:
    mov     x0, x19
    bl      SYM(mako_trie_hcur_stor_is_empty)
    mov     x21, x0
    cbz     x20, .Lchse_ret_miss
    ldr     x9, [x19, #CHSCUR_MISSES]
    add     x9, x9, #1
    str     x9, [x19, #CHSCUR_MISSES]
    mov     x0, x20
    add     x1, x19, #HSCUR_ADDR
    mov     x2, x21
    bl      SYM(mako_trie_ccache_empty_put)
.Lchse_ret_miss:
    mov     x0, x21
.Lchse_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lchse_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hstor_is_empty

/* i64 mako_trie_ccur_hstor_set_addr(MakoCachedHashedStorCursor *cur,
 *                                   const u8 addr[32]) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_hstor_set_addr
    cbz     x0, .Lchsa_inv_fast
    cbz     x1, .Lchsa_inv_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_trie_hcur_stor_set_addr)
    stp     xzr, xzr, [x19, #CHSCUR_HAS_POS]
    mov     x0, #MAKO_OK
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lchsa_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hstor_set_addr

/* i64 mako_trie_ccur_hstor_reset(MakoCachedHashedStorCursor *cur) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_hstor_reset
    cbz     x0, .Lchsr_inv_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    add     x1, x19, #HSCUR_ADDR
    bl      SYM(mako_trie_hcur_stor_set_addr)
    stp     xzr, xzr, [x19, #CHSCUR_HAS_POS]
    mov     x0, #MAKO_OK
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lchsr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hstor_reset

/* i64 mako_trie_ccur_hstor_flush(MakoCachedHashedStorCursor *cur) -> OK|INVALID */
FN_BEGIN mako_trie_ccur_hstor_flush
    cbz     x0, .Lchsfl_inv_fast
    ldr     x9, [x0, #CHSCUR_CACHE]
    cbz     x9, .Lchsfl_ok_fast
    ldp     x10, x11, [x0, #CHSCUR_HITS]
    stp     xzr, xzr, [x0, #CHSCUR_HITS]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, x9
    mov     x1, x10
    mov     x2, x11
    bl      SYM(mako_trie_ccache_flush_counts)
    ldp     x29, x30, [sp], #16
    ret
.Lchsfl_ok_fast:
    mov     x0, #MAKO_OK
    ret
.Lchsfl_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_ccur_hstor_flush
