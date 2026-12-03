/* BranchNodeCompact intermediate trie-node codec, sorted cache, and nibble prefix cursor.
 *
 * Pure AArch64 assembly matching base/base AccountTrieHistory / StorageTrieHistory:
 *   - Reth BranchNodeCompact canonical wire codec:
 *       state_mask(BE16) || tree_mask(BE16) || hash_mask(BE16)
 *       || [root_hash(32)] || hashes[popcount(hash_mask) * 32]
 *   - Branchless 16-bit popcount and O(1) child hash lookup
 *   - Live MakoMpt iterative bounded-DFS BranchNodeCompact extractor (zero recursion)
 *   - Sorted (is_storage, addr_hash[32], StoredNibbles) cache with O(log N) binary search
 *   - Reth/Base TrieCursor (seek_exact, seek, next) over AccountTrie & StorageTrie scopes
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

    .text

/* u64 mako_trie_bnode_popcount16(u64 mask) -> 0..16.
 * Branchless SWAR population count of the low 16 bits of mask. */
FN_BEGIN mako_trie_bnode_popcount16
    and     w0, w0, #0xffff
    lsr     w1, w0, #1
    and     w1, w1, #0x55555555
    sub     w0, w0, w1
    and     w1, w0, #0x33333333
    lsr     w2, w0, #2
    and     w2, w2, #0x33333333
    add     w0, w1, w2
    add     w0, w0, w0, lsr #4
    and     w0, w0, #0x0f0f0f0f
    add     w0, w0, w0, lsr #8
    and     w0, w0, #0x1f
    ret
FN_END mako_trie_bnode_popcount16

/* i64 mako_trie_bnode_validate(const MakoBranchCompact *n) -> MAKO_OK or MAKO_ERR_INVALID.
 * Enforces tree_mask subset state_mask, hash_mask subset state_mask,
 * has_root_hash <= 1, and hash_count == popcount16(hash_mask). */
FN_BEGIN mako_trie_bnode_validate
    ldrh    w9, [x0, #BNODE_STATE_MASK]
    ldrh    w10, [x0, #BNODE_TREE_MASK]
    ldrh    w11, [x0, #BNODE_HASH_MASK]
    ldrb    w12, [x0, #BNODE_HAS_ROOT]
    ldrb    w13, [x0, #BNODE_HASH_COUNT]
    bic     w14, w10, w9
    cbnz    w14, .Lbnv_inv_fast
    bic     w14, w11, w9
    cbnz    w14, .Lbnv_inv_fast
    cmp     w12, #1
    b.hi    .Lbnv_inv_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x13
    mov     x0, x11
    bl      SYM(mako_trie_bnode_popcount16)
    cmp     x0, x19
    b.ne    .Lbnv_inv
    mov     x0, #MAKO_OK
    b       .Lbnv_ret
.Lbnv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbnv_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbnv_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_bnode_validate

/* i64 mako_trie_bnode_child_hash(const MakoBranchCompact *n, u64 nibble, u8 *out32) -> 1/0/err.
 * Copies 32B child hash when bit `nibble` is set in hash_mask; returns 1 present, 0 absent. */
FN_BEGIN mako_trie_bnode_child_hash
    cmp     x1, #16
    b.hs    .Lbnch_inv
    ldrh    w9, [x0, #BNODE_HASH_MASK]
    lsr     w10, w9, w1
    tst     w10, #1
    b.eq    .Lbnch_absent
    mov     w11, #1
    lsl     w11, w11, w1
    sub     w11, w11, #1
    and     w11, w9, w11
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    mov     x0, x11
    bl      SYM(mako_trie_bnode_popcount16)
    add     x1, x19, #BNODE_HASHES
    add     x1, x1, x0, lsl #5
    mov     x0, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, #1
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbnch_absent:
    mov     x0, #0
    ret
.Lbnch_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_bnode_child_hash

/* i64 mako_trie_bnode_encode(const MakoBranchCompact *n, u8 *out, u64 cap) -> wire_len or err.
 * Wire: state_mask(BE16) || tree_mask(BE16) || hash_mask(BE16) || [root(32)] || hashes[]. */
FN_BEGIN mako_trie_bnode_encode
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* node */
    mov     x20, x1                          /* out */
    mov     x21, x2                          /* cap */
    bl      SYM(mako_trie_bnode_validate)
    cbnz    x0, .Lbne_ret
    ldrb    w22, [x19, #BNODE_HAS_ROOT]      /* 0 or 1 */
    ldrb    w23, [x19, #BNODE_HASH_COUNT]    /* 0..16 */
    add     x9, x22, x23                     /* total 32B blocks */
    lsl     x9, x9, #5
    add     x24, x9, #BNODE_HDR_WIRE         /* total wire length 6..550 */
    cmp     x21, x24
    b.lo    .Lbne_bounds
    ldrh    w9, [x19, #BNODE_STATE_MASK]
    lsr     w10, w9, #8
    strb    w10, [x20, #0]
    strb    w9, [x20, #1]
    ldrh    w9, [x19, #BNODE_TREE_MASK]
    lsr     w10, w9, #8
    strb    w10, [x20, #2]
    strb    w9, [x20, #3]
    ldrh    w9, [x19, #BNODE_HASH_MASK]
    lsr     w10, w9, #8
    strb    w10, [x20, #4]
    strb    w9, [x20, #5]
    add     x21, x20, #BNODE_HDR_WIRE        /* cursor */
    cbz     x22, .Lbne_hashes
    mov     x0, x21
    add     x1, x19, #BNODE_ROOT_HASH
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x21, x21, #32
.Lbne_hashes:
    cbz     x23, .Lbne_ok
    mov     x0, x21
    add     x1, x19, #BNODE_HASHES
    lsl     x2, x23, #5
    bl      SYM(mako_trie_memcpy)
.Lbne_ok:
    mov     x0, x24
    b       .Lbne_ret
.Lbne_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbne_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_bnode_encode

/* i64 mako_trie_bnode_decode(const u8 *in, u64 len, MakoBranchCompact *out) -> MAKO_OK or err.
 * Decodes and validates Reth BranchNodeCompact wire bytes; rejects invalid masks/lengths. */
FN_BEGIN mako_trie_bnode_decode
    cmp     x1, #BNODE_HDR_WIRE
    b.lo    .Lbnd_inv_fast
    cmp     x1, #BNODE_MAX_WIRE
    b.hi    .Lbnd_inv_fast
    sub     x9, x1, #BNODE_HDR_WIRE
    tst     x9, #31
    b.ne    .Lbnd_inv_fast
    ldrb    w10, [x0, #0]
    ldrb    w11, [x0, #1]
    orr     w10, w11, w10, lsl #8            /* state_mask */
    ldrb    w11, [x0, #2]
    ldrb    w12, [x0, #3]
    orr     w11, w12, w11, lsl #8            /* tree_mask */
    ldrb    w12, [x0, #4]
    ldrb    w13, [x0, #5]
    orr     w12, w13, w12, lsl #8            /* hash_mask */
    bic     w14, w11, w10
    cbnz    w14, .Lbnd_inv_fast
    bic     w14, w12, w10
    cbnz    w14, .Lbnd_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* in */
    mov     x20, x2                          /* out */
    lsr     x21, x9, #5                      /* n32 = (len - 6) / 32 */
    mov     x22, x10                         /* state_mask */
    mov     x23, x11                         /* tree_mask */
    mov     x24, x12                         /* hash_mask */
    mov     x0, x24
    bl      SYM(mako_trie_bnode_popcount16)
    mov     x25, x0                          /* pc = hash_count */
    cmp     x21, x25
    b.lo    .Lbnd_inv
    sub     x26, x21, x25                    /* has_root = n32 - pc */
    cmp     x26, #1
    b.hi    .Lbnd_inv
    add     x19, x19, #BNODE_HDR_WIRE
    cbz     x26, .Lbnd_zero_root
    add     x0, x20, #BNODE_ROOT_HASH
    mov     x1, x19
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x19, x19, #32
    b       .Lbnd_copy_hashes
.Lbnd_zero_root:
    stp     xzr, xzr, [x20, #BNODE_ROOT_HASH]
    stp     xzr, xzr, [x20, #(BNODE_ROOT_HASH + 16)]
.Lbnd_copy_hashes:
    cbz     x25, .Lbnd_hdr
    add     x0, x20, #BNODE_HASHES
    mov     x1, x19
    lsl     x2, x25, #5
    bl      SYM(mako_trie_memcpy)
.Lbnd_hdr:
    strh    w22, [x20, #BNODE_STATE_MASK]
    strh    w23, [x20, #BNODE_TREE_MASK]
    strh    w24, [x20, #BNODE_HASH_MASK]
    strb    w26, [x20, #BNODE_HAS_ROOT]
    strb    w25, [x20, #BNODE_HASH_COUNT]
    str     xzr, [x20, #8]
    mov     x0, #MAKO_OK
    b       .Lbnd_ret
.Lbnd_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbnd_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbnd_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_bnode_decode

/* i64 mako_trie_nib_cmp(const u8 *a, u64 alen, const u8 *b, u64 blen) -> -1, 0, +1.
 * Lexicographic byte comparison for StoredNibbles (and fixed 32B hashes). */
FN_BEGIN mako_trie_nib_cmp
    cmp     x1, x3
    csel    x4, x1, x3, lo                   /* min_len */
    mov     x5, #0
.Lnc_loop:
    cmp     x5, x4
    b.hs    .Lnc_len
    ldrb    w6, [x0, x5]
    ldrb    w7, [x2, x5]
    cmp     w6, w7
    b.lo    .Lnc_lt
    b.hi    .Lnc_gt
    add     x5, x5, #1
    b       .Lnc_loop
.Lnc_len:
    cmp     x1, x3
    b.lo    .Lnc_lt
    b.hi    .Lnc_gt
    mov     x0, #0
    ret
.Lnc_lt:
    mov     x0, #-1
    ret
.Lnc_gt:
    mov     x0, #1
    ret
FN_END mako_trie_nib_cmp

/* void mako_trie_bcache_init(MakoBranchCache *c, MakoBranchCacheEntry *ents, u64 cap). */
FN_BEGIN mako_trie_bcache_init
    stp     x1, x2, [x0, #BC_ENTRIES]
    stp     xzr, xzr, [x0, #BC_LEN]
    ret
FN_END mako_trie_bcache_init

/* i64 mako_trie_bcache_entry_cmp(const MakoBranchCacheEntry *e, u64 is_stor,
 *                                const u8 *addr, const u8 *path, u64 plen) -> -1, 0, +1.
 * Total lexicographic order on (is_storage, addr_hash[32], path[0..plen)). */
FN_BEGIN mako_trie_bcache_entry_cmp
    ldr     x9, [x0, #BC_ENT_FLAGS]
    lsr     x9, x9, #1
    and     x9, x9, #1                       /* entry is_storage (0 or 1) */
    cmp     x1, #0
    cset    x10, ne                          /* target is_storage (0 or 1) */
    cmp     x9, x10
    b.lo    .Lbcec_lt
    b.hi    .Lbcec_gt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* entry */
    mov     x20, x3                          /* path */
    mov     x21, x4                          /* plen */
    mov     x22, x10                         /* is_storage */
    cbz     x22, .Lbcec_path
    add     x0, x19, #BC_ENT_ADDR
    mov     x1, #32
    mov     x3, #32
    bl      SYM(mako_trie_nib_cmp)
    cbnz    x0, .Lbcec_ret
.Lbcec_path:
    add     x0, x19, #BC_ENT_PATH
    ldr     x1, [x19, #BC_ENT_PLEN]
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_trie_nib_cmp)
.Lbcec_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lbcec_lt:
    mov     x0, #-1
    ret
.Lbcec_gt:
    mov     x0, #1
    ret
FN_END mako_trie_bcache_entry_cmp

/* u64 mako_trie_bcache_lower_bound(const MakoBranchCache *c, u64 is_stor,
 *                                  const u8 *addr, const u8 *path, u64 plen) -> idx 0..len.
 * O(log N) binary search returning smallest index with entries[idx] >= target. */
FN_BEGIN mako_trie_bcache_lower_bound
    ldr     x9, [x0, #BC_ENTRIES]
    ldr     x10, [x0, #BC_LEN]
    cbz     x10, .Lbclb_zero
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x9                          /* entries */
    mov     x20, x1                          /* is_stor */
    mov     x21, x2                          /* addr */
    mov     x22, x3                          /* path */
    mov     x23, x4                          /* plen */
    mov     x24, #0                          /* lo = 0 */
    mov     x25, x10                         /* hi = len */
.Lbclb_loop:
    cmp     x24, x25
    b.hs    .Lbclb_done
    sub     x9, x25, x24
    add     x26, x24, x9, lsr #1             /* mid = lo + (hi - lo) / 2 */
    add     x0, x19, x26, lsl #BC_ENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_trie_bcache_entry_cmp)
    tbnz    x0, #63, .Lbclb_raise            /* entry < target => lo = mid + 1 */
    mov     x25, x26                         /* hi = mid */
    b       .Lbclb_loop
.Lbclb_raise:
    add     x24, x26, #1
    b       .Lbclb_loop
.Lbclb_done:
    mov     x0, x24
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbclb_zero:
    mov     x0, #0
    ret
FN_END mako_trie_bcache_lower_bound

/* void mako_trie_bcache_write_entry(MakoBranchCacheEntry *dst, u64 is_stor, const u8 *addr,
 *                                   const u8 *path, u64 plen, const MakoBranchCompact *node). */
FN_BEGIN mako_trie_bcache_write_entry
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* dst */
    mov     x20, x1                          /* is_stor */
    mov     x21, x2                          /* addr */
    mov     x22, x3                          /* path */
    mov     x23, x4                          /* plen */
    mov     x24, x5                          /* node */
    cbz     x20, .Lbcwe_zero_addr
    add     x0, x19, #BC_ENT_ADDR
    mov     x1, x21
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    b       .Lbcwe_path
.Lbcwe_zero_addr:
    stp     xzr, xzr, [x19, #BC_ENT_ADDR]
    stp     xzr, xzr, [x19, #(BC_ENT_ADDR + 16)]
.Lbcwe_path:
    cbz     x23, .Lbcwe_node
    add     x0, x19, #BC_ENT_PATH
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
.Lbcwe_node:
    add     x0, x19, #BC_ENT_NODE
    mov     x1, x24
    mov     x2, #BNODE_SIZE
    bl      SYM(mako_trie_memcpy)
    cmp     x20, #0
    mov     x9, #BC_ENT_FLAG_LIVE
    mov     x10, #(BC_ENT_FLAG_LIVE | BC_ENT_FLAG_STORAGE)
    csel    x9, x10, x9, ne
    stp     x23, x9, [x19, #BC_ENT_PLEN]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_bcache_write_entry

/* i64 mako_trie_bcache_upsert(MakoBranchCache *c, u64 is_stor, const u8 *addr,
 *                             const u8 *path, u64 plen, const MakoBranchCompact *node) -> ok|err.
 * Maintains strict sorted order across (is_storage, addr_hash, path). */
FN_BEGIN mako_trie_bcache_upsert
    cmp     x4, #TRIE_MAX_NIBBLES
    b.hi    .Lbcu_inv_fast
    ldr     x9, [x0, #BC_ENTRIES]
    ldp     x10, x11, [x0, #BC_CAP]          /* x10=cap, x11=len */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* c */
    mov     x20, x1                          /* is_stor */
    mov     x21, x2                          /* addr */
    mov     x22, x3                          /* path */
    mov     x23, x4                          /* plen */
    mov     x24, x5                          /* node */
    mov     x25, x9                          /* entries */
    mov     x26, x10                         /* cap */
    mov     x27, x11                         /* len */
    mov     x0, x24
    bl      SYM(mako_trie_bnode_validate)
    cbnz    x0, .Lbcu_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_trie_bcache_lower_bound)
    mov     x28, x0                          /* idx */
    cmp     x28, x27
    b.hs    .Lbcu_insert
    add     x0, x25, x28, lsl #BC_ENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_trie_bcache_entry_cmp)
    cbnz    x0, .Lbcu_insert
    add     x0, x25, x28, lsl #BC_ENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_trie_bcache_write_entry)
    mov     x0, #MAKO_OK
    b       .Lbcu_ret
.Lbcu_insert:
    cmp     x27, x26
    b.hs    .Lbcu_full
    mov     x26, x27                         /* j = len (reuse x26) */
.Lbcu_shift:
    cmp     x26, x28
    b.ls    .Lbcu_place
    sub     x9, x26, #1
    add     x0, x25, x26, lsl #BC_ENT_SHIFT
    add     x1, x25, x9, lsl #BC_ENT_SHIFT
    mov     x2, #BC_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
    sub     x26, x26, #1
    b       .Lbcu_shift
.Lbcu_place:
    add     x0, x25, x28, lsl #BC_ENT_SHIFT
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_trie_bcache_write_entry)
    add     x27, x27, #1
    str     x27, [x19, #BC_LEN]
    mov     x0, #MAKO_OK
    b       .Lbcu_ret
.Lbcu_full:
    mov     x0, #MAKO_ERR_FULL
.Lbcu_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lbcu_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_bcache_upsert

/* i64 mako_trie_bcache_delete(MakoBranchCache *c, u64 is_stor, const u8 *addr,
 *                             const u8 *path, u64 plen) -> 1 deleted, 0 absent, or err. */
FN_BEGIN mako_trie_bcache_delete
    cmp     x4, #TRIE_MAX_NIBBLES
    b.hi    .Lbcd_inv_fast
    ldr     x9, [x0, #BC_ENTRIES]
    ldr     x10, [x0, #BC_LEN]
    cbz     x10, .Lbcd_absent_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* c */
    mov     x20, x9                          /* entries */
    mov     x21, x10                         /* len */
    mov     x22, x1                          /* is_stor */
    mov     x23, x2                          /* addr */
    mov     x24, x3                          /* path */
    mov     x25, x4                          /* plen */
    bl      SYM(mako_trie_bcache_lower_bound)
    mov     x26, x0                          /* idx */
    cmp     x26, x21
    b.hs    .Lbcd_absent
    add     x0, x20, x26, lsl #BC_ENT_SHIFT
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_trie_bcache_entry_cmp)
    cbnz    x0, .Lbcd_absent
    sub     x21, x21, #1                     /* new_len = len - 1 */
.Lbcd_shift:
    cmp     x26, x21
    b.hs    .Lbcd_commit
    add     x9, x26, #1
    add     x0, x20, x26, lsl #BC_ENT_SHIFT
    add     x1, x20, x9, lsl #BC_ENT_SHIFT
    mov     x2, #BC_ENT_SIZE
    bl      SYM(mako_trie_memcpy)
    add     x26, x26, #1
    b       .Lbcd_shift
.Lbcd_commit:
    str     x21, [x19, #BC_LEN]
    mov     x0, #1
    b       .Lbcd_ret
.Lbcd_absent:
    mov     x0, #0
.Lbcd_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lbcd_absent_fast:
    mov     x0, #0
    ret
.Lbcd_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_bcache_delete

/* u64 mako_trie_bnode_mpt_child_is_tree(const MakoMptNode *nodes, u64 max_nodes,
 *                                       const MakoMptNode *ch) -> 1 if subtree branch, else 0. */
FN_BEGIN mako_trie_bnode_mpt_child_is_tree
    ldrb    w9, [x2, #MPT_NODE_KIND]
    cmp     w9, #TRIE_NODE_BRANCH
    b.eq    .Lbmct_yes
    cmp     w9, #TRIE_NODE_EXT
    b.ne    .Lbmct_no
    ldr     w10, [x2, #MPT_NODE_CHILDREN]
    cmp     x10, x1
    b.hs    .Lbmct_no
    add     x11, x0, x10, lsl #9
    ldrb    w9, [x11, #MPT_NODE_KIND]
    cmp     w9, #TRIE_NODE_BRANCH
    b.ne    .Lbmct_no
.Lbmct_yes:
    mov     x0, #1
    ret
.Lbmct_no:
    mov     x0, #0
    ret
FN_END mako_trie_bnode_mpt_child_is_tree


/* i64 mako_trie_bnode_from_mpt(const MakoMpt *m, u64 node_idx, u64 is_root,
 *                              MakoBranchCompact *out) -> MAKO_OK or MAKO_ERR_INVALID.
 * Extracts Reth BranchNodeCompact masks and Keccak child hashes from a hashed MakoMpt branch. */
FN_BEGIN mako_trie_bnode_from_mpt
    ldp     x9, x10, [x0, #MPT_NODES_PTR]    /* x9=nodes, x10=max_nodes */
    cmp     x1, x10
    b.hs    .Lbfm_inv_fast
    add     x11, x9, x1, lsl #9              /* node ptr (MPT_NODE_SIZE=512) */
    ldrb    w12, [x11, #MPT_NODE_KIND]
    cmp     w12, #TRIE_NODE_BRANCH
    b.ne    .Lbfm_inv_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* mpt */
    mov     x20, x9                          /* nodes */
    mov     x21, x10                         /* max_nodes */
    mov     x22, x11                         /* branch node ptr */
    mov     x23, x3                          /* out */
    cmp     x2, #0
    cset    x24, ne                          /* has_root (0 or 1) */
    mov     x25, #0                          /* state_mask | (tree_mask<<16) | (hash_mask<<32) */
    mov     x26, #0                          /* hash_count */
    mov     x27, #0                          /* child nibble c = 0..15 */
.Lbfm_loop:
    cmp     x27, #16
    b.hs    .Lbfm_finish
    add     x9, x22, #MPT_NODE_CHILDREN
    ldr     w10, [x9, x27, lsl #2]           /* child idx (MPT_NULL=0xffffffff >= max_nodes) */
    cmp     x10, x21
    b.hs    .Lbfm_next
    add     x28, x20, x10, lsl #9            /* child node */
    mov     x0, x20
    mov     x1, x21
    mov     x2, x28
    bl      SYM(mako_trie_bnode_mpt_child_is_tree)
    mov     x11, #1
    lsl     x11, x11, x27                    /* bit = 1 << c */
    orr     x25, x25, x11                    /* state_mask |= bit */
    cbz     x0, .Lbfm_chk_hash
    orr     x25, x25, x11, lsl #16           /* tree_mask |= bit */
.Lbfm_chk_hash:
    ldrb    w12, [x28, #MPT_NODE_RLEN]
    cmp     w12, #TRIE_MAX_REF_BYTES         /* 33 => 0xa0 || hash[32] */
    b.ne    .Lbfm_next
    orr     x25, x25, x11, lsl #32           /* hash_mask |= bit */
    add     x0, x23, #BNODE_HASHES
    add     x0, x0, x26, lsl #5
    add     x1, x28, #(MPT_NODE_REF + 1)
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    add     x26, x26, #1
.Lbfm_next:
    add     x27, x27, #1
    b       .Lbfm_loop
.Lbfm_finish:
    cbz     x24, .Lbfm_zero_root
    add     x0, x23, #BNODE_ROOT_HASH
    add     x1, x19, #MPT_CACHED_ROOT
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    b       .Lbfm_hdr
.Lbfm_zero_root:
    stp     xzr, xzr, [x23, #BNODE_ROOT_HASH]
    stp     xzr, xzr, [x23, #(BNODE_ROOT_HASH + 16)]
.Lbfm_hdr:
    strh    w25, [x23, #BNODE_STATE_MASK]
    lsr     x9, x25, #16
    strh    w9, [x23, #BNODE_TREE_MASK]
    lsr     x9, x25, #32
    strh    w9, [x23, #BNODE_HASH_MASK]
    strb    w24, [x23, #BNODE_HAS_ROOT]
    strb    w26, [x23, #BNODE_HASH_COUNT]
    str     xzr, [x23, #8]
    mov     x0, #MAKO_OK
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lbfm_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_bnode_from_mpt

/* i64 mako_trie_bcache_dfs_enter(const MakoMpt *m, u64 idx, u8 *cur_path,
 *                                u64 *io_plen, u64 *out_bidx) -> 1 branch, 0 skip.
 * Steps through an optional EXT node (appending its nibbles to cur_path) to reach a BRANCH. */
FN_BEGIN mako_trie_bcache_dfs_enter
    ldp     x9, x10, [x0, #MPT_NODES_PTR]
    cmp     x1, x10
    b.hs    .Lbde_skip_fast
    add     x11, x9, x1, lsl #9
    ldrb    w12, [x11, #MPT_NODE_KIND]
    cmp     w12, #TRIE_NODE_BRANCH
    b.eq    .Lbde_branch_fast
    cmp     w12, #TRIE_NODE_EXT
    b.ne    .Lbde_skip_fast
    ldrb    w13, [x11, #MPT_NODE_KLEN]       /* ext key len */
    ldr     x14, [x3]                        /* plen */
    cmp     x13, #TRIE_MAX_NIBBLES
    b.hi    .Lbde_skip_fast
    cmp     x14, #TRIE_MAX_NIBBLES
    b.hi    .Lbde_skip_fast
    add     x15, x14, x13
    cmp     x15, #TRIE_MAX_NIBBLES
    b.hi    .Lbde_skip_fast
    ldr     w16, [x11, #MPT_NODE_CHILDREN]   /* ext->children[0] */
    cmp     x16, x10
    b.hs    .Lbde_skip_fast
    add     x17, x9, x16, lsl #9
    ldrb    w12, [x17, #MPT_NODE_KIND]
    cmp     w12, #TRIE_NODE_BRANCH
    b.ne    .Lbde_skip_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x3                          /* io_plen */
    mov     x20, x4                          /* out_bidx */
    mov     x21, x15                         /* new_plen */
    mov     x22, x16                         /* branch idx */
    cbz     x13, .Lbde_commit
    add     x0, x2, x14
    add     x1, x11, #MPT_NODE_KEY
    mov     x2, x13
    bl      SYM(mako_trie_memcpy)
.Lbde_commit:
    str     x21, [x19]
    str     x22, [x20]
    mov     x0, #1
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbde_branch_fast:
    str     x1, [x4]
    mov     x0, #1
    ret
.Lbde_skip_fast:
    mov     x0, #0
    ret
FN_END mako_trie_bcache_dfs_enter

/* i64 mako_trie_bcache_emit_branch(MakoBranchCache *c, const MakoMpt *m, u64 node_idx,
 *                                  u64 is_root, u64 is_stor, const u8 *addr,
 *                                  const u8 *path, u64 plen) -> MAKO_OK or err. */
FN_BEGIN mako_trie_bcache_emit_branch
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..#639]: tmp MakoBranchCompact (576B) */
    mov     x19, x0                          /* cache */
    mov     x20, x4                          /* is_stor */
    mov     x21, x5                          /* addr */
    mov     x22, x6                          /* path */
    mov     x23, x7                          /* plen */
    mov     x0, x1                           /* m */
    mov     x1, x2                           /* node_idx */
    mov     x2, x3                           /* is_root */
    add     x3, sp, #64
    bl      SYM(mako_trie_bnode_from_mpt)
    cbnz    x0, .Lbceb_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    add     x5, sp, #64
    bl      SYM(mako_trie_bcache_upsert)
.Lbceb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_trie_bcache_emit_branch

/* i64 mako_trie_bcache_dfs_init_root(MakoBranchCache *c, MakoMpt *m, u64 is_stor,
 *                                    const u8 *addr, u8 *cur_path, u8 *frame0) -> 1|0|err.
 * Hashes m, locates the top-most branch node (skipping a root EXT), emits it, and fills frame0. */
FN_BEGIN mako_trie_bcache_dfs_init_root
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: root_buf[32], [sp,#96]: io_plen, [sp,#104]: out_bidx */
    mov     x19, x0                          /* cache */
    mov     x20, x1                          /* mpt */
    mov     x21, x2                          /* is_stor */
    mov     x22, x3                          /* addr */
    mov     x23, x4                          /* cur_path */
    mov     x24, x5                          /* frame0 */
    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_mpt_root)
    cbnz    x0, .Lbdir_ret
    ldr     x9, [x20, #MPT_MAX_NODES]
    ldr     x1, [x20, #MPT_ROOT_IDX]
    cmp     x1, x9
    b.hs    .Lbdir_empty
    str     xzr, [sp, #96]                   /* io_plen = 0 */
    mov     x0, x20
    mov     x2, x23
    add     x3, sp, #96
    add     x4, sp, #104
    bl      SYM(mako_trie_bcache_dfs_enter)
    cbz     x0, .Lbdir_empty
    ldr     x2, [sp, #104]
    ldr     x7, [sp, #96]
    cmp     x7, #0
    cset    x3, eq                           /* is_root = (plen == 0) */
    mov     x0, x19
    mov     x1, x20
    mov     x4, x21
    mov     x5, x22
    mov     x6, x23
    bl      SYM(mako_trie_bcache_emit_branch)
    cbnz    x0, .Lbdir_ret
    ldr     x9, [sp, #104]
    ldr     w10, [sp, #96]
    str     x9, [x24, #0]
    str     wzr, [x24, #8]
    str     w10, [x24, #12]
    mov     x0, #1
    b       .Lbdir_ret
.Lbdir_empty:
    mov     x0, #0
.Lbdir_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_trie_bcache_dfs_init_root

/* i64 mako_trie_bcache_extract_mpt(MakoBranchCache *c, MakoMpt *m, u64 is_stor,
 *                                  const u8 *addr) -> extracted_count or err.
 * Hashes MakoMpt and iteratively extracts all BranchNodeCompact nodes in sorted DFS order.
 * Frame: [sp,#96..#159] path[64], [sp,#160..#1199] dfs[65], [sp,#1200] plen, [sp,#1208] bidx. */
FN_BEGIN mako_trie_bcache_extract_mpt
    sub     sp, sp, #1216
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                          /* cache */
    mov     x20, x1                          /* mpt */
    mov     x21, x2                          /* is_stor */
    mov     x22, x3                          /* addr */
    add     x4, sp, #96
    add     x5, sp, #160
    bl      SYM(mako_trie_bcache_dfs_init_root)
    cmp     x0, #1
    b.ne    .Lbex_ret                        /* 0 (empty) or < 0 (err) */
    ldp     x23, x24, [x20, #MPT_NODES_PTR]  /* x23=nodes, x24=max_nodes */
    mov     x25, #1                          /* sp_depth = 1 */
    mov     x26, #1                          /* extracted = 1 */
    add     x27, x24, x24, lsl #4            /* fuel = 17 * max_nodes + 65 */
    add     x27, x27, #65
.Lbex_loop:
    cbz     x25, .Lbex_done
    cbz     x27, .Lbex_done
    sub     x27, x27, #1
    sub     x9, x25, #1
    add     x10, sp, #160
    add     x28, x10, x9, lsl #4             /* top frame ptr */
    ldr     w11, [x28, #8]                   /* next_child */
    cmp     w11, #16
    b.hs    .Lbex_pop
    add     w12, w11, #1
    str     w12, [x28, #8]
    ldr     x13, [x28, #0]                   /* node_idx */
    cmp     x13, x24
    b.hs    .Lbex_loop
    add     x14, x23, x13, lsl #9
    add     x14, x14, #MPT_NODE_CHILDREN
    ldr     w1, [x14, x11, lsl #2]           /* child_idx */
    cmp     x1, x24
    b.hs    .Lbex_loop
    ldr     w15, [x28, #12]                  /* saved_plen */
    cmp     x15, #TRIE_MAX_NIBBLES
    b.hs    .Lbex_loop
    cmp     x25, #TRIE_MAX_DEPTH
    b.hs    .Lbex_loop
    add     x9, sp, #96
    strb    w11, [x9, x15]                   /* cur_path[saved_plen] = c */
    add     x15, x15, #1
    str     x15, [sp, #1200]                 /* io_plen = saved_plen + 1 */
    mov     x0, x20
    add     x2, sp, #96
    add     x3, sp, #1200
    add     x4, sp, #1208
    bl      SYM(mako_trie_bcache_dfs_enter)
    cbz     x0, .Lbex_loop
    ldr     x2, [sp, #1208]
    ldr     x7, [sp, #1200]
    mov     x0, x19
    mov     x1, x20
    mov     x3, #0
    mov     x4, x21
    mov     x5, x22
    add     x6, sp, #96
    bl      SYM(mako_trie_bcache_emit_branch)
    cbnz    x0, .Lbex_ret
    ldr     x9, [sp, #1208]
    ldr     w10, [sp, #1200]
    add     x11, sp, #160
    add     x11, x11, x25, lsl #4
    lsl     x10, x10, #32                    /* next_child=0 | (saved_plen << 32) */
    stp     x9, x10, [x11, #0]
    add     x25, x25, #1
    add     x26, x26, #1
    b       .Lbex_loop
.Lbex_pop:
    sub     x25, x25, #1
    b       .Lbex_loop
.Lbex_done:
    mov     x0, x26
.Lbex_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #1216
    ret
FN_END mako_trie_bcache_extract_mpt

/* void mako_trie_cursor_init(MakoTrieCursor *cur, const MakoBranchCache *c,
 *                            u64 is_stor, const u8 *addr). */
FN_BEGIN mako_trie_cursor_init
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* cache */
    cmp     x2, #0
    cset    x21, ne                          /* is_stor (0 or 1) */
    mov     x22, x3                          /* addr */
    cbz     x21, .Ltci_acct
    add     x0, x19, #TCUR_ADDR
    mov     x1, x22
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, x20
    mov     x1, #1
    add     x2, x19, #TCUR_ADDR
    add     x3, x19, #TCUR_ADDR              /* dummy non-null ptr for plen=0 */
    mov     x4, #0
    bl      SYM(mako_trie_bcache_lower_bound)
    b       .Ltci_store
.Ltci_acct:
    stp     xzr, xzr, [x19, #TCUR_ADDR]
    stp     xzr, xzr, [x19, #(TCUR_ADDR + 16)]
    mov     x0, #0
.Ltci_store:
    stp     x20, x0, [x19, #TCUR_CACHE]      /* cache, pos */
    stp     x21, xzr, [x19, #TCUR_IS_STORAGE]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_cursor_init

/* u64 mako_trie_cursor_in_scope(const MakoTrieCursor *cur, const MakoBranchCacheEntry *e) -> 0|1.
 * Returns 1 iff entry matches cursor's (is_storage, addr_hash) scope. */
FN_BEGIN mako_trie_cursor_in_scope
    ldr     x9, [x0, #TCUR_IS_STORAGE]
    ldr     x10, [x1, #BC_ENT_FLAGS]
    lsr     x10, x10, #1
    and     x10, x10, #1
    cmp     x9, x10
    b.ne    .Ltcis_no
    cbz     x9, .Ltcis_yes
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #TCUR_ADDR
    add     x1, x1, #BC_ENT_ADDR
    bl      SYM(mako_trie_eq32)
    ldp     x29, x30, [sp], #16
    ret
.Ltcis_yes:
    mov     x0, #1
    ret
.Ltcis_no:
    mov     x0, #0
    ret
FN_END mako_trie_cursor_in_scope

/* i64 mako_trie_cursor_seek_exact(MakoTrieCursor *cur, const u8 *path, u64 plen,
 *                                 const MakoBranchCacheEntry **out_ent) -> 1|0|err. */
FN_BEGIN mako_trie_cursor_seek_exact
    cmp     x2, #TRIE_MAX_NIBBLES
    b.hi    .Ltcse_inv_fast
    ldr     x9, [x0, #TCUR_CACHE]
    ldr     x10, [x0, #TCUR_IS_STORAGE]
    ldr     x11, [x9, #BC_ENTRIES]
    ldr     x12, [x9, #BC_LEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* path */
    mov     x21, x2                          /* plen */
    mov     x22, x3                          /* out_ent */
    mov     x23, x10                         /* is_stor */
    mov     x24, x11                         /* entries */
    mov     x25, x12                         /* len */
    mov     x0, x9
    mov     x1, x23
    add     x2, x19, #TCUR_ADDR
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_trie_bcache_lower_bound)
    mov     x26, x0                          /* idx */
    cmp     x26, x25
    b.hs    .Ltcse_no
    add     x0, x24, x26, lsl #BC_ENT_SHIFT
    mov     x1, x23
    add     x2, x19, #TCUR_ADDR
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_trie_bcache_entry_cmp)
    cbnz    x0, .Ltcse_no
    add     x9, x24, x26, lsl #BC_ENT_SHIFT
    str     x9, [x22]
    add     x26, x26, #1
    str     x26, [x19, #TCUR_POS]
    mov     x0, #1
    b       .Ltcse_ret
.Ltcse_no:
    str     x26, [x19, #TCUR_POS]
    mov     x0, #0
.Ltcse_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Ltcse_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_cursor_seek_exact

/* i64 mako_trie_cursor_seek(MakoTrieCursor *cur, const u8 *path, u64 plen,
 *                           const MakoBranchCacheEntry **out_ent) -> 1 found, 0 exhausted, err. */
FN_BEGIN mako_trie_cursor_seek
    cmp     x2, #TRIE_MAX_NIBBLES
    b.hi    .Ltcs_inv_fast
    ldr     x9, [x0, #TCUR_CACHE]
    ldr     x10, [x0, #TCUR_IS_STORAGE]
    ldr     x11, [x9, #BC_ENTRIES]
    ldr     x12, [x9, #BC_LEN]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                          /* cur */
    mov     x20, x3                          /* out_ent */
    mov     x21, x11                         /* entries */
    mov     x22, x12                         /* len */
    mov     x0, x9
    mov     x3, x1                           /* path */
    mov     x4, x2                           /* plen */
    mov     x1, x10                          /* is_stor */
    add     x2, x19, #TCUR_ADDR
    bl      SYM(mako_trie_bcache_lower_bound)
    mov     x23, x0                          /* idx */
    cmp     x23, x22
    b.hs    .Ltcs_end
    add     x24, x21, x23, lsl #BC_ENT_SHIFT
    mov     x0, x19
    mov     x1, x24
    bl      SYM(mako_trie_cursor_in_scope)
    cbz     x0, .Ltcs_end
    str     x24, [x20]
    add     x23, x23, #1
    str     x23, [x19, #TCUR_POS]
    mov     x0, #1
    b       .Ltcs_ret
.Ltcs_end:
    str     x22, [x19, #TCUR_POS]
    mov     x0, #0
.Ltcs_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Ltcs_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_cursor_seek

/* i64 mako_trie_cursor_next(MakoTrieCursor *cur, const MakoBranchCacheEntry **out_ent) -> 1|0. */
FN_BEGIN mako_trie_cursor_next
    ldp     x9, x10, [x0, #TCUR_CACHE]       /* x9=cache, x10=pos */
    ldr     x11, [x9, #BC_ENTRIES]
    ldr     x12, [x9, #BC_LEN]
    cmp     x10, x12
    b.hs    .Ltcn_end_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          /* cur */
    mov     x20, x1                          /* out_ent */
    mov     x21, x10                         /* pos */
    add     x22, x11, x10, lsl #BC_ENT_SHIFT /* entry ptr */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_trie_cursor_in_scope)
    cbz     x0, .Ltcn_end
    str     x22, [x20]
    add     x21, x21, #1
    str     x21, [x19, #TCUR_POS]
    mov     x0, #1
    b       .Ltcn_ret
.Ltcn_end:
    mov     x0, #0
.Ltcn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ltcn_end_fast:
    mov     x0, #0
    ret
FN_END mako_trie_cursor_next
