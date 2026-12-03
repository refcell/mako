/* Dynamic mutable MPT arena core: init, slab alloc/free, lookup (get), and incremental root.
 *
 * Zero heap allocation, zero recursion (bounded iterative stack depth <= 65 nibbles),
 * O(1) node freelist reclamation, TigerStyle bounds checks on all arena indices, and
 * dirty-bit incremental Keccak-256 hashing.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

/* void mako_mpt_init(MakoMpt *m, MakoMptNode *nodes, u64 max_nodes). */
FN_BEGIN mako_mpt_init
    stp     x1, x2, [x0, #MPT_NODES_PTR]
    mov     x3, #MPT_NULL
    stp     xzr, x3, [x0, #MPT_USED_NODES]
    stp     x3, xzr, [x0, #MPT_FREE_HEAD]
    stp     xzr, xzr, [x0, #MPT_COUNT]
    ret
FN_END mako_mpt_init

/* u64 mako_mpt_avail_nodes(const MakoMpt *m) -> free_count + (max_nodes - used_nodes). */
FN_BEGIN mako_mpt_avail_nodes
    ldp     x1, x2, [x0, #MPT_MAX_NODES]
    ldr     x3, [x0, #MPT_FREE_COUNT]
    sub     x1, x1, x2
    add     x0, x1, x3
    ret
FN_END mako_mpt_avail_nodes

/* i64 mako_mpt_alloc_node(MakoMpt *m, u64 kind) -> node_idx (>=0) or MAKO_ERR_FULL.
 * Pops from freelist if valid (< max_nodes), else bumps used_nodes. Initializes children=-1. */
FN_BEGIN mako_mpt_alloc_node
    ldp     x2, x5, [x0, #MPT_NODES_PTR]     /* x2=nodes_ptr, x5=max_nodes */
    ldr     x3, [x0, #MPT_FREE_HEAD]
    cmp     x3, x5
    b.hs    .Lma_bump
    add     x4, x2, x3, lsl #9               /* node ptr = nodes + idx * 384 */
    ldrsw   x6, [x4, #MPT_NODE_CHILDREN]
    ldr     x7, [x0, #MPT_FREE_COUNT]
    cmp     x7, #0
    cset    x8, ne
    sub     x7, x7, x8
    stp     x6, x7, [x0, #MPT_FREE_HEAD]
    b       .Lma_init_node
.Lma_bump:
    ldr     x6, [x0, #MPT_USED_NODES]
    cmp     x6, x5
    b.hs    .Lma_full
    mov     x3, x6
    add     x6, x6, #1
    str     x6, [x0, #MPT_USED_NODES]
    add     x4, x2, x3, lsl #9
.Lma_init_node:
    strb    w1, [x4, #MPT_NODE_KIND]
    strb    wzr, [x4, #MPT_NODE_KLEN]
    mov     w7, #1
    strb    w7, [x4, #MPT_NODE_DIRTY]
    strb    wzr, [x4, #MPT_NODE_RLEN]
    str     wzr, [x4, #MPT_NODE_VLEN]
    mov     x7, #-1
    stp     x7, x7, [x4, #(MPT_NODE_CHILDREN + 0)]
    stp     x7, x7, [x4, #(MPT_NODE_CHILDREN + 16)]
    stp     x7, x7, [x4, #(MPT_NODE_CHILDREN + 32)]
    stp     x7, x7, [x4, #(MPT_NODE_CHILDREN + 48)]
    mov     x0, x3
    ret
.Lma_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_mpt_alloc_node

/* void mako_mpt_free_node(MakoMpt *m, i64 idx).
 * Returns node idx (if 0 <= idx < max_nodes) to the O(1) arena freelist. */
FN_BEGIN mako_mpt_free_node
    ldp     x2, x6, [x0, #MPT_NODES_PTR]     /* x2=nodes_ptr, x6=max_nodes */
    cmp     x1, x6
    b.hs    .Lmf_done
    add     x3, x2, x1, lsl #9
    ldp     x4, x5, [x0, #MPT_FREE_HEAD]
    strb    wzr, [x3, #MPT_NODE_KIND]
    str     w4, [x3, #MPT_NODE_CHILDREN]
    add     x5, x5, #1
    stp     x1, x5, [x0, #MPT_FREE_HEAD]
.Lmf_done:
    ret
FN_END mako_mpt_free_node

/* void mako_mpt_set_link(MakoMpt *m, i64 parent_idx, u64 slot, i64 child_idx).
 * Updates root_idx (if parent_idx < 0) or nodes[parent_idx].children[slot] = child_idx. */
FN_BEGIN mako_mpt_set_link
    tbnz    x1, #63, .Lmsl_root
    ldp     x4, x5, [x0, #MPT_NODES_PTR]
    cmp     x1, x5
    b.hs    .Lmsl_done
    cmp     x2, #16
    b.hs    .Lmsl_done
    add     x4, x4, x1, lsl #9
    add     x4, x4, #MPT_NODE_CHILDREN
    str     w3, [x4, x2, lsl #2]
.Lmsl_done:
    ret
.Lmsl_root:
    str     x3, [x0, #MPT_ROOT_IDX]
    ret
FN_END mako_mpt_set_link

/* void mako_mpt_mark_dirty(MakoMpt *m, u64 walk_len).
 * Clears root_valid and marks walk_nodes[0..walk_len) dirty (walk_len <= 65). */
FN_BEGIN mako_mpt_mark_dirty
    str     xzr, [x0, #MPT_ROOT_VALID]
    ldp     x2, x8, [x0, #MPT_NODES_PTR]     /* x2=nodes_ptr, x8=max_nodes */
    mov     x3, #MPT_WALK_NODES
    add     x3, x0, x3
    mov     x4, #0
    mov     w5, #1
.Lmmd_loop:
    cmp     x4, x1
    b.hs    .Lmmd_done
    ldr     x6, [x3, x4, lsl #3]
    cmp     x6, x8
    b.hs    .Lmmd_next
    add     x7, x2, x6, lsl #9
    strb    w5, [x7, #MPT_NODE_DIRTY]
.Lmmd_next:
    add     x4, x4, #1
    b       .Lmmd_loop
.Lmmd_done:
    ret
FN_END mako_mpt_mark_dirty

/* i64 mako_mpt_make_leaf(MakoMpt *m, const u8 *nibs, u64 nlen,
 *                        const u8 *val, u64 vlen) -> node_idx or err. */
FN_BEGIN mako_mpt_make_leaf
    cmp     x2, #TRIE_MAX_NIBBLES
    b.hi    .Lmml_invalid_fast
    cmp     x4, #MPT_NODE_MAX_VAL
    b.hi    .Lmml_bounds_fast
    ldr     x9, [x0, #MPT_NODES_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x9
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x1, #TRIE_NODE_LEAF
    bl      SYM(mako_mpt_alloc_node)
    tbnz    x0, #63, .Lmml_ret
    mov     x24, x0
    add     x25, x19, x24, lsl #9
    add     x0, x25, #MPT_NODE_KEY
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    add     x0, x25, #MPT_NODE_VAL
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
    mov     x0, x24
    mov     x1, x25
    mov     x2, x21
    mov     x3, x23
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    strb    w2, [x1, #MPT_NODE_KLEN]
    str     w3, [x1, #MPT_NODE_VLEN]
    ret
.Lmml_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lmml_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lmml_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mpt_make_leaf

/* i64 mako_mpt_copy_node_val(const MakoMptNode *node, u8 *out_val, u64 out_cap) -> vlen|err. */
FN_BEGIN mako_mpt_copy_node_val
    ldr     w3, [x0, #MPT_NODE_VLEN]
    cbz     w3, .Lmcnv_nf
    cmp     w3, #MPT_NODE_MAX_VAL
    b.hi    .Lmcnv_nf
    cmp     x2, x3
    b.lo    .Lmcnv_bounds
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x4, x0, #MPT_NODE_VAL
    mov     x0, x1
    mov     x1, x4
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    ldp     x29, x30, [sp], #16
    ret
.Lmcnv_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lmcnv_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mpt_copy_node_val

/* u64 mako_mpt_match_node_key(const MakoMptNode *node, const u8 *nibs, u64 rem_len, u64 exact).
 * Returns 1 if node->key matches nibs[0..klen) (and rem_len == klen if exact!=0), else 0. */
FN_BEGIN mako_mpt_match_node_key
    ldrb    w4, [x0, #MPT_NODE_KLEN]
    cmp     w4, #TRIE_MAX_NIBBLES
    b.hi    .Lmmnk_no
    cbnz    x3, .Lmmnk_exact
    cmp     x2, x4
    b.lo    .Lmmnk_no
    b       .Lmmnk_cmp
.Lmmnk_exact:
    cmp     x2, x4
    b.ne    .Lmmnk_no
.Lmmnk_cmp:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x4
    add     x0, x0, #MPT_NODE_KEY
    mov     x2, x1
    mov     x1, x19
    mov     x3, x19
    bl      SYM(mako_trie_common_prefix)
    cmp     x0, x19
    cset    x0, eq
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lmmnk_no:
    mov     x0, #0
    ret
FN_END mako_mpt_match_node_key

/* void mako_mpt_push_walk(MakoMpt *m, u64 walk_len, i64 node_idx, u64 nib).
 * Records (node_idx, nib) at walk_nodes[walk_len] and walk_nibs[walk_len] (walk_len < 65). */
FN_BEGIN mako_mpt_push_walk
    mov     x4, #MPT_WALK_NODES
    add     x4, x0, x4
    str     x2, [x4, x1, lsl #3]
    mov     x4, #MPT_WALK_NIBS
    add     x4, x0, x4
    strb    w3, [x4, x1]
    ret
FN_END mako_mpt_push_walk

/* i64 mako_mpt_get(const MakoMpt *m, const u8 *key, u64 klen,
 *                  u8 *out_val, u64 out_cap) -> val_len or MAKO_ERR_NOT_FOUND / err. */
FN_BEGIN mako_mpt_get
    cmp     x2, #TRIE_MAX_KEY_BYTES
    b.hi    .Lmg_invalid_fast
    ldp     x9, x10, [x0, #MPT_NODES_PTR]    /* x9=nodes_ptr, x10=max_nodes */
    ldr     x11, [x0, #MPT_ROOT_IDX]
    cmp     x11, x10
    b.hs    .Lmg_not_found_fast
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    /* [sp, #96..#159]: 64B unpacked nibbles */
    mov     x19, x9                  /* nodes_ptr */
    mov     x27, x10                 /* max_nodes */
    mov     x20, x3                  /* out_val */
    mov     x21, x4                  /* out_cap */
    mov     x23, x11                 /* cur_idx */
    mov     x24, #0                  /* depth = 0 */
    mov     x25, #65                 /* fuel <= 65 */
    add     x0, sp, #96
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x22, x0                  /* nib_len (0..64) */
.Lmg_loop:
    cmp     x23, x27
    b.hs    .Lmg_not_found
    cbz     x25, .Lmg_not_found
    sub     x25, x25, #1
    add     x26, x19, x23, lsl #9
    ldrb    w9, [x26, #MPT_NODE_KIND]
    cmp     w9, #TRIE_NODE_BRANCH
    b.eq    .Lmg_branch
    cmp     w9, #TRIE_NODE_LEAF
    b.eq    .Lmg_leaf
    cmp     w9, #TRIE_NODE_EXT
    b.ne    .Lmg_not_found
    mov     x0, x26
    add     x1, sp, #96
    add     x1, x1, x24
    sub     x2, x22, x24
    mov     x3, #0
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Lmg_not_found
    ldrb    w10, [x26, #MPT_NODE_KLEN]
    add     x24, x24, x10
    ldrsw   x23, [x26, #MPT_NODE_CHILDREN]
    b       .Lmg_loop
.Lmg_branch:
    cmp     x24, x22
    b.eq    .Lmg_copy_val
    add     x9, sp, #96
    ldrb    w10, [x9, x24]
    and     w10, w10, #15
    add     x24, x24, #1
    add     x11, x26, #MPT_NODE_CHILDREN
    ldrsw   x23, [x11, x10, lsl #2]
    b       .Lmg_loop
.Lmg_leaf:
    mov     x0, x26
    add     x1, sp, #96
    add     x1, x1, x24
    sub     x2, x22, x24
    mov     x3, #1
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Lmg_not_found
.Lmg_copy_val:
    mov     x0, x26
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_mpt_copy_node_val)
    b       .Lmg_ret
.Lmg_not_found:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lmg_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Lmg_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lmg_not_found_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_mpt_get

/* void mako_mpt_fill_one_slot(MakoBranchSlot *dst, const MakoMptNode *nodes,
 *                             u64 max_nodes, i64 child_idx). */
FN_BEGIN mako_mpt_fill_one_slot
    cmp     x3, x2
    b.hs    .Lmfos_empty
    add     x4, x1, x3, lsl #9
    ldrb    w5, [x4, #MPT_NODE_RLEN]
    cmp     w5, #TRIE_MAX_REF_BYTES
    b.hi    .Lmfos_empty
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x5
    add     x0, x0, #TRIE_SLOT_DATA
    add     x1, x4, #MPT_NODE_REF
    mov     x2, x5
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    mov     x1, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    strb    w1, [x0, #TRIE_SLOT_LEN]
    ret
.Lmfos_empty:
    strb    wzr, [x0, #TRIE_SLOT_LEN]
    ret
FN_END mako_mpt_fill_one_slot

/* void mako_mpt_fill_branch_slots(MakoMpt *m, const MakoMptNode *br).
 * Copies all 16 children's cached refs from nodes[] into m->tmp_slots[0..15]. */
FN_BEGIN mako_mpt_fill_branch_slots
    ldp     x9, x10, [x0, #MPT_NODES_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x9                  /* nodes_ptr */
    mov     x23, x10                 /* max_nodes */
    mov     x20, x1                  /* br */
    mov     x9, #MPT_TMP_SLOTS
    add     x21, x0, x9              /* dst_slot */
    mov     x22, #0                  /* i = 0..15 */
.Lmfb_loop:
    cmp     x22, #16
    b.hs    .Lmfb_done
    add     x9, x20, #MPT_NODE_CHILDREN
    ldrsw   x3, [x9, x22, lsl #2]
    mov     x0, x21
    mov     x1, x19
    mov     x2, x23
    bl      SYM(mako_mpt_fill_one_slot)
    add     x21, x21, #TRIE_SLOT_SIZE
    add     x22, x22, #1
    b       .Lmfb_loop
.Lmfb_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mpt_fill_branch_slots

/* i64 mako_mpt_encode_node_rlp(MakoMpt *m, const MakoMptNode *node) -> rlp_len or err.
 * Encodes Leaf, Ext, or Branch node (with clean children) into m->rlp_buf. */
FN_BEGIN mako_mpt_encode_node_rlp
    ldp     x9, x12, [x0, #MPT_NODES_PTR]    /* x9=nodes_ptr, x12=max_nodes */
    ldrb    w10, [x1, #MPT_NODE_KIND]
    ldr     w13, [x1, #MPT_NODE_VLEN]
    cmp     w13, #MPT_NODE_MAX_VAL
    b.hi    .Lmenr_invalid_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    cmp     w10, #TRIE_NODE_LEAF
    b.eq    .Lmenr_leaf
    cmp     w10, #TRIE_NODE_EXT
    b.eq    .Lmenr_ext
    cmp     w10, #TRIE_NODE_BRANCH
    b.ne    .Lmenr_invalid
    bl      SYM(mako_mpt_fill_branch_slots)
    add     x0, x19, #MPT_RLP_BUF
    mov     x1, #MPT_RLP_CAP
    mov     x9, #MPT_TMP_SLOTS
    add     x2, x19, x9
    add     x3, x20, #MPT_NODE_VAL
    ldr     w4, [x20, #MPT_NODE_VLEN]
    bl      SYM(mako_trie_encode_branch)
    b       .Lmenr_ret
.Lmenr_leaf:
    add     x0, x19, #MPT_RLP_BUF
    mov     x1, #MPT_RLP_CAP
    add     x2, x20, #MPT_NODE_KEY
    ldrb    w3, [x20, #MPT_NODE_KLEN]
    add     x4, x20, #MPT_NODE_VAL
    mov     x5, x13
    bl      SYM(mako_trie_encode_leaf)
    b       .Lmenr_ret
.Lmenr_ext:
    ldrsw   x11, [x20, #MPT_NODE_CHILDREN]
    cmp     x11, x12
    b.hs    .Lmenr_invalid
    add     x12, x9, x11, lsl #9
    add     x0, x19, #MPT_RLP_BUF
    mov     x1, #MPT_RLP_CAP
    add     x2, x20, #MPT_NODE_KEY
    ldrb    w3, [x20, #MPT_NODE_KLEN]
    add     x4, x12, #MPT_NODE_REF
    ldrb    w5, [x12, #MPT_NODE_RLEN]
    bl      SYM(mako_trie_encode_ext)
    b       .Lmenr_ret
.Lmenr_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lmenr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lmenr_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_mpt_encode_node_rlp

/* i64 mako_mpt_hash_node(MakoMpt *m, i64 idx, u64 is_root, u8 *out_root) -> 0 or err.
 * Encodes node idx into m->rlp_buf, then hashes root or caches node_ref into node->ref. */
FN_BEGIN mako_mpt_hash_node
    ldp     x9, x11, [x0, #MPT_NODES_PTR]    /* x9=nodes_ptr, x11=max_nodes */
    cmp     x1, x11
    b.hs    .Lmhn_invalid_fast
    add     x10, x9, x1, lsl #9
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x10
    mov     x21, x2
    mov     x22, x3
    mov     x1, x20
    bl      SYM(mako_mpt_encode_node_rlp)
    tbnz    x0, #63, .Lmhn_ret
    mov     x23, x0
    cbnz    x21, .Lmhn_root
    add     x0, x20, #MPT_NODE_REF
    mov     x1, #40
    add     x2, x19, #MPT_RLP_BUF
    mov     x3, x23
    ADR_PAGE(x4, SYM(mako_keccak256))
    ADD_PAGEOFF(x4, SYM(mako_keccak256))
    bl      SYM(mako_trie_node_ref)
    tbnz    x0, #63, .Lmhn_ret
    mov     x1, x20
    mov     x2, x0
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    strb    w2, [x1, #MPT_NODE_RLEN]
    strb    wzr, [x1, #MPT_NODE_DIRTY]
    mov     x0, #MAKO_OK
    ret
.Lmhn_root:
    mov     x0, x22
    add     x1, x19, #MPT_RLP_BUF
    mov     x2, x23
    bl      SYM(mako_keccak256)
    add     x0, x19, #MPT_CACHED_ROOT
    mov     x1, x22
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x1, x19
    mov     x2, x20
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x3, #1
    str     x3, [x1, #MPT_ROOT_VALID]
    strb    wzr, [x2, #MPT_NODE_DIRTY]
    mov     x0, #MAKO_OK
    ret
.Lmhn_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lmhn_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_mpt_hash_node

/* i64 mako_mpt_next_dirty_child(const MakoMptNode *nodes, u64 max_nodes,
 *                               const MakoMptNode *node, u8 *io_step) -> idx, -1, or -2. */
FN_BEGIN mako_mpt_next_dirty_child
    ldrb    w4, [x2, #MPT_NODE_KIND]
    ldrb    w5, [x3]
    cmp     w4, #TRIE_NODE_LEAF
    b.eq    .Lmndc_done
    cmp     w4, #TRIE_NODE_EXT
    b.eq    .Lmndc_ext
    cmp     w4, #TRIE_NODE_BRANCH
    b.ne    .Lmndc_err
    add     x6, x2, #MPT_NODE_CHILDREN
.Lmndc_scan:
    cmp     w5, #16
    b.hs    .Lmndc_done
    ldrsw   x7, [x6, x5, lsl #2]
    add     w5, w5, #1
    cmp     x7, x1
    b.hs    .Lmndc_scan
    add     x8, x0, x7, lsl #9
    ldrb    w9, [x8, #MPT_NODE_DIRTY]
    cbz     w9, .Lmndc_scan
    strb    w5, [x3]
    mov     x0, x7
    ret
.Lmndc_ext:
    cbnz    w5, .Lmndc_done
    mov     w5, #1
    strb    w5, [x3]
    ldrsw   x7, [x2, #MPT_NODE_CHILDREN]
    cmp     x7, x1
    b.hs    .Lmndc_err
    add     x8, x0, x7, lsl #9
    ldrb    w9, [x8, #MPT_NODE_DIRTY]
    cbz     w9, .Lmndc_done
    mov     x0, x7
    ret
.Lmndc_done:
    mov     x0, #-1
    ret
.Lmndc_err:
    mov     x0, #-2
    ret
FN_END mako_mpt_next_dirty_child

/* i64 mako_mpt_root(MakoMpt *m, u8 out_root[32]) -> MAKO_OK or err.
 * Computes exact Ethereum MPT root via zero-recursion post-order DFS over dirty subtrees. */
FN_BEGIN mako_mpt_root
    ldp     x9, x10, [x0, #MPT_NODES_PTR]    /* x9=nodes_ptr, x10=max_nodes */
    ldr     x11, [x0, #MPT_ROOT_IDX]
    ldr     x12, [x0, #MPT_ROOT_VALID]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* out_root */
    mov     x21, x9                  /* nodes_ptr */
    mov     x27, x10                 /* max_nodes */
    tbnz    x11, #63, .Lmr_empty
    cmp     x11, x27
    b.hs    .Lmr_invalid
    cbz     x12, .Lmr_start
    mov     x0, x20
    add     x1, x19, #MPT_CACHED_ROOT
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, #MAKO_OK
    b       .Lmr_ret
.Lmr_empty:
    mov     x0, x20
    bl      SYM(mako_trie_empty_root)
    mov     x0, #MAKO_OK
    b       .Lmr_ret
.Lmr_start:
    mov     x22, #0                  /* top = 0 */
    mov     x9, #MPT_WALK_NODES
    add     x24, x19, x9
    mov     x9, #MPT_WALK_NIBS
    add     x25, x19, x9
    str     x11, [x24, #0]
    strb    wzr, [x25, #0]
    add     x9, x27, #1
    mov     x10, #18
    mul     x23, x9, x10             /* fuel */
.Lmr_loop:
    cbz     x23, .Lmr_invalid
    sub     x23, x23, #1
    ldr     x26, [x24, x22, lsl #3]  /* idx */
    cmp     x26, x27
    b.hs    .Lmr_invalid
    mov     x0, x21
    mov     x1, x27
    add     x2, x21, x26, lsl #9
    add     x3, x25, x22
    bl      SYM(mako_mpt_next_dirty_child)
    cmn     x0, #2
    b.eq    .Lmr_invalid
    tbnz    x0, #63, .Lmr_do_hash
    cmp     x22, #64
    b.hs    .Lmr_invalid
    add     x22, x22, #1
    mov     x2, x0
    mov     x0, x19
    mov     x1, x22
    mov     x3, #0
    bl      SYM(mako_mpt_push_walk)
    b       .Lmr_loop
.Lmr_do_hash:
    cmp     x22, #0
    cset    x2, eq
    mov     x0, x19
    mov     x1, x26
    mov     x3, x20
    bl      SYM(mako_mpt_hash_node)
    tbnz    x0, #63, .Lmr_ret
    cbz     x22, .Lmr_ok
    sub     x22, x22, #1
    b       .Lmr_loop
.Lmr_ok:
    mov     x0, #MAKO_OK
    b       .Lmr_ret
.Lmr_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lmr_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_mpt_root
