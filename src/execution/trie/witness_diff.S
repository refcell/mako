/* Stateless MPT state-transition witness verifier (src/execution/trie/witness_diff.S).
 *
 * Hydrates a sparse blinded MakoMpt from a pre_state_root and untrusted RLP witness slices
 * (verified via Keccak-256 preimage match), enforces completeness on every read/write/delete
 * path (including branch-collapse sibling revelation), applies batched inserts/deletes, and
 * verifies the resulting post_state_root matches bit-for-bit.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

.text

/* i64 mako_trie_witness_find(const Slice *witness, u64 wcount, const u8 target[32])
 *   -> matching witness index (>= 0) or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_trie_witness_find
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48..#79]: 32B computed Keccak-256 hash */
    mov     x19, x0                  /* witness */
    mov     x20, x1                  /* wcount */
    mov     x21, x2                  /* target */
    mov     x22, #0                  /* i = 0 */
.Ltwf_loop:
    cmp     x22, x20
    b.hs    .Ltwf_nf
    add     x9, x19, x22, lsl #4     /* &witness[i] (Slice = 16B) */
    ldp     x1, x2, [x9, #0]         /* x1=ptr, x2=len */
    cbz     x2, .Ltwf_next
    add     x0, sp, #48
    bl      SYM(mako_keccak256)
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cbnz    x0, .Ltwf_found
.Ltwf_next:
    add     x22, x22, #1
    b       .Ltwf_loop
.Ltwf_found:
    mov     x0, x22
    b       .Ltwf_ret
.Ltwf_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Ltwf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_witness_find

/* i64 mako_trie_witness_alloc_child(MakoMpt *m, const MakoRlpItem *item,
 *                                   u64 allow_empty, i64 *out_child) -> MAKO_OK or err.
 * Decodes an Ext (allow_empty=0) or Branch (allow_empty=1) child ref into a clean
 * blinded TRIE_NODE_HASH node (or MPT_NULL if empty string and allow_empty!=0). */
FN_BEGIN mako_trie_witness_alloc_child
    ldp     x4, x5, [x1, #RLP_ITEM_PTR]       /* x4=payload_ptr, x5=payload_len */
    ldp     x6, x7, [x1, #RLP_ITEM_TLEN]      /* x6=total_len, x7=is_list */
    ldr     x8, [x0, #MPT_NODES_PTR]
    cbnz    x7, .Lwac_inline
    cbnz    x5, .Lwac_hash
    cbz     x2, .Lwac_inv_fast
    mov     x9, #MPT_NULL
    str     x9, [x3]
    mov     x0, #MAKO_OK
    ret
.Lwac_hash:
    cmp     x5, #32
    b.ne    .Lwac_inv_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x3                  /* out_child */
    mov     x20, x4                  /* hash32 ptr */
    mov     x21, x8                  /* nodes_ptr */
    mov     x1, #TRIE_NODE_HASH
    bl      SYM(mako_mpt_alloc_node)
    tbnz    x0, #63, .Lwac_ret
    mov     x22, x0                  /* node_idx */
    add     x9, x21, x22, lsl #9
    strb    wzr, [x9, #MPT_NODE_DIRTY]
    mov     w10, #33
    strb    w10, [x9, #MPT_NODE_RLEN]
    mov     w10, #0xa0
    strb    w10, [x9, #MPT_NODE_REF]
    add     x0, x9, #(MPT_NODE_REF + 1)
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    str     x22, [x19]
    mov     x0, #MAKO_OK
    b       .Lwac_ret
.Lwac_inline:
    cbz     x6, .Lwac_inv_fast
    cmp     x6, #TRIE_RLP_INLINE_LIMIT
    b.hs    .Lwac_inv_fast
    cmp     x5, x6
    b.hi    .Lwac_inv_fast
    sub     x9, x6, x5
    sub     x4, x4, x9               /* raw inline RLP start */
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x3                  /* out_child */
    mov     x20, x4                  /* raw_ptr */
    mov     x21, x8                  /* nodes_ptr */
    mov     x23, x6                  /* total_len (1..31) */
    mov     x1, #TRIE_NODE_HASH
    bl      SYM(mako_mpt_alloc_node)
    tbnz    x0, #63, .Lwac_ret_inl
    mov     x22, x0
    add     x9, x21, x22, lsl #9
    strb    wzr, [x9, #MPT_NODE_DIRTY]
    strb    w23, [x9, #MPT_NODE_RLEN]
    add     x0, x9, #MPT_NODE_REF
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
    str     x22, [x19]
    mov     x0, #MAKO_OK
.Lwac_ret_inl:
    ldp     x23, xzr, [sp, #48]
.Lwac_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lwac_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_witness_alloc_child

/* i64 mako_trie_witness_decode_kv(MakoMpt *m, i64 node_idx, const MakoRlpItem items[2])
 *   -> MAKO_OK or err. Decodes Leaf/Ext in place while preserving dirty=0 and ref[]. */
FN_BEGIN mako_trie_witness_decode_kv
    ldp     x9, x10, [x0, #MPT_NODES_PTR]     /* x9=nodes_ptr, x10=max_nodes */
    cmp     x1, x10
    b.hs    .Lwdk_inv_fast
    ldr     x11, [x2, #RLP_ITEM_IS_LIST]
    cbnz    x11, .Lwdk_inv_fast
    ldp     x12, x13, [x2, #RLP_ITEM_PTR]     /* hp_ptr, hp_len */
    cmp     x13, #TRIE_MAX_HP_BYTES
    b.hi    .Lwdk_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48]: u8 is_leaf, [sp, #56]: i64 child_idx */
    mov     x19, x0                  /* m */
    mov     x20, x2                  /* items */
    add     x21, x9, x1, lsl #9      /* node ptr */
    add     x0, x21, #MPT_NODE_KEY
    add     x1, sp, #48
    mov     x2, x12
    mov     x3, x13
    bl      SYM(mako_trie_hp_decode)
    tbnz    x0, #63, .Lwdk_inv
    cmp     x0, #TRIE_MAX_NIBBLES
    b.hi    .Lwdk_inv
    mov     x22, x0                  /* nib_len */
    ldrb    w9, [sp, #48]
    cbz     w9, .Lwdk_ext
    /* Leaf node */
    ldr     x10, [x20, #(RLP_ITEM_SIZE + RLP_ITEM_IS_LIST)]
    cbnz    x10, .Lwdk_inv
    ldp     x1, x2, [x20, #(RLP_ITEM_SIZE + RLP_ITEM_PTR)]
    cmp     x2, #MPT_NODE_MAX_VAL
    b.hi    .Lwdk_bounds
    mov     w11, #TRIE_NODE_LEAF
    strb    w11, [x21, #MPT_NODE_KIND]
    strb    w22, [x21, #MPT_NODE_KLEN]
    strb    wzr, [x21, #MPT_NODE_DIRTY]
    str     w2, [x21, #MPT_NODE_VLEN]
    add     x0, x21, #MPT_NODE_VAL
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    bl      SYM(mako_mpt_inc_count)
    mov     x0, #MAKO_OK
    b       .Lwdk_ret
.Lwdk_ext:
    cbz     x22, .Lwdk_inv           /* Ext path must be non-empty */
    mov     x0, x19
    add     x1, x20, #RLP_ITEM_SIZE
    mov     x2, #0                   /* allow_empty = 0 */
    add     x3, sp, #56
    bl      SYM(mako_trie_witness_alloc_child)
    tbnz    x0, #63, .Lwdk_ret
    ldr     x9, [sp, #56]
    mov     w10, #TRIE_NODE_EXT
    strb    w10, [x21, #MPT_NODE_KIND]
    strb    w22, [x21, #MPT_NODE_KLEN]
    strb    wzr, [x21, #MPT_NODE_DIRTY]
    str     wzr, [x21, #MPT_NODE_VLEN]
    str     w9, [x21, #MPT_NODE_CHILDREN]
    mov     x0, #MAKO_OK
    b       .Lwdk_ret
.Lwdk_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lwdk_ret
.Lwdk_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lwdk_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lwdk_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_witness_decode_kv

/* i64 mako_trie_witness_decode_branch(MakoMpt *m, i64 node_idx, const MakoRlpItem items[17])
 *   -> MAKO_OK or err. Decodes 17-item Branch in place preserving dirty=0 and ref[]. */
FN_BEGIN mako_trie_witness_decode_branch
    ldp     x9, x10, [x0, #MPT_NODES_PTR]     /* x9=nodes_ptr, x10=max_nodes */
    cmp     x1, x10
    b.hs    .Lwdb_inv_fast
    add     x11, x2, #(16 * RLP_ITEM_SIZE)
    ldr     x12, [x11, #RLP_ITEM_IS_LIST]
    cbnz    x12, .Lwdb_inv_fast
    ldp     x13, x14, [x11, #RLP_ITEM_PTR]    /* val_ptr, val_len */
    cmp     x14, #MPT_NODE_MAX_VAL
    b.hi    .Lwdb_bounds_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64]: i64 child_idx */
    mov     x19, x0                  /* m */
    mov     x20, x2                  /* items */
    add     x21, x9, x1, lsl #9      /* node ptr */
    mov     x23, x14                 /* val_len */
    mov     w10, #TRIE_NODE_BRANCH
    strb    w10, [x21, #MPT_NODE_KIND]
    strb    wzr, [x21, #MPT_NODE_KLEN]
    strb    wzr, [x21, #MPT_NODE_DIRTY]
    str     w14, [x21, #MPT_NODE_VLEN]
    add     x0, x21, #MPT_NODE_VAL
    mov     x1, x13
    mov     x2, x14
    bl      SYM(mako_trie_memcpy)
    cbz     x23, .Lwdb_children
    mov     x0, x19
    bl      SYM(mako_mpt_inc_count)
.Lwdb_children:
    mov     x22, #0                  /* i = 0..15 */
.Lwdb_loop:
    cmp     x22, #16
    b.hs    .Lwdb_ok
    mov     x0, x19
    add     x1, x20, x22, lsl #5
    mov     x2, #1                   /* allow_empty = 1 */
    add     x3, sp, #64
    bl      SYM(mako_trie_witness_alloc_child)
    tbnz    x0, #63, .Lwdb_ret
    ldr     x9, [sp, #64]
    add     x10, x21, #MPT_NODE_CHILDREN
    str     w9, [x10, x22, lsl #2]
    add     x22, x22, #1
    b       .Lwdb_loop
.Lwdb_ok:
    mov     x0, #MAKO_OK
.Lwdb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lwdb_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lwdb_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_witness_decode_branch

/* i64 mako_trie_witness_expand_one(MakoMpt *m, i64 node_idx, const Slice *witness, u64 wcount)
 *   -> 0 (stays blinded), 1 (expanded in place), or < 0 (corrupt/OOM). */
FN_BEGIN mako_trie_witness_expand_one
    ldp     x9, x10, [x0, #MPT_NODES_PTR]     /* x9=nodes_ptr, x10=max_nodes */
    cmp     x1, x10
    b.hs    .Lweo_inv_fast
    add     x11, x9, x1, lsl #9
    ldrb    w12, [x11, #MPT_NODE_RLEN]
    ldrb    w13, [x11, #MPT_NODE_REF]
    sub     sp, sp, #656
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..#95]: 32B inline copy buf; [sp, #96..#639]: MakoRlpItem items[17] (544B) */
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* node_idx */
    mov     x21, x2                  /* witness */
    mov     x22, x3                  /* wcount */
    mov     x23, x11                 /* node ptr */
    mov     x24, x12                 /* ref_len */
    cmp     w12, #33
    b.ne    .Lweo_check_inline
    cmp     w13, #0xa0
    b.ne    .Lweo_inv
    mov     x0, x21
    mov     x1, x22
    add     x2, x23, #(MPT_NODE_REF + 1)
    bl      SYM(mako_trie_witness_find)
    tbnz    x0, #63, .Lweo_blinded
    add     x9, x21, x0, lsl #4
    ldp     x0, x1, [x9, #0]         /* rlp_ptr, rlp_len */
    b       .Lweo_decode
.Lweo_check_inline:
    cbz     x24, .Lweo_inv
    cmp     x24, #TRIE_RLP_INLINE_LIMIT
    b.hs    .Lweo_inv
    add     x0, sp, #64
    add     x1, x23, #MPT_NODE_REF
    mov     x2, x24
    bl      SYM(mako_trie_memcpy)
    add     x0, sp, #64
    mov     x1, x24
.Lweo_decode:
    add     x2, sp, #96
    bl      SYM(mako_trie_rlp_decode_node_list)
    tbnz    x0, #63, .Lweo_inv
    mov     x9, x0
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #96
    cmp     x9, #2
    b.eq    .Lweo_kv
    bl      SYM(mako_trie_witness_decode_branch)
    b       .Lweo_after
.Lweo_kv:
    bl      SYM(mako_trie_witness_decode_kv)
.Lweo_after:
    tbnz    x0, #63, .Lweo_ret
    mov     x0, #1
    b       .Lweo_ret
.Lweo_blinded:
    mov     x0, #0
    b       .Lweo_ret
.Lweo_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lweo_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #656
    ret
.Lweo_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_witness_expand_one

/* i64 mako_trie_witness_next_child(const MakoMptNode *nodes, u64 max_nodes,
 *                                  const MakoMptNode *node, u8 *io_step) -> child_idx or -1. */
FN_BEGIN mako_trie_witness_next_child
    ldrb    w4, [x2, #MPT_NODE_KIND]
    ldrb    w5, [x3]
    cmp     w4, #TRIE_NODE_BRANCH
    b.eq    .Lwnc_branch
    cmp     w4, #TRIE_NODE_EXT
    b.ne    .Lwnc_done
    cbnz    w5, .Lwnc_done
    mov     w5, #1
    strb    w5, [x3]
    ldrsw   x7, [x2, #MPT_NODE_CHILDREN]
    cmp     x7, x1
    b.hs    .Lwnc_done
    add     x8, x0, x7, lsl #9
    ldrb    w9, [x8, #MPT_NODE_KIND]
    cmp     w9, #TRIE_NODE_HASH
    b.ne    .Lwnc_done
    mov     x0, x7
    ret
.Lwnc_branch:
    add     x6, x2, #MPT_NODE_CHILDREN
.Lwnc_scan:
    cmp     w5, #16
    b.hs    .Lwnc_done
    ldrsw   x7, [x6, x5, lsl #2]
    add     w5, w5, #1
    cmp     x7, x1
    b.hs    .Lwnc_scan
    add     x8, x0, x7, lsl #9
    ldrb    w9, [x8, #MPT_NODE_KIND]
    cmp     w9, #TRIE_NODE_HASH
    b.ne    .Lwnc_scan
    strb    w5, [x3]
    mov     x0, x7
    ret
.Lwnc_done:
    mov     x0, #-1
    ret
FN_END mako_trie_witness_next_child

/* i64 mako_trie_witness_init_root(MakoMpt *m, const u8 pre_root[32])
 *   -> 0 (empty pre-state), 1 (blinded root installed), or err. */
FN_BEGIN mako_trie_witness_init_root
    ldp     x9, x10, [x0, #MPT_NODES_PTR]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48..#79]: 32B EMPTY_TRIE_ROOT */
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* pre_root */
    mov     x21, x9                  /* nodes_ptr */
    mov     x22, x10                 /* max_nodes */
    /* Reset MakoMpt header while preserving nodes_ptr and max_nodes */
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_mpt_init)
    add     x0, x19, #MPT_CACHED_ROOT
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x9, #1
    str     x9, [x19, #MPT_ROOT_VALID]
    add     x0, sp, #48
    bl      SYM(mako_trie_empty_root)
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_trie_eq32)
    cbnz    x0, .Lwir_empty
    mov     x0, x19
    mov     x1, #TRIE_NODE_HASH
    bl      SYM(mako_mpt_alloc_node)
    tbnz    x0, #63, .Lwir_ret
    mov     x22, x0                  /* root_idx */
    add     x9, x21, x22, lsl #9
    strb    wzr, [x9, #MPT_NODE_DIRTY]
    mov     w10, #33
    strb    w10, [x9, #MPT_NODE_RLEN]
    mov     w10, #0xa0
    strb    w10, [x9, #MPT_NODE_REF]
    add     x0, x9, #(MPT_NODE_REF + 1)
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    str     x22, [x19, #MPT_ROOT_IDX]
    mov     x0, #1
    b       .Lwir_ret
.Lwir_empty:
    mov     x0, #0
.Lwir_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_witness_init_root

/* i64 mako_trie_witness_hydrate(MakoMpt *m, const u8 pre_root[32],
 *                               const Slice *witness, u64 wcount) -> MAKO_OK or err. */
FN_BEGIN mako_trie_witness_hydrate
    ldp     x9, x10, [x0, #MPT_NODES_PTR]     /* x9=nodes_ptr, x10=max_nodes */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* m */
    mov     x20, x2                  /* witness */
    mov     x21, x3                  /* wcount */
    mov     x22, x9                  /* nodes_ptr */
    mov     x23, x10                 /* max_nodes */
    bl      SYM(mako_trie_witness_init_root)
    tbnz    x0, #63, .Ltwh_ret
    cbz     x0, .Ltwh_ok             /* empty pre-state */
    ldr     x24, [x19, #MPT_ROOT_IDX]
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_trie_witness_expand_one)
    tbnz    x0, #63, .Ltwh_ret
    cbz     x0, .Ltwh_ok             /* blinded root */
    mov     x25, #0                  /* top = 0 */
    mov     x9, #MPT_WALK_NODES
    add     x26, x19, x9
    mov     x9, #MPT_WALK_NIBS
    add     x27, x19, x9
    str     x24, [x26, #0]
    strb    wzr, [x27, #0]
    add     x9, x23, #1
    mov     x10, #18
    mul     x28, x9, x10             /* fuel */
.Ltwh_loop:
    cbz     x28, .Ltwh_inv
    sub     x28, x28, #1
    ldr     x9, [x26, x25, lsl #3]
    cmp     x9, x23
    b.hs    .Ltwh_inv
    mov     x0, x22
    mov     x1, x23
    add     x2, x22, x9, lsl #9
    add     x3, x27, x25
    bl      SYM(mako_trie_witness_next_child)
    tbnz    x0, #63, .Ltwh_pop
    mov     x24, x0                  /* child_idx */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_trie_witness_expand_one)
    tbnz    x0, #63, .Ltwh_ret
    cbz     x0, .Ltwh_loop           /* stays blinded */
    cmp     x25, #64
    b.hs    .Ltwh_inv
    add     x25, x25, #1
    mov     x0, x19
    mov     x1, x25
    mov     x2, x24
    mov     x3, #0
    bl      SYM(mako_mpt_push_walk)
    b       .Ltwh_loop
.Ltwh_pop:
    cbz     x25, .Ltwh_ok
    sub     x25, x25, #1
    b       .Ltwh_loop
.Ltwh_ok:
    mov     x0, #MAKO_OK
    b       .Ltwh_ret
.Ltwh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltwh_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_witness_hydrate

/* i64 mako_trie_witness_get_nibs(const MakoMpt *m, const u8 *nibs, u64 nib_len,
 *                                u8 *out_val, u64 out_cap) -> vlen, NOT_FOUND, or INVALID.
 * Walks unpacked nibbles; fails closed with INVALID on any blinded TRIE_NODE_HASH node. */
FN_BEGIN mako_trie_witness_get_nibs
    ldp     x9, x10, [x0, #MPT_NODES_PTR]     /* x9=nodes_ptr, x10=max_nodes */
    ldr     x11, [x0, #MPT_ROOT_IDX]
    tbnz    x11, #63, .Ltwgn_nf_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x9                  /* nodes_ptr */
    mov     x20, x10                 /* max_nodes */
    mov     x21, x11                 /* cur_idx */
    mov     x22, x3                  /* out_val */
    mov     x23, x4                  /* out_cap */
    mov     x27, x1                  /* nibs */
    mov     x24, x2                  /* nib_len */
    mov     x25, #0                  /* depth */
    mov     x26, #65                 /* fuel */
.Ltwgn_loop:
    cbz     x26, .Ltwgn_inv
    sub     x26, x26, #1
    tbnz    x21, #63, .Ltwgn_nf
    cmp     x21, x20
    b.hs    .Ltwgn_inv
    add     x28, x19, x21, lsl #9
    ldrb    w10, [x28, #MPT_NODE_KIND]
    cmp     w10, #TRIE_NODE_LEAF
    b.eq    .Ltwgn_leaf
    cmp     w10, #TRIE_NODE_EXT
    b.eq    .Ltwgn_ext
    cmp     w10, #TRIE_NODE_BRANCH
    b.ne    .Ltwgn_inv               /* includes TRIE_NODE_HASH */
    cmp     x25, x24
    b.eq    .Ltwgn_copy
    ldrb    w12, [x27, x25]
    and     w12, w12, #15
    add     x25, x25, #1
    add     x11, x28, #MPT_NODE_CHILDREN
    ldrsw   x21, [x11, x12, lsl #2]
    b       .Ltwgn_loop
.Ltwgn_ext:
    mov     x0, x28
    add     x1, x27, x25
    sub     x2, x24, x25
    mov     x3, #0
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Ltwgn_nf
    ldrb    w10, [x28, #MPT_NODE_KLEN]
    add     x25, x25, x10
    ldrsw   x21, [x28, #MPT_NODE_CHILDREN]
    b       .Ltwgn_loop
.Ltwgn_leaf:
    mov     x0, x28
    add     x1, x27, x25
    sub     x2, x24, x25
    mov     x3, #1
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Ltwgn_nf
.Ltwgn_copy:
    mov     x0, x28
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_mpt_copy_node_val)
    b       .Ltwgn_ret
.Ltwgn_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Ltwgn_ret
.Ltwgn_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltwgn_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Ltwgn_nf_fast:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_trie_witness_get_nibs

/* i64 mako_trie_witness_get(const MakoMpt *m, const u8 *key, u64 klen,
 *                           u8 *out_val, u64 out_cap) -> vlen, NOT_FOUND, or INVALID. */
FN_BEGIN mako_trie_witness_get
    cmp     x2, #TRIE_MAX_KEY_BYTES
    b.hi    .Ltwg_inv_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp, #48..#111]: 64B nibbles */
    mov     x19, x0                  /* m */
    mov     x20, x3                  /* out_val */
    mov     x21, x4                  /* out_cap */
    add     x0, sp, #48
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x2, x0                   /* nib_len */
    mov     x0, x19
    add     x1, sp, #48
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_trie_witness_get_nibs)
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Ltwg_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_witness_get

/* i64 mako_trie_witness_check_branch_del(const MakoMptNode *nodes, u64 max_nodes,
 *                                        i64 br_idx, u64 drop_slot)
 *   -> 0 (branch stays/collapses safely), 1 (branch becomes empty), or MAKO_ERR_INVALID. */
FN_BEGIN mako_trie_witness_check_branch_del
    cmp     x2, x1
    b.hs    .Lwcbd_inv
    add     x4, x0, x2, lsl #9       /* br ptr */
    add     x5, x4, #MPT_NODE_CHILDREN
    mov     x6, #0                   /* i = 0..15 */
    mov     x7, #0                   /* rem_ch = 0 */
    mov     x8, #MPT_NULL            /* sole_ch */
.Lwcbd_loop:
    cmp     x6, #16
    b.hs    .Lwcbd_eval
    cmp     x6, x3
    b.eq    .Lwcbd_next
    ldrsw   x9, [x5, x6, lsl #2]
    tbnz    x9, #63, .Lwcbd_next
    add     x7, x7, #1
    mov     x8, x9
.Lwcbd_next:
    add     x6, x6, #1
    b       .Lwcbd_loop
.Lwcbd_eval:
    mov     w10, #0
    cmp     x3, #16
    b.eq    .Lwcbd_no_val
    ldr     w10, [x4, #MPT_NODE_VLEN]
.Lwcbd_no_val:
    cbnz    w10, .Lwcbd_safe         /* branch retains its own value -> never empty/merges */
    cbz     x7, .Lwcbd_empty         /* 0 children, 0 value -> empty -> keep unwinding */
    cmp     x7, #1
    b.ne    .Lwcbd_safe              /* >= 2 children remain -> no collapse */
    cmp     x8, x1
    b.hs    .Lwcbd_inv
    add     x11, x0, x8, lsl #9
    ldrb    w12, [x11, #MPT_NODE_KIND]
    cmp     w12, #TRIE_NODE_HASH
    b.eq    .Lwcbd_inv               /* sole remaining sibling is blinded! */
.Lwcbd_safe:
    mov     x0, #0
    ret
.Lwcbd_empty:
    mov     x0, #1
    ret
.Lwcbd_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_witness_check_branch_del

/* i64 mako_trie_witness_check_del_unwind(const MakoMpt *m, u64 walk_len)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Unwinds walk stack verifying no collapse hits HASH. */
FN_BEGIN mako_trie_witness_check_del_unwind
    ldp     x9, x10, [x0, #MPT_NODES_PTR]     /* x9=nodes_ptr, x10=max_nodes */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x9                  /* nodes_ptr */
    mov     x20, x10                 /* max_nodes */
    mov     x21, x1                  /* walk_len */
    mov     x9, #MPT_WALK_NODES
    add     x22, x0, x9
    mov     x9, #MPT_WALK_NIBS
    add     x23, x0, x9
.Lwcdu_loop:
    cbz     x21, .Lwcdu_ok
    sub     x21, x21, #1
    cmp     x21, #65
    b.hs    .Lwcdu_inv
    ldr     x24, [x22, x21, lsl #3]  /* parent_idx */
    cmp     x24, x20
    b.hs    .Lwcdu_inv
    add     x9, x19, x24, lsl #9
    ldrb    w10, [x9, #MPT_NODE_KIND]
    cmp     w10, #TRIE_NODE_EXT
    b.eq    .Lwcdu_loop              /* Ext with deleted child becomes empty too */
    cmp     w10, #TRIE_NODE_BRANCH
    b.ne    .Lwcdu_inv
    ldrb    w3, [x23, x21]
    and     w3, w3, #15
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    bl      SYM(mako_trie_witness_check_branch_del)
    tbnz    x0, #63, .Lwcdu_ret
    cbnz    x0, .Lwcdu_loop          /* branch became empty -> keep unwinding */
.Lwcdu_ok:
    mov     x0, #MAKO_OK
    b       .Lwcdu_ret
.Lwcdu_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lwcdu_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_trie_witness_check_del_unwind

/* i64 mako_trie_witness_check_del_end(const MakoMpt *m, i64 cur_idx, const u8 *rem,
 *                                     u64 rem_len, u64 walk_len, u64 is_branch) -> OK|INVALID. */
FN_BEGIN mako_trie_witness_check_del_end
    ldp     x9, x10, [x0, #MPT_NODES_PTR]     /* x9=nodes_ptr, x10=max_nodes */
    cmp     x1, x10
    b.hs    .Lwcde_inv_fast
    add     x11, x9, x1, lsl #9
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                  /* m */
    mov     x20, x4                  /* walk_len */
    cbz     x5, .Lwcde_leaf
    ldr     w12, [x11, #MPT_NODE_VLEN]
    cbz     w12, .Lwcde_ok
    mov     x0, x9
    mov     x2, x1                   /* cur_idx */
    mov     x1, x10                  /* max_nodes */
    mov     x3, #16
    bl      SYM(mako_trie_witness_check_branch_del)
    tbnz    x0, #63, .Lwcde_ret
    cbz     x0, .Lwcde_ok
    b       .Lwcde_unwind
.Lwcde_leaf:
    mov     x0, x11
    mov     x1, x2                   /* rem */
    mov     x2, x3                   /* rem_len */
    mov     x3, #1
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Lwcde_ok
.Lwcde_unwind:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_witness_check_del_unwind)
    b       .Lwcde_ret
.Lwcde_ok:
    mov     x0, #MAKO_OK
.Lwcde_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lwcde_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_witness_check_del_end

/* i64 mako_trie_witness_check_nibs(MakoMpt *m, const u8 *nibs, u64 nib_len, u64 is_delete)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Walks nibbles ensuring witness completeness. */
FN_BEGIN mako_trie_witness_check_nibs
    ldp     x9, x10, [x0, #MPT_NODES_PTR]
    ldr     x11, [x0, #MPT_ROOT_IDX]
    tbnz    x11, #63, .Lwcn_ok_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* m */
    mov     x20, x9                  /* nodes_ptr */
    mov     x21, x10                 /* max_nodes */
    mov     x22, x11                 /* cur_idx */
    mov     x23, x3                  /* is_delete */
    mov     x28, x1                  /* nibs */
    mov     x24, x2                  /* nib_len */
    mov     x25, #0                  /* depth */
    mov     x26, #0                  /* walk_len */
    mov     x27, #65                 /* fuel */
.Lwcn_loop:
    cbz     x27, .Lwcn_inv
    sub     x27, x27, #1
    tbnz    x22, #63, .Lwcn_ok
    cmp     x22, x21
    b.hs    .Lwcn_inv
    add     x10, x20, x22, lsl #9
    ldrb    w9, [x10, #MPT_NODE_KIND]
    cmp     w9, #TRIE_NODE_LEAF
    b.eq    .Lwcn_del_check
    cmp     w9, #TRIE_NODE_EXT
    b.eq    .Lwcn_ext
    cmp     w9, #TRIE_NODE_BRANCH
    b.ne    .Lwcn_inv                /* includes TRIE_NODE_HASH */
    cmp     x25, x24
    b.eq    .Lwcn_del_check
    ldrb    w3, [x28, x25]
    and     w3, w3, #15
    add     x25, x25, #1
    b       .Lwcn_step
.Lwcn_ext:
    mov     x0, x10
    add     x1, x28, x25
    sub     x2, x24, x25
    mov     x3, #0
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Lwcn_ok
    add     x10, x20, x22, lsl #9
    ldrb    w9, [x10, #MPT_NODE_KLEN]
    add     x25, x25, x9
    mov     x3, #0
.Lwcn_step:
    cmp     x26, #65
    b.hs    .Lwcn_inv
    mov     x0, x19
    mov     x1, x26
    mov     x2, x22
    bl      SYM(mako_mpt_walk_step)
    add     x26, x26, #1
    mov     x22, x0
    b       .Lwcn_loop
.Lwcn_del_check:
    cbz     x23, .Lwcn_ok
    cmp     w9, #TRIE_NODE_BRANCH
    cset    x5, eq
    mov     x0, x19
    mov     x1, x22
    add     x2, x28, x25
    sub     x3, x24, x25
    mov     x4, x26
    bl      SYM(mako_trie_witness_check_del_end)
    b       .Lwcn_ret
.Lwcn_ok:
    mov     x0, #MAKO_OK
    b       .Lwcn_ret
.Lwcn_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lwcn_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lwcn_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_trie_witness_check_nibs

/* i64 mako_trie_witness_check_path(MakoMpt *m, const u8 *key, u64 klen, u64 is_delete)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Ensures witness reveals every node needed for op. */
FN_BEGIN mako_trie_witness_check_path
    cmp     x2, #TRIE_MAX_KEY_BYTES
    b.hi    .Lwcp_inv_fast
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp, #32..#95]: 64B nibbles */
    mov     x19, x0                  /* m */
    mov     x20, x3                  /* is_delete */
    add     x0, sp, #32
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x2, x0                   /* nib_len */
    mov     x0, x19
    add     x1, sp, #32
    mov     x3, x20
    bl      SYM(mako_trie_witness_check_nibs)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lwcp_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_witness_check_path

/* i64 mako_trie_witness_apply(MakoMpt *m, const MakoTrieEntry *updates, u64 ucount)
 *   -> MAKO_OK or err. Applies batched upserts (val_len>0) and deletes (val_len==0). */
FN_BEGIN mako_trie_witness_apply
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* updates */
    mov     x21, x2                  /* ucount */
    mov     x22, #0                  /* i = 0 */
.Ltwa_loop:
    cmp     x22, x21
    b.hs    .Ltwa_ok
    add     x9, x20, x22, lsl #5     /* &updates[i] (TRIE_ENT_SIZE = 32B) */
    ldp     x23, x24, [x9, #TRIE_ENT_KEY_PTR]
    ldp     x25, x26, [x9, #TRIE_ENT_VAL_PTR]
    cmp     x24, #TRIE_MAX_KEY_BYTES
    b.hi    .Ltwa_inv
    cmp     x26, #MPT_NODE_MAX_VAL
    b.hi    .Ltwa_bounds
    cbz     x26, .Ltwa_del
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    mov     x3, #0
    bl      SYM(mako_trie_witness_check_path)
    tbnz    x0, #63, .Ltwa_ret
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    mov     x3, x25
    mov     x4, x26
    bl      SYM(mako_mpt_insert)
    tbnz    x0, #63, .Ltwa_ret
    b       .Ltwa_next
.Ltwa_del:
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    mov     x3, #1
    bl      SYM(mako_trie_witness_check_path)
    tbnz    x0, #63, .Ltwa_ret
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_mpt_delete)
    tbnz    x0, #63, .Ltwa_ret
.Ltwa_next:
    add     x22, x22, #1
    b       .Ltwa_loop
.Ltwa_ok:
    mov     x0, #MAKO_OK
    b       .Ltwa_ret
.Ltwa_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Ltwa_ret
.Ltwa_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Ltwa_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_trie_witness_apply

/* i64 mako_trie_witness_verify_transition(MakoMpt *m, const u8 pre_root[32],
 *                                         const u8 post_root[32], const Slice *witness,
 *                                         u64 wcount, const MakoTrieEntry *updates,
 *                                         u64 ucount) -> MAKO_OK or err. */
FN_BEGIN mako_trie_witness_verify_transition
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48..#79]: 32B computed post_root */
    mov     x19, x0                  /* m */
    mov     x20, x2                  /* post_root */
    mov     x21, x5                  /* updates */
    mov     x22, x6                  /* ucount */
    mov     x2, x3                   /* witness */
    mov     x3, x4                   /* wcount */
    bl      SYM(mako_trie_witness_hydrate)
    tbnz    x0, #63, .Lwvt_ret
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_trie_witness_apply)
    tbnz    x0, #63, .Lwvt_ret
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_mpt_root)
    tbnz    x0, #63, .Lwvt_ret
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lwvt_crypto
    mov     x0, #MAKO_OK
    b       .Lwvt_ret
.Lwvt_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lwvt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_witness_verify_transition
