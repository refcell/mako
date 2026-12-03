/* Dynamic mutable MPT mutations: insert (leaf/ext split) and delete (bottom-up collapse).
 *
 * Implements 100% canonical Ethereum Yellow Paper Appendix D structural normalization
 * (splitting leaves/extensions on insert, merging/collapsing branches/extensions on delete)
 * with zero recursion and atomic arena-capacity checks.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

/* void mako_mpt_shift_key(u8 key[64], u64 old_len, u64 shift).
 * Removes the first `shift` nibbles from key[0..old_len) via stack copy (alias-safe). */
FN_BEGIN mako_mpt_shift_key
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp, #32..#95]: 64B tmp */
    mov     x19, x0                  /* key */
    sub     x20, x1, x2              /* new_len = old_len - shift */
    add     x0, sp, #32
    add     x1, x19, x2
    mov     x2, x20
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x20
    bl      SYM(mako_trie_memcpy)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_mpt_shift_key

/* void mako_mpt_prepend_key(u8 dst[64], const u8 *pfx, u64 plen, const u8 *sfx, u64 slen).
 * Writes pfx[0..plen) || sfx[0..slen) into dst (alias-safe even when dst == sfx). */
FN_BEGIN mako_mpt_prepend_key
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #48..#111]: 64B tmp */
    mov     x19, x0                  /* dst */
    mov     x20, x2                  /* plen */
    mov     x21, x3                  /* sfx */
    mov     x22, x4                  /* slen */
    add     x0, sp, #48
    bl      SYM(mako_trie_memcpy)
    add     x0, sp, #48
    add     x0, x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    add     x1, sp, #48
    add     x2, x20, x22
    bl      SYM(mako_trie_memcpy)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_mpt_prepend_key

/* i64 mako_mpt_branch_put(MakoMpt *m, i64 br_idx, const u8 *rem, u64 rlen,
 *                         const u8 *val, u64 vlen) -> 0 or err.
 * Installs (rem, val) into a freshly allocated BRANCH node (into branch.val if rlen==0,
 * else allocates LEAF(rem[1..], val) at br->children[rem[0]]). */
FN_BEGIN mako_mpt_branch_put
    ldr     x9, [x0, #MPT_NODES_PTR]
    add     x10, x9, x1, lsl #9     /* br ptr */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x10                 /* br ptr */
    mov     x20, x5                  /* vlen */
    cbnz    x3, .Lmbp_leaf
    add     x0, x19, #MPT_NODE_VAL
    mov     x1, x4
    mov     x2, x5
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    mov     x1, x20
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     w1, [x0, #MPT_NODE_VLEN]
    mov     x0, #MAKO_OK
    ret
.Lmbp_leaf:
    ldrb    w21, [x2]                /* nib = rem[0] */
    and     w21, w21, #15
    add     x1, x2, #1
    sub     x2, x3, #1
    mov     x3, x4
    mov     x4, x5
    bl      SYM(mako_mpt_make_leaf)
    tbnz    x0, #63, .Lmbp_ret
    mov     x1, x19
    mov     x2, x21
    mov     x3, x0
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    add     x9, x1, #MPT_NODE_CHILDREN
    str     w3, [x9, x2, lsl #2]
    mov     x0, #MAKO_OK
    ret
.Lmbp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_mpt_branch_put

/* i64 mako_mpt_wrap_ext(MakoMpt *m, const u8 *pfx, u64 plen, i64 child_idx) -> ext_idx or err.
 * If plen == 0 returns child_idx unchanged; else allocates EXT(pfx[0..plen), child_idx). */
FN_BEGIN mako_mpt_wrap_ext
    cbz     x2, .Lmwe_pass
    ldr     x9, [x0, #MPT_NODES_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x9                  /* nodes_ptr */
    mov     x20, x1                  /* pfx */
    mov     x21, x2                  /* plen */
    mov     x22, x3                  /* child_idx */
    mov     x1, #TRIE_NODE_EXT
    bl      SYM(mako_mpt_alloc_node)
    tbnz    x0, #63, .Lmwe_ret
    mov     x23, x0                  /* ext_idx */
    add     x24, x19, x23, lsl #9    /* ext ptr */
    add     x0, x24, #MPT_NODE_KEY
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    mov     x0, x23
    mov     x1, x24
    mov     x2, x21
    mov     x3, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    strb    w2, [x1, #MPT_NODE_KLEN]
    str     w3, [x1, #MPT_NODE_CHILDREN]
    ret
.Lmwe_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lmwe_pass:
    mov     x0, x3
    ret
FN_END mako_mpt_wrap_ext

/* void mako_mpt_inc_count(MakoMpt *m). Increments m->count by 1 (leaf helper). */
FN_BEGIN mako_mpt_inc_count
    ldr     x1, [x0, #MPT_COUNT]
    add     x1, x1, #1
    str     x1, [x0, #MPT_COUNT]
    ret
FN_END mako_mpt_inc_count

/* void mako_mpt_move_leaf_to_branch(MakoMpt *m, i64 br_idx, i64 leaf_idx, u64 cp).
 * Places existing leaf's remainder after cp into br_idx (value if cp==klen, else child). */
FN_BEGIN mako_mpt_move_leaf_to_branch
    ldr     x9, [x0, #MPT_NODES_PTR]
    add     x10, x9, x1, lsl #9     /* br ptr */
    add     x11, x9, x2, lsl #9     /* leaf ptr */
    ldrb    w12, [x11, #MPT_NODE_KLEN]
    ldr     w13, [x11, #MPT_NODE_VLEN]
    add     x14, x11, #MPT_NODE_KEY
    ldrb    w14, [x14, x3]           /* old_nib (safe: cp <= 64, key+ref = 104B) */
    and     w14, w14, #15
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* br_idx */
    mov     x21, x2                  /* leaf_idx */
    mov     x22, x3                  /* cp */
    mov     x23, x11                 /* leaf ptr */
    mov     x24, x12                 /* old_klen */
    mov     x25, x10                 /* br ptr */
    mov     x26, x13                 /* old_vlen */
    cmp     x22, x24
    b.ne    .Lmmlb_child
    cmp     x26, #MPT_NODE_MAX_VAL
    b.hi    .Lmmlb_ret
    add     x0, x25, #MPT_NODE_VAL
    add     x1, x23, #MPT_NODE_VAL
    mov     x2, x26
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_mpt_free_node)
    mov     x0, x25
    mov     x1, x26
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     w1, [x0, #MPT_NODE_VLEN]
    ret
.Lmmlb_child:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x14
    mov     x3, x21
    bl      SYM(mako_mpt_set_link)
    add     x0, x23, #MPT_NODE_KEY
    mov     x1, x24
    add     x2, x22, #1
    bl      SYM(mako_mpt_shift_key)
    sub     x9, x24, x22
    sub     x9, x9, #1
    mov     x0, x23
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    strb    w9, [x0, #MPT_NODE_KLEN]
    mov     w10, #1
    strb    w10, [x0, #MPT_NODE_DIRTY]
    ret
.Lmmlb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_mpt_move_leaf_to_branch

/* i64 mako_mpt_split_leaf(MakoMpt *m, i64 leaf_idx, const u8 *rem, u64 rlen,
 *                         const u8 *val, u64 vlen) -> new_subtree_idx or err. */
FN_BEGIN mako_mpt_split_leaf
    ldr     x9, [x0, #MPT_NODES_PTR]
    add     x10, x9, x1, lsl #9     /* leaf ptr */
    ldrb    w11, [x10, #MPT_NODE_KLEN]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* leaf_idx */
    mov     x21, x2                  /* rem */
    mov     x22, x3                  /* rlen */
    mov     x23, x4                  /* val */
    mov     x24, x5                  /* vlen */
    mov     x25, x10                 /* leaf ptr */
    mov     x26, x11                 /* old_klen */
    add     x0, x25, #MPT_NODE_KEY
    mov     x1, x26
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_trie_common_prefix)
    mov     x27, x0                  /* cp */
    cmp     x27, x26
    b.ne    .Lmsl_split
    cmp     x27, x22
    b.ne    .Lmsl_split
    add     x0, x25, #MPT_NODE_VAL
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_trie_memcpy)
    mov     x0, x20
    mov     x1, x25
    mov     x2, x24
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     w2, [x1, #MPT_NODE_VLEN]
    mov     w3, #1
    strb    w3, [x1, #MPT_NODE_DIRTY]
    ret
.Lmsl_split:
    mov     x0, x19
    mov     x1, #TRIE_NODE_BRANCH
    bl      SYM(mako_mpt_alloc_node)
    tbnz    x0, #63, .Lmsl_ret
    mov     x28, x0                  /* br_idx */
    mov     x0, x19
    mov     x1, x28
    mov     x2, x20
    mov     x3, x27
    bl      SYM(mako_mpt_move_leaf_to_branch)
    mov     x0, x19
    mov     x1, x28
    add     x2, x21, x27
    sub     x3, x22, x27
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_mpt_branch_put)
    tbnz    x0, #63, .Lmsl_ret
    mov     x0, x19
    bl      SYM(mako_mpt_inc_count)
    mov     x0, x19
    mov     x1, x21
    mov     x2, x27
    mov     x3, x28
    bl      SYM(mako_mpt_wrap_ext)
.Lmsl_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_mpt_split_leaf

/* i64 mako_mpt_split_ext(MakoMpt *m, i64 ext_idx, u64 cp, const u8 *rem, u64 rlen,
 *                        const u8 *val, u64 vlen) -> new_subtree_idx or err.
 * Precondition: cp < ext->key_len <= 64. */
FN_BEGIN mako_mpt_split_ext
    ldr     x9, [x0, #MPT_NODES_PTR]
    add     x10, x9, x1, lsl #9     /* ext ptr */
    ldrb    w11, [x10, #MPT_NODE_KLEN]
    cmp     w11, #TRIE_MAX_NIBBLES
    b.hi    .Lmse_invalid_fast
    ldrsw   x12, [x10, #MPT_NODE_CHILDREN]
    add     x13, x10, #MPT_NODE_KEY
    ldrb    w14, [x13, x2]           /* old_nib = ekey[cp] */
    and     w14, w14, #15
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     x11, x12, [sp, #96]      /* save eklen, old_child */
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* ext_idx */
    mov     x21, x2                  /* cp */
    mov     x22, x3                  /* rem */
    mov     x23, x4                  /* rlen */
    mov     x24, x5                  /* val */
    mov     x25, x6                  /* vlen */
    mov     x26, x10                 /* ext ptr */
    mov     x28, x14                 /* old_nib */
    mov     x0, x19
    mov     x1, #TRIE_NODE_BRANCH
    bl      SYM(mako_mpt_alloc_node)
    tbnz    x0, #63, .Lmse_ret
    mov     x27, x0                  /* br_idx */
    ldp     x9, x3, [sp, #96]        /* x9=eklen, x3=old_child */
    add     x1, x26, #MPT_NODE_KEY
    add     x1, x1, x21
    add     x1, x1, #1
    sub     x2, x9, x21
    sub     x2, x2, #1               /* tail_len = eklen - cp - 1 */
    mov     x0, x19
    bl      SYM(mako_mpt_wrap_ext)
    tbnz    x0, #63, .Lmse_ret
    mov     x3, x0
    mov     x0, x19
    mov     x1, x27
    mov     x2, x28
    bl      SYM(mako_mpt_set_link)
    mov     x0, x19
    mov     x1, x27
    add     x2, x22, x21
    sub     x3, x23, x21
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_mpt_branch_put)
    tbnz    x0, #63, .Lmse_ret
    mov     x0, x19
    bl      SYM(mako_mpt_inc_count)
    cbnz    x21, .Lmse_keep_pfx
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_mpt_free_node)
    mov     x0, x27
    b       .Lmse_ret
.Lmse_keep_pfx:
    mov     x0, x20
    mov     x1, x26
    mov     x2, x21
    mov     x3, x27
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    strb    w2, [x1, #MPT_NODE_KLEN]
    str     w3, [x1, #MPT_NODE_CHILDREN]
    mov     w4, #1
    strb    w4, [x1, #MPT_NODE_DIRTY]
    ret
.Lmse_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lmse_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_mpt_split_ext

/* i64 mako_mpt_branch_set_val(MakoMpt *m, i64 br_idx, const u8 *val, u64 vlen, u64 wlen).
 * Overwrites or sets branch value (incrementing count if empty), marks walk dirty, returns 0. */
FN_BEGIN mako_mpt_branch_set_val
    ldr     x9, [x0, #MPT_NODES_PTR]
    add     x1, x9, x1, lsl #9
    ldr     w9, [x1, #MPT_NODE_VLEN]
    cbnz    w9, .Lmbsv_copy
    ldr     x10, [x0, #MPT_COUNT]
    add     x10, x10, #1
    str     x10, [x0, #MPT_COUNT]
.Lmbsv_copy:
    str     w3, [x1, #MPT_NODE_VLEN]
    mov     w9, #1
    strb    w9, [x1, #MPT_NODE_DIRTY]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x4
    add     x0, x1, #MPT_NODE_VAL
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_mpt_mark_dirty)
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_mpt_branch_set_val

/* i64 mako_mpt_insert_leaf_new(MakoMpt *m, const u8 *rem, u64 rlen,
 *                              const u8 *val, u64 vlen) -> leaf_idx or err. */
FN_BEGIN mako_mpt_insert_leaf_new
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_mpt_make_leaf)
    tbnz    x0, #63, .Lmiln_ret
    ldr     x9, [x19, #MPT_COUNT]
    add     x9, x9, #1
    str     x9, [x19, #MPT_COUNT]
.Lmiln_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_mpt_insert_leaf_new

/* i64 mako_mpt_finish_insert(MakoMpt *m, i64 new_idx, i64 parent_idx, u64 slot, u64 walk_len).
 * Relinks new_idx under (parent_idx, slot) and marks walk_nodes[0..walk_len) dirty. */
FN_BEGIN mako_mpt_finish_insert
    tbnz    x1, #63, .Lmfi_err
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                  /* m */
    mov     x20, x4                  /* walk_len */
    mov     x4, x1                   /* new_idx */
    mov     x1, x2                   /* parent_idx */
    mov     x2, x3                   /* slot */
    mov     x3, x4                   /* child_idx */
    bl      SYM(mako_mpt_set_link)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_mpt_mark_dirty)
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lmfi_err:
    mov     x0, x1
    ret
FN_END mako_mpt_finish_insert

/* i64 mako_mpt_try_ext_insert(MakoMpt *m, i64 ext_idx, const u8 *rem, u64 rlen,
 *                             const u8 *val, u64 vlen) -> new_idx (>=0), -99 descend, or err. */
FN_BEGIN mako_mpt_try_ext_insert
    ldr     x9, [x0, #MPT_NODES_PTR]
    add     x10, x9, x1, lsl #9     /* ext ptr */
    ldrb    w11, [x10, #MPT_NODE_KLEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* ext_idx */
    mov     x21, x2                  /* rem */
    mov     x22, x3                  /* rlen */
    mov     x23, x4                  /* val */
    mov     x24, x5                  /* vlen */
    mov     x25, x11                 /* eklen */
    add     x0, x10, #MPT_NODE_KEY
    mov     x1, x25
    bl      SYM(mako_trie_common_prefix)
    cmp     x0, x25
    b.hs    .Lmtei_descend
    mov     x2, x0                   /* cp < eklen */
    mov     x0, x19
    mov     x1, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x6, x24
    bl      SYM(mako_mpt_split_ext)
    b       .Lmtei_ret
.Lmtei_descend:
    mov     x0, #-99
.Lmtei_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_mpt_try_ext_insert

/* i64 mako_mpt_walk_step(MakoMpt *m, u64 walk_len, i64 node_idx, u64 slot) -> child_idx.
 * Pushes (node_idx, slot) onto walk stack and returns nodes[node_idx].children[slot]. */
FN_BEGIN mako_mpt_walk_step
    ldr     x5, [x0, #MPT_NODES_PTR]
    mov     x4, #MPT_WALK_NODES
    add     x4, x0, x4
    str     x2, [x4, x1, lsl #3]
    mov     x4, #MPT_WALK_NIBS
    add     x4, x0, x4
    strb    w3, [x4, x1]
    add     x5, x5, x2, lsl #9
    add     x5, x5, #MPT_NODE_CHILDREN
    ldrsw   x0, [x5, x3, lsl #2]
    ret
FN_END mako_mpt_walk_step

/* i64 mako_mpt_insert_nonbranch(MakoMpt *m, i64 cur_idx, const u8 *rem, u64 rlen,
 *                               const u8 *val, u64 vlen) -> new_idx, -99 ext-descend, or err. */
FN_BEGIN mako_mpt_insert_nonbranch
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    tbnz    x1, #63, .Lminb_new_leaf
    ldr     x9, [x0, #MPT_NODES_PTR]
    add     x10, x9, x1, lsl #9
    ldrb    w11, [x10, #MPT_NODE_KIND]
    cmp     w11, #TRIE_NODE_LEAF
    b.eq    .Lminb_leaf
    cmp     w11, #TRIE_NODE_EXT
    b.eq    .Lminb_ext
    mov     x0, #MAKO_ERR_INVALID
    b       .Lminb_ret
.Lminb_new_leaf:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    mov     x4, x5
    bl      SYM(mako_mpt_insert_leaf_new)
    b       .Lminb_ret
.Lminb_leaf:
    bl      SYM(mako_mpt_split_leaf)
    b       .Lminb_ret
.Lminb_ext:
    bl      SYM(mako_mpt_try_ext_insert)
.Lminb_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_mpt_insert_nonbranch

/* i64 mako_mpt_read_node_meta(const MakoMpt *m, i64 idx) -> (klen<<8)|kind, or -1 if OOB. */
FN_BEGIN mako_mpt_read_node_meta
    ldp     x2, x3, [x0, #MPT_NODES_PTR]
    cmp     x1, x3
    b.hs    .Lmrnm_oob
    add     x4, x2, x1, lsl #9
    ldrh    w0, [x4, #MPT_NODE_KIND]
    ret
.Lmrnm_oob:
    mov     x0, #-1
    ret
FN_END mako_mpt_read_node_meta

/* i64 mako_mpt_insert_nibs(MakoMpt *m, const u8 *nibs, u64 nib_len,
 *                          const u8 *val, u64 vlen) -> MAKO_OK or err. */
FN_BEGIN mako_mpt_insert_nibs
    ldr     x11, [x0, #MPT_ROOT_IDX]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* nibs */
    mov     x21, x2                  /* nib_len */
    mov     x22, x3                  /* val */
    mov     x23, x4                  /* vlen */
    mov     x24, #0                  /* depth */
    mov     x25, #0                  /* walk_len */
    mov     x26, #MPT_NULL           /* parent_idx */
    mov     x28, #0                  /* parent_slot */
    mov     x27, x11                 /* cur_idx */
.Lmin_loop:
    tbnz    x27, #63, .Lmin_nonbranch
    cmp     x25, #65
    b.hs    .Lmin_invalid
    mov     x0, x19
    mov     x1, x27
    bl      SYM(mako_mpt_read_node_meta)
    tbnz    x0, #63, .Lmin_invalid
    lsr     x12, x0, #8
    str     x12, [sp, #104]
    and     w11, w0, #0xff
    cmp     w11, #TRIE_NODE_BRANCH
    b.ne    .Lmin_nonbranch
    cmp     x24, x21
    b.eq    .Lmin_br_val
    ldrb    w28, [x20, x24]
    and     w28, w28, #15
    add     x24, x24, #1
.Lmin_descend:
    mov     x26, x27
    mov     x0, x19
    mov     x1, x25
    mov     x2, x27
    mov     x3, x28
    bl      SYM(mako_mpt_walk_step)
    add     x25, x25, #1
    mov     x27, x0
    b       .Lmin_loop
.Lmin_nonbranch:
    mov     x0, x19
    mov     x1, x27
    add     x2, x20, x24
    sub     x3, x21, x24
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_mpt_insert_nonbranch)
    cmn     x0, #99
    b.ne    .Lmin_relink
    ldr     x11, [sp, #104]
    sub     x12, x21, x24
    cmp     x11, x12
    b.hi    .Lmin_invalid
    add     x24, x24, x11
    mov     x28, #0
    b       .Lmin_descend
.Lmin_br_val:
    mov     x0, x19
    mov     x1, x27
    mov     x2, x22
    mov     x3, x23
    mov     x4, x25
    bl      SYM(mako_mpt_branch_set_val)
    b       .Lmin_ret
.Lmin_relink:
    mov     x1, x0
    mov     x0, x19
    mov     x2, x26
    mov     x3, x28
    mov     x4, x25
    bl      SYM(mako_mpt_finish_insert)
    b       .Lmin_ret
.Lmin_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lmin_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_mpt_insert_nibs

/* i64 mako_mpt_insert(MakoMpt *m, const u8 *key, u64 klen,
 *                     const u8 *val, u64 vlen) -> MAKO_OK or err.
 * Inserts or updates (key, val). Empty val delegates to mako_mpt_delete. */
FN_BEGIN mako_mpt_insert
    cmp     x2, #TRIE_MAX_KEY_BYTES
    b.hi    .Lmi_invalid_fast
    cmp     x4, #MPT_NODE_MAX_VAL
    b.hi    .Lmi_bounds_fast
    cbnz    x4, .Lmi_nonempty
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_mpt_delete)
    ldp     x29, x30, [sp], #16
    ret
.Lmi_nonempty:
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp, #64..#127]: 64B unpacked nibbles */
    mov     x19, x0                  /* m */
    mov     x20, x3                  /* val */
    mov     x21, x4                  /* vlen */
    add     x0, sp, #64
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x22, x0                  /* nib_len */
    mov     x0, x19
    bl      SYM(mako_mpt_avail_nodes)
    cmp     x0, #3
    b.lo    .Lmi_full
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x22
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_mpt_insert_nibs)
    b       .Lmi_ret
.Lmi_full:
    mov     x0, #MAKO_ERR_FULL
.Lmi_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lmi_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lmi_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mpt_insert

/* i64 mako_mpt_collapse_branch_node(MakoMpt *m, i64 br_idx) -> new_idx (-1 if freed).
 * Normalizes a Branch node after deletion (0 allocs):
 *   0 children, no val -> free, return -1
 *   0 children, val    -> convert in-place to Leaf([], val)
 *   1 child, no val    -> merge into Leaf/Ext or convert in-place to Ext([nib], child)
 *   otherwise          -> keep Branch, mark dirty. */
FN_BEGIN mako_mpt_collapse_branch_node
    ldp     x9, x13, [x0, #MPT_NODES_PTR]
    cmp     x1, x13
    b.hs    .Lmcb_keep_bad
    add     x10, x9, x1, lsl #9     /* br ptr */
    /* Count occupied children and record sole (nib, child_idx). */
    add     x11, x10, #MPT_NODE_CHILDREN
    mov     x2, #0                   /* i = 0..15 */
    mov     x3, #0                   /* n_ch */
    mov     x4, #0                   /* sole_nib */
    mov     x5, #MPT_NULL            /* sole_child */
.Lmcb_cnt:
    cmp     x2, #16
    b.hs    .Lmcb_check
    ldrsw   x6, [x11, x2, lsl #2]
    tbnz    x6, #63, .Lmcb_next
    add     x3, x3, #1
    mov     x4, x2
    mov     x5, x6
.Lmcb_next:
    add     x2, x2, #1
    b       .Lmcb_cnt
.Lmcb_check:
    ldr     w6, [x10, #MPT_NODE_VLEN]
    cbnz    x3, .Lmcb_has_ch
    /* 0 children */
    cbnz    w6, .Lmcb_to_leaf
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_mpt_free_node)
    mov     x0, #MPT_NULL
    ldp     x29, x30, [sp], #16
    ret
.Lmcb_to_leaf:
    mov     w7, #TRIE_NODE_LEAF
    strb    w7, [x10, #MPT_NODE_KIND]
    strb    wzr, [x10, #MPT_NODE_KLEN]
    mov     w7, #1
    strb    w7, [x10, #MPT_NODE_DIRTY]
    mov     x0, x1
    ret
.Lmcb_has_ch:
    cmp     x3, #1
    b.ne    .Lmcb_keep
    cbnz    w6, .Lmcb_keep
    cmp     x5, x13
    b.hs    .Lmcb_keep
    add     x12, x9, x5, lsl #9     /* child ptr */
    ldrb    w7, [x12, #MPT_NODE_KIND]
    cmp     w7, #TRIE_NODE_BRANCH
    b.eq    .Lmcb_to_ext
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x4                   /* sole_nib */
    mov     x3, x5                   /* child_idx */
    bl      SYM(mako_mpt_merge_sole_child)
    ldp     x29, x30, [sp], #16
    ret
.Lmcb_to_ext:
    mov     w7, #TRIE_NODE_EXT
    strb    w7, [x10, #MPT_NODE_KIND]
    mov     w7, #1
    strb    w7, [x10, #MPT_NODE_KLEN]
    strb    w7, [x10, #MPT_NODE_DIRTY]
    strb    w4, [x10, #MPT_NODE_KEY]
    str     w5, [x10, #MPT_NODE_CHILDREN]
    mov     x0, x1
    ret
.Lmcb_keep:
    mov     w7, #1
    strb    w7, [x10, #MPT_NODE_DIRTY]
.Lmcb_keep_bad:
    mov     x0, x1
    ret
FN_END mako_mpt_collapse_branch_node

/* i64 mako_mpt_merge_sole_child(MakoMpt *m, i64 br_idx, u64 nib, i64 child_idx) -> new_idx.
 * Prepends [nib] to sole Leaf/Ext child's key and frees br_idx. */
FN_BEGIN mako_mpt_merge_sole_child
    ldp     x9, x10, [x0, #MPT_NODES_PTR]
    cmp     x3, x10
    b.hs    .Lmmsc_keep
    add     x12, x9, x3, lsl #9
    ldrb    w14, [x12, #MPT_NODE_KLEN]
    cmp     w14, #63
    b.hi    .Lmmsc_keep
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    strb    w2, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x3
    mov     x22, x12
    add     x0, x22, #MPT_NODE_KEY
    add     x1, sp, #48
    mov     x2, #1
    add     x3, x22, #MPT_NODE_KEY
    mov     x4, x14
    bl      SYM(mako_mpt_prepend_key)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_mpt_free_node)
    mov     x0, x21
    mov     x1, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ldrb    w2, [x1, #MPT_NODE_KLEN]
    add     w2, w2, #1
    strb    w2, [x1, #MPT_NODE_KLEN]
    mov     w3, #1
    strb    w3, [x1, #MPT_NODE_DIRTY]
    ret
.Lmmsc_keep:
    mov     x0, x1
    ret
FN_END mako_mpt_merge_sole_child

/* i64 mako_mpt_collapse_ext_node(MakoMpt *m, i64 ext_idx) -> new_idx (-1 if freed).
 * Normalizes an Extension node after child change: merges Ext+Leaf or Ext+Ext. */
FN_BEGIN mako_mpt_collapse_ext_node
    ldp     x9, x12, [x0, #MPT_NODES_PTR]
    cmp     x1, x12
    b.hs    .Lmce_keep_bad
    add     x10, x9, x1, lsl #9
    ldrsw   x2, [x10, #MPT_NODE_CHILDREN]
    tbnz    x2, #63, .Lmce_free_self
    cmp     x2, x12
    b.hs    .Lmce_keep
    add     x11, x9, x2, lsl #9
    ldrb    w3, [x11, #MPT_NODE_KIND]
    cmp     w3, #TRIE_NODE_BRANCH
    b.eq    .Lmce_keep
    ldrb    w5, [x10, #MPT_NODE_KLEN]
    ldrb    w4, [x11, #MPT_NODE_KLEN]
    add     x6, x5, x4
    cmp     x6, #TRIE_MAX_NIBBLES
    b.hi    .Lmce_keep
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x11
    mov     x23, x6
    add     x0, x22, #MPT_NODE_KEY
    add     x1, x10, #MPT_NODE_KEY
    mov     x2, x5
    add     x3, x22, #MPT_NODE_KEY
    bl      SYM(mako_mpt_prepend_key)
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_mpt_free_node)
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    strb    w2, [x1, #MPT_NODE_KLEN]
    mov     w3, #1
    strb    w3, [x1, #MPT_NODE_DIRTY]
    ret
.Lmce_free_self:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_mpt_free_node)
    mov     x0, #MPT_NULL
    ldp     x29, x30, [sp], #16
    ret
.Lmce_keep:
    mov     w4, #1
    strb    w4, [x10, #MPT_NODE_DIRTY]
.Lmce_keep_bad:
    mov     x0, x1
    ret
FN_END mako_mpt_collapse_ext_node

/* void mako_mpt_delete_unwind(MakoMpt *m, u64 walk_len, i64 repl_idx).
 * Unwinds walk_nodes[0..walk_len) bottom-up, relinking and collapsing branches/exts. */
FN_BEGIN mako_mpt_delete_unwind
    ldp     x9, x11, [x0, #MPT_NODES_PTR]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* walk_len */
    mov     x21, x2                  /* repl_idx */
    mov     x23, x9                  /* nodes_ptr */
    mov     x24, x11                 /* max_nodes */
.Lmdu_loop:
    cbz     x20, .Lmdu_root
    sub     x20, x20, #1
    mov     x10, #MPT_WALK_NODES
    add     x10, x19, x10
    ldr     x22, [x10, x20, lsl #3]  /* parent_idx */
    mov     x10, #MPT_WALK_NIBS
    add     x10, x19, x10
    ldrb    w2, [x10, x20]           /* slot */
    and     w2, w2, #15
    mov     x0, x19
    mov     x1, x22
    mov     x3, x21
    bl      SYM(mako_mpt_set_link)
    cmp     x22, x24
    b.hs    .Lmdu_loop
    add     x10, x23, x22, lsl #9
    ldrb    w9, [x10, #MPT_NODE_KIND]
    mov     x0, x19
    mov     x1, x22
    cmp     w9, #TRIE_NODE_BRANCH
    b.eq    .Lmdu_br
    bl      SYM(mako_mpt_collapse_ext_node)
    mov     x21, x0
    b       .Lmdu_loop
.Lmdu_br:
    bl      SYM(mako_mpt_collapse_branch_node)
    mov     x21, x0
    b       .Lmdu_loop
.Lmdu_root:
    mov     x0, x19
    mov     x1, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x0, #MPT_ROOT_IDX]
    str     xzr, [x0, #MPT_ROOT_VALID]
    ret
FN_END mako_mpt_delete_unwind

/* i64 mako_mpt_delete_nibs(MakoMpt *m, const u8 *nibs, u64 nib_len) -> MAKO_OK.
 * Walks down nibs[0..nib_len), deletes target if found, and unwinds via delete_unwind. */
FN_BEGIN mako_mpt_delete_nibs
    ldp     x10, x11, [x0, #MPT_NODES_PTR]
    ldr     x9, [x0, #MPT_ROOT_IDX]
    tbnz    x9, #63, .Lmdn_noop_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* nibs */
    mov     x21, x2                  /* nib_len */
    mov     x22, #0                  /* depth */
    mov     x23, #0                  /* walk_len */
    mov     x24, #65                 /* fuel */
    mov     x25, x9                  /* cur_idx */
    mov     x27, x10                 /* nodes_ptr */
    mov     x28, x11                 /* max_nodes */
.Lmdn_walk:
    cbz     x24, .Lmdn_ok
    sub     x24, x24, #1
    cmp     x25, x28
    b.hs    .Lmdn_ok
    add     x26, x27, x25, lsl #9    /* node ptr */
    ldrb    w9, [x26, #MPT_NODE_KIND]
    cmp     w9, #TRIE_NODE_BRANCH
    b.eq    .Lmdn_branch
    cmp     w9, #TRIE_NODE_LEAF
    b.eq    .Lmdn_leaf
    cmp     w9, #TRIE_NODE_EXT
    b.ne    .Lmdn_ok
    mov     x0, x26
    add     x1, x20, x22
    sub     x2, x21, x22
    mov     x3, #0
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Lmdn_ok
    ldrb    w9, [x26, #MPT_NODE_KLEN]
    add     x22, x22, x9
    mov     x3, #0
.Lmdn_step:
    mov     x0, x19
    mov     x1, x23
    mov     x2, x25
    bl      SYM(mako_mpt_walk_step)
    add     x23, x23, #1
    mov     x25, x0
    b       .Lmdn_walk
.Lmdn_branch:
    cmp     x22, x21
    b.eq    .Lmdn_br_val
    ldrb    w3, [x20, x22]
    and     w3, w3, #15
    add     x22, x22, #1
    b       .Lmdn_step
.Lmdn_br_val:
    mov     x0, x19
    mov     x1, x25
    mov     x2, #1
    mov     x3, x23
    bl      SYM(mako_mpt_delete_commit)
    b       .Lmdn_ok
.Lmdn_leaf:
    mov     x0, x26
    add     x1, x20, x22
    sub     x2, x21, x22
    mov     x3, #1
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Lmdn_ok
    mov     x0, x19
    mov     x1, x25
    mov     x2, #0
    mov     x3, x23
    bl      SYM(mako_mpt_delete_commit)
.Lmdn_ok:
    mov     x0, #MAKO_OK
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lmdn_noop_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_mpt_delete_nibs

/* void mako_mpt_delete_commit(MakoMpt *m, i64 idx, u64 is_branch, u64 walk_len).
 * Removes target value (branch val or leaf node), decrements m->count, and unwinds. */
FN_BEGIN mako_mpt_delete_commit
    ldr     x9, [x0, #MPT_NODES_PTR]
    add     x10, x9, x1, lsl #9
    cbz     x2, .Lmdc_leaf
    ldr     w11, [x10, #MPT_NODE_VLEN]
    cbz     w11, .Lmdc_noop
    str     wzr, [x10, #MPT_NODE_VLEN]
    ldr     x11, [x0, #MPT_COUNT]
    sub     x11, x11, #1
    str     x11, [x0, #MPT_COUNT]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                  /* m */
    mov     x20, x3                  /* walk_len */
    bl      SYM(mako_mpt_collapse_branch_node)
    mov     x2, x0
    b       .Lmdc_unwind
.Lmdc_leaf:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                  /* m */
    mov     x20, x3                  /* walk_len */
    bl      SYM(mako_mpt_free_node)
    ldr     x11, [x19, #MPT_COUNT]
    sub     x11, x11, #1
    str     x11, [x19, #MPT_COUNT]
    mov     x2, #MPT_NULL
.Lmdc_unwind:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_mpt_delete_unwind)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
.Lmdc_noop:
    ret
FN_END mako_mpt_delete_commit

/* i64 mako_mpt_delete(MakoMpt *m, const u8 *key, u64 klen) -> MAKO_OK or MAKO_ERR_INVALID.
 * Deletes key if present (no-op if absent) and restores canonical MPT structure bottom-up. */
FN_BEGIN mako_mpt_delete
    cmp     x2, #TRIE_MAX_KEY_BYTES
    b.hi    .Lmd_invalid_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp, #32..#95]: 64B unpacked nibbles */
    mov     x19, x0
    add     x0, sp, #32
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_mpt_delete_nibs)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lmd_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_mpt_delete
