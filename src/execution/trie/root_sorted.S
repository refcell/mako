/* Ordered Modified Merkle Patricia Trie root builder (Ethereum Yellow Paper Appendix D).
 *
 * Single-pass, zero-recursion, zero-heap depth-indexed HashBuilder computing exact
 * Ethereum tx, receipt, withdrawal, storage, and state roots over sorted (key, val)
 * streams using verified mako_keccak256 and MPT node encoders.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "trie.inc"

/* void mako_trie_builder_init(MakoTrieBuilder *b).
 * Zeroes the 1280-byte builder header (has_cur, cur_key, masks[0..64], vptrs/vlens[0..64]). */
FN_BEGIN mako_trie_builder_init
    mov     x1, #0
.Lbinit_loop:
    cmp     x1, #(TRIE_BLD_RLP_BUF / 8)
    b.hs    .Lbinit_done
    str     xzr, [x0, x1, lsl #3]
    add     x1, x1, #1
    b       .Lbinit_loop
.Lbinit_done:
    ret
FN_END mako_trie_builder_init

/* void mako_trie_set_branch_val(MakoTrieBuilder *b, u64 d, const u8 *vptr, u64 vlen).
 * Leaf helper storing optional branch value (vptr, vlen) at depth d (0..64). */
FN_BEGIN mako_trie_set_branch_val
    add     x4, x0, #TRIE_BLD_VPTRS
    str     x2, [x4, x1, lsl #3]
    add     x4, x0, #TRIE_BLD_VLENS
    str     x3, [x4, x1, lsl #3]
    ret
FN_END mako_trie_set_branch_val

/* u64 mako_trie_byte_gt(const u8 *a, const u8 *b, u64 idx) -> 1 if b[idx] > a[idx], else 0. */
FN_BEGIN mako_trie_byte_gt
    ldrb    w3, [x0, x2]
    ldrb    w4, [x1, x2]
    cmp     w4, w3
    cset    x0, hi
    ret
FN_END mako_trie_byte_gt

/* void mako_trie_clear_slot_lens(MakoBranchSlot slots[16]).
 * Clears the length byte of all 16 branch child slots to 0 (empty -> 0x80). */
FN_BEGIN mako_trie_clear_slot_lens
    mov     x1, #16
.Lcsl_loop:
    strb    wzr, [x0, #TRIE_SLOT_LEN]
    add     x0, x0, #TRIE_SLOT_SIZE
    subs    x1, x1, #1
    b.ne    .Lcsl_loop
    ret
FN_END mako_trie_clear_slot_lens

/* i64 mako_trie_find_deepest_branch(const MakoTrieBuilder *b, u64 min_d, u64 max_d) -> d or -1.
 * Scans d from max_d down to min_d; returns largest d with masks[d]!=0 or vlens[d]!=0, else -1.
 * Precondition: min_d <= max_d <= 64. */
FN_BEGIN mako_trie_find_deepest_branch
    add     x3, x0, #TRIE_BLD_MASKS
    add     x4, x0, #TRIE_BLD_VLENS
    mov     x5, x2
.Lfdb_loop:
    ldrh    w6, [x3, x5, lsl #1]
    ldr     x7, [x4, x5, lsl #3]
    orr     x6, x6, x7
    cbnz    x6, .Lfdb_found
    cmp     x5, x1
    b.eq    .Lfdb_none
    sub     x5, x5, #1
    b       .Lfdb_loop
.Lfdb_found:
    mov     x0, x5
    ret
.Lfdb_none:
    mov     x0, #-1
    ret
FN_END mako_trie_find_deepest_branch

/* void mako_trie_set_slot_ref(MakoTrieBuilder *b, u64 d, u64 nib,
 *                             const u8 *ref, u64 ref_len).
 * Installs child_ref (1..33B) into b->slots[d][nib], clearing slot lens if first entry at d. */
FN_BEGIN mako_trie_set_slot_ref
    add     x9, x0, #TRIE_BLD_MASKS
    ldrh    w10, [x9, x1, lsl #1]    /* read old_mask before stack spills */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                  /* b */
    mov     x20, x1                  /* d (0..64) */
    mov     x21, x2                  /* nib (0..15) */
    mov     x22, x3                  /* ref */
    mov     x23, x4                  /* ref_len (1..33) */
    mov     x25, x10                 /* old_mask */
    mov     x9, #TRIE_BLD_SLOTS
    add     x24, x19, x9
    add     x24, x24, x20, lsl #9
    add     x24, x24, x20, lsl #8
    cbnz    x25, .Lssr_active
    mov     x0, x24
    bl      SYM(mako_trie_clear_slot_lens)
.Lssr_active:
    add     x24, x24, x21, lsl #5
    add     x24, x24, x21, lsl #4
    add     x0, x24, #TRIE_SLOT_DATA
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_trie_memcpy)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x23
    mov     x4, x24
    mov     x5, x25
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    add     x9, x0, #TRIE_BLD_MASKS
    mov     x11, #1
    lsl     x11, x11, x2
    orr     w5, w5, w11
    strh    w5, [x9, x1, lsl #1]
    strb    w3, [x4, #TRIE_SLOT_LEN]
    ret
FN_END mako_trie_set_slot_ref

/* i64 mako_trie_insert_cur_leaf(MakoTrieBuilder *b, u64 d) -> 0 or err.
 * Encodes b->cur_key[d+1..cur_klen) with b->cur_val as a Leaf, computes its node_ref,
 * and installs it into b->slots[d][cur_key[d]]. Precondition: d < cur_klen <= 64. */
FN_BEGIN mako_trie_insert_cur_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* b */
    mov     x20, x1                  /* d */
    ldr     x9, [x19, #TRIE_BLD_CUR_KLEN]
    add     x2, x19, #TRIE_BLD_CUR_KEY
    add     x2, x2, x20
    add     x2, x2, #1               /* suffix = cur_key + d + 1 */
    sub     x3, x9, x20
    sub     x3, x3, #1               /* suffix_len = cur_klen - d - 1 */
    add     x0, x19, #TRIE_BLD_RLP_BUF
    mov     x1, #TRIE_BLD_RLP_CAP
    ldr     x4, [x19, #TRIE_BLD_CUR_VPTR]
    ldr     x5, [x19, #TRIE_BLD_CUR_VLEN]
    bl      SYM(mako_trie_encode_leaf)
    tbnz    x0, #63, .Licl_ret
    mov     x3, x0                   /* rlp_len */
    mov     x9, #TRIE_BLD_REF_BUF
    add     x0, x19, x9
    mov     x1, #64
    add     x2, x19, #TRIE_BLD_RLP_BUF
    ADR_PAGE(x4, SYM(mako_keccak256))
    ADD_PAGEOFF(x4, SYM(mako_keccak256))
    bl      SYM(mako_trie_node_ref)
    tbnz    x0, #63, .Licl_ret
    mov     x4, x0                   /* ref_len */
    add     x9, x19, #TRIE_BLD_CUR_KEY
    ldrb    w2, [x9, x20]            /* nib = cur_key[d] */
    cmp     w2, #15
    b.hi    .Licl_invalid
    mov     x0, x19
    mov     x1, x20
    mov     x9, #TRIE_BLD_REF_BUF
    add     x3, x19, x9
    bl      SYM(mako_trie_set_slot_ref)
    mov     x0, #MAKO_OK
    b       .Licl_ret
.Licl_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Licl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_insert_cur_leaf

/* i64 mako_trie_attach_child(MakoTrieBuilder *b, u64 parent_d, u64 child_d,
 *                            const u8 *ref, u64 ref_len) -> 0 or err.
 * Attaches child subtree (at child_d) into branch parent_d at slot cur_key[parent_d],
 * wrapping with an Extension node iff child_d > parent_d + 1. */
FN_BEGIN mako_trie_attach_child
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* b */
    mov     x20, x1                  /* parent_d */
    mov     x21, x2                  /* child_d */
    mov     x22, x3                  /* ref */
    mov     x23, x4                  /* ref_len */
    add     x9, x20, #1
    cmp     x21, x9
    b.ls    .Lac_install
    /* Wrap with Extension(cur_key[parent_d+1 .. child_d), ref) -> node_ref */
    add     x0, x19, #TRIE_BLD_RLP_BUF
    mov     x1, #TRIE_BLD_RLP_CAP
    add     x2, x19, #TRIE_BLD_CUR_KEY
    add     x2, x2, x9
    sub     x3, x21, x9
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_trie_encode_ext)
    tbnz    x0, #63, .Lac_ret
    mov     x3, x0
    mov     x9, #TRIE_BLD_REF_BUF
    add     x0, x19, x9
    mov     x1, #64
    add     x2, x19, #TRIE_BLD_RLP_BUF
    ADR_PAGE(x4, SYM(mako_keccak256))
    ADD_PAGEOFF(x4, SYM(mako_keccak256))
    bl      SYM(mako_trie_node_ref)
    tbnz    x0, #63, .Lac_ret
    mov     x9, #TRIE_BLD_REF_BUF
    add     x22, x19, x9
    mov     x23, x0
.Lac_install:
    add     x9, x19, #TRIE_BLD_CUR_KEY
    ldrb    w2, [x9, x20]
    cmp     w2, #15
    b.hi    .Lac_invalid
    mov     x0, x19
    mov     x1, x20
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_trie_set_slot_ref)
    mov     x0, #MAKO_OK
    b       .Lac_ret
.Lac_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lac_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_attach_child

/* i64 mako_trie_collapse_branch(MakoTrieBuilder *b, u64 d) -> rlp_len in b->rlp_buf or err.
 * Encodes branch at depth d into b->rlp_buf and resets masks[d] and vlens[d] to 0. */
FN_BEGIN mako_trie_collapse_branch
    add     x9, x0, #TRIE_BLD_MASKS
    ldrh    w10, [x9, x1, lsl #1]
    add     x9, x0, #TRIE_BLD_VPTRS
    ldr     x11, [x9, x1, lsl #3]
    add     x9, x0, #TRIE_BLD_VLENS
    ldr     x12, [x9, x1, lsl #3]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                  /* b */
    mov     x20, x1                  /* d */
    mov     x22, x11                 /* vptr */
    mov     x23, x12                 /* vlen */
    mov     x9, #TRIE_BLD_SLOTS
    add     x21, x19, x9
    add     x21, x21, x20, lsl #9
    add     x21, x21, x20, lsl #8    /* slots[d] */
    cbnz    w10, .Lcb_encode
    mov     x0, x21
    bl      SYM(mako_trie_clear_slot_lens)
.Lcb_encode:
    add     x0, x19, #TRIE_BLD_RLP_BUF
    mov     x1, #TRIE_BLD_RLP_CAP
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_trie_encode_branch)
    mov     x1, x19
    mov     x2, x20
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    add     x9, x1, #TRIE_BLD_MASKS
    strh    wzr, [x9, x2, lsl #1]
    add     x9, x1, #TRIE_BLD_VLENS
    str     xzr, [x9, x2, lsl #3]
    ret
FN_END mako_trie_collapse_branch

/* i64 mako_trie_hash_root_ext(MakoTrieBuilder *b, u64 d, u64 rlp_len, u8 *out_root) -> 0|err.
 * Wraps the branch RLP in b->rlp_buf (length rlp_len) with root Extension(cur_key[0..d))
 * and hashes the resulting root RLP with mako_keccak256 into out_root[32]. */
FN_BEGIN mako_trie_hash_root_ext
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                  /* b */
    mov     x20, x1                  /* d (1..64) */
    mov     x21, x3                  /* out_root */
    mov     x3, x2                   /* rlp_len */
    mov     x9, #TRIE_BLD_REF_BUF
    add     x0, x19, x9
    mov     x1, #64
    add     x2, x19, #TRIE_BLD_RLP_BUF
    ADR_PAGE(x4, SYM(mako_keccak256))
    ADD_PAGEOFF(x4, SYM(mako_keccak256))
    bl      SYM(mako_trie_node_ref)
    tbnz    x0, #63, .Lhre_ret
    mov     x5, x0
    add     x0, x19, #TRIE_BLD_RLP_BUF
    mov     x1, #TRIE_BLD_RLP_CAP
    add     x2, x19, #TRIE_BLD_CUR_KEY
    mov     x3, x20
    mov     x9, #TRIE_BLD_REF_BUF
    add     x4, x19, x9
    bl      SYM(mako_trie_encode_ext)
    tbnz    x0, #63, .Lhre_ret
    mov     x2, x0
    mov     x0, x21
    add     x1, x19, #TRIE_BLD_RLP_BUF
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lhre_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_hash_root_ext

/* i64 mako_trie_hash_single_leaf(MakoTrieBuilder *b, u8 *out_root) -> 0 or err.
 * Encodes pending cur entry as a root Leaf and writes keccak256(rlp) to out_root[32]. */
FN_BEGIN mako_trie_hash_single_leaf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    add     x0, x19, #TRIE_BLD_RLP_BUF
    mov     x1, #TRIE_BLD_RLP_CAP
    add     x2, x19, #TRIE_BLD_CUR_KEY
    ldr     x3, [x19, #TRIE_BLD_CUR_KLEN]
    ldr     x4, [x19, #TRIE_BLD_CUR_VPTR]
    ldr     x5, [x19, #TRIE_BLD_CUR_VLEN]
    bl      SYM(mako_trie_encode_leaf)
    tbnz    x0, #63, .Lhsl_ret
    mov     x2, x0
    mov     x0, x20
    add     x1, x19, #TRIE_BLD_RLP_BUF
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
.Lhsl_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_trie_hash_single_leaf

/* i64 mako_trie_link_branch(MakoTrieBuilder *b, u64 parent_d, u64 child_d, u64 rlp_len) -> 0|err.
 * Computes node_ref for b->rlp_buf[0..rlp_len) and attaches it from child_d to parent_d. */
FN_BEGIN mako_trie_link_branch
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x9, #TRIE_BLD_REF_BUF
    add     x0, x19, x9
    mov     x1, #64
    add     x2, x19, #TRIE_BLD_RLP_BUF
    ADR_PAGE(x4, SYM(mako_keccak256))
    ADD_PAGEOFF(x4, SYM(mako_keccak256))
    bl      SYM(mako_trie_node_ref)
    tbnz    x0, #63, .Llb_ret
    mov     x4, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x9, #TRIE_BLD_REF_BUF
    add     x3, x19, x9
    bl      SYM(mako_trie_attach_child)
.Llb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_link_branch

/* i64 mako_trie_flush_to(MakoTrieBuilder *b, u64 target_d, u64 is_final, u8 *out_root) -> 0|err.
 * Flushes pending cur entry and collapses active branches down to target_d.
 * When is_final != 0 (target_d == 0), hashes final root RLP into out_root[32]. */
FN_BEGIN mako_trie_flush_to
    ldr     x9, [x0, #TRIE_BLD_CUR_KLEN]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                  /* b */
    mov     x20, x1                  /* target_d */
    mov     x21, x2                  /* is_final */
    mov     x22, x3                  /* out_root */
    cbz     x9, .Lft_single_leaf
    sub     x2, x9, #1
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_find_deepest_branch)
    tbnz    x0, #63, .Lft_no_branch
    mov     x23, x0                  /* x23 = d */
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_trie_insert_cur_leaf)
    tbnz    x0, #63, .Lft_ret
.Lft_loop:
    cbnz    x21, .Lft_do_collapse
    cmp     x23, x20
    b.eq    .Lft_ok
.Lft_do_collapse:
    mov     x0, x19
    mov     x1, x23
    bl      SYM(mako_trie_collapse_branch)
    tbnz    x0, #63, .Lft_ret
    mov     x24, x0                  /* rlp_len */
    cbz     x21, .Lft_find_parent
    cbnz    x23, .Lft_find_parent
    mov     x0, x22
    add     x1, x19, #TRIE_BLD_RLP_BUF
    mov     x2, x24
    bl      SYM(mako_keccak256)
    b       .Lft_ok
.Lft_find_parent:
    cmp     x23, x20
    b.ls    .Lft_no_parent
    mov     x0, x19
    mov     x1, x20
    sub     x2, x23, #1
    bl      SYM(mako_trie_find_deepest_branch)
    tbz     x0, #63, .Lft_have_parent
.Lft_no_parent:
    cbz     x21, .Lft_parent_is_target
    mov     x0, x19
    mov     x1, x23
    mov     x2, x24
    mov     x3, x22
    bl      SYM(mako_trie_hash_root_ext)
    b       .Lft_ret
.Lft_parent_is_target:
    mov     x0, x20
.Lft_have_parent:
    mov     x25, x0                  /* parent_d < x23 */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x23
    mov     x3, x24
    bl      SYM(mako_trie_link_branch)
    tbnz    x0, #63, .Lft_ret
    mov     x23, x25
    b       .Lft_loop
.Lft_no_branch:
    cbnz    x21, .Lft_single_leaf
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_trie_insert_cur_leaf)
    b       .Lft_ret
.Lft_single_leaf:
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_trie_hash_single_leaf)
    b       .Lft_ret
.Lft_ok:
    mov     x0, #MAKO_OK
.Lft_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_trie_flush_to

/* i64 mako_trie_builder_add(MakoTrieBuilder *b, const u8 *nibbles, u64 nib_len,
 *                           const u8 *val, u64 val_len) -> 0 or err.
 * Adds one nibble-key entry in strictly ascending lexicographical order.
 * Skips val_len == 0 entries (Ethereum MPT empty-value rule). */
FN_BEGIN mako_trie_builder_add
    cmp     x2, #TRIE_MAX_NIBBLES
    b.hi    .Lba_invalid_fast
    cbz     x4, .Lba_skip_empty
    mov     x9, #TRIE_BLD_MAX_VAL
    cmp     x4, x9
    b.hi    .Lba_bounds_fast
    ldp     x10, x11, [x0, #TRIE_BLD_HAS_CUR]
    ldp     x12, x13, [x0, #TRIE_BLD_CUR_VPTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                  /* b */
    mov     x20, x1                  /* nibbles */
    mov     x21, x2                  /* nib_len */
    mov     x22, x3                  /* val */
    mov     x23, x4                  /* val_len */
    mov     x24, x11                 /* old cur_klen */
    mov     x25, x12                 /* old cur_vptr */
    mov     x26, x13                 /* old cur_vlen */
    cbz     x10, .Lba_store_cur
    add     x0, x19, #TRIE_BLD_CUR_KEY
    mov     x1, x24
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_trie_common_prefix)
    /* Strict ascending check: lcp < nib_len, and if lcp < cur_klen then nib[lcp] > cur[lcp]. */
    cmp     x0, x21
    b.hs    .Lba_invalid
    cmp     x0, x24
    b.eq    .Lba_cur_is_prefix
    mov     x24, x0                  /* save lcp in x24 */
    add     x0, x19, #TRIE_BLD_CUR_KEY
    mov     x1, x20
    mov     x2, x24
    bl      SYM(mako_trie_byte_gt)
    cbz     x0, .Lba_invalid
    mov     x0, x19
    mov     x1, x24                  /* target_d = lcp */
    mov     x2, #0                   /* is_final = 0 */
    mov     x3, #0
    bl      SYM(mako_trie_flush_to)
    tbnz    x0, #63, .Lba_ret
    b       .Lba_store_cur
.Lba_cur_is_prefix:
    mov     x1, x0
    mov     x0, x19
    mov     x2, x25
    mov     x3, x26
    bl      SYM(mako_trie_set_branch_val)
.Lba_store_cur:
    add     x0, x19, #TRIE_BLD_CUR_KEY
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    mov     x1, x19
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x9, #1
    stp     x9, x2, [x1, #TRIE_BLD_HAS_CUR]
    stp     x3, x4, [x1, #TRIE_BLD_CUR_VPTR]
    mov     x0, #MAKO_OK
    ret
.Lba_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lba_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lba_skip_empty:
    mov     x0, #MAKO_OK
    ret
.Lba_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lba_bounds_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_builder_add

/* i64 mako_trie_builder_finish(MakoTrieBuilder *b, u8 out_root[32]) -> 0 or err.
 * Finalizes the HashBuilder and writes the 32-byte MPT root hash into out_root. */
FN_BEGIN mako_trie_builder_finish
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x9, [x0, #TRIE_BLD_HAS_CUR]
    cbnz    x9, .Lbf_nonempty
    mov     x0, x1
    bl      SYM(mako_trie_empty_root)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Lbf_nonempty:
    mov     x3, x1
    mov     x1, #0
    mov     x2, #1
    bl      SYM(mako_trie_flush_to)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_builder_finish

/* i64 mako_trie_root_sorted(u8 out_root[32], const MakoTrieEntry *entries, u64 count,
 *                           MakoTrieBuilder *scratch) -> 0 or err.
 * Computes exact Ethereum MPT root over count sorted (key_bytes, val_bytes) entries. */
FN_BEGIN mako_trie_root_sorted
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64..#127]: 64-byte unpacked nibble buffer */
    mov     x19, x0                  /* out_root */
    mov     x20, x1                  /* entries */
    mov     x21, x2                  /* count */
    mov     x22, x3                  /* scratch */
    mov     x0, x22
    bl      SYM(mako_trie_builder_init)
    mov     x23, #0                  /* i = 0 */
.Lrs_loop:
    cmp     x23, x21
    b.hs    .Lrs_finish
    lsl     x9, x23, #5              /* i * 32 */
    add     x9, x20, x9
    ldp     x1, x2, [x9, #TRIE_ENT_KEY_PTR]
    cmp     x2, #TRIE_MAX_KEY_BYTES
    b.hi    .Lrs_invalid
    add     x0, sp, #64
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x2, x0                   /* nib_len */
    lsl     x9, x23, #5
    add     x9, x20, x9
    ldp     x3, x4, [x9, #TRIE_ENT_VAL_PTR]
    mov     x0, x22
    add     x1, sp, #64
    bl      SYM(mako_trie_builder_add)
    tbnz    x0, #63, .Lrs_ret
    add     x23, x23, #1
    b       .Lrs_loop
.Lrs_finish:
    mov     x0, x22
    mov     x1, x19
    bl      SYM(mako_trie_builder_finish)
    b       .Lrs_ret
.Lrs_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lrs_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_trie_root_sorted
