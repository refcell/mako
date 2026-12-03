/* Canonical Ethereum RLP-index ordered MPT roots & proofs (txs, receipts, withdrawals).
 *
 * Ethereum Yellow Paper / EIP-4895 order list keys by rlp(i):
 *   rlp(1..127) = [0x01..0x7f] < rlp(0) = [0x80] < rlp(128..255) = [0x81,b] < rlp(256..) = [0x82..]
 * mako_trie_rlp_index_order(pos, count) is the exact O(1) bijection mapping sorted position
 * pos in [0, count) to item index idx so HashBuilder computes roots in one O(N) streaming pass.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

.text

/* u64 mako_trie_rlp_index_order(u64 pos, u64 count) -> item index in [0, count).
 * Maps lexicographical RLP position pos to list index idx (0 if count==0 or pos>=count).
 * Formula: pivot = min(count - 1, 127); pos < pivot ? pos + 1 : (pos == pivot ? 0 : pos). */
FN_BEGIN mako_trie_rlp_index_order
    cbz     x1, .Lrio_zero
    cmp     x0, x1
    b.hs    .Lrio_zero
    sub     x9, x1, #1
    mov     x10, #127
    cmp     x9, x10
    csel    x9, x9, x10, lo          /* pivot = min(count - 1, 127) */
    cmp     x0, x9
    b.lo    .Lrio_inc
    b.eq    .Lrio_zero
    ret
.Lrio_inc:
    add     x0, x0, #1
    ret
.Lrio_zero:
    mov     x0, #0
    ret
FN_END mako_trie_rlp_index_order

/* i64 mako_trie_rlp_index_nibs(u64 idx, u8 out_nibs[18]) -> nib_len (2..18) or err.
 * Encodes idx as canonical RLP integer (1..9 bytes) and unpacks into 2..18 nibbles. */
FN_BEGIN mako_trie_rlp_index_nibs
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..#47]: rlp_key[16] */
    mov     x19, x1                  /* out_nibs */
    mov     x2, x0                   /* idx */
    add     x0, sp, #32
    mov     x1, #16
    bl      SYM(mako_rlp_encode_u64)
    tbnz    x0, #63, .Lrin_ret
    mov     x2, x0                   /* klen in 1..9 */
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_trie_key_to_nibbles)
.Lrin_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_rlp_index_nibs

/* i64 mako_trie_ordered_root(u8 out_root[32], const Slice *items, u64 count,
 *                            MakoTrieBuilder *scratch) -> MAKO_OK or err.
 * Single-pass O(N) canonical Ethereum transactionsRoot / receiptsRoot / withdrawalsRoot. */
FN_BEGIN mako_trie_ordered_root
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: nibs[32] (holds up to 18 nibbles for u64 RLP key) */
    mov     x19, x0                  /* out_root */
    mov     x20, x1                  /* items (Slice[]) */
    mov     x21, x2                  /* count */
    mov     x22, x3                  /* scratch (MakoTrieBuilder *) */
    mov     x0, x22
    bl      SYM(mako_trie_builder_init)
    mov     x23, #0                  /* pos = 0 */
.Lor_loop:
    cmp     x23, x21
    b.hs    .Lor_finish
    mov     x0, x23
    mov     x1, x21
    bl      SYM(mako_trie_rlp_index_order)
    mov     x24, x0                  /* idx in [0, count) */
    add     x1, sp, #64
    bl      SYM(mako_trie_rlp_index_nibs)
    tbnz    x0, #63, .Lor_ret
    mov     x2, x0                   /* nib_len */
    lsl     x9, x24, #4              /* idx * SLICE_SIZE(16) */
    add     x9, x20, x9
    ldp     x3, x4, [x9, #SLICE_PTR]
    mov     x0, x22
    add     x1, sp, #64
    bl      SYM(mako_trie_builder_add)
    tbnz    x0, #63, .Lor_ret
    add     x23, x23, #1
    b       .Lor_loop
.Lor_finish:
    mov     x0, x22
    mov     x1, x19
    bl      SYM(mako_trie_builder_finish)
.Lor_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_ordered_root

/* i64 mako_trie_ordered_build_mpt(MakoMpt *m, const Slice *items, u64 count) -> MAKO_OK or err.
 * Populates an initialized MakoMpt with (rlp(i), items[i]) for i in 0..count-1. */
FN_BEGIN mako_trie_ordered_build_mpt
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#63]: key[16] */
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* items */
    mov     x21, x2                  /* count */
    mov     x22, #0                  /* i = 0 */
.Lobm_loop:
    cmp     x22, x21
    b.hs    .Lobm_ok
    add     x0, sp, #48
    mov     x1, #16
    mov     x2, x22
    bl      SYM(mako_rlp_encode_u64)
    tbnz    x0, #63, .Lobm_ret
    mov     x2, x0                   /* klen */
    lsl     x9, x22, #4
    add     x9, x20, x9
    ldp     x3, x4, [x9, #SLICE_PTR]
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_mpt_insert)
    tbnz    x0, #63, .Lobm_ret
    add     x22, x22, #1
    b       .Lobm_loop
.Lobm_ok:
    mov     x0, #MAKO_OK
.Lobm_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_trie_ordered_build_mpt

/* i64 mako_trie_gen_ordered_proof(MakoMpt *m, u64 idx, Slice *out_nodes, u64 max_nodes,
 *                                 u8 *arena, u64 arena_cap) -> node_count or err.
 * Generates an MPT Merkle proof for ordered-list key rlp(idx). */
FN_BEGIN mako_trie_gen_ordered_proof
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..#79]: key[16] */
    mov     x19, x0                  /* m */
    mov     x20, x2                  /* out_nodes */
    mov     x21, x3                  /* max_nodes */
    mov     x22, x4                  /* arena */
    mov     x23, x5                  /* arena_cap */
    mov     x2, x1                   /* idx */
    add     x0, sp, #64
    mov     x1, #16
    bl      SYM(mako_rlp_encode_u64)
    tbnz    x0, #63, .Lgop_ret
    mov     x2, x0                   /* klen */
    mov     x0, x19
    add     x1, sp, #64
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    mov     x6, x23
    bl      SYM(mako_trie_generate_proof)
.Lgop_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_gen_ordered_proof

/* i64 mako_trie_verify_ordered_proof(const u8 root[32], u64 idx, const Slice *proof, u64 count,
 *                                    u8 *out_val, u64 out_cap) -> >0 incl, 0 excl, <0 err.
 * Verifies an MPT Merkle proof for ordered-list key rlp(idx). */
FN_BEGIN mako_trie_verify_ordered_proof
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..#79]: key[16] */
    mov     x19, x0                  /* root */
    mov     x20, x2                  /* proof */
    mov     x21, x3                  /* count */
    mov     x22, x4                  /* out_val */
    mov     x23, x5                  /* out_cap */
    mov     x2, x1                   /* idx */
    add     x0, sp, #64
    mov     x1, #16
    bl      SYM(mako_rlp_encode_u64)
    tbnz    x0, #63, .Lvop_ret
    mov     x2, x0                   /* klen */
    mov     x0, x19
    add     x1, sp, #64
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    mov     x6, x23
    bl      SYM(mako_trie_verify_proof)
.Lvop_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_verify_ordered_proof
