/* Deduplicated MPT MultiProof generator & stateless verifier (src/execution/trie/multiproof.S).
 *
 * Pure AArch64, zero dynamic allocation, zero recursion. Provides content-addressed deduplicated
 * Ethereum MPT MultiProof generation, stateless inclusion/exclusion verification, minimality
 * tracking (MP_NODE_F_USED), Slice[] interop, canonical single-proof extraction, and state
 * multi-slot Ethereum state MultiProof generation & verification against state_root.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"
#include "../db/db.inc"

.text

/* void mako_trie_mp_init(MakoMultiProof *mp, MakoMpNode *nodes, u64 cap,
 *                        u8 *arena, u64 arena_cap).
 * Initializes a deduplicated MultiProof container backed by caller-provided arrays. */
FN_BEGIN mako_trie_mp_init
    stp     x1, x2, [x0, #MP_NODES]
    stp     xzr, x3, [x0, #MP_LEN]
    stp     x4, xzr, [x0, #MP_ARENA_CAP]
    stp     xzr, xzr, [x0, #MP_DUP_HITS]
    ret
FN_END mako_trie_mp_init

/* void mako_trie_mp_clear_used(MakoMultiProof *mp).
 * Clears MP_NODE_F_USED across all nodes[0..len) before a fresh verification/audit pass. */
FN_BEGIN mako_trie_mp_clear_used
    ldr     x1, [x0, #MP_NODES]
    ldr     x2, [x0, #MP_LEN]
    mov     x3, #0
.Lmpcu_loop:
    cmp     x3, x2
    b.hs    .Lmpcu_done
    add     x4, x1, x3, lsl #MP_NODE_SHIFT
    ldr     x5, [x4, #MP_NODE_FLAGS]
    bic     x5, x5, #MP_NODE_F_USED
    str     x5, [x4, #MP_NODE_FLAGS]
    add     x3, x3, #1
    b       .Lmpcu_loop
.Lmpcu_done:
    ret
FN_END mako_trie_mp_clear_used

/* u64 mako_trie_mp_count_used(const MakoMultiProof *mp) -> number of nodes with MP_NODE_F_USED. */
FN_BEGIN mako_trie_mp_count_used
    ldr     x1, [x0, #MP_NODES]
    ldr     x2, [x0, #MP_LEN]
    mov     x3, #0
    mov     x0, #0
.Lmpnu_loop:
    cmp     x3, x2
    b.hs    .Lmpnu_done
    add     x4, x1, x3, lsl #MP_NODE_SHIFT
    ldr     x5, [x4, #MP_NODE_FLAGS]
    and     x5, x5, #MP_NODE_F_USED
    add     x0, x0, x5
    add     x3, x3, #1
    b       .Lmpnu_loop
.Lmpnu_done:
    ret
FN_END mako_trie_mp_count_used

/* i64 mako_trie_mp_find(const MakoMultiProof *mp, const u8 hash[32])
 *   -> index 0..len-1 if found, else MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_trie_mp_find
    ldr     x9, [x0, #MP_NODES]
    ldr     x10, [x0, #MP_LEN]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x9                  /* nodes */
    mov     x20, x10                 /* len */
    mov     x21, x1                  /* hash */
    mov     x22, #0                  /* i = 0 */
.Lmpf_loop:
    cmp     x22, x20
    b.hs    .Lmpf_nf
    add     x0, x19, x22, lsl #MP_NODE_SHIFT
    mov     x1, x21
    bl      SYM(mako_trie_eq32)
    cbnz    x0, .Lmpf_hit
    add     x22, x22, #1
    b       .Lmpf_loop
.Lmpf_hit:
    mov     x0, x22
    b       .Lmpf_ret
.Lmpf_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lmpf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_mp_find

/* u64 mako_trie_mp_bump_dup(MakoMultiProof *mp, u64 idx, u64 flags) -> idx.
 * Increments mp->dup_hits and ORs flags into mp->nodes[idx].flags. */
FN_BEGIN mako_trie_mp_bump_dup
    ldr     x3, [x0, #MP_DUP_HITS]
    add     x3, x3, #1
    str     x3, [x0, #MP_DUP_HITS]
    ldr     x4, [x0, #MP_NODES]
    add     x4, x4, x1, lsl #MP_NODE_SHIFT
    ldr     x5, [x4, #MP_NODE_FLAGS]
    orr     x5, x5, x2
    str     x5, [x4, #MP_NODE_FLAGS]
    mov     x0, x1
    ret
FN_END mako_trie_mp_bump_dup

/* i64 mako_trie_mp_insert(MakoMultiProof *mp, const u8 *rlp, u64 rlp_len, u64 flags)
 *   -> node index (>=0) or err. Copies RLP into mp->arena unless already present by keccak256. */
FN_BEGIN mako_trie_mp_insert
    cbz     x2, .Lmpi_inv_fast
    ldp     x9, x10, [x0, #MP_NODES]          /* x9=nodes, x10=cap */
    ldp     x11, x12, [x0, #MP_LEN]           /* x11=len, x12=arena */
    ldp     x13, x14, [x0, #MP_ARENA_CAP]     /* x13=arena_cap, x14=arena_len */
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#127]: hash[32] */
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* rlp */
    mov     x21, x2                  /* rlp_len */
    mov     x22, x3                  /* flags */
    mov     x23, x9                  /* nodes */
    mov     x24, x12                 /* arena */
    mov     x25, x11                 /* len */
    mov     x26, x14                 /* arena_len */
    mov     x27, x10                 /* cap */
    mov     x28, x13                 /* arena_cap */
    add     x0, sp, #96
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #96
    bl      SYM(mako_trie_mp_find)
    tbnz    x0, #63, .Lmpi_new
    /* Deduplicated hit at index x0: update dup_hits and OR flags via helper. */
    mov     x1, x0
    mov     x0, x19
    mov     x2, x22
    bl      SYM(mako_trie_mp_bump_dup)
    b       .Lmpi_err_ret
.Lmpi_new:
    cmp     x25, x27
    b.hs    .Lmpi_full
    cmp     x21, x28
    b.hi    .Lmpi_bounds
    sub     x9, x28, x21
    cmp     x26, x9
    b.hi    .Lmpi_bounds
    add     x0, x24, x26
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_memcpy)
    add     x0, x23, x25, lsl #MP_NODE_SHIFT
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, x25                           /* return new idx */
    mov     x1, x19                           /* mp */
    add     x2, x23, x25, lsl #MP_NODE_SHIFT  /* &nodes[len] */
    add     x3, x24, x26                      /* dst_ptr */
    mov     x4, x21                           /* rlp_len */
    mov     x5, x22                           /* flags */
    add     x6, x25, #1                       /* new_len */
    add     x7, x26, x21                      /* new_arena_len */
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    stp     x3, x4, [x2, #MP_NODE_PTR]
    stp     x5, xzr, [x2, #MP_NODE_FLAGS]
    str     x6, [x1, #MP_LEN]
    str     x7, [x1, #MP_ARENA_LEN]
    ret
.Lmpi_full:
    mov     x0, #MAKO_ERR_FULL
    b       .Lmpi_err_ret
.Lmpi_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lmpi_err_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lmpi_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_mp_insert

/* i64 mako_trie_mp_add_ref(MakoMultiProof *mp, const u8 *rlp, u64 rlp_len)
 *   -> node index (>=0) or err. Zero-copy deduplicating witness ingestion (no arena required). */
FN_BEGIN mako_trie_mp_add_ref
    cbz     x2, .Lmpar_inv_fast
    ldp     x9, x10, [x0, #MP_NODES]          /* x9=nodes, x10=cap */
    ldr     x11, [x0, #MP_LEN]                /* x11=len */
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#95]: hash[32] */
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* rlp */
    mov     x21, x2                  /* rlp_len */
    mov     x22, x9                  /* nodes */
    mov     x23, x10                 /* cap */
    mov     x24, x11                 /* len */
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak256)
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_trie_mp_find)
    tbnz    x0, #63, .Lmpar_new
    mov     x1, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ldr     x2, [x1, #MP_DUP_HITS]
    add     x2, x2, #1
    str     x2, [x1, #MP_DUP_HITS]
    ret
.Lmpar_new:
    cmp     x24, x23
    b.hs    .Lmpar_full
    add     x0, x22, x24, lsl #MP_NODE_SHIFT
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x0, x24                           /* return new idx */
    mov     x1, x19                           /* mp */
    add     x2, x22, x24, lsl #MP_NODE_SHIFT  /* &nodes[len] */
    mov     x3, x20                           /* rlp */
    mov     x4, x21                           /* rlp_len */
    add     x5, x24, #1                       /* new_len */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x3, x4, [x2, #MP_NODE_PTR]
    stp     xzr, xzr, [x2, #MP_NODE_FLAGS]
    str     x5, [x1, #MP_LEN]
    ret
.Lmpar_full:
    mov     x0, #MAKO_ERR_FULL
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lmpar_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_mp_add_ref

/* i64 mako_trie_mp_from_slices(MakoMultiProof *mp, const Slice *slices, u64 count)
 *   -> total unique node count (mp->len) or err. */
FN_BEGIN mako_trie_mp_from_slices
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* slices */
    mov     x21, x2                  /* count */
    mov     x22, #0                  /* i = 0 */
.Lmpfs_loop:
    cmp     x22, x21
    b.hs    .Lmpfs_done
    add     x9, x20, x22, lsl #4
    ldp     x1, x2, [x9, #SLICE_PTR]
    mov     x0, x19
    bl      SYM(mako_trie_mp_add_ref)
    tbnz    x0, #63, .Lmpfs_err
    add     x22, x22, #1
    b       .Lmpfs_loop
.Lmpfs_done:
    mov     x1, x19
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ldr     x0, [x1, #MP_LEN]
    ret
.Lmpfs_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_mp_from_slices

/* i64 mako_trie_mp_to_slices(const MakoMultiProof *mp, Slice *out_slices, u64 cap)
 *   -> exported slice count (mp->len) or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_trie_mp_to_slices
    ldr     x3, [x0, #MP_NODES]
    ldr     x4, [x0, #MP_LEN]
    cmp     x4, x2
    b.hi    .Lmpts_bounds
    mov     x5, #0
.Lmpts_loop:
    cmp     x5, x4
    b.hs    .Lmpts_done
    add     x6, x3, x5, lsl #MP_NODE_SHIFT
    ldp     x7, x8, [x6, #MP_NODE_PTR]
    add     x9, x1, x5, lsl #4
    stp     x7, x8, [x9, #SLICE_PTR]
    add     x5, x5, #1
    b       .Lmpts_loop
.Lmpts_done:
    mov     x0, x4
    ret
.Lmpts_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_mp_to_slices

/* i64 mako_trie_mp_emit_node(MakoMultiProof *mp, MakoMpt *m, const MakoMptNode *node, u64 is_root)
 *   -> 1 if emitted/deduplicated, 0 if inlined in parent (<32B non-root), or <0 on error. */
FN_BEGIN mako_trie_mp_emit_node
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* m */
    mov     x21, x3                  /* is_root */
    mov     x0, x1
    mov     x1, x2
    bl      SYM(mako_mpt_encode_node_rlp)
    tbnz    x0, #63, .Lmpen_ret
    cbnz    x21, .Lmpen_ins
    cmp     x0, #TRIE_RLP_INLINE_LIMIT
    b.hs    .Lmpen_ins
    mov     x0, #0                   /* inlined in parent */
    b       .Lmpen_ret
.Lmpen_ins:
    mov     x2, x0                   /* rlp_len */
    mov     x0, x19
    add     x1, x20, #MPT_RLP_BUF
    cmp     x21, #0
    mov     x3, #MP_NODE_F_ROOT
    csel    x3, x3, xzr, ne
    bl      SYM(mako_trie_mp_insert)
    tbnz    x0, #63, .Lmpen_ret
    mov     x0, #1
.Lmpen_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_mp_emit_node

/* i64 mako_trie_mp_gen_walk(MakoMultiProof *mp, MakoMpt *m, const u8 *nibs, u64 nib_len)
 *   -> number of emitted path nodes (>=0) or err. Bounded iterative walk (fuel <= 65). */
FN_BEGIN mako_trie_mp_gen_walk
    ldp     x9, x10, [x1, #MPT_NODES_PTR]     /* x9=nodes, x10=max_n */
    ldr     x11, [x1, #MPT_ROOT_IDX]
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96]=io_depth, [sp,#104]=max_n */
    str     x10, [sp, #104]
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* m */
    mov     x21, x2                  /* nibs */
    mov     x22, x3                  /* nib_len */
    mov     x23, x9                  /* nodes */
    mov     x24, x11                 /* cur_idx */
    mov     x25, #0                  /* depth */
    mov     x26, #0                  /* emitted */
    mov     x27, #65                 /* fuel */
.Lmpgw_loop:
    cbz     x27, .Lmpgw_done
    sub     x27, x27, #1
    ldr     x10, [sp, #104]
    cmp     x24, x10
    b.hs    .Lmpgw_done
    add     x28, x23, x24, lsl #9    /* &nodes[cur_idx] (MPT_NODE_SIZE=512) */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x28
    cmp     x26, #0
    cset    x3, eq                   /* is_root = (emitted == 0) */
    bl      SYM(mako_trie_mp_emit_node)
    tbnz    x0, #63, .Lmpgw_ret
    add     x26, x26, x0
    str     x25, [sp, #96]
    mov     x0, x28
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #96
    bl      SYM(mako_trie_proof_next_node)
    ldr     x25, [sp, #96]
    mov     x24, x0
    b       .Lmpgw_loop
.Lmpgw_done:
    mov     x0, x26
.Lmpgw_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_trie_mp_gen_walk

/* i64 mako_trie_mp_gen_key(MakoMultiProof *mp, MakoMpt *m, const u8 *key, u64 klen)
 *   -> path nodes emitted (>=0) or err. Refreshes root hashes before walking. */
FN_BEGIN mako_trie_mp_gen_key
    cmp     x3, #TRIE_MAX_KEY_BYTES
    b.hi    .Lmpgk_inv_fast
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#64..#95]: tmp_root[32]; [sp,#96..#159]: nibs[64] */
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* m */
    mov     x21, x2                  /* key */
    mov     x22, x3                  /* klen */
    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_mpt_root)
    tbnz    x0, #63, .Lmpgk_ret
    add     x0, sp, #96
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x3, x0
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #96
    bl      SYM(mako_trie_mp_gen_walk)
.Lmpgk_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Lmpgk_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_mp_gen_key

/* i64 mako_trie_mp_gen_batch(MakoMultiProof *mp, MakoMpt *m, const u8 *keys,
 *                            u64 stride, u64 klen, u64 count)
 *   -> total unique node count (mp->len) or err. Refreshes root once, walks all count keys. */
FN_BEGIN mako_trie_mp_gen_batch
    cmp     x4, #TRIE_MAX_KEY_BYTES
    b.hi    .Lmpgb_inv_fast
    cbz     x5, .Lmpgb_empty_fast
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#80..#111]: tmp_root[32]; [sp,#112..#175]: nibs[64] */
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* m */
    mov     x21, x2                  /* cur_key */
    mov     x22, x3                  /* stride */
    mov     x23, x4                  /* klen */
    mov     x24, x5                  /* rem = count */
    mov     x0, x20
    add     x1, sp, #80
    bl      SYM(mako_mpt_root)
    tbnz    x0, #63, .Lmpgb_err
.Lmpgb_loop:
    cbz     x24, .Lmpgb_done
    add     x0, sp, #112
    mov     x1, x21
    mov     x2, x23
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x3, x0
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #112
    bl      SYM(mako_trie_mp_gen_walk)
    tbnz    x0, #63, .Lmpgb_err
    add     x21, x21, x22
    sub     x24, x24, #1
    b       .Lmpgb_loop
.Lmpgb_done:
    mov     x1, x19
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ldr     x0, [x1, #MP_LEN]
    ret
.Lmpgb_err:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
.Lmpgb_empty_fast:
    ldr     x0, [x0, #MP_LEN]
    ret
.Lmpgb_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_mp_gen_batch

/* i64 mako_trie_mp_fetch_hashed(MakoMultiProof *mp, MakoProofCtx *ctx, u64 is_root)
 *   -> MAKO_OK or err. Looks up ctx->exp_hash in mp, checks canonical >=32B non-root rule,
 *   marks MP_NODE_F_USED, and binds ctx->cur_rlp. */
FN_BEGIN mako_trie_mp_fetch_hashed
    ldr     x9, [x0, #MP_NODES]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x9                  /* nodes */
    mov     x20, x1                  /* ctx */
    mov     x21, x2                  /* is_root */
    add     x1, x1, #PCTX_EXP_HASH
    bl      SYM(mako_trie_mp_find)
    tbnz    x0, #63, .Lmpfh_err
    add     x1, x19, x0, lsl #MP_NODE_SHIFT
    mov     x2, x20                  /* ctx */
    mov     x3, x21                  /* is_root */
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ldp     x4, x5, [x1, #MP_NODE_PTR]
    cbnz    x3, .Lmpfh_ok
    cmp     x5, #TRIE_RLP_INLINE_LIMIT
    b.lo    .Lmpfh_inv
.Lmpfh_ok:
    ldr     x6, [x1, #MP_NODE_FLAGS]
    orr     x6, x6, #MP_NODE_F_USED
    str     x6, [x1, #MP_NODE_FLAGS]
    stp     x4, x5, [x2, #PCTX_CUR_RLP]
    mov     x0, #MAKO_OK
    ret
.Lmpfh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lmpfh_err:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_trie_mp_fetch_hashed

/* i64 mako_trie_mp_record_path(Slice *out_path, u64 max_path, u64 idx, const MakoProofCtx *ctx)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Records ctx->cur_rlp into out_path[idx] if out_path != NULL. */
FN_BEGIN mako_trie_mp_record_path
    cbz     x0, .Lmprp_ok
    cmp     x2, x1
    b.hs    .Lmprp_bounds
    ldp     x4, x5, [x3, #PCTX_CUR_RLP]
    add     x6, x0, x2, lsl #4
    stp     x4, x5, [x6, #SLICE_PTR]
.Lmprp_ok:
    mov     x0, #MAKO_OK
    ret
.Lmprp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_trie_mp_record_path

/* i64 mako_trie_mp_verify_loop(MakoMultiProof *mp, MakoProofCtx *ctx,
 *                              Slice *out_path, u64 max_path, u64 *out_pcount)
 *   -> 0 (excl), 1 (incl), or <0 (err). Bounded iterative walk (fuel <= 65). */
FN_BEGIN mako_trie_mp_verify_loop
    sub     sp, sp, #640
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#623]: MakoRlpItem items[17] (544B) */
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* ctx */
    mov     x21, x2                  /* out_path */
    mov     x22, x3                  /* max_path */
    mov     x23, x4                  /* out_pcount */
    mov     x24, #0                  /* pcount */
    mov     x25, #65                 /* fuel */
.Lmpvl_loop:
    cbz     x25, .Lmpvl_inv
    sub     x25, x25, #1
    mov     x0, x20
    bl      SYM(mako_trie_pctx_is_inline)
    cbnz    x0, .Lmpvl_decode
    mov     x0, x19
    mov     x1, x20
    cmp     x24, #0
    cset    x2, eq                   /* is_root = (pcount == 0) */
    bl      SYM(mako_trie_mp_fetch_hashed)
    tbnz    x0, #63, .Lmpvl_err
    mov     x0, x21
    mov     x1, x22
    mov     x2, x24
    mov     x3, x20
    bl      SYM(mako_trie_mp_record_path)
    tbnz    x0, #63, .Lmpvl_err
    add     x24, x24, #1
.Lmpvl_decode:
    mov     x0, x20
    add     x1, sp, #80
    bl      SYM(mako_trie_proof_decode_ctx)
    cmp     x0, #2
    b.eq    .Lmpvl_kv
    cmp     x0, #17
    b.ne    .Lmpvl_inv
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_trie_proof_step_branch)
    b       .Lmpvl_chk
.Lmpvl_kv:
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_trie_proof_step_kv)
.Lmpvl_chk:
    tbnz    x0, #63, .Lmpvl_err
    cmp     x0, #2
    b.hs    .Lmpvl_loop
    /* Terminal (0=excl or 1=incl): store pcount post-pop if requested. */
    mov     x1, x23
    mov     x2, x24
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    cbz     x1, .Lmpvl_done_no_pc
    str     x2, [x1]
.Lmpvl_done_no_pc:
    ret
.Lmpvl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lmpvl_err:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #640
    ret
FN_END mako_trie_mp_verify_loop

/* i64 mako_trie_mp_verify_key(MakoMultiProof *mp, const u8 root[32], const u8 *key, u64 klen,
 *                             u8 *out_val, u64 out_cap) -> >0 val_len, 0 excl, <0 err. */
FN_BEGIN mako_trie_mp_verify_key
    cmp     x3, #TRIE_MAX_KEY_BYTES
    b.hi    .Lmpvk_inv_fast
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..#175]: MakoProofCtx ctx (96B); [sp,#176..#239]: nibs[64] */
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* root */
    mov     x21, x2                  /* key */
    mov     x22, x3                  /* klen */
    mov     x23, x4                  /* out_val */
    mov     x24, x5                  /* out_cap */
    add     x0, sp, #80
    bl      SYM(mako_trie_empty_root)
    mov     x0, x20
    add     x1, sp, #80
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.eq    .Lmpvk_excl
    add     x0, sp, #176
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x25, x0                  /* nib_len */
    add     x0, sp, #(80 + PCTX_EXP_HASH)
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    stp     xzr, xzr, [sp, #(80 + PCTX_DEPTH)]
    add     x9, sp, #176
    stp     x9, x25, [sp, #(80 + PCTX_NIBS_PTR)]
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_trie_mp_verify_loop)
    tbnz    x0, #63, .Lmpvk_ret
    cbz     x0, .Lmpvk_excl
    ldp     x1, x25, [sp, #(80 + PCTX_VAL_PTR)]
    cmp     x24, x25
    b.lo    .Lmpvk_bounds
    mov     x0, x23
    mov     x2, x25
    bl      SYM(mako_trie_memcpy)
    mov     x0, x25
    b       .Lmpvk_ret
.Lmpvk_excl:
    mov     x0, #MAKO_OK
    b       .Lmpvk_ret
.Lmpvk_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lmpvk_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
.Lmpvk_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_mp_verify_key

/* i64 mako_trie_mp_extract_single(MakoMultiProof *mp, const u8 root[32], const u8 *key, u64 klen,
 *                                 Slice *out_proof, u64 max_nodes) -> proof node count or err. */
FN_BEGIN mako_trie_mp_extract_single
    cmp     x3, #TRIE_MAX_KEY_BYTES
    b.hi    .Lmpes_inv_fast
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#72]: u64 pcount; [sp,#80..#175]: ctx (96B); [sp,#176..#239]: nibs[64] */
    mov     x19, x0                  /* mp */
    mov     x20, x1                  /* root */
    mov     x21, x2                  /* key */
    mov     x22, x3                  /* klen */
    mov     x23, x4                  /* out_proof */
    mov     x24, x5                  /* max_nodes */
    add     x0, sp, #80
    bl      SYM(mako_trie_empty_root)
    mov     x0, x20
    add     x1, sp, #80
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.eq    .Lmpes_empty
    add     x0, sp, #176
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x25, x0                  /* nib_len */
    add     x0, sp, #(80 + PCTX_EXP_HASH)
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    stp     xzr, xzr, [sp, #(80 + PCTX_DEPTH)]
    add     x9, sp, #176
    stp     x9, x25, [sp, #(80 + PCTX_NIBS_PTR)]
    str     xzr, [sp, #72]
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, x23
    mov     x3, x24
    add     x4, sp, #72
    bl      SYM(mako_trie_mp_verify_loop)
    tbnz    x0, #63, .Lmpes_ret
    ldr     x0, [sp, #72]
    b       .Lmpes_ret
.Lmpes_empty:
    mov     x0, #0
.Lmpes_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
.Lmpes_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_mp_extract_single

/* i64 mako_trie_mp_gen_account_slots(MakoMultiProof *acct_mp, MakoMultiProof *stor_mp,
 *                                    MakoMpt *acct_mpt, const MakoStateDb *db,
 *                                    const MakoMpTarget *tgt, MakoMpt *stor_mpt,
 *                                    MakoMptNode *stor_nodes, u64 stor_max) -> MAKO_OK or err. */
FN_BEGIN mako_trie_mp_gen_account_slots
    ldr     w9, [x4, #MP_TGT_SLOTS_LEN]
    ldr     x10, [x4, #MP_TGT_SLOTS_PTR]
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#127]: hash[32]; [sp,#128..#159]: tmp_sroot[32] */
    mov     x19, x0                  /* acct_mp */
    mov     x20, x1                  /* stor_mp */
    mov     x21, x2                  /* acct_mpt */
    mov     x22, x3                  /* db */
    mov     x23, x4                  /* tgt */
    mov     x24, x5                  /* stor_mpt */
    mov     x25, x6                  /* stor_nodes */
    mov     x26, x7                  /* stor_max */
    mov     x27, x9                  /* slot_rem */
    mov     x28, x10                 /* cur_slot */
    add     x0, sp, #96
    mov     x1, x23
    mov     x2, #20
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #96
    mov     x3, #32
    bl      SYM(mako_trie_mp_gen_key)
    tbnz    x0, #63, .Lmpgas_ret
    cbz     x27, .Lmpgas_ok
    mov     x0, x22
    mov     x1, x23
    add     x2, sp, #128
    mov     x3, x24
    mov     x4, x25
    mov     x5, x26
    bl      SYM(mako_db_compute_storage_root)
    tbnz    x0, #63, .Lmpgas_ret
.Lmpgas_loop:
    cbz     x27, .Lmpgas_ok
    add     x0, sp, #128
    mov     x1, x28
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #96
    add     x1, sp, #128
    mov     x2, #32
    bl      SYM(mako_keccak256)
    mov     x0, x20
    mov     x1, x24
    add     x2, sp, #96
    mov     x3, #32
    bl      SYM(mako_trie_mp_gen_key)
    tbnz    x0, #63, .Lmpgas_ret
    add     x28, x28, #32
    sub     x27, x27, #1
    b       .Lmpgas_loop
.Lmpgas_ok:
    mov     x0, #MAKO_OK
.Lmpgas_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_trie_mp_gen_account_slots

/* i64 mako_trie_mp_gen_state(MakoMultiProof *acct_mp, MakoMultiProof *stor_mp, MakoStateDb *db,
 *                            const MakoMpTarget *targets, u64 target_count,
 *                            const MakoStateRootScratch *scr, u8 out_root[32]) -> i64. */
FN_BEGIN mako_trie_mp_gen_state
    ldr     x9, [x5, #DB_SR_ACCT_MPT]
    ldr     x10, [x5, #DB_SR_STOR_MPT]
    ldp     x11, x12, [x5, #DB_SR_STOR_NODES]  /* x11=stor_nodes, x12=stor_max */
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    str     x12, [sp, #96]           /* stor_max */
    mov     x19, x0                  /* acct_mp */
    mov     x20, x1                  /* stor_mp */
    mov     x21, x2                  /* db */
    mov     x22, x3                  /* targets */
    mov     x23, x4                  /* target_count */
    mov     x24, x9                  /* acct_mpt */
    mov     x25, x10                 /* stor_mpt */
    mov     x26, x11                 /* stor_nodes */
    mov     x27, #0                  /* i = 0 */
    mov     x0, x21
    mov     x1, x6                   /* out_root */
    mov     x2, x5                   /* scr */
    bl      SYM(mako_db_compute_state_root)
    tbnz    x0, #63, .Lmpgs_ret
.Lmpgs_loop:
    cmp     x27, x23
    b.hs    .Lmpgs_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x24
    mov     x3, x21
    add     x4, x22, x27, lsl #MP_TGT_SHIFT
    mov     x5, x25
    mov     x6, x26
    ldr     x7, [sp, #96]
    bl      SYM(mako_trie_mp_gen_account_slots)
    tbnz    x0, #63, .Lmpgs_ret
    add     x27, x27, #1
    b       .Lmpgs_loop
.Lmpgs_ok:
    mov     x0, #MAKO_OK
.Lmpgs_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_trie_mp_gen_state

/* i64 mako_trie_mp_verify_slot_one(MakoMultiProof *stor_mp, const u8 storage_hash[32],
 *                                  const U256 *slot_key, U256 *out_val, u64 *out_exists)
 *   -> MAKO_OK or err. Verifies one U256 storage slot inclusion/exclusion against storage_hash. */
FN_BEGIN mako_trie_mp_verify_slot_one
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#64..#95]: slot_hash[32]; [sp,#96..#159]: slot_rlp[64] */
    mov     x19, x0                  /* stor_mp */
    mov     x20, x1                  /* storage_hash */
    mov     x21, x3                  /* out_val */
    mov     x22, x4                  /* out_exists */
    add     x0, sp, #96
    mov     x1, x2                   /* slot_key (U256) */
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #64
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    mov     x3, #32
    add     x4, sp, #96
    mov     x5, #64
    bl      SYM(mako_trie_mp_verify_key)
    tbnz    x0, #63, .Lmpvs_err
    cbz     x0, .Lmpvs_excl
    mov     x1, x0
    add     x0, sp, #96
    mov     x2, x21
    bl      SYM(mako_trie_decode_storage_val)
    tbnz    x0, #63, .Lmpvs_err
    mov     x1, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    mov     x2, #1
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lmpvs_excl:
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    stp     xzr, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    str     xzr, [x2]
    mov     x0, #MAKO_OK
    ret
.Lmpvs_err:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_trie_mp_verify_slot_one

/* i64 mako_trie_mp_verify_account_slots(MakoMultiProof *acct_mp, MakoMultiProof *stor_mp,
 *                                       const u8 state_root[32], const MakoMpTarget *tgt,
 *                                       MakoMpAccountRes *out_acc, U256 *out_vals,
 *                                       u64 *out_exists) -> MAKO_OK or err. */
FN_BEGIN mako_trie_mp_verify_account_slots
    ldr     w9, [x3, #MP_TGT_SLOTS_LEN]
    ldr     x10, [x3, #MP_TGT_SLOTS_PTR]
    sub     sp, sp, #384
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96..#127]: addr_hash[32]; [sp,#128..#383]: acct_rlp[256] */
    mov     x19, x0                  /* acct_mp */
    mov     x20, x1                  /* stor_mp */
    mov     x21, x2                  /* state_root */
    mov     x22, x3                  /* tgt */
    mov     x23, x4                  /* out_acc */
    mov     x24, x5                  /* cur_val */
    mov     x25, x6                  /* cur_ex */
    mov     x26, x9                  /* slot_cnt (saved for post-pop) */
    mov     x27, x9                  /* slot_rem */
    mov     x28, x10                 /* cur_slot */
    mov     x0, x23
    mov     x1, x22
    mov     x2, #20
    bl      SYM(mako_trie_memcpy)
    add     x0, sp, #96
    mov     x1, x22
    mov     x2, #20
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #96
    mov     x3, #32
    add     x4, sp, #128
    mov     x5, #256
    bl      SYM(mako_trie_mp_verify_key)
    tbnz    x0, #63, .Lmpvas_err
    cbz     x0, .Lmpvas_empty
    mov     x1, x0
    add     x0, sp, #128
    mov     x2, x23
    bl      SYM(mako_trie_decode_account_rlp)
    tbnz    x0, #63, .Lmpvas_err
    b       .Lmpvas_slots
.Lmpvas_empty:
    mov     x0, x23
    bl      SYM(mako_trie_set_empty_account)
.Lmpvas_slots:
    cbz     x27, .Lmpvas_ok
    mov     x0, x20
    add     x1, x23, #MP_ARES_SHASH
    mov     x2, x28
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_trie_mp_verify_slot_one)
    tbnz    x0, #63, .Lmpvas_err
    add     x28, x28, #32
    add     x24, x24, #32
    add     x25, x25, #8
    sub     x27, x27, #1
    b       .Lmpvas_slots
.Lmpvas_ok:
    mov     x1, x23
    mov     x2, x26
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #384
    str     x2, [x1, #MP_ARES_SLOT_CNT]
    mov     x0, #MAKO_OK
    ret
.Lmpvas_err:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #384
    ret
FN_END mako_trie_mp_verify_account_slots

/* u64 mako_trie_mp_tgt_slot_cnt(const MakoMpTarget *tgt) -> tgt->slot_count. */
FN_BEGIN mako_trie_mp_tgt_slot_cnt
    ldr     w0, [x0, #MP_TGT_SLOTS_LEN]
    ret
FN_END mako_trie_mp_tgt_slot_cnt

/* void mako_trie_mp_set_slot_off(MakoMpAccountRes *acc, u64 slot_off). */
FN_BEGIN mako_trie_mp_set_slot_off
    str     x1, [x0, #MP_ARES_SLOT_OFF]
    ret
FN_END mako_trie_mp_set_slot_off

/* i64 mako_trie_mp_verify_state(MakoMultiProof *acct_mp, MakoMultiProof *stor_mp,
 *                               const u8 state_root[32], const MakoMpTarget *targets,
 *                               u64 target_count, MakoMpAccountRes *out_accs,
 *                               U256 *out_vals, u64 *out_exists) -> total slots verified or err. */
FN_BEGIN mako_trie_mp_verify_state
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    str     x7, [sp, #96]            /* out_exists */
    mov     x19, x0                  /* acct_mp */
    mov     x20, x1                  /* stor_mp */
    mov     x21, x2                  /* state_root */
    mov     x22, x3                  /* targets */
    mov     x23, x4                  /* target_count */
    mov     x24, x5                  /* out_accs */
    mov     x25, x6                  /* out_vals */
    mov     x26, #0                  /* i = 0 */
    mov     x27, #0                  /* slot_off = 0 */
.Lmpvst_loop:
    cmp     x26, x23
    b.hs    .Lmpvst_done
    add     x0, x22, x26, lsl #MP_TGT_SHIFT
    bl      SYM(mako_trie_mp_tgt_slot_cnt)
    mov     x28, x0                  /* scnt */
    add     x0, x24, x26, lsl #MP_ARES_SHIFT
    mov     x1, x27
    bl      SYM(mako_trie_mp_set_slot_off)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x22, x26, lsl #MP_TGT_SHIFT
    add     x4, x24, x26, lsl #MP_ARES_SHIFT
    add     x5, x25, x27, lsl #5     /* out_vals + slot_off * 32 */
    ldr     x6, [sp, #96]
    add     x6, x6, x27, lsl #3      /* out_exists + slot_off * 8 */
    bl      SYM(mako_trie_mp_verify_account_slots)
    tbnz    x0, #63, .Lmpvst_ret
    add     x27, x27, x28
    add     x26, x26, #1
    b       .Lmpvst_loop
.Lmpvst_done:
    mov     x0, x27
.Lmpvst_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_trie_mp_verify_state
