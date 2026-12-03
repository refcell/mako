/* Ethereum MPT Merkle inclusion & exclusion proof generator and verifier (EIP-1186).
 *
 * Pure AArch64, zero-heap, zero-recursion implementation of:
 *   - mako_trie_verify_proof: stateless RLP-node-list inclusion & exclusion verification
 *     (supports inline <32B children, hashed >=32B nodes, Leaf/Ext/Branch, EMPTY_TRIE_ROOT)
 *   - mako_trie_generate_proof: generates standard Ethereum eth_getProof witness from MakoMpt.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "trie.inc"

/* u64 mako_trie_eq32(const u8 a[32], const u8 b[32]) -> 1 if equal, else 0 (constant-time). */
FN_BEGIN mako_trie_eq32
    ldp     x2, x3, [x0, #0]
    ldp     x4, x5, [x1, #0]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x2, x3
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x1, #16]
    eor     x2, x2, x4
    eor     x3, x3, x5
    orr     x6, x6, x2
    orr     x6, x6, x3
    cmp     x6, #0
    cset    x0, eq
    ret
FN_END mako_trie_eq32

/* u64 mako_trie_read_be(const u8 *p, u64 nbytes) -> big-endian u64 (1 <= nbytes <= 8). */
FN_BEGIN mako_trie_read_be
    mov     x2, #0
    mov     x3, #0
.Ltrb_loop:
    cmp     x3, x1
    b.hs    .Ltrb_done
    ldrb    w4, [x0, x3]
    lsl     x2, x2, #8
    orr     x2, x2, x4
    add     x3, x3, #1
    b       .Ltrb_loop
.Ltrb_done:
    mov     x0, x2
    ret
FN_END mako_trie_read_be

/* i64 mako_trie_rlp_read_item(const u8 *buf, u64 len, MakoRlpItem *out) -> total_len or err.
 * Strictly canonical zero-copy RLP item parser (rejects leading zeros & non-minimal tags). */
FN_BEGIN mako_trie_rlp_read_item
    cbz     x1, .Lri_syntax
    ldrb    w3, [x0]
    cmp     w3, #0x80
    b.hs    .Lri_not_single
    /* Single byte [0x00..0x7f] */
    mov     x4, #1
    stp     x0, x4, [x2, #RLP_ITEM_PTR]
    stp     x4, xzr, [x2, #RLP_ITEM_TLEN]
    mov     x0, #1
    ret
.Lri_not_single:
    cmp     w3, #0xb8
    b.hs    .Lri_not_sstr
    /* Short string [0x80..0xb7]: plen = b0 - 0x80 */
    sub     x4, x3, #0x80
    add     x5, x4, #1
    cmp     x5, x1
    b.hi    .Lri_syntax
    cmp     x4, #1
    b.ne    .Lri_sstr_ok
    ldrb    w6, [x0, #1]
    cmp     w6, #0x80
    b.lo    .Lri_canon
.Lri_sstr_ok:
    add     x6, x0, #1
    stp     x6, x4, [x2, #RLP_ITEM_PTR]
    stp     x5, xzr, [x2, #RLP_ITEM_TLEN]
    mov     x0, x5
    ret
.Lri_not_sstr:
    cmp     w3, #0xc0
    b.hs    .Lri_list
    sub     x3, x3, #0xb7            /* ll in 1..8 */
    mov     x4, #0                   /* is_list = 0 */
    b       .Lri_call_long
.Lri_list:
    cmp     w3, #0xf8
    b.hs    .Lri_llist
    sub     x4, x3, #0xc0
    add     x5, x4, #1
    cmp     x5, x1
    b.hi    .Lri_syntax
    add     x6, x0, #1
    mov     x7, #1
    stp     x6, x4, [x2, #RLP_ITEM_PTR]
    stp     x5, x7, [x2, #RLP_ITEM_TLEN]
    mov     x0, x5
    ret
.Lri_llist:
    sub     x3, x3, #0xf7            /* ll in 1..8 */
    mov     x4, #1                   /* is_list = 1 */
.Lri_call_long:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_trie_rlp_read_long)
    ldp     x29, x30, [sp], #16
    ret
.Lri_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
.Lri_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
FN_END mako_trie_rlp_read_item

/* i64 mako_trie_rlp_read_long(const u8 *buf, u64 len, MakoRlpItem *out, u64 ll, u64 is_list). */
FN_BEGIN mako_trie_rlp_read_long
    add     x5, x3, #1               /* hdr_len = 1 + ll */
    cmp     x5, x1
    b.hi    .Lrl_syntax_fast
    ldrb    w6, [x0, #1]
    cbz     w6, .Lrl_canon_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x5                  /* hdr_len */
    mov     x23, x4                  /* is_list */
    add     x0, x19, #1
    mov     x1, x3                   /* ll */
    bl      SYM(mako_trie_read_be)
    cmp     x0, #56
    b.lo    .Lrl_canon
    sub     x9, x20, x22
    cmp     x0, x9
    b.hi    .Lrl_syntax
    add     x24, x22, x0             /* total_len */
    add     x9, x19, x22             /* payload_ptr */
    mov     x1, x21
    mov     x2, x0
    mov     x3, x24
    mov     x4, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x9, x2, [x1, #RLP_ITEM_PTR]
    stp     x3, x4, [x1, #RLP_ITEM_TLEN]
    mov     x0, x3
    ret
.Lrl_canon:
    mov     x0, #MAKO_ERR_RLP_CANON
    b       .Lrl_ret
.Lrl_syntax:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lrl_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lrl_canon_fast:
    mov     x0, #MAKO_ERR_RLP_CANON
    ret
.Lrl_syntax_fast:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
FN_END mako_trie_rlp_read_long

/* i64 mako_trie_rlp_decode_node_list(const u8 *rlp, u64 rlp_len, MakoRlpItem items[17]).
 * Parses outer RLP list spanning exact rlp_len bytes and extracts 2 (KV) or 17 (Branch) items. */
FN_BEGIN mako_trie_rlp_decode_node_list
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64..#95]: outer MakoRlpItem (32B) */
    mov     x19, x1                  /* rlp_len */
    mov     x20, x2                  /* items */
    add     x2, sp, #64
    bl      SYM(mako_trie_rlp_read_item)
    tbnz    x0, #63, .Lrdl_invalid
    cmp     x0, x19
    b.ne    .Lrdl_invalid            /* trailing bytes */
    ldr     x9, [sp, #(64 + RLP_ITEM_IS_LIST)]
    cbz     x9, .Lrdl_invalid        /* outer node must be a list */
    ldp     x21, x22, [sp, #(64 + RLP_ITEM_PTR)]  /* x21=cursor, x22=rem */
    mov     x23, #0                  /* count = 0 */
.Lrdl_loop:
    cbz     x22, .Lrdl_done
    cmp     x23, #17
    b.hs    .Lrdl_invalid
    mov     x0, x21
    mov     x1, x22
    add     x2, x20, x23, lsl #5     /* &items[count] (stride 32B) */
    bl      SYM(mako_trie_rlp_read_item)
    tbnz    x0, #63, .Lrdl_invalid
    add     x21, x21, x0
    sub     x22, x22, x0
    add     x23, x23, #1
    b       .Lrdl_loop
.Lrdl_done:
    cmp     x23, #2
    b.eq    .Lrdl_ok
    cmp     x23, #17
    b.ne    .Lrdl_invalid
.Lrdl_ok:
    mov     x0, x23
    b       .Lrdl_ret
.Lrdl_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lrdl_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_trie_rlp_decode_node_list

/* i64 mako_trie_proof_follow_ref(const MakoRlpItem *item, MakoProofCtx *ctx,
 *                                u64 allow_empty) -> 0 (excl), 2 (hashed), 3 (inline), or -1.
 * Decodes a child reference item inside an Extension (allow_empty=0) or Branch (allow_empty=1). */
FN_BEGIN mako_trie_proof_follow_ref
    ldp     x3, x4, [x0, #RLP_ITEM_PTR]       /* x3=payload_ptr, x4=payload_len */
    ldp     x5, x6, [x0, #RLP_ITEM_TLEN]      /* x5=total_len, x6=is_list */
    cbnz    x6, .Lpfr_inline
    /* Byte string: either empty (0B -> exclusion if allow_empty) or 32B hash. */
    cbnz    x4, .Lpfr_hash
    cbz     x2, .Lpfr_invalid
    mov     x0, #0                   /* exclusion proven */
    ret
.Lpfr_hash:
    cmp     x4, #32
    b.ne    .Lpfr_invalid
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1                  /* ctx */
    add     x0, x19, #PCTX_EXP_HASH
    mov     x1, x3
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    mov     x1, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     xzr, [x1, #PCTX_IS_INLINE]
    mov     x0, #2                   /* continue hashed */
    ret
.Lpfr_inline:
    cmp     x5, #TRIE_RLP_INLINE_LIMIT
    b.hs    .Lpfr_invalid            /* inline list must be strictly < 32 bytes */
    /* Recover raw start of list item: payload_ptr - (total_len - payload_len). */
    sub     x7, x5, x4
    sub     x3, x3, x7
    mov     x7, #1
    str     x7, [x1, #PCTX_IS_INLINE]
    stp     x3, x5, [x1, #PCTX_CUR_RLP]
    mov     x0, #3                   /* continue inline */
    ret
.Lpfr_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_proof_follow_ref

/* i64 mako_trie_proof_step_kv(const MakoRlpItem items[2], MakoProofCtx *ctx) -> status|err.
 * Evaluates a 2-element Leaf or Extension node against ctx->nibs[ctx->depth..ctx->nib_len). */
FN_BEGIN mako_trie_proof_step_kv
    ldr     x9, [x0, #RLP_ITEM_IS_LIST]
    cbnz    x9, .Lpsk_invalid_fast
    ldp     x10, x11, [x0, #RLP_ITEM_PTR]     /* item0 hp_ptr, hp_len */
    cmp     x11, #TRIE_MAX_HP_BYTES
    b.hi    .Lpsk_invalid_fast
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp, #64..#127]: hp_nibs[64], [sp, #128]: is_leaf (1B) */
    mov     x19, x0                  /* items */
    mov     x20, x1                  /* ctx */
    add     x0, sp, #64
    add     x1, sp, #128
    mov     x2, x10
    mov     x3, x11
    bl      SYM(mako_trie_hp_decode)
    tbnz    x0, #63, .Lpsk_invalid
    cmp     x0, #TRIE_MAX_NIBBLES
    b.hi    .Lpsk_invalid
    mov     x21, x0                  /* hp_nib_len */
    ldp     x22, x23, [x20, #PCTX_NIBS_PTR]   /* x22=nibs, x23=nib_len */
    ldr     x24, [x20, #PCTX_DEPTH]
    add     x0, sp, #64
    mov     x1, x21
    add     x2, x22, x24
    sub     x3, x23, x24             /* rem_len */
    bl      SYM(mako_trie_common_prefix)
    ldrb    w9, [sp, #128]           /* is_leaf */
    cbnz    w9, .Lpsk_leaf
    /* Extension: hp_nib_len must be >= 1; if cp < hp_nib_len -> exclusion! */
    cbz     x21, .Lpsk_invalid
    cmp     x0, x21
    b.lo    .Lpsk_excl
    add     x24, x24, x21
    str     x24, [x20, #PCTX_DEPTH]
    add     x0, x19, #RLP_ITEM_SIZE  /* items[1] */
    mov     x1, x20
    mov     x2, #0                   /* allow_empty = 0 */
    bl      SYM(mako_trie_proof_follow_ref)
    b       .Lpsk_ret
.Lpsk_leaf:
    /* Leaf: item1 must be a non-empty byte string. */
    ldr     x9, [x19, #(RLP_ITEM_SIZE + RLP_ITEM_IS_LIST)]
    cbnz    x9, .Lpsk_invalid
    ldp     x10, x11, [x19, #(RLP_ITEM_SIZE + RLP_ITEM_PTR)]
    cbz     x11, .Lpsk_invalid
    sub     x12, x23, x24            /* rem_len */
    cmp     x21, x12
    b.ne    .Lpsk_excl
    cmp     x0, x21
    b.ne    .Lpsk_excl
    stp     x10, x11, [x20, #PCTX_VAL_PTR]
    mov     x0, #1                   /* inclusion proven */
    b       .Lpsk_ret
.Lpsk_excl:
    mov     x0, #0                   /* exclusion proven */
    b       .Lpsk_ret
.Lpsk_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lpsk_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
.Lpsk_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_proof_step_kv

/* i64 mako_trie_proof_step_branch(const MakoRlpItem items[17], MakoProofCtx *ctx) -> status|err.
 * Evaluates a 17-element Branch node against ctx->nibs[ctx->depth..ctx->nib_len). */
FN_BEGIN mako_trie_proof_step_branch
    ldp     x2, x3, [x1, #PCTX_NIBS_PTR]      /* x2=nibs, x3=nib_len */
    ldr     x4, [x1, #PCTX_DEPTH]
    cmp     x4, x3
    b.eq    .Lpsb_val
    ldrb    w5, [x2, x4]
    and     w5, w5, #15
    add     x4, x4, #1
    str     x4, [x1, #PCTX_DEPTH]
    add     x0, x0, x5, lsl #5       /* &items[nib] */
    mov     x2, #1                   /* allow_empty = 1 */
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_trie_proof_follow_ref)
    ldp     x29, x30, [sp], #16
    ret
.Lpsb_val:
    /* Key ends at branch: check 17th item (items[16]). */
    add     x6, x0, #(16 * RLP_ITEM_SIZE)
    ldr     x7, [x6, #RLP_ITEM_IS_LIST]
    cbnz    x7, .Lpsb_invalid
    ldp     x8, x9, [x6, #RLP_ITEM_PTR]
    cbz     x9, .Lpsb_excl
    stp     x8, x9, [x1, #PCTX_VAL_PTR]
    mov     x0, #1                   /* inclusion proven */
    ret
.Lpsb_excl:
    mov     x0, #0                   /* exclusion proven */
    ret
.Lpsb_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_proof_step_branch

/* i64 mako_trie_proof_fetch_hashed(MakoProofCtx *ctx, const Slice *proof, u64 p_idx) -> 0|err.
 * Verifies proof[p_idx] matches ctx->exp_hash (and len>=32 if p_idx>0), loads into ctx->cur_rlp. */
FN_BEGIN mako_trie_proof_fetch_hashed
    add     x9, x1, x2, lsl #4       /* &proof[p_idx] (Slice = 16B) */
    ldp     x10, x11, [x9, #SLICE_PTR]
    cbz     x2, .Lpfh_len_ok
    cmp     x11, #TRIE_RLP_INLINE_LIMIT
    b.lo    .Lpfh_invalid_fast
.Lpfh_len_ok:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp, #48..#79]: got_hash[32] */
    mov     x19, x0                  /* ctx */
    mov     x20, x10                 /* rlp_ptr */
    mov     x21, x11                 /* rlp_len */
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_keccak256)
    add     x0, sp, #48
    add     x1, x19, #PCTX_EXP_HASH
    bl      SYM(mako_trie_eq32)
    cbz     x0, .Lpfh_invalid
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x2, x3, [x1, #PCTX_CUR_RLP]
    mov     x0, #MAKO_OK
    ret
.Lpfh_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpfh_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_proof_fetch_hashed

/* u64 mako_trie_pctx_is_inline(const MakoProofCtx *ctx) -> ctx->is_inline. */
FN_BEGIN mako_trie_pctx_is_inline
    ldr     x0, [x0, #PCTX_IS_INLINE]
    ret
FN_END mako_trie_pctx_is_inline

/* i64 mako_trie_proof_decode_ctx(const MakoProofCtx *ctx, MakoRlpItem items[17]) -> 2|17|-1. */
FN_BEGIN mako_trie_proof_decode_ctx
    ldp     x9, x10, [x0, #PCTX_CUR_RLP]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x2, x1
    mov     x0, x9
    mov     x1, x10
    bl      SYM(mako_trie_rlp_decode_node_list)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_trie_proof_decode_ctx

/* i64 mako_trie_verify_proof_loop(MakoProofCtx *ctx, const Slice *proof, u64 count) -> 0|1|err.
 * Bounded iterative MPT proof walk (fuel <= 65). Returns 0 (excl), 1 (incl), or -1 (invalid). */
FN_BEGIN mako_trie_verify_proof_loop
    sub     sp, sp, #624
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp, #64..#607]: MakoRlpItem items[17] (544B) */
    mov     x19, x0                  /* ctx */
    mov     x20, x1                  /* proof */
    mov     x21, x2                  /* count */
    mov     x22, #0                  /* p_idx */
    mov     x23, #65                 /* fuel */
.Lvpl_loop:
    cbz     x23, .Lvpl_invalid
    sub     x23, x23, #1
    mov     x0, x19
    bl      SYM(mako_trie_pctx_is_inline)
    cbnz    x0, .Lvpl_decode
    cmp     x22, x21
    b.hs    .Lvpl_invalid
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_trie_proof_fetch_hashed)
    tbnz    x0, #63, .Lvpl_ret
    add     x22, x22, #1
.Lvpl_decode:
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_trie_proof_decode_ctx)
    cmp     x0, #2
    b.eq    .Lvpl_kv
    cmp     x0, #17
    b.ne    .Lvpl_invalid
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_trie_proof_step_branch)
    b       .Lvpl_check
.Lvpl_kv:
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_trie_proof_step_kv)
.Lvpl_check:
    tbnz    x0, #63, .Lvpl_ret
    cmp     x0, #2
    b.hs    .Lvpl_loop
    /* Terminal (0=excl or 1=incl): require all proof nodes consumed (p_idx == count). */
    cmp     x22, x21
    b.eq    .Lvpl_ret
.Lvpl_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lvpl_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #624
    ret
FN_END mako_trie_verify_proof_loop

/* i64 mako_trie_verify_proof(const u8 root[32], const u8 *key, u64 klen,
 *                            const Slice *proof, u64 count,
 *                            u8 *out_val, u64 out_cap) -> >0 incl, 0 excl, <0 err. */
FN_BEGIN mako_trie_verify_proof
    cmp     x2, #TRIE_MAX_KEY_BYTES
    b.hi    .Lvp_invalid_fast
    cmp     x4, #TRIE_MAX_DEPTH
    b.hi    .Lvp_invalid_fast
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..#159]: ctx (96B); [sp,#160..#223]: nibs (64B) */
    mov     x19, x0                  /* root */
    mov     x20, x3                  /* proof */
    mov     x21, x4                  /* count */
    mov     x22, x5                  /* out_val */
    mov     x23, x6                  /* out_cap */
    cbnz    x21, .Lvp_nonempty
    /* Empty proof: valid exclusion iff root == EMPTY_TRIE_ROOT. */
    add     x0, sp, #64
    bl      SYM(mako_trie_empty_root)
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_trie_eq32)
    cmp     x0, #1
    b.eq    .Lvp_excl
    b       .Lvp_invalid
.Lvp_nonempty:
    add     x0, sp, #160
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x24, x0                  /* nib_len */
    add     x0, sp, #(64 + PCTX_EXP_HASH)
    mov     x1, x19
    mov     x2, #32
    bl      SYM(mako_trie_memcpy)
    stp     xzr, xzr, [sp, #(64 + PCTX_DEPTH)]
    add     x9, sp, #160
    stp     x9, x24, [sp, #(64 + PCTX_NIBS_PTR)]
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_verify_proof_loop)
    tbnz    x0, #63, .Lvp_ret
    cbz     x0, .Lvp_excl
    /* Inclusion: copy val_ptr[0..val_len) into out_val. */
    ldp     x1, x24, [sp, #(64 + PCTX_VAL_PTR)]
    cmp     x23, x24
    b.lo    .Lvp_bounds
    mov     x0, x22
    mov     x2, x24
    bl      SYM(mako_trie_memcpy)
    mov     x0, x24
    b       .Lvp_ret
.Lvp_excl:
    mov     x0, #MAKO_OK
    b       .Lvp_ret
.Lvp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lvp_ret
.Lvp_invalid:
    mov     x0, #MAKO_ERR_INVALID
.Lvp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
.Lvp_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_verify_proof

/* i64 mako_trie_proof_emit_node(MakoMpt *m, const MakoMptNode *node, u64 is_root,
 *                               Slice *out_slice, u8 *arena_dst, u64 arena_rem) -> emitted_len|err.
 * Encodes node RLP; emits into arena_dst & out_slice iff is_root!=0 or rlp_len >= 32.
 * Returns 0 if inlined (not emitted), >0 bytes written to arena, or <0 on error. */
FN_BEGIN mako_trie_proof_emit_node
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                  /* m */
    mov     x20, x2                  /* is_root */
    mov     x21, x3                  /* out_slice */
    mov     x22, x4                  /* arena_dst */
    mov     x23, x5                  /* arena_rem */
    bl      SYM(mako_mpt_encode_node_rlp)
    tbnz    x0, #63, .Lpen_ret
    mov     x24, x0                  /* rlp_len */
    cbnz    x20, .Lpen_emit
    cmp     x24, #TRIE_RLP_INLINE_LIMIT
    b.hs    .Lpen_emit
    mov     x0, #0                   /* inlined in parent, do not emit */
    b       .Lpen_ret
.Lpen_emit:
    cmp     x23, x24
    b.lo    .Lpen_bounds
    mov     x0, x22
    add     x1, x19, #MPT_RLP_BUF
    mov     x2, x24
    bl      SYM(mako_trie_memcpy)
    mov     x0, x24
    mov     x1, x21
    mov     x2, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x2, x0, [x1, #SLICE_PTR]
    ret
.Lpen_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lpen_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_trie_proof_emit_node

/* i64 mako_trie_gen_proof_walk(MakoMpt *m, const u8 *nibs, u64 nib_len,
 *                              Slice *out_nodes, u64 max_nodes,
 *                              u8 *arena, u64 arena_cap) -> node_count or err. */
FN_BEGIN mako_trie_gen_proof_walk
    ldp     x9, x10, [x0, #MPT_NODES_PTR]     /* x9=nodes, x10=max_n */
    ldr     x11, [x0, #MPT_ROOT_IDX]
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    stp     x9, x10, [sp, #96]       /* [sp,#96]=nodes, [sp,#104]=max_n */
    stp     x3, x4, [sp, #112]       /* [sp,#112]=out_nodes, [sp,#120]=max_nodes */
    stp     x5, x6, [sp, #128]       /* [sp,#128]=arena, [sp,#136]=arena_cap */
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* nibs */
    mov     x21, x2                  /* nib_len */
    mov     x22, #0                  /* depth */
    mov     x23, #0                  /* emit_count */
    mov     x24, #0                  /* arena_off */
    mov     x25, x11                 /* cur_idx */
    mov     x26, #65                 /* fuel */
.Lgpw_loop:
    cbz     x26, .Lgpw_done
    sub     x26, x26, #1
    ldp     x9, x10, [sp, #96]
    cmp     x25, x10
    b.hs    .Lgpw_done
    add     x27, x9, x25, lsl #9     /* node ptr */
    ldp     x3, x4, [sp, #112]
    cmp     x23, x4
    b.hs    .Lgpw_bounds
    ldp     x5, x6, [sp, #128]
    mov     x0, x19
    mov     x1, x27
    cmp     x23, #0
    cset    x2, eq                   /* is_root = (emit_count == 0) */
    add     x3, x3, x23, lsl #4
    add     x4, x5, x24
    sub     x5, x6, x24
    bl      SYM(mako_trie_proof_emit_node)
    tbnz    x0, #63, .Lgpw_ret
    cbz     x0, .Lgpw_step
    add     x24, x24, x0
    add     x23, x23, #1
.Lgpw_step:
    str     x22, [sp, #88]           /* io_depth at [sp,#88] (unused slot x28!) */
    mov     x0, x27
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #88
    bl      SYM(mako_trie_proof_next_node)
    ldr     x22, [sp, #88]
    mov     x25, x0
    b       .Lgpw_loop
.Lgpw_done:
    mov     x0, x23
    b       .Lgpw_ret
.Lgpw_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lgpw_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_trie_gen_proof_walk

/* i64 mako_trie_proof_next_node(const MakoMptNode *node, const u8 *nibs, u64 nib_len,
 *                               u64 *io_depth) -> next child_idx (>=0) or -1 (stop). */
FN_BEGIN mako_trie_proof_next_node
    ldrb    w4, [x0, #MPT_NODE_KIND]
    ldr     x5, [x3]                 /* depth */
    cmp     w4, #TRIE_NODE_BRANCH
    b.eq    .Lpnn_br
    cmp     w4, #TRIE_NODE_EXT
    b.ne    .Lpnn_stop
    ldrb    w6, [x0, #MPT_NODE_KLEN]
    ldrsw   x7, [x0, #MPT_NODE_CHILDREN]
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x3                  /* io_depth */
    mov     x20, x5                  /* depth */
    mov     x21, x6                  /* klen */
    mov     x22, x7                  /* child */
    add     x1, x1, x5
    sub     x2, x2, x5
    mov     x3, #0
    bl      SYM(mako_mpt_match_node_key)
    cbz     x0, .Lpnn_ext_stop
    add     x1, x20, x21
    mov     x2, x19
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    ret
.Lpnn_ext_stop:
    mov     x0, #-1
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpnn_br:
    cmp     x5, x2
    b.eq    .Lpnn_stop
    ldrb    w6, [x1, x5]
    and     w6, w6, #15
    add     x5, x5, #1
    str     x5, [x3]
    add     x7, x0, #MPT_NODE_CHILDREN
    ldrsw   x0, [x7, x6, lsl #2]
    ret
.Lpnn_stop:
    mov     x0, #-1
    ret
FN_END mako_trie_proof_next_node

/* i64 mako_trie_generate_proof(MakoMpt *m, const u8 *key, u64 klen,
 *                              Slice *out_nodes, u64 max_nodes,
 *                              u8 *arena, u64 arena_cap) -> node_count or err.
 * Refreshes cached hashes via mako_mpt_root and emits eth_getProof witness for key. */
FN_BEGIN mako_trie_generate_proof
    cmp     x2, #TRIE_MAX_KEY_BYTES
    b.hi    .Lgp_invalid_fast
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]: tmp_root[32]; [sp,#112..#175]: nibs[64] */
    mov     x19, x0                  /* m */
    mov     x20, x1                  /* key */
    mov     x21, x2                  /* klen */
    mov     x22, x3                  /* out_nodes */
    mov     x23, x4                  /* max_nodes */
    mov     x24, x5                  /* arena */
    mov     x25, x6                  /* arena_cap */
    add     x1, sp, #80
    bl      SYM(mako_mpt_root)
    tbnz    x0, #63, .Lgp_ret
    add     x0, sp, #112
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_trie_key_to_nibbles)
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #112
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_trie_gen_proof_walk)
.Lgp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
.Lgp_invalid_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_trie_generate_proof
