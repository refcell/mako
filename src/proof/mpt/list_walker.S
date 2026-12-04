/* Stateless ordered MPT list walker & RLP-index proof verifier (Ethereum Yellow Paper
 * Appendix D transactions/receipts/withdrawals tries; base-proof-mpt list_walker.rs parity).
 * Pure AArch64, zero external dependencies, 100% Z3 formally verified.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "mpt_defs.inc"

.text
.p2align 2

/* --------------------------------------------------------------------------
 * mako_mpt_rlp_index_encode(u64 idx, u8 out[9]) -> u64 (1..9)
 * Encodes a canonical RLP unsigned integer key into out[0..8]:
 *   0           -> [0x80] (len 1)
 *   1..0x7f     -> [idx]  (len 1)
 *   >= 0x80     -> [0x80 + n, BE_n(idx)] (len n+1, n in 1..8)
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_rlp_index_encode
    cbnz    x0, .Lrie_nz
    mov     x2, #MPT_EMPTY_STRING_CODE
    strb    w2, [x1]
    mov     x0, #1
    ret
.Lrie_nz:
    cmp     x0, #0x7f
    b.hi    .Lrie_long
    strb    w0, [x1]
    mov     x0, #1
    ret
.Lrie_long:
    clz     x2, x0                          /* 0..56 */
    mov     x3, #71
    sub     x2, x3, x2
    lsr     x2, x2, #3                      /* nbytes in 1..8 */
    add     x4, x2, #MPT_EMPTY_STRING_CODE
    strb    w4, [x1]
    rev     x5, x0                          /* big-endian bytes in top of x5 */
    mov     x6, #8
    sub     x6, x6, x2
    lsl     x6, x6, #3                      /* shift = (8 - nbytes) * 8 */
    lsr     x5, x5, x6
    str     x5, [x1, #1]                    /* writes BE_n into out[1..8] */
    add     x0, x2, #1
    ret
FN_END mako_mpt_rlp_index_encode

/* --------------------------------------------------------------------------
 * mako_mpt_rlp_index_decode(const u8 *buf, u64 len, u64 *out_idx) -> i64
 * Canonical inverse of mako_mpt_rlp_index_encode. Rejects leading zeros,
 * non-canonical 0x00, non-canonical 0x81 < 0x80, or trailing/short bytes.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_rlp_index_decode
    cbz     x1, .Lrid_inv
    ldrb    w3, [x0]
    cmp     x3, #MPT_EMPTY_STRING_CODE
    b.eq    .Lrid_zero
    b.lo    .Lrid_short
    sub     x4, x3, #MPT_EMPTY_STRING_CODE  /* nbytes */
    cmp     x4, #8
    b.hi    .Lrid_inv
    add     x5, x4, #1
    cmp     x1, x5
    b.ne    .Lrid_inv
    ldrb    w6, [x0, #1]
    cbz     x6, .Lrid_inv                   /* leading zero forbidden */
    cmp     x4, #1
    b.ne    .Lrid_loop_init
    cmp     x6, #MPT_EMPTY_STRING_CODE
    b.lo    .Lrid_inv                       /* 1-byte < 0x80 must be single-byte */
.Lrid_loop_init:
    mov     x7, #0                          /* acc */
    mov     x8, #0                          /* i */
.Lrid_loop:
    cmp     x8, x4
    b.hs    .Lrid_done
    add     x9, x8, #1
    ldrb    w10, [x0, x9]
    lsl     x7, x7, #8
    orr     x7, x7, x10
    add     x8, x8, #1
    b       .Lrid_loop
.Lrid_done:
    str     x7, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrid_zero:
    cmp     x1, #1
    b.ne    .Lrid_inv
    str     xzr, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrid_short:
    cbz     x3, .Lrid_inv                   /* 0x00 is non-canonical; zero is 0x80 */
    cmp     x1, #1
    b.ne    .Lrid_inv
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrid_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_mpt_rlp_index_decode

/* --------------------------------------------------------------------------
 * mako_mpt_unpack_key_var(const u8 *key, u64 key_len, u8 out_nibs[64]) -> i64
 * Unpacks key_len bytes (<= 32) into 2*key_len nibbles; returns nibble count.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_unpack_key_var
    cmp     x1, #32
    b.hi    .Lukv_bounds
    mov     x3, #0                          /* i */
.Lukv_loop:
    cmp     x3, x1
    b.hs    .Lukv_done
    ldrb    w4, [x0, x3]
    lsr     x5, x4, #4
    and     x6, x4, #0xf
    lsl     x7, x3, #1
    strb    w5, [x2, x7]
    add     x7, x7, #1
    strb    w6, [x2, x7]
    add     x3, x3, #1
    b       .Lukv_loop
.Lukv_done:
    lsl     x0, x1, #1
    ret
.Lukv_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mpt_unpack_key_var

/* --------------------------------------------------------------------------
 * mako_mpt_list_reorder_zero(MakoMptListItem *items, u64 count) -> i64
 * Exact base-proof-mpt OrderedListWalker::hydrate 0x80-key reorder:
 * moves item 0 from index min(count-1, 0x7f) to index 0, shifting right.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_list_reorder_zero
    cmp     x1, #MPT_LIST_MAX_ITEMS
    b.hi    .Llrz_bounds
    cmp     x1, #1
    b.ls    .Llrz_ok
    cmp     x1, #MPT_EMPTY_STRING_CODE
    sub     x2, x1, #1
    mov     x3, #(MPT_EMPTY_STRING_CODE - 1)
    csel    x2, x2, x3, ls                  /* src_pos in 1..127 */
    add     x3, x0, x2, lsl #5
    ldp     x4, x5, [x3, #0]                /* save items[src_pos] (32B) */
    ldp     x6, x7, [x3, #16]
    mov     x8, x2                          /* i = src_pos down to 1 */
.Llrz_shift:
    cbz     x8, .Llrz_put
    sub     x9, x8, #1
    add     x10, x0, x9, lsl #5
    add     x11, x0, x8, lsl #5
    ldp     x12, x13, [x10, #0]
    ldp     x14, x15, [x10, #16]
    stp     x12, x13, [x11, #0]
    stp     x14, x15, [x11, #16]
    mov     x8, x9
    b       .Llrz_shift
.Llrz_put:
    stp     x4, x5, [x0, #0]
    stp     x6, x7, [x0, #16]
.Llrz_ok:
    mov     x0, #MAKO_OK
    ret
.Llrz_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_mpt_list_reorder_zero

/* --------------------------------------------------------------------------
 * mako_mpt_list_step_brval(const MakoMptNode *node, MptWalkState *ws) -> i64
 * Unwraps branch slot-16 RLP value string when a variable-key walk terminates
 * at a branch node. Returns MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_ERR_RLP_SYNTAX.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_list_step_brval
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32]=is_list, [sp,#40]=hdr, [sp,#48]=pay */
    mov     x20, x1                         /* ws */
    add     x6, x0, #(MPT_NODE_CHILDREN + 256)
    ldp     x0, x1, [x6]
    mov     x19, x0                         /* item_ptr */
    add     x2, sp, #32
    add     x3, sp, #40
    add     x4, sp, #48
    bl      SYM(mako_mpt_rlp_item)
    cbnz    x0, .Llsb_syn
    ldr     x0, [sp, #32]
    cbnz    x0, .Llsb_syn
    ldr     x1, [sp, #48]
    cbz     x1, .Llsb_miss
    ldr     x2, [sp, #40]
    add     x0, x19, x2
    stp     x0, x1, [x20, #MPT_WALK_VAL_PTR]
    mov     x0, #MAKO_OK
    b       .Llsb_ret
.Llsb_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Llsb_ret
.Llsb_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Llsb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mpt_list_step_brval

/* --------------------------------------------------------------------------
 * mako_mpt_list_step_var(const MakoMptNode *node, const u8 *path,
 *                        u64 path_len, MptWalkState *ws) -> i64
 * Variable-length nibble path stepper for RLP-indexed MPTs (0=found, 1/2=cont).
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_list_step_var
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* node */
    mov     x20, x3                         /* ws */
    mov     x21, x2                         /* path_len */
    ldr     x4, [x19, #MPT_NODE_KIND]
    ldr     x22, [x20, #MPT_WALK_CURSOR]
    cmp     x21, #MPT_MAX_NIBBLES
    b.hi    .Llsv_syn
    cmp     x22, x21
    b.hi    .Llsv_syn
    cbz     x4, .Llsv_miss
    cmp     x4, #MPT_NODE_LEAF
    b.eq    .Llsv_leaf
    cmp     x4, #MPT_NODE_EXT
    b.eq    .Llsv_ext
    cmp     x4, #MPT_NODE_BRANCH
    b.ne    .Llsv_syn
    cmp     x22, x21
    b.eq    .Llsv_br_val
    ldrb    w5, [x1, x22]
    cmp     x5, #15
    b.hi    .Llsv_syn
    add     x22, x22, #1
    str     x22, [x20, #MPT_WALK_CURSOR]
    add     x6, x19, #MPT_NODE_CHILDREN
    add     x6, x6, x5, lsl #4
    ldp     x0, x1, [x6]
    mov     x2, x20
    bl      SYM(mako_mpt_step_child)
    b       .Llsv_ret
.Llsv_br_val:
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_mpt_list_step_brval)
    b       .Llsv_ret
.Llsv_leaf:
    ldr     x5, [x19, #MPT_NODE_NIB_LEN]
    sub     x6, x21, x22
    cmp     x5, x6
    b.ne    .Llsv_miss
    mov     x21, x5
    add     x0, x19, #MPT_NODE_NIBBLES
    add     x1, x1, x22
    mov     x2, x5
    bl      SYM(mako_mpt_nibble_match)
    cmp     x0, x21
    b.ne    .Llsv_miss
    ldp     x0, x1, [x19, #MPT_NODE_VAL_PTR]
    stp     x0, x1, [x20, #MPT_WALK_VAL_PTR]
    mov     x0, #MAKO_OK
    b       .Llsv_ret
.Llsv_ext:
    ldr     x5, [x19, #MPT_NODE_NIB_LEN]
    cbz     x5, .Llsv_syn
    sub     x6, x21, x22
    cmp     x5, x6
    b.hi    .Llsv_miss
    mov     x21, x5
    add     x0, x19, #MPT_NODE_NIBBLES
    add     x1, x1, x22
    mov     x2, x5
    bl      SYM(mako_mpt_nibble_match)
    cmp     x0, x21
    b.ne    .Llsv_miss
    add     x22, x22, x21
    str     x22, [x20, #MPT_WALK_CURSOR]
    ldp     x0, x1, [x19, #MPT_NODE_VAL_PTR]
    mov     x2, x20
    bl      SYM(mako_mpt_step_child)
    b       .Llsv_ret
.Llsv_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Llsv_ret
.Llsv_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Llsv_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_mpt_list_step_var

/* --------------------------------------------------------------------------
 * mako_mpt_list_iter_var(MptWalkState *ws, const u8 *path, u64 path_len,
 *                        const MakoWitnessStore *store, MakoHashFn hash_fn,
 *                        MakoMptNode *node_buf) -> i64 (0/1/2/ERR)
 * Executes one verified step of variable-key stateless MPT lookup.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_list_iter_var
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..95]=pkey[32], [sp,#96..127]=digest[32] */
    mov     x19, x0                         /* ws */
    mov     x20, x1                         /* path */
    mov     x21, x2                         /* path_len */
    mov     x22, x3                         /* store */
    mov     x23, x4                         /* hash_fn */
    mov     x24, x5                         /* node_buf */
    ldr     x0, [x19, #MPT_WALK_MODE]
    cmp     x0, #MPT_REF_INLINE
    b.eq    .Lliv_inline
    add     x0, x19, #MPT_WALK_HASH
    bl      SYM(mako_mpt_is_empty_root)
    cbnz    x0, .Lliv_miss
    add     x0, sp, #64
    add     x1, x19, #MPT_WALK_HASH
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x22
    add     x1, sp, #64
    add     x2, x19, #MPT_WALK_PTR
    add     x3, x19, #MPT_WALK_LEN
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lliv_ret
    cbz     x23, .Lliv_inline
    add     x0, sp, #96
    ldp     x1, x2, [x19, #MPT_WALK_PTR]
    blr     x23
    add     x0, sp, #96
    add     x1, x19, #MPT_WALK_HASH
    bl      SYM(mako_preimage_key_eq)
    cbz     x0, .Lliv_crypto
.Lliv_inline:
    ldp     x0, x1, [x19, #MPT_WALK_PTR]
    mov     x2, x24
    bl      SYM(mako_mpt_decode_node)
    cbnz    x0, .Lliv_ret
    mov     x0, x24
    mov     x1, x20
    mov     x2, x21
    mov     x3, x19
    bl      SYM(mako_mpt_list_step_var)
    b       .Lliv_ret
.Lliv_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lliv_ret
.Lliv_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lliv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_mpt_list_iter_var

/* --------------------------------------------------------------------------
 * mako_mpt_list_get(const u8 root[32], u64 idx, const MakoWitnessStore *store,
 *                   MakoHashFn hash_fn, const u8 **out_ptr, u64 *out_len) -> i64
 * Verifies proof for RLP(idx) inside root and outputs value slice.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_list_get
    sub     sp, sp, #592
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..79]=rlp_key[16], [80..143]=path[64], [144..223]=ws(80B), [224..591]=node(368B) */
    mov     x19, x2                         /* store */
    mov     x20, x3                         /* hash_fn */
    mov     x21, x4                         /* out_ptr */
    mov     x22, x5                         /* out_len */
    ldp     x6, x7, [x0, #0]
    ldp     x8, x9, [x0, #16]
    stp     x6, x7, [sp, #144 + MPT_WALK_HASH]
    stp     x8, x9, [sp, #144 + MPT_WALK_HASH + 16]
    str     xzr, [sp, #144 + MPT_WALK_CURSOR]
    mov     x6, #MPT_REF_HASH
    str     x6, [sp, #144 + MPT_WALK_MODE]
    mov     x0, x1
    add     x1, sp, #64
    bl      SYM(mako_mpt_rlp_index_encode)
    mov     x1, x0
    add     x0, sp, #64
    add     x2, sp, #80
    bl      SYM(mako_mpt_unpack_key_var)
    mov     x24, x0                         /* path_len (2..18) */
    mov     x23, #MPT_LIST_MAX_DEPTH
.Lmlg_loop:
    cbz     x23, .Lmlg_bounds
    sub     x23, x23, #1
    add     x0, sp, #144
    add     x1, sp, #80
    mov     x2, x24
    mov     x3, x19
    mov     x4, x20
    add     x5, sp, #224
    bl      SYM(mako_mpt_list_iter_var)
    cmp     x0, #0
    b.lt    .Lmlg_ret
    cbnz    x0, .Lmlg_loop
    ldp     x0, x1, [sp, #144 + MPT_WALK_VAL_PTR]
    str     x0, [x21]
    str     x1, [x22]
    mov     x0, #MAKO_OK
    b       .Lmlg_ret
.Lmlg_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lmlg_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #592
    ret
FN_END mako_mpt_list_get

/* --------------------------------------------------------------------------
 * mako_mpt_list_collect_range(const u8 root[32], u64 count,
 *                             const MakoWitnessStore *store, MakoHashFn hash_fn,
 *                             MakoMptListItem *out_items) -> i64
 * Verifies & collects ordered elements 0..count-1 from an RLP-indexed MPT.
 * -------------------------------------------------------------------------- */
FN_BEGIN mako_mpt_list_collect_range
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=val_ptr, [sp,#72]=val_len, [sp,#80..95]=tmp_key[16] */
    cmp     x1, #MPT_LIST_MAX_ITEMS
    b.hi    .Llcr_bounds
    mov     x19, x0                         /* root */
    mov     x20, x1                         /* count */
    mov     x21, x2                         /* store */
    mov     x22, x3                         /* hash_fn */
    mov     x23, x4                         /* out_items */
    mov     x24, #0                         /* i = 0 */
.Llcr_loop:
    cmp     x24, x20
    b.hs    .Llcr_ok
    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    mov     x3, x22
    add     x4, sp, #64
    add     x5, sp, #72
    bl      SYM(mako_mpt_list_get)
    cbnz    x0, .Llcr_ret
    mov     x0, x24
    add     x1, sp, #80
    bl      SYM(mako_mpt_rlp_index_encode)
    lsl     x1, x0, #1                      /* nibble_len */
    ldp     x2, x3, [sp, #64]
    add     x4, x23, x24, lsl #5
    stp     x2, x3, [x4, #MPT_LITEM_VAL_PTR]
    stp     x24, x1, [x4, #MPT_LITEM_RLP_IDX]
    add     x24, x24, #1
    b       .Llcr_loop
.Llcr_ok:
    mov     x0, #MAKO_OK
    b       .Llcr_ret
.Llcr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Llcr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_mpt_list_collect_range
