/* Fault-proof stateless MPT witness store, oracle fetcher, and path verifier. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "mpt_defs.inc"

/* void mako_mpt_store_init(store, entries, ecap, data, dcap). */
FN_BEGIN mako_mpt_store_init
    stp     x1, x2, [x0, #WSTORE_ENTRIES]
    stp     xzr, x3, [x0, #WSTORE_ENTRIES_LEN]
    stp     x4, xzr, [x0, #WSTORE_DATA_CAP]
    ret
FN_END mako_mpt_store_init

/* i64 mako_mpt_store_put(store, key[32], val, val_len) -> 0 / ERR.
 * Zero-frame tail-call into mako_preimage_copy_ret after bounds & key validation. */
FN_BEGIN mako_mpt_store_put
    ldrb    w4, [x1]
    sub     x5, x4, #1
    cmp     x5, #5
    b.hi    .Lmsp_invalid
    ldr     x4, [x0, #WSTORE_ENTRIES_LEN]
    ldr     x5, [x0, #WSTORE_ENTRIES_CAP]
    cmp     x4, x5
    b.hs    .Lmsp_full
    ldr     x5, [x0, #WSTORE_DATA_LEN]
    ldr     x6, [x0, #WSTORE_DATA_CAP]
    cmp     x5, x6
    b.hi    .Lmsp_full
    sub     x6, x6, x5
    cmp     x3, x6
    b.hi    .Lmsp_full
    ldr     x12, [x0, #WSTORE_DATA]
    ldr     x7, [x0, #WSTORE_ENTRIES]
    add     x7, x7, x4, lsl #6
    ldp     x8, x9, [x1, #0]
    ldp     x10, x11, [x1, #16]
    stp     x8, x9, [x7, #WENT_KEY]
    stp     x10, x11, [x7, #WENT_KEY + 16]
    stp     x5, x3, [x7, #WENT_OFF]
    add     x4, x4, #1
    add     x6, x5, x3
    str     x4, [x0, #WSTORE_ENTRIES_LEN]
    str     x6, [x0, #WSTORE_DATA_LEN]
    add     x0, x12, x5
    mov     x1, x2
    mov     x2, x3
    mov     x3, #MAKO_OK
    b       SYM(mako_preimage_copy_ret)
.Lmsp_invalid:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lmsp_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_mpt_store_put

/* i64 mako_mpt_store_get(store, key[32], *out_ptr, *out_len) -> 0 / ERR_NOT_FOUND.
 * Zero-frame register-resident linear scan over cache-aligned 64-byte entries. */
FN_BEGIN mako_mpt_store_get
    ldr     x4, [x0, #WSTORE_ENTRIES]
    ldr     x5, [x0, #WSTORE_ENTRIES_LEN]
    ldr     x6, [x0, #WSTORE_DATA]
    ldp     x7, x8, [x1, #0]
    ldp     x9, x10, [x1, #16]
    mov     x11, #0
.Lmsg_loop:
    cmp     x11, x5
    b.hs    .Lmsg_miss
    ldp     x12, x13, [x4, #0]
    eor     x12, x12, x7
    eor     x13, x13, x8
    orr     x14, x12, x13
    ldp     x12, x13, [x4, #16]
    eor     x12, x12, x9
    eor     x13, x13, x10
    orr     x12, x12, x13
    orr     x14, x14, x12
    cbz     x14, .Lmsg_hit
    add     x4, x4, #WENT_SIZE
    add     x11, x11, #1
    b       .Lmsg_loop
.Lmsg_hit:
    ldp     x12, x13, [x4, #WENT_OFF]
    add     x12, x6, x12
    str     x12, [x2]
    str     x13, [x3]
    mov     x0, #MAKO_OK
    ret
.Lmsg_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_mpt_store_get

/* i64 mako_mpt_fetch_keccak(vt, hash32, buf, cap, *out_len, hash_fn) -> 0 / ERR. */
FN_BEGIN mako_mpt_fetch_keccak
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* key=[sp,#64..95], digest=[sp,#96..127] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x19
    add     x1, sp, #64
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_preimage_oracle_get)
    cbnz    x0, .Lmfk_ret
    cbz     x24, .Lmfk_ok
    add     x0, sp, #96
    mov     x1, x21
    ldr     x2, [x23]
    blr     x24
    add     x0, sp, #96
    mov     x1, x20
    bl      SYM(mako_preimage_key_eq)
    cbnz    x0, .Lmfk_ok
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lmfk_ret
.Lmfk_ok:
    mov     x0, #MAKO_OK
.Lmfk_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_mpt_fetch_keccak

/* i64 mako_mpt_fetch_code(vt, code_hash, buf, cap, *out_len, hash_fn) -> 0 / ERR. */
FN_BEGIN mako_mpt_fetch_code
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x0, x20
    bl      SYM(mako_mpt_is_keccak_empty)
    cbz     x0, .Lmfc_fetch
    str     xzr, [x23]
    mov     x0, #MAKO_OK
    b       .Lmfc_ret
.Lmfc_fetch:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_mpt_fetch_keccak)
.Lmfc_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mpt_fetch_code

/* i64 mako_mpt_child_ref(const u8 *item, u64 item_len, u8 out_hash[32]) -> MPT_REF_* / ERR. */
FN_BEGIN mako_mpt_child_ref
    cbz     x1, .Lmcr_syn
    ldrb    w3, [x0]
    cmp     x1, #1
    b.ne    .Lmcr_chk_hash
    cmp     w3, #0x80
    b.ne    .Lmcr_syn
    mov     x0, #MPT_REF_EMPTY
    ret
.Lmcr_chk_hash:
    cmp     x1, #33
    b.ne    .Lmcr_chk_inl
    cmp     w3, #0xa0
    b.ne    .Lmcr_syn
    ldur    x4, [x0, #1]
    ldur    x5, [x0, #9]
    ldur    x6, [x0, #17]
    ldur    x7, [x0, #25]
    stp     x4, x5, [x2, #0]
    stp     x6, x7, [x2, #16]
    mov     x0, #MPT_REF_HASH
    ret
.Lmcr_chk_inl:
    cmp     x1, #32
    b.hs    .Lmcr_syn
    cmp     w3, #0xc0
    b.lo    .Lmcr_syn
    mov     x0, #MPT_REF_INLINE
    ret
.Lmcr_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
FN_END mako_mpt_child_ref

/* i64 mako_mpt_decode_kv_node(MakoMptNode *node) -> 0 / ERR.
 * Finalizes a 2-item RLP node into MPT_NODE_LEAF or MPT_NODE_EXT. */
FN_BEGIN mako_mpt_decode_kv_node
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32]=is_list, [sp,#40]=hdr, [sp,#48]=pay, [sp,#56]=is_leaf */
    mov     x19, x0
    ldp     x0, x1, [x19, #MPT_NODE_CHILDREN]
    add     x2, sp, #32
    add     x3, sp, #40
    add     x4, sp, #48
    bl      SYM(mako_mpt_rlp_item)
    cbnz    x0, .Ldkv_syn
    ldr     x0, [sp, #32]
    cbnz    x0, .Ldkv_syn
    ldp     x0, x1, [x19, #MPT_NODE_CHILDREN]
    ldr     x2, [sp, #40]
    ldr     x3, [sp, #48]
    add     x0, x0, x2
    mov     x1, x3
    add     x2, x19, #MPT_NODE_NIBBLES
    mov     x3, #MPT_MAX_NIBBLES
    add     x4, sp, #56
    bl      SYM(mako_mpt_hp_decode)
    cmp     x0, #0
    b.lt    .Ldkv_syn
    str     x0, [x19, #MPT_NODE_NIB_LEN]
    mov     x20, x0
    ldr     x0, [sp, #56]
    cbz     x0, .Ldkv_ext
    /* Leaf: unwrap RLP string payload from children[1]. */
    ldp     x0, x1, [x19, #MPT_NODE_CHILDREN + 16]
    add     x2, sp, #32
    add     x3, sp, #40
    add     x4, sp, #48
    bl      SYM(mako_mpt_rlp_item)
    cbnz    x0, .Ldkv_syn
    ldr     x0, [sp, #32]
    cbnz    x0, .Ldkv_syn
    ldr     x0, [x19, #MPT_NODE_CHILDREN + 16]
    ldr     x1, [sp, #40]
    ldr     x2, [sp, #48]
    add     x0, x0, x1
    stp     x0, x2, [x19, #MPT_NODE_VAL_PTR]
    mov     x0, #MPT_NODE_LEAF
    str     x0, [x19, #MPT_NODE_KIND]
    mov     x0, #MAKO_OK
    b       .Ldkv_ret
.Ldkv_ext:
    cbz     x20, .Ldkv_syn
    ldp     x0, x1, [x19, #MPT_NODE_CHILDREN + 16]
    stp     x0, x1, [x19, #MPT_NODE_VAL_PTR]
    mov     x0, #MPT_NODE_EXT
    str     x0, [x19, #MPT_NODE_KIND]
    mov     x0, #MAKO_OK
    b       .Ldkv_ret
.Ldkv_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Ldkv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mpt_decode_kv_node

/* i64 mako_mpt_decode_item_at(cur, rem, out_slot[16]) -> item_len (1..rem) / ERR_RLP_SYNTAX. */
FN_BEGIN mako_mpt_decode_item_at
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp,#40]=is_list, [sp,#48]=hdr, [sp,#56]=pay */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x2, sp, #40
    add     x3, sp, #48
    add     x4, sp, #56
    bl      SYM(mako_mpt_rlp_item)
    cbnz    x0, .Ldia_syn
    ldr     x0, [sp, #48]
    ldr     x1, [sp, #56]
    add     x0, x0, x1
    cbz     x0, .Ldia_syn
    cmp     x0, x20
    b.hi    .Ldia_syn
    stp     x19, x0, [x21]
    b       .Ldia_ret
.Ldia_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Ldia_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_mpt_decode_item_at

/* i64 mako_mpt_decode_node(const u8 *rlp, u64 rlp_len, MakoMptNode *out) -> 0 / ERR. */
FN_BEGIN mako_mpt_decode_node
    cbz     x1, .Lmdn_syn0
    cmp     x1, #1
    b.ne    .Lmdn_parse
    ldrb    w3, [x0]
    cmp     w3, #0x80
    b.ne    .Lmdn_syn0
    str     xzr, [x2, #MPT_NODE_KIND]
    mov     x0, #MAKO_OK
    ret
.Lmdn_syn0:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
    ret
.Lmdn_parse:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=is_list, [sp,#72]=hdr, [sp,#80]=pay */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_mpt_rlp_item)
    cbnz    x0, .Lmdn_syn
    ldr     x0, [sp, #64]
    cbz     x0, .Lmdn_syn
    ldr     x0, [sp, #72]
    ldr     x1, [sp, #80]
    add     x2, x0, x1
    cmp     x2, x20
    b.ne    .Lmdn_syn
    add     x22, x19, x0        /* cur ptr */
    mov     x23, x1             /* rem bytes */
    mov     x24, #0             /* item count */
.Lmdn_loop:
    cbz     x23, .Lmdn_done
    cmp     x24, #17
    b.hs    .Lmdn_syn
    mov     x0, x22
    mov     x1, x23
    add     x2, x21, #MPT_NODE_CHILDREN
    add     x2, x2, x24, lsl #4
    bl      SYM(mako_mpt_decode_item_at)
    cmp     x0, #0
    b.le    .Lmdn_syn
    cmp     x0, x23
    b.hi    .Lmdn_syn
    add     x22, x22, x0
    sub     x23, x23, x0
    add     x24, x24, #1
    b       .Lmdn_loop
.Lmdn_done:
    cmp     x24, #17
    b.ne    .Lmdn_chk_kv
    mov     x1, x21
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MPT_NODE_BRANCH
    str     x0, [x1, #MPT_NODE_KIND]
    mov     x0, #MAKO_OK
    ret
.Lmdn_chk_kv:
    cmp     x24, #2
    b.ne    .Lmdn_syn
    mov     x0, x21
    bl      SYM(mako_mpt_decode_kv_node)
    b       .Lmdn_ret
.Lmdn_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lmdn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_mpt_decode_node

/* i64 mako_mpt_step_leaf(const MakoMptNode *node, const u8 path[64], MptWalkState *ws). */
FN_BEGIN mako_mpt_step_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    ldr     x3, [x20, #MPT_WALK_CURSOR]
    cmp     x3, #MPT_MAX_NIBBLES
    b.hi    .Lmsl_miss
    ldr     x21, [x19, #MPT_NODE_NIB_LEN]
    mov     x4, #MPT_MAX_NIBBLES
    sub     x4, x4, x3
    cmp     x21, x4
    b.ne    .Lmsl_miss
    add     x0, x19, #MPT_NODE_NIBBLES
    add     x1, x1, x3
    mov     x2, x21
    bl      SYM(mako_mpt_nibble_match)
    cmp     x0, x21
    b.ne    .Lmsl_miss
    ldp     x0, x1, [x19, #MPT_NODE_VAL_PTR]
    stp     x0, x1, [x20, #MPT_WALK_VAL_PTR]
    mov     x0, #MAKO_OK
    b       .Lmsl_ret
.Lmsl_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lmsl_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_mpt_step_leaf

/* i64 mako_mpt_step_ext(const MakoMptNode *node, const u8 path[64], MptWalkState *ws). */
FN_BEGIN mako_mpt_step_ext
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x2
    ldr     x21, [x20, #MPT_WALK_CURSOR]
    cmp     x21, #MPT_MAX_NIBBLES
    b.hi    .Lmse_syn
    ldr     x22, [x19, #MPT_NODE_NIB_LEN]
    cbz     x22, .Lmse_syn
    mov     x3, #MPT_MAX_NIBBLES
    sub     x3, x3, x21
    cmp     x22, x3
    b.hi    .Lmse_miss
    add     x0, x19, #MPT_NODE_NIBBLES
    add     x1, x1, x21
    mov     x2, x22
    bl      SYM(mako_mpt_nibble_match)
    cmp     x0, x22
    b.ne    .Lmse_miss
    add     x21, x21, x22
    str     x21, [x20, #MPT_WALK_CURSOR]
    ldp     x0, x1, [x19, #MPT_NODE_VAL_PTR]
    mov     x2, x20
    bl      SYM(mako_mpt_step_child)
    b       .Lmse_ret
.Lmse_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lmse_ret
.Lmse_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lmse_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_mpt_step_ext

/* i64 mako_mpt_step_node(const MakoMptNode *node, const u8 path[64], MptWalkState *ws). */
FN_BEGIN mako_mpt_step_node
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x3, [x0, #MPT_NODE_KIND]
    cbz     x3, .Lmsn_miss
    cmp     x3, #MPT_NODE_LEAF
    b.eq    .Lmsn_leaf
    cmp     x3, #MPT_NODE_EXT
    b.eq    .Lmsn_ext
    cmp     x3, #MPT_NODE_BRANCH
    b.ne    .Lmsn_syn
    ldr     x4, [x2, #MPT_WALK_CURSOR]
    cmp     x4, #MPT_MAX_NIBBLES
    b.hs    .Lmsn_syn
    ldrb    w5, [x1, x4]
    cmp     x5, #15
    b.hi    .Lmsn_syn
    add     x4, x4, #1
    str     x4, [x2, #MPT_WALK_CURSOR]
    add     x6, x0, #MPT_NODE_CHILDREN
    add     x6, x6, x5, lsl #4
    ldp     x0, x1, [x6]
    bl      SYM(mako_mpt_step_child)
    b       .Lmsn_ret
.Lmsn_leaf:
    bl      SYM(mako_mpt_step_leaf)
    b       .Lmsn_ret
.Lmsn_ext:
    bl      SYM(mako_mpt_step_ext)
    b       .Lmsn_ret
.Lmsn_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lmsn_ret
.Lmsn_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lmsn_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_mpt_step_node

/* i64 mako_mpt_step_child(item_ptr, item_len, MptWalkState *ws) -> 1/2/ERR. */
FN_BEGIN mako_mpt_step_child
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    add     x2, x21, #MPT_WALK_HASH
    bl      SYM(mako_mpt_child_ref)
    cmp     x0, #MPT_REF_EMPTY
    b.eq    .Lmsc_miss
    cmp     x0, #MPT_REF_HASH
    b.eq    .Lmsc_mode
    cmp     x0, #MPT_REF_INLINE
    b.ne    .Lmsc_syn
    stp     x19, x20, [x21, #MPT_WALK_PTR]
.Lmsc_mode:
    str     x0, [x21, #MPT_WALK_MODE]
    b       .Lmsc_ret
.Lmsc_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lmsc_ret
.Lmsc_syn:
    mov     x0, #MAKO_ERR_RLP_SYNTAX
.Lmsc_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_mpt_step_child

/* i64 mako_mpt_verify_iter(ws, path, store, hash_fn, node_buf) -> 0/1/2/ERR.
 * Executes one bounded step of stateless MPT proof verification. */
FN_BEGIN mako_mpt_verify_iter
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    /* [sp,#64..95]=pkey[32], [sp,#96..127]=digest[32] */
    mov     x19, x0             /* ws */
    mov     x20, x1             /* path */
    mov     x21, x2             /* store */
    mov     x22, x3             /* hash_fn */
    mov     x23, x4             /* node_buf */
    ldr     x0, [x19, #MPT_WALK_MODE]
    cmp     x0, #MPT_REF_INLINE
    b.eq    .Lmvi_inline
    add     x0, x19, #MPT_WALK_HASH
    bl      SYM(mako_mpt_is_empty_root)
    cbnz    x0, .Lmvi_miss
    add     x0, sp, #64
    add     x1, x19, #MPT_WALK_HASH
    mov     x2, #PREIMAGE_KEY_KECCAK256
    bl      SYM(mako_preimage_key_encode)
    mov     x0, x21
    add     x1, sp, #64
    add     x2, x19, #MPT_WALK_PTR
    add     x3, x19, #MPT_WALK_LEN
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Lmvi_ret
    cbz     x22, .Lmvi_inline
    add     x0, sp, #96
    ldp     x1, x2, [x19, #MPT_WALK_PTR]
    blr     x22
    add     x0, sp, #96
    add     x1, x19, #MPT_WALK_HASH
    bl      SYM(mako_preimage_key_eq)
    cbz     x0, .Lmvi_crypto
.Lmvi_inline:
    ldp     x0, x1, [x19, #MPT_WALK_PTR]
    mov     x2, x23
    bl      SYM(mako_mpt_decode_node)
    cbnz    x0, .Lmvi_ret
    mov     x0, x23
    mov     x1, x20
    mov     x2, x19
    bl      SYM(mako_mpt_step_node)
    b       .Lmvi_ret
.Lmvi_miss:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lmvi_ret
.Lmvi_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lmvi_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_mpt_verify_iter

/* i64 mako_mpt_verify_proof(root, key_hash, store, hash_fn, *out_ptr, *out_len) -> 0 / ERR. */
FN_BEGIN mako_mpt_verify_proof
    sub     sp, sp, #576
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [64..127]=path[64], [128..207]=ws(80B), [208..575]=node(368B) */
    mov     x19, x2
    mov     x20, x3
    mov     x21, x4
    mov     x22, x5
    ldp     x6, x7, [x0, #0]
    ldp     x8, x9, [x0, #16]
    stp     x6, x7, [sp, #128 + MPT_WALK_HASH]
    stp     x8, x9, [sp, #128 + MPT_WALK_HASH + 16]
    str     xzr, [sp, #128 + MPT_WALK_CURSOR]
    mov     x6, #MPT_REF_HASH
    str     x6, [sp, #128 + MPT_WALK_MODE]
    add     x0, sp, #64
    bl      SYM(mako_mpt_unpack_key32)
    mov     x23, #128
.Lmvp_loop:
    cbz     x23, .Lmvp_bounds
    sub     x23, x23, #1
    add     x0, sp, #128
    add     x1, sp, #64
    mov     x2, x19
    mov     x3, x20
    add     x4, sp, #208
    bl      SYM(mako_mpt_verify_iter)
    cmp     x0, #0
    b.lt    .Lmvp_ret
    cbnz    x0, .Lmvp_loop
    ldp     x0, x1, [sp, #128 + MPT_WALK_VAL_PTR]
    mov     x2, x21
    mov     x3, x22
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    str     x0, [x2]
    str     x1, [x3]
    mov     x0, #MAKO_OK
    ret
.Lmvp_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lmvp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #576
    ret
FN_END mako_mpt_verify_proof
