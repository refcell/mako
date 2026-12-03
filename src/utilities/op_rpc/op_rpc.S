/* Optimism/Base rollup & debug JSON-RPC codecs in pure AArch64. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "op_rpc_defs.inc"
#include "../json/json_defs.inc"

SECTION_RODATA
.p2align 3
L_op_tag_latest:
    .ascii "\"latest\""
L_op_tag_safe:
    .ascii "\"safe\""
L_op_tag_finalized:
    .ascii "\"finalized\""
L_op_tag_pending:
    .ascii "\"pending\""
L_op_tag_earliest:
    .ascii "\"earliest\""
L_op_req_pfx:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
L_op_req_mid:
    .ascii ",\"method\":\""
L_op_req_noargs:
    .ascii "\",\"params\":[]}"
L_op_req_openp:
    .ascii "\",\"params\":["
L_op_req_closep:
    .ascii "]}"
L_op_m_sync:
    .ascii "optimism_syncStatus"
L_op_m_rcfg:
    .ascii "optimism_rollupConfig"
L_op_m_ccfg:
    .ascii "debug_chainConfig"
L_op_m_out:
    .ascii "optimism_outputAtBlock"
L_op_m_raw:
    .ascii "debug_getRawBlock"
L_op_k_hash:
    .ascii "hash"
L_op_k_num:
    .ascii "number"
L_op_k_phash:
    .ascii "parentHash"
L_op_k_ts:
    .ascii "timestamp"
L_op_k_l1o:
    .ascii "l1origin"
L_op_k_seq:
    .ascii "sequenceNumber"
L_op_k_oroot:
    .ascii "outputRoot"
L_op_k_bref:
    .ascii "blockRef"

.text

/* 1. i64 mako_op_rpc_write_block_tag(MakoJsonWriter *w, u64 tag_kind, u64 block_num)
 *      -> MAKO_OK, MAKO_ERR_INVALID (tag_kind > 5), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_op_rpc_write_block_tag
    cmp     x1, #OP_TAG_MAX
    b.hi    .Lop_wt_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbnz    x1, .Lop_wt_named
    mov     x1, x2
    bl      SYM(mako_json_w_hex_u64)
    b       .Lop_wt_done
.Lop_wt_named:
    cmp     x1, #OP_TAG_LATEST
    b.ne    .Lop_wt_s
    ADR_PAGE(x1, L_op_tag_latest)
    ADD_PAGEOFF(x1, L_op_tag_latest)
    mov     x2, #8
    b       .Lop_wt_raw
.Lop_wt_s:
    cmp     x1, #OP_TAG_SAFE
    b.ne    .Lop_wt_f
    ADR_PAGE(x1, L_op_tag_safe)
    ADD_PAGEOFF(x1, L_op_tag_safe)
    mov     x2, #6
    b       .Lop_wt_raw
.Lop_wt_f:
    cmp     x1, #OP_TAG_FINALIZED
    b.ne    .Lop_wt_p
    ADR_PAGE(x1, L_op_tag_finalized)
    ADD_PAGEOFF(x1, L_op_tag_finalized)
    mov     x2, #11
    b       .Lop_wt_raw
.Lop_wt_p:
    cmp     x1, #OP_TAG_PENDING
    b.ne    .Lop_wt_e
    ADR_PAGE(x1, L_op_tag_pending)
    ADD_PAGEOFF(x1, L_op_tag_pending)
    mov     x2, #9
    b       .Lop_wt_raw
.Lop_wt_e:
    ADR_PAGE(x1, L_op_tag_earliest)
    ADD_PAGEOFF(x1, L_op_tag_earliest)
    mov     x2, #10
.Lop_wt_raw:
    bl      SYM(mako_json_w_raw)
.Lop_wt_done:
    cmp     x0, #0
    mov     x8, #MAKO_ERR_BOUNDS
    csel    x0, xzr, x8, eq
    ldp     x29, x30, [sp], #16
    ret
.Lop_wt_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_op_rpc_write_block_tag

/* 2a. i64 mako_op_rpc_write_hdr(MakoJsonWriter *w, u64 req_id, const u8 *method, u64 mlen)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits {"jsonrpc":"2.0","id":<id>,"method":"<m>. */
FN_BEGIN mako_op_rpc_write_hdr
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* req_id */
    mov     x21, x2                     /* method */
    mov     x22, x3                     /* mlen */
    ADR_PAGE(x1, L_op_req_pfx)
    ADD_PAGEOFF(x1, L_op_req_pfx)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lop_wh_oob
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lop_wh_oob
    mov     x0, x19
    ADR_PAGE(x1, L_op_req_mid)
    ADD_PAGEOFF(x1, L_op_req_mid)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lop_wh_oob
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lop_wh_oob
    mov     x0, #MAKO_OK
    b       .Lop_wh_ret
.Lop_wh_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lop_wh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_op_rpc_write_hdr

/* 2b. i64 mako_op_rpc_req_noparams(u64 req_id, const u8 *method, u64 mlen,
 *                                  u8 *dst, u64 dst_cap) -> bytes written or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_op_rpc_req_noparams
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48..71] = MakoJsonWriter (24B) */
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* method */
    mov     x21, x2                     /* mlen */
    add     x0, sp, #48
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_op_rpc_write_hdr)
    cbnz    x0, .Lop_rn_oob
    add     x0, sp, #48
    ADR_PAGE(x1, L_op_req_noargs)
    ADD_PAGEOFF(x1, L_op_req_noargs)
    mov     x2, #14
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lop_rn_oob
    ldr     x0, [sp, #(48 + JSON_W_LEN)]
    b       .Lop_rn_ret
.Lop_rn_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lop_rn_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_op_rpc_req_noparams

/* 3. i64 mako_op_rpc_req_sync_status(u64 req_id, u8 *dst, u64 dst_cap) -> len or ERR_BOUNDS. */
FN_BEGIN mako_op_rpc_req_sync_status
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x1
    mov     x4, x2
    ADR_PAGE(x1, L_op_m_sync)
    ADD_PAGEOFF(x1, L_op_m_sync)
    mov     x2, #19
    bl      SYM(mako_op_rpc_req_noparams)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_op_rpc_req_sync_status

/* 4. i64 mako_op_rpc_req_rollup_config(u64 req_id, u8 *dst, u64 dst_cap) -> len or ERR_BOUNDS. */
FN_BEGIN mako_op_rpc_req_rollup_config
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x1
    mov     x4, x2
    ADR_PAGE(x1, L_op_m_rcfg)
    ADD_PAGEOFF(x1, L_op_m_rcfg)
    mov     x2, #21
    bl      SYM(mako_op_rpc_req_noparams)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_op_rpc_req_rollup_config

/* 5. i64 mako_op_rpc_req_chain_config(u64 req_id, u8 *dst, u64 dst_cap) -> len or ERR_BOUNDS. */
FN_BEGIN mako_op_rpc_req_chain_config
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x1
    mov     x4, x2
    ADR_PAGE(x1, L_op_m_ccfg)
    ADD_PAGEOFF(x1, L_op_m_ccfg)
    mov     x2, #17
    bl      SYM(mako_op_rpc_req_noparams)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_op_rpc_req_chain_config

/* 6. i64 mako_op_rpc_req_output_at_block(u64 req_id, u64 tag_kind, u64 block_num,
 *                                        u8 *dst, u64 dst_cap)
 *      -> bytes written, MAKO_ERR_INVALID (tag_kind > 5), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_op_rpc_req_output_at_block
    cmp     x1, #OP_TAG_MAX
    b.hi    .Lop_ro_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48..71] = MakoJsonWriter */
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* tag_kind */
    mov     x21, x2                     /* block_num */
    add     x0, sp, #48
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_op_m_out)
    ADD_PAGEOFF(x2, L_op_m_out)
    mov     x3, #22
    bl      SYM(mako_op_rpc_write_hdr)
    cbnz    x0, .Lop_ro_oob
    add     x0, sp, #48
    ADR_PAGE(x1, L_op_req_openp)
    ADD_PAGEOFF(x1, L_op_req_openp)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lop_ro_oob
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_op_rpc_write_block_tag)
    cbnz    x0, .Lop_ro_oob
    add     x0, sp, #48
    ADR_PAGE(x1, L_op_req_closep)
    ADD_PAGEOFF(x1, L_op_req_closep)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lop_ro_oob
    ldr     x0, [sp, #(48 + JSON_W_LEN)]
    b       .Lop_ro_ret
.Lop_ro_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lop_ro_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lop_ro_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_op_rpc_req_output_at_block

/* 7. i64 mako_op_rpc_req_raw_block(u64 req_id, u64 block_num, u8 *dst, u64 dst_cap)
 *      -> bytes written or MAKO_ERR_BOUNDS. Emits debug_getRawBlock request. */
FN_BEGIN mako_op_rpc_req_raw_block
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..55] = MakoJsonWriter */
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* block_num */
    add     x0, sp, #32
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    mov     x1, x19
    ADR_PAGE(x2, L_op_m_raw)
    ADD_PAGEOFF(x2, L_op_m_raw)
    mov     x3, #17
    bl      SYM(mako_op_rpc_write_hdr)
    cbnz    x0, .Lop_rr_oob
    add     x0, sp, #32
    ADR_PAGE(x1, L_op_req_openp)
    ADD_PAGEOFF(x1, L_op_req_openp)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lop_rr_oob
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lop_rr_oob
    add     x0, sp, #32
    ADR_PAGE(x1, L_op_req_closep)
    ADD_PAGEOFF(x1, L_op_req_closep)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lop_rr_oob
    ldr     x0, [sp, #(32 + JSON_W_LEN)]
    b       .Lop_rr_ret
.Lop_rr_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lop_rr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_op_rpc_req_raw_block

/* 8a. i64 mako_op_rpc_parse_quoted_b256(const u8 *tok, u64 tok_len, u8 *out32)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Checks quotes before stack spill, then parses 0x+64hex. */
FN_BEGIN mako_op_rpc_parse_quoted_b256
    cmp     x1, #68                     /* '"' + "0x" + 64 hex + '"' */
    b.ne    .Lop_qb_inv
    ldrb    w8, [x0, #0]
    cmp     w8, #34
    b.ne    .Lop_qb_inv
    ldrb    w8, [x0, #67]
    cmp     w8, #34
    b.ne    .Lop_qb_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #1
    mov     x1, #66
    bl      SYM(mako_fmt_parse_b256_0x)
    cmp     x0, #0
    mov     x8, #MAKO_ERR_INVALID
    csel    x0, xzr, x8, eq
    ldp     x29, x30, [sp], #16
    ret
.Lop_qb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_op_rpc_parse_quoted_b256

/* 8b. i64 mako_op_rpc_get_b256_field(const u8 *json, u64 len, const u8 *key, u64 key_len,
 *                                    u8 *out32) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_op_rpc_get_b256_field
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48] = val_off, [sp+56] = val_len */
    mov     x19, x0                     /* json */
    mov     x20, x1                     /* len */
    mov     x21, x4                     /* out32 */
    mov     x4, x3                      /* key_len */
    mov     x3, x2                      /* key */
    mov     x2, x20                     /* len */
    mov     x1, #0                      /* obj_pos = 0 */
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lop_gb_inv
    ldr     x8, [sp, #48]
    ldr     x9, [sp, #56]
    add     x0, x19, x8
    mov     x1, x9
    mov     x2, x21
    bl      SYM(mako_op_rpc_parse_quoted_b256)
    cbnz    x0, .Lop_gb_inv
    mov     x0, #MAKO_OK
    b       .Lop_gb_ret
.Lop_gb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lop_gb_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_op_rpc_get_b256_field

/* 9. i64 mako_op_rpc_parse_l1_id(const u8 *json, u64 len, MakoOpL1BlockId *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Parses {hash, number}. */
FN_BEGIN mako_op_rpc_parse_l1_id
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x2, L_op_k_hash)
    ADD_PAGEOFF(x2, L_op_k_hash)
    mov     x3, #4
    add     x4, x21, #OP_L1ID_HASH
    bl      SYM(mako_op_rpc_get_b256_field)
    cbnz    x0, .Lop_id_inv
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_op_k_num)
    ADD_PAGEOFF(x2, L_op_k_num)
    mov     x3, #6
    add     x4, x21, #OP_L1ID_NUMBER
    bl      SYM(mako_snap_get_u64_field)
    cbnz    x0, .Lop_id_inv
    mov     x0, #MAKO_OK
    b       .Lop_id_ret
.Lop_id_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lop_id_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_op_rpc_parse_l1_id

/* 10. i64 mako_op_rpc_parse_l1_ref(const u8 *json, u64 len, MakoOpL1BlockRef *out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses {hash, number, parentHash, timestamp}. */
FN_BEGIN mako_op_rpc_parse_l1_ref
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_op_rpc_parse_l1_id)
    cbnz    x0, .Lop_l1_inv
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_op_k_phash)
    ADD_PAGEOFF(x2, L_op_k_phash)
    mov     x3, #10
    add     x4, x21, #OP_L1REF_PARENT_HASH
    bl      SYM(mako_op_rpc_get_b256_field)
    cbnz    x0, .Lop_l1_inv
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_op_k_ts)
    ADD_PAGEOFF(x2, L_op_k_ts)
    mov     x3, #9
    add     x4, x21, #OP_L1REF_TIMESTAMP
    bl      SYM(mako_snap_get_u64_field)
    cbnz    x0, .Lop_l1_inv
    mov     x0, #MAKO_OK
    b       .Lop_l1_ret
.Lop_l1_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lop_l1_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_op_rpc_parse_l1_ref

/* 11. i64 mako_op_rpc_parse_l2_ref(const u8 *json, u64 len, MakoOpL2BlockRef *out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses L1BlockRef prefix + l1origin + sequenceNumber. */
FN_BEGIN mako_op_rpc_parse_l2_ref
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48] = sub_off, [sp+56] = sub_len */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_op_rpc_parse_l1_ref)
    cbnz    x0, .Lop_l2_inv
    mov     x0, x19
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, L_op_k_l1o)
    ADD_PAGEOFF(x3, L_op_k_l1o)
    mov     x4, #8
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lop_l2_inv
    ldr     x8, [sp, #48]
    ldr     x9, [sp, #56]
    add     x0, x19, x8
    mov     x1, x9
    add     x2, x21, #OP_L2REF_L1_ID
    bl      SYM(mako_op_rpc_parse_l1_id)
    cbnz    x0, .Lop_l2_inv
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_op_k_seq)
    ADD_PAGEOFF(x2, L_op_k_seq)
    mov     x3, #14
    add     x4, x21, #OP_L2REF_SEQ_NUM
    bl      SYM(mako_snap_get_u64_field)
    cbnz    x0, .Lop_l2_inv
    mov     x0, #MAKO_OK
    b       .Lop_l2_ret
.Lop_l2_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lop_l2_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_op_rpc_parse_l2_ref

/* 12. i64 mako_op_rpc_parse_output_at_block(const u8 *json, u64 len, MakoOpOutputAtBlock *out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses {outputRoot, blockRef}. */
FN_BEGIN mako_op_rpc_parse_output_at_block
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    /* [sp+48] = sub_off, [sp+56] = sub_len */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x2, L_op_k_oroot)
    ADD_PAGEOFF(x2, L_op_k_oroot)
    mov     x3, #10
    add     x4, x21, #OP_OUT_ROOT
    bl      SYM(mako_op_rpc_get_b256_field)
    cbnz    x0, .Lop_po_inv
    mov     x0, x19
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, L_op_k_bref)
    ADD_PAGEOFF(x3, L_op_k_bref)
    mov     x4, #8
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lop_po_inv
    ldr     x8, [sp, #48]
    ldr     x9, [sp, #56]
    add     x0, x19, x8
    mov     x1, x9
    add     x2, x21, #OP_OUT_BLOCK_REF
    bl      SYM(mako_op_rpc_parse_l2_ref)
    cbnz    x0, .Lop_po_inv
    mov     x0, #MAKO_OK
    b       .Lop_po_ret
.Lop_po_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lop_po_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_op_rpc_parse_output_at_block

/* 13. i64 mako_op_rpc_sync_heads_ordered(u64 finalized, u64 safe, u64 unsafe)
 *       -> MAKO_OK iff finalized <= safe <= unsafe, else MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_op_rpc_sync_heads_ordered
    cmp     x0, x1
    b.hi    .Lop_so_inv
    cmp     x1, x2
    b.hi    .Lop_so_inv
    mov     x0, #MAKO_OK
    ret
.Lop_so_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_op_rpc_sync_heads_ordered
