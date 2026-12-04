/* Extended Ethereum JSON-RPC 2.0 handlers & batch request engine in pure AArch64 assembly.
 * Zero .rodata (literals in rpc_strings.S), zero heap allocation, TigerStyle bounded loops.
 * Implements eth_syncing, eth_blobBaseFee, eth_protocolVersion, net_listening,
 * eth_getBlockTransactionCountByNumber, eth_getBlockTransactionCountByHash,
 * eth_getBlockReceipts, eth_feeHistory (EIP-1559 + EIP-4844), and JSON-RPC 2.0 batching. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc.inc"

.text

/* ============================================================================
 * Group A -- Extended Method Router & Scalar Metadata Handlers
 * ============================================================================ */

/* 1. u64 mako_ethrpc_route_ext(const u8 *name, u64 len) -> ETH_MID_* (17..24) or 0. */
FN_BEGIN mako_ethrpc_route_ext
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_syncing))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_syncing))
    mov     x3, #11
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx_17
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_blob_bf))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_blob_bf))
    mov     x3, #15
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx_18
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_proto_ver))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_proto_ver))
    mov     x3, #19
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx_19
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_net_listen))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_net_listen))
    mov     x3, #13
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx_20
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_blk_txc_num))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_blk_txc_num))
    mov     x3, #36
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx_21
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_blk_txc_hash))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_blk_txc_hash))
    mov     x3, #34
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx_22
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_blk_rcpts))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_blk_rcpts))
    mov     x3, #20
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx_23
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_fee_hist))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_fee_hist))
    mov     x3, #14
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx_24
    mov     x0, #0
    b       .Lrx_ret
.Lrx_17:
    mov     x0, #ETH_MID_SYNCING
    b       .Lrx_ret
.Lrx_18:
    mov     x0, #ETH_MID_BLOB_BASE_FEE
    b       .Lrx_ret
.Lrx_19:
    mov     x0, #ETH_MID_PROTO_VER
    b       .Lrx_ret
.Lrx_20:
    mov     x0, #ETH_MID_NET_LISTENING
    b       .Lrx_ret
.Lrx_21:
    mov     x0, #ETH_MID_GET_BLK_TXC_NUM
    b       .Lrx_ret
.Lrx_22:
    mov     x0, #ETH_MID_GET_BLK_TXC_HASH
    b       .Lrx_ret
.Lrx_23:
    mov     x0, #ETH_MID_GET_BLK_RECEIPTS
    b       .Lrx_ret
.Lrx_24:
    mov     x0, #ETH_MID_FEE_HISTORY
.Lrx_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_route_ext

/* 2. i64 mako_ethrpc_handle_ext_meta(u64 mid, MakoJsonWriter *out) -> MAKO_OK or BOUNDS.
 * Handles eth_syncing (17), eth_blobBaseFee (18), eth_protocolVersion (19), net_listening (20). */
FN_BEGIN mako_ethrpc_handle_ext_meta
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x0                          /* mid */
    mov     x0, x1                          /* out */
    cmp     x3, #ETH_MID_SYNCING
    b.eq    .Lhem_syncing
    cmp     x3, #ETH_MID_BLOB_BASE_FEE
    b.eq    .Lhem_blob
    cmp     x3, #ETH_MID_PROTO_VER
    b.eq    .Lhem_proto
    /* ETH_MID_NET_LISTENING (20) -> true */
    ADR_PAGE(x1, SYM(mako_ethrpc_s_true))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_true))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lhem_ret
.Lhem_syncing:
    ADR_PAGE(x1, SYM(mako_ethrpc_s_false))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_false))
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    b       .Lhem_ret
.Lhem_blob:
    ADR_PAGE(x1, SYM(mako_ethrpc_s_one_qty))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_one_qty))
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    b       .Lhem_ret
.Lhem_proto:
    ADR_PAGE(x1, SYM(mako_ethrpc_s_proto_hex))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_proto_hex))
    mov     x2, #6
    bl      SYM(mako_json_w_raw)
.Lhem_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_handle_ext_meta

/* ============================================================================
 * Group B -- Block Record Field Helpers & Block Tx-Count / Receipts Handlers
 * ============================================================================ */

/* 3. u64 mako_ethrpc_blk_tx_count(const MakoEthRpcServer *srv, u64 idx) -> tx_count. */
FN_BEGIN mako_ethrpc_blk_tx_count
    ldr     x2, [x0, #ETHS_BLOCKS]
    mov     x3, #ETH_BLK_SIZE
    mul     x4, x1, x3
    add     x2, x2, x4
    ldr     x0, [x2, #ETH_BLK_TX_COUNT]
    ret
FN_END mako_ethrpc_blk_tx_count

/* 4. void mako_ethrpc_copy_blk_hash(const MakoEthRpcServer *srv, u64 idx, u8 out[32]). */
FN_BEGIN mako_ethrpc_copy_blk_hash
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x3, [x0, #ETHS_BLOCKS]
    mov     x4, #ETH_BLK_SIZE
    mul     x5, x1, x4
    add     x1, x3, x5
    add     x1, x1, #ETH_BLK_HASH
    mov     x0, x2
    bl      SYM(mako_db_copy32)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_copy_blk_hash

/* 5. void mako_ethrpc_blk_fee_fields(const MakoEthRpcServer *srv, u64 idx,
 *                                    u64 *num_o, u64 *bf_o, u64 *gu_o, u64 *gl_o). */
FN_BEGIN mako_ethrpc_blk_fee_fields
    ldr     x6, [x0, #ETHS_BLOCKS]
    mov     x7, #ETH_BLK_SIZE
    mul     x8, x1, x7
    add     x6, x6, x8
    ldr     x9, [x6, #(ETH_BLK_HDR + HDR_NUMBER)]
    str     x9, [x2]
    ldr     x9, [x6, #(ETH_BLK_HDR + HDR_BASE_FEE)]
    str     x9, [x3]
    ldr     x9, [x6, #(ETH_BLK_HDR + HDR_GAS_USED)]
    str     x9, [x4]
    ldr     x9, [x6, #(ETH_BLK_HDR + HDR_GAS_LIMIT)]
    str     x9, [x5]
    ret
FN_END mako_ethrpc_blk_fee_fields

/* 6. i64 mako_ethrpc_handle_blk_txc_num(const MakoEthRpcServer *srv, const u8 *params,
 *                                       u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_blk_txc_num
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +0=cur, +8=off, +16=len, +32..47=MakoEthBlockTag */
    sub     sp, sp, #64
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lbtn_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lbtn_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Lbtn_inv
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_resolve_block_tag)
    tbnz    x0, #63, .Lbtn_null
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_ethrpc_blk_tx_count)
    mov     x1, x0
    mov     x0, x22
    bl      SYM(mako_json_w_hex_u64)
    b       .Lbtn_ret
.Lbtn_null:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_null))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lbtn_ret
.Lbtn_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS */
.Lbtn_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_blk_txc_num

/* 7. i64 mako_ethrpc_handle_blk_txc_hash(const MakoEthRpcServer *srv, const u8 *params,
 *                                        u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_blk_txc_hash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +0=cur, +8=off, +16=len, +32..63=hash[32] */
    sub     sp, sp, #64
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lbth_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lbth_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_ethrpc_parse_b256_q)
    cbnz    x0, .Lbth_inv
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_find_block_by_hash)
    tbnz    x0, #63, .Lbth_null
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_ethrpc_blk_tx_count)
    mov     x1, x0
    mov     x0, x22
    bl      SYM(mako_json_w_hex_u64)
    b       .Lbth_ret
.Lbth_null:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_null))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lbth_ret
.Lbth_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS */
.Lbth_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_blk_txc_hash

/* 8. i64 mako_ethrpc_resolve_blk_param(const MakoEthRpcServer *srv, const u8 *tok, u64 tlen)
 *      -> blk_idx (>=0), MAKO_ERR_NOT_FOUND (-13), or RPC_ERR_INVALID_PARAMS (-32602).
 * Accepts either a quoted 32-byte block hash (len == 68) or a block number/tag. */
FN_BEGIN mako_ethrpc_resolve_blk_param
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#0..31]=hash[32] / tag[16] */
    sub     sp, sp, #32
    mov     x19, x0                         /* srv */
    cmp     x2, #68
    b.eq    .Lrbp_hash
    mov     x0, x1
    mov     x1, x2
    mov     x2, sp
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Lrbp_inv
    mov     x0, x19
    mov     x1, sp
    bl      SYM(mako_ethrpc_resolve_block_tag)
    b       .Lrbp_ret
.Lrbp_hash:
    mov     x0, x1
    mov     x1, x2
    mov     x2, sp
    bl      SYM(mako_ethrpc_parse_b256_q)
    cbnz    x0, .Lrbp_inv
    mov     x0, x19
    mov     x1, sp
    bl      SYM(mako_ethrpc_find_block_by_hash)
    b       .Lrbp_ret
.Lrbp_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS */
.Lrbp_ret:
    add     sp, sp, #32
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_resolve_blk_param

/* 9. u64 mako_ethrpc_rcpt_matches_blk(const MakoEthRpcServer *srv, u64 ridx,
 *                                     const u8 blk_hash[32]) -> 1 iff valid & matching, else 0. */
FN_BEGIN mako_ethrpc_rcpt_matches_blk
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x3, [x0, #ETHS_RECEIPTS]
    mov     x4, #ETH_RCPT_SIZE
    mul     x5, x1, x4
    add     x3, x3, x5
    ldr     x6, [x3, #ETH_RCPT_FLAGS]
    tbz     x6, #0, .Lrmb_no                /* ETH_RCPT_F_VALID */
    add     x0, x3, #ETH_RCPT_BLK_HASH
    mov     x1, x2
    bl      SYM(mako_b256_eq)
    b       .Lrmb_ret
.Lrmb_no:
    mov     x0, #0
.Lrmb_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_rcpt_matches_blk

/* 10. i64 mako_ethrpc_write_rcpt_at(const MakoEthRpcServer *srv, u64 ridx,
 *                                   MakoJsonWriter *out) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ethrpc_write_rcpt_at
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldr     x3, [x0, #ETHS_RECEIPTS]
    mov     x4, #ETH_RCPT_SIZE
    mul     x5, x1, x4
    add     x1, x3, x5
    mov     x0, x2
    bl      SYM(mako_ethrpc_write_receipt)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_write_rcpt_at

/* 11. u64 mako_ethrpc_rcpt_scan_lim(const MakoEthRpcServer *srv) -> min(len, cap, 1024) or 0. */
FN_BEGIN mako_ethrpc_rcpt_scan_lim
    ldp     x1, x2, [x0, #ETHS_RECEIPTS]    /* ptr, cap */
    ldr     x3, [x0, #ETHS_RCPT_LEN]
    cbz     x1, .Lrsl_zero
    cmp     x3, x2
    csel    x3, x3, x2, lo
    mov     x4, #1024
    cmp     x3, x4
    csel    x0, x3, x4, lo
    ret
.Lrsl_zero:
    mov     x0, #0
    ret
FN_END mako_ethrpc_rcpt_scan_lim

/* 12. i64 mako_ethrpc_write_blk_rcpts(const MakoEthRpcServer *srv, const u8 blk_hash[32],
 *                                     MakoJsonWriter *out) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ethrpc_write_blk_rcpts
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* blk_hash */
    mov     x21, x2                         /* out */
    mov     x0, x21
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwbr_ret
    mov     x0, x19
    bl      SYM(mako_ethrpc_rcpt_scan_lim)
    mov     x22, x0                         /* lim <= 1024 */
    mov     x23, #0                         /* i */
    mov     x24, #0                         /* emitted */
.Lwbr_loop:
    cmp     x23, x22
    b.hs    .Lwbr_close
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    bl      SYM(mako_ethrpc_rcpt_matches_blk)
    cbz     x0, .Lwbr_next
    cbz     x24, .Lwbr_emit
    mov     x0, x21
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwbr_ret
.Lwbr_emit:
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_ethrpc_write_rcpt_at)
    cbnz    x0, .Lwbr_ret
    add     x24, x24, #1
.Lwbr_next:
    add     x23, x23, #1
    b       .Lwbr_loop
.Lwbr_close:
    mov     x0, x21
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
.Lwbr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_write_blk_rcpts

/* 13. i64 mako_ethrpc_handle_get_blk_rcpts(const MakoEthRpcServer *srv, const u8 *params,
 *                                          u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_get_blk_rcpts
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +0=cur, +8=off, +16=len, +32..63=blk_hash[32] */
    sub     sp, sp, #64
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhbr_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhbr_ret
    ldp     x3, x2, [sp, #8]
    add     x1, x20, x3
    mov     x0, x19
    bl      SYM(mako_ethrpc_resolve_blk_param)
    cmn     x0, #13                         /* MAKO_ERR_NOT_FOUND */
    b.eq    .Lhbr_null
    tbnz    x0, #63, .Lhbr_ret              /* RPC_ERR_INVALID_PARAMS */
    mov     x1, x0
    mov     x0, x19
    add     x2, sp, #32
    bl      SYM(mako_ethrpc_copy_blk_hash)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x22
    bl      SYM(mako_ethrpc_write_blk_rcpts)
    b       .Lhbr_ret
.Lhbr_null:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_null))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
.Lhbr_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_blk_rcpts

/* ============================================================================
 * Group C -- EIP-1559 + EIP-4844 eth_feeHistory Helpers & Handler
 * ============================================================================ */

/* 14. i64 mako_ethrpc_parse_u64_flex(const u8 *tok, u64 len, u64 *out) -> MAKO_OK or INVALID.
 * Accepts either JSON-quoted hex quantity ("0x...") or bare unsigned JSON integer. */
FN_BEGIN mako_ethrpc_parse_u64_flex
    cbz     x1, .Lpuf_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldrb    w3, [x0]
    cmp     w3, #34                         /* '"' -> quoted hex */
    b.eq    .Lpuf_hex
    bl      SYM(mako_dec_to_u64)
    b       .Lpuf_norm
.Lpuf_hex:
    bl      SYM(mako_exec_eng_parse_hex_u64_q)
.Lpuf_norm:
    cbz     x0, .Lpuf_ret
    mov     x0, #MAKO_ERR_INVALID
.Lpuf_ret:
    ldp     x29, x30, [sp], #16
    ret
.Lpuf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ethrpc_parse_u64_flex

/* 15. i64 mako_ethrpc_write_ratio_4dp(MakoJsonWriter *out, u64 gas_used, u64 gas_limit)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Formats gasUsedRatio as 0, 1, or 0.dddd (4 d.p.). */
FN_BEGIN mako_ethrpc_write_ratio_4dp
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#0..7]=buf(6B), [sp,#8..15]=rem */
    sub     sp, sp, #16
    mov     x19, x0                         /* out */
    cbz     x2, .Lwr4_zero
    cbz     x1, .Lwr4_zero
    cmp     x1, x2
    b.hs    .Lwr4_one
    movz    x3, #10000
    umulh   x0, x1, x3                      /* hi */
    mul     x1, x1, x3                      /* lo */
    bl      SYM(mako_u128_div_u64_quot)
    movz    x9, #9999
    cmp     x0, x9
    csel    x0, x9, x0, hi                  /* clamp <= 9999 */
    mov     w9, #48                         /* '0' */
    strb    w9, [sp, #0]
    mov     w9, #46                         /* '.' */
    strb    w9, [sp, #1]
    add     x1, sp, #8
    bl      SYM(mako_u64_divmod10)
    ldr     x9, [sp, #8]
    add     w9, w9, #48
    strb    w9, [sp, #5]
    add     x1, sp, #8
    bl      SYM(mako_u64_divmod10)
    ldr     x9, [sp, #8]
    add     w9, w9, #48
    strb    w9, [sp, #4]
    add     x1, sp, #8
    bl      SYM(mako_u64_divmod10)
    ldr     x9, [sp, #8]
    add     w9, w9, #48
    strb    w9, [sp, #3]
    add     x1, sp, #8
    bl      SYM(mako_u64_divmod10)
    ldr     x9, [sp, #8]
    add     w9, w9, #48
    strb    w9, [sp, #2]
    mov     x0, x19
    mov     x1, sp
    mov     x2, #6
    bl      SYM(mako_json_w_raw)
    b       .Lwr4_ret
.Lwr4_zero:
    mov     x0, x19
    mov     x1, #48                         /* '0' */
    bl      SYM(mako_json_w_byte)
    b       .Lwr4_ret
.Lwr4_one:
    mov     x0, x19
    mov     x1, #49                         /* '1' */
    bl      SYM(mako_json_w_byte)
.Lwr4_ret:
    add     sp, sp, #16
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_write_ratio_4dp

/* 16. i64 mako_ethrpc_count_percentiles(const u8 *tok, u64 len, u64 *cnt_out)
 *       -> MAKO_OK or RPC_ERR_INVALID_PARAMS. Bounded to ETH_RPC_MAX_REWARD_PCT (16). */
FN_BEGIN mako_ethrpc_count_percentiles
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#0]=cur, [sp,#8]=off, [sp,#16]=elen */
    sub     sp, sp, #32
    mov     x19, x0                         /* tok */
    mov     x20, x1                         /* len */
    mov     x21, x2                         /* cnt_out */
    mov     x0, x19
    mov     x1, #0
    mov     x2, x20
    mov     x3, sp
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lcp_inv
    mov     x22, #0                         /* count */
.Lcp_loop:
    mov     x0, x19
    mov     x1, x20
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_json_arr_next)
    cbz     x0, .Lcp_done
    cmp     x0, #1
    b.ne    .Lcp_inv
    cmp     x22, #ETH_RPC_MAX_REWARD_PCT
    b.hs    .Lcp_inv
    add     x22, x22, #1
    b       .Lcp_loop
.Lcp_done:
    str     x22, [x21]
    mov     x0, #MAKO_OK
    b       .Lcp_ret
.Lcp_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS */
.Lcp_ret:
    add     sp, sp, #32
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_count_percentiles

/* 17. i64 mako_ethrpc_fh_write_basefees(const MakoEthRpcServer *srv, u64 oldest, u64 avail,
 *                                       u64 newest_idx, MakoJsonWriter *out) -> MAKO_OK or err.
 * Emits avail historical base fees + 1 EIP-1559 projected next block base fee. */
FN_BEGIN mako_ethrpc_fh_write_basefees
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* +0=num, +8=bf, +16=gu, +24=gl, +32=next_bf */
    sub     sp, sp, #48
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* oldest */
    mov     x21, x2                         /* avail (1..256) */
    mov     x22, x3                         /* newest_idx */
    mov     x23, x4                         /* out */
    mov     x24, #0                         /* i */
.Lfhb_loop:
    cmp     x24, x21
    b.hs    .Lfhb_next
    cbz     x24, .Lfhb_lookup
    mov     x0, x23
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfhb_ret
.Lfhb_lookup:
    mov     x0, x19
    add     x1, x20, x24
    bl      SYM(mako_ethrpc_find_block_by_num)
    mov     x1, #0
    tbnz    x0, #63, .Lfhb_emit
    mov     x1, x0
    mov     x0, x19
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    add     x5, sp, #24
    bl      SYM(mako_ethrpc_blk_fee_fields)
    ldr     x1, [sp, #8]
.Lfhb_emit:
    mov     x0, x23
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lfhb_ret
    add     x24, x24, #1
    b       .Lfhb_loop
.Lfhb_next:
    mov     x0, x23
    mov     x1, #44                         /* ',' before projected next base fee */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfhb_ret
    mov     x0, x19
    mov     x1, x22
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    add     x5, sp, #24
    bl      SYM(mako_ethrpc_blk_fee_fields)
    ldr     x0, [sp, #16]                   /* gas_used */
    ldr     x1, [sp, #24]                   /* gas_limit */
    ldr     x2, [sp, #8]                    /* base_fee */
    mov     x3, #6                          /* Base EIP-1559 elasticity = 6 */
    mov     x4, #250                        /* Base Canyon EIP-1559 denom = 250 */
    add     x5, sp, #32                     /* &next_bf */
    bl      SYM(mako_eip1559_calc_base_fee)
    ldr     x1, [sp, #8]                    /* fallback to newest base_fee */
    cbnz    x0, .Lfhb_w_next
    ldr     x1, [sp, #32]
.Lfhb_w_next:
    mov     x0, x23
    bl      SYM(mako_json_w_hex_u64)
.Lfhb_ret:
    add     sp, sp, #48
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_fh_write_basefees

/* 18. i64 mako_ethrpc_fh_write_ratios(const MakoEthRpcServer *srv, u64 oldest, u64 avail,
 *                                     MakoJsonWriter *out) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ethrpc_fh_write_ratios
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* +0=num, +8=bf, +16=gu, +24=gl */
    sub     sp, sp, #32
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* oldest */
    mov     x21, x2                         /* avail (1..256) */
    mov     x22, x3                         /* out */
    mov     x23, #0                         /* i */
.Lfhr_loop:
    cmp     x23, x21
    b.hs    .Lfhr_ok
    cbz     x23, .Lfhr_lookup
    mov     x0, x22
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfhr_ret
.Lfhr_lookup:
    mov     x0, x19
    add     x1, x20, x23
    bl      SYM(mako_ethrpc_find_block_by_num)
    mov     x1, #0
    mov     x2, #0
    tbnz    x0, #63, .Lfhr_emit
    mov     x1, x0
    mov     x0, x19
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    add     x5, sp, #24
    bl      SYM(mako_ethrpc_blk_fee_fields)
    ldp     x1, x2, [sp, #16]               /* gas_used, gas_limit */
.Lfhr_emit:
    mov     x0, x22
    bl      SYM(mako_ethrpc_write_ratio_4dp)
    cbnz    x0, .Lfhr_ret
    add     x23, x23, #1
    b       .Lfhr_loop
.Lfhr_ok:
    mov     x0, #MAKO_OK
.Lfhr_ret:
    add     sp, sp, #32
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_fh_write_ratios

/* 19. i64 mako_ethrpc_fh_write_blobs(u64 avail, MakoJsonWriter *out) -> MAKO_OK or BOUNDS.
 * Emits ],"baseFeePerBlobGas":["0x1",...],"blobGasUsedRatio":[0,...] (EIP-4844 L2 fields). */
FN_BEGIN mako_ethrpc_fh_write_blobs
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* avail (1..256) */
    mov     x20, x1                         /* out */
    mov     x0, x20
    ADR_PAGE(x1, SYM(mako_ethrpc_s_fh_blob_bf))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_fh_blob_bf))
    mov     x2, #23
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lfbl_ret
    add     x22, x19, #1                    /* avail + 1 entries */
    mov     x21, #0
.Lfbl_bf_loop:
    cmp     x21, x22
    b.hs    .Lfbl_r_hdr
    cbz     x21, .Lfbl_bf_w
    mov     x0, x20
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfbl_ret
.Lfbl_bf_w:
    mov     x0, x20
    ADR_PAGE(x1, SYM(mako_ethrpc_s_one_qty))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_one_qty))
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lfbl_ret
    add     x21, x21, #1
    b       .Lfbl_bf_loop
.Lfbl_r_hdr:
    mov     x0, x20
    ADR_PAGE(x1, SYM(mako_ethrpc_s_fh_blob_r))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_fh_blob_r))
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lfbl_ret
    mov     x21, #0
.Lfbl_r_loop:
    cmp     x21, x19
    b.hs    .Lfbl_ok
    cbz     x21, .Lfbl_r_w
    mov     x0, x20
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfbl_ret
.Lfbl_r_w:
    mov     x0, x20
    mov     x1, #48                         /* '0' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfbl_ret
    add     x21, x21, #1
    b       .Lfbl_r_loop
.Lfbl_ok:
    mov     x0, #MAKO_OK
.Lfbl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_fh_write_blobs

/* 20. i64 mako_ethrpc_fh_write_reward_row(u64 n_pct, u64 prio_fee, MakoJsonWriter *out)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits one ["0x...",...] percentile row. */
FN_BEGIN mako_ethrpc_fh_write_reward_row
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* n_pct (<= 16) */
    mov     x20, x1                         /* prio_fee */
    mov     x21, x2                         /* out */
    mov     x0, x21
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfrr_ret
    mov     x22, #0
.Lfrr_loop:
    cmp     x22, x19
    b.hs    .Lfrr_close
    cbz     x22, .Lfrr_w
    mov     x0, x21
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfrr_ret
.Lfrr_w:
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lfrr_ret
    add     x22, x22, #1
    b       .Lfrr_loop
.Lfrr_close:
    mov     x0, x21
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
.Lfrr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_fh_write_reward_row

/* 21. i64 mako_ethrpc_fh_write_rewards(u64 avail, u64 n_pct, u64 prio_fee, MakoJsonWriter *out)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits ],"reward":[[...],...]. */
FN_BEGIN mako_ethrpc_fh_write_rewards
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* avail (1..256) */
    mov     x20, x1                         /* n_pct (<= 16) */
    mov     x21, x2                         /* prio_fee */
    mov     x22, x3                         /* out */
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_fh_reward))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_fh_reward))
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lfrw_ret
    mov     x23, #0
.Lfrw_loop:
    cmp     x23, x19
    b.hs    .Lfrw_ok
    cbz     x23, .Lfrw_row
    mov     x0, x22
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfrw_ret
.Lfrw_row:
    mov     x0, x20
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ethrpc_fh_write_reward_row)
    cbnz    x0, .Lfrw_ret
    add     x23, x23, #1
    b       .Lfrw_loop
.Lfrw_ok:
    mov     x0, #MAKO_OK
.Lfrw_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_fh_write_rewards

/* 22. i64 mako_ethrpc_fh_emit_body(const MakoEthRpcServer *srv, u64 oldest, u64 avail,
 *                                  u64 newest_idx, u64 has_rew, u64 n_pct, MakoJsonWriter *out)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits full eth_feeHistory JSON object. */
FN_BEGIN mako_ethrpc_fh_emit_body
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* oldest */
    mov     x21, x2                         /* avail */
    mov     x22, x3                         /* newest_idx */
    mov     x23, x4                         /* has_rew */
    mov     x24, x5                         /* n_pct */
    mov     x25, x6                         /* out */
    mov     x0, x25
    ADR_PAGE(x1, SYM(mako_ethrpc_s_fh_oldest))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_fh_oldest))
    mov     x2, #15
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lfhe_ret
    mov     x0, x25
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lfhe_ret
    mov     x0, x25
    ADR_PAGE(x1, SYM(mako_ethrpc_s_fh_bf))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_fh_bf))
    mov     x2, #18
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lfhe_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x25
    bl      SYM(mako_ethrpc_fh_write_basefees)
    cbnz    x0, .Lfhe_ret
    mov     x0, x25
    ADR_PAGE(x1, SYM(mako_ethrpc_s_fh_ratio))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_fh_ratio))
    mov     x2, #18
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lfhe_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x25
    bl      SYM(mako_ethrpc_fh_write_ratios)
    cbnz    x0, .Lfhe_ret
    mov     x0, x21
    mov     x1, x25
    bl      SYM(mako_ethrpc_fh_write_blobs)
    cbnz    x0, .Lfhe_ret
    cbz     x23, .Lfhe_end
    mov     x0, x21
    mov     x1, x24
    ldr     x2, [x19, #ETHS_PRIO_FEE]
    mov     x3, x25
    bl      SYM(mako_ethrpc_fh_write_rewards)
    cbnz    x0, .Lfhe_ret
.Lfhe_end:
    mov     x0, x25
    ADR_PAGE(x1, SYM(mako_ethrpc_s_fh_end))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_fh_end))
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lfhe_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_fh_emit_body

/* 23. i64 mako_ethrpc_parse_opt_percentiles(const u8 *params, u64 plen, u64 *cur,
 *                                           u64 *has_rew_out, u64 *n_pct_out)
 *       -> MAKO_OK or RPC_ERR_INVALID_PARAMS. Handles absent, null, or JSON array. */
FN_BEGIN mako_ethrpc_parse_opt_percentiles
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +0=off, +8=elen */
    sub     sp, sp, #16
    mov     x19, x0                         /* params */
    mov     x20, x3                         /* has_rew_out */
    mov     x21, x4                         /* n_pct_out */
    str     xzr, [x20]
    str     xzr, [x21]
    mov     x3, sp
    add     x4, sp, #8
    bl      SYM(mako_json_arr_next)
    cbz     x0, .Lpop_ok
    cmp     x0, #1
    b.ne    .Lpop_inv
    ldp     x3, x1, [sp, #0]
    add     x22, x19, x3                    /* tok */
    mov     x0, x22
    ADR_PAGE(x2, SYM(mako_ethrpc_s_null))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_null))
    mov     x3, #4
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lpop_ok
    mov     x0, x22
    ldr     x1, [sp, #8]
    mov     x2, x21
    bl      SYM(mako_ethrpc_count_percentiles)
    cbnz    x0, .Lpop_ret
    mov     x9, #1
    str     x9, [x20]
.Lpop_ok:
    mov     x0, #MAKO_OK
    b       .Lpop_ret
.Lpop_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS */
.Lpop_ret:
    add     sp, sp, #16
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_parse_opt_percentiles

/* 24. i64 mako_ethrpc_handle_fee_history(const MakoEthRpcServer *srv, const u8 *params,
 *                                        u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_fee_history
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* +0=cur, +8=off, +16=len, +24=cnt, +32..47=tag, +48=has_r, +56=n_pct,
     * +64=num, +72=bf, +80=gu, +88=gl */
    sub     sp, sp, #96
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* params */
    mov     x21, x2                         /* plen */
    mov     x22, x3                         /* out */
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhfh_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhfh_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #24
    bl      SYM(mako_ethrpc_parse_u64_flex)
    cbnz    x0, .Lhfh_inv
    ldr     x23, [sp, #24]                  /* blockCount */
    cbz     x23, .Lhfh_inv
    mov     x9, #ETH_RPC_MAX_FEE_HISTORY
    cmp     x23, x9
    csel    x23, x9, x23, hi                /* count in 1..256 */
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhfh_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Lhfh_inv
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_resolve_block_tag)
    tbnz    x0, #63, .Lhfh_inv
    mov     x24, x0                         /* newest_idx */
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #48
    add     x4, sp, #56
    bl      SYM(mako_ethrpc_parse_opt_percentiles)
    cbnz    x0, .Lhfh_ret
    mov     x0, x19
    mov     x1, x24
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    add     x5, sp, #88
    bl      SYM(mako_ethrpc_blk_fee_fields)
    ldr     x8, [sp, #64]                   /* newest_num */
    sub     x9, x8, x23
    add     x9, x9, #1                      /* newest_num - count + 1 */
    add     x10, x8, #1                     /* newest_num + 1 */
    cmp     x8, x23
    csel    x1, x9, xzr, hs                 /* oldest */
    csel    x2, x23, x10, hs                /* avail */
    mov     x0, x19
    mov     x3, x24
    ldp     x4, x5, [sp, #48]               /* has_rew, n_pct */
    mov     x6, x22
    bl      SYM(mako_ethrpc_fh_emit_body)
    b       .Lhfh_ret
.Lhfh_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS */
.Lhfh_ret:
    add     sp, sp, #96
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_handle_fee_history

/* ============================================================================
 * Group D -- Extended Dispatcher & JSON-RPC 2.0 Single / Batch Engine
 * ============================================================================ */

/* 25. i64 mako_ethrpc_dispatch_ext(MakoEthRpcServer *srv, u64 mid, const u8 *params, u64 plen,
 *                                  MakoJsonWriter *out) -> MAKO_OK or err. Handles MID 17..28. */
FN_BEGIN mako_ethrpc_dispatch_ext
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #ETH_MID_FEE_HISTORY
    b.hi    .Ldx_ext2                       /* 25..28 */
    cmp     x1, #ETH_MID_NET_LISTENING
    b.ls    .Ldx_meta                       /* 17..20 */
    cmp     x1, #ETH_MID_GET_BLK_TXC_NUM
    b.eq    .Ldx_txc_num
    cmp     x1, #ETH_MID_GET_BLK_TXC_HASH
    b.eq    .Ldx_txc_hash
    cmp     x1, #ETH_MID_GET_BLK_RECEIPTS
    b.eq    .Ldx_rcpts
    /* ETH_MID_FEE_HISTORY (24) */
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_fee_history)
    b       .Ldx_ret
.Ldx_meta:
    mov     x0, x1
    mov     x1, x4
    bl      SYM(mako_ethrpc_handle_ext_meta)
    b       .Ldx_ret
.Ldx_txc_num:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_blk_txc_num)
    b       .Ldx_ret
.Ldx_txc_hash:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_blk_txc_hash)
    b       .Ldx_ret
.Ldx_rcpts:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_blk_rcpts)
    b       .Ldx_ret
.Ldx_ext2:
    bl      SYM(mako_ethrpc_dispatch_ext2)
.Ldx_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_dispatch_ext

/* 26. i64 mako_ethrpc_handle_one(MakoEthRpcServer *srv, const u8 *req_buf, u64 req_len,
 *                                MakoJsonWriter *resp_w, u8 *res_tmp, u64 res_tmp_cap)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Dispatches one JSON-RPC 2.0 object into resp_w. */
FN_BEGIN mako_ethrpc_handle_one
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#0..63]=MakoRpcReq, [sp,#64..87]=res_w */
    sub     sp, sp, #96
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* req_buf */
    mov     x21, x2                         /* req_len */
    mov     x22, x3                         /* resp_w */
    mov     x23, x4                         /* res_tmp */
    add     x0, sp, #64
    mov     x1, x4
    mov     x2, x5
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    mov     x3, sp
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Lho_err_noid
    ldp     x24, x25, [sp, #RPC_REQ_ID_OFF]
    ldr     x1, [sp, #RPC_REQ_FLAGS]
    tst     x1, #RPC_FLAG_HAS_ID
    csel    x25, x25, xzr, ne
    add     x24, x20, x24
    csel    x24, x24, xzr, ne
    ldp     x1, x2, [sp, #RPC_REQ_METHOD_OFF]
    add     x0, x20, x1
    mov     x1, x2
    bl      SYM(mako_ethrpc_route_method)
    cbz     x0, .Lho_m_nf
    mov     x1, x0                          /* mid */
    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, sp
    add     x5, sp, #64
    bl      SYM(mako_ethrpc_dispatch)
    cbnz    x0, .Lho_err_id
    mov     x0, x22
    mov     x1, x24
    mov     x2, x25
    mov     x3, x23
    ldr     x4, [sp, #(64 + JSON_W_LEN)]
    bl      SYM(mako_rpc_write_result)
    b       .Lho_ret
.Lho_m_nf:
    movn    x0, #0x7f58                     /* RPC_ERR_METHOD_NOT_FOUND */
.Lho_err_id:
    mov     x3, x0
    mov     x0, x22
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_rpc_write_error)
    b       .Lho_ret
.Lho_err_noid:
    mov     x3, x0
    mov     x0, x22
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_rpc_write_error)
.Lho_ret:
    add     sp, sp, #96
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_handle_one

/* 27. i64 mako_ethrpc_handle_batch(MakoEthRpcServer *srv, const u8 *req_buf, u64 req_len,
 *                                  MakoJsonWriter *resp_w, u8 *res_tmp, u64 res_tmp_cap)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Bounded JSON-RPC 2.0 batch engine (1..64 requests). */
FN_BEGIN mako_ethrpc_handle_batch
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    /* +0=ioff, +8=ilen, +16=npos */
    sub     sp, sp, #32
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* req_buf */
    mov     x21, x2                         /* req_len */
    mov     x22, x3                         /* resp_w */
    mov     x23, x4                         /* res_tmp */
    mov     x24, x5                         /* res_tmp_cap */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    bl      SYM(mako_json_skip_ws)
    cmp     x0, x21
    b.hs    .Lhb_parse_err
    add     x25, x0, #1                     /* pos past '[' */
    mov     x0, x22
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lhb_ret
    mov     x26, #0                         /* count */
.Lhb_loop:
    mov     x0, x20
    mov     x1, x25
    mov     x2, x21
    mov     x3, sp
    add     x4, sp, #8
    add     x5, sp, #16
    bl      SYM(mako_rpc_batch_next)
    cmp     x0, #0
    b.lt    .Lhb_parse_err
    cbz     x0, .Lhb_end
    cmp     x26, #ETH_RPC_MAX_BATCH
    b.hs    .Lhb_limit_err
    cbz     x26, .Lhb_item
    mov     x0, x22
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lhb_ret
.Lhb_item:
    ldr     x25, [sp, #16]
    ldp     x27, x2, [sp, #0]               /* ioff, ilen */
    mov     x0, x19
    add     x1, x20, x27
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_ethrpc_handle_one)
    cbnz    x0, .Lhb_ret
    add     x26, x26, #1
    b       .Lhb_loop
.Lhb_end:
    cbz     x26, .Lhb_empty_err
    mov     x0, x22
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
    b       .Lhb_ret
.Lhb_empty_err:
    movn    x3, #0x7f57                     /* RPC_ERR_INVALID_REQ (-32600) */
    b       .Lhb_reset_err
.Lhb_limit_err:
    movn    x3, #0x7d04                     /* ETH_ERR_LIMIT_EXCEEDED (-32005) */
    b       .Lhb_reset_err
.Lhb_parse_err:
    movn    x3, #0x7fbb                     /* RPC_ERR_PARSE (-32700) */
.Lhb_reset_err:
    str     xzr, [x22, #JSON_W_LEN]
    mov     x0, x22
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_rpc_write_error)
.Lhb_ret:
    add     sp, sp, #32
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_ethrpc_handle_batch
