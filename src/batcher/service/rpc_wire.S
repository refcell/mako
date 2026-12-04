/* Pure AArch64 L1/L2 JSON-RPC 2.0 wire clients for the Base batcher.
 *
 * Matches base/base crates/batcher/service/src/{source.rs,l1_source.rs,system_config.rs}:
 *   - Request encoders: eth_blockNumber, eth_blobBaseFee, eth_getBlockByNumber,
 *     eth_getTransactionCount, eth_getTransactionReceipt, eth_sendRawTransaction,
 *     and eth_call(SystemConfig.batcherHash() selector 0xe81b2c6d).
 *   - Response parsers: u64 quantity, 32B b256 hash, SystemConfig 20B authorized batcher
 *     address, eth_getBlockByNumber (header + hash-only or full-object tx list), and
 *     eth_getTransactionReceipt (including EIP-4844 blobGasUsed/blobGasPrice). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_wire.inc"
#include "../../utilities/rpc/rpc_defs.inc"

SECTION_RODATA
L_bw_hdr1:      .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
L_bw_hdr2:      .ascii ",\"method\":\""
L_bw_hdr3:      .ascii "\",\"params\":["
L_bw_tail:      .ascii "]}"
L_bw_0x:        .ascii "\"0x"
L_bw_null:      .ascii "null"
L_bw_true:      .ascii ",true]}"
L_bw_false:     .ascii ",false]}"
L_bw_m_blknum:  .ascii "eth_blockNumber"
L_bw_m_blobfee: .ascii "eth_blobBaseFee"
L_bw_m_getblk:  .ascii "eth_getBlockByNumber"
L_bw_m_txcnt:   .ascii "eth_getTransactionCount"
L_bw_m_rcpt:    .ascii "eth_getTransactionReceipt"
L_bw_m_send:    .ascii "eth_sendRawTransaction"
L_bw_m_call:    .ascii "eth_call"
L_bw_t_latest:  .ascii ",\"latest\"]}"
L_bw_t_pending: .ascii ",\"pending\"]}"
L_bw_t_final:   .ascii ",\"finalized\"]}"
L_bw_t_safe:    .ascii ",\"safe\"]}"
L_bw_call_p1:   .ascii "{\"to\":"
L_bw_call_p2:   .ascii ",\"data\":\"0xe81b2c6d\"},\"latest\"]}"
L_bw_k_num:     .ascii "number"
L_bw_k_ts:      .ascii "timestamp"
L_bw_k_gas:     .ascii "gasUsed"
L_bw_k_bfee:    .ascii "baseFeePerGas"
L_bw_k_hash:    .ascii "hash"
L_bw_k_phash:   .ascii "parentHash"
L_bw_k_sroot:   .ascii "stateRoot"
L_bw_k_txs:     .ascii "transactions"
L_bw_k_stat:    .ascii "status"
L_bw_k_bnum:    .ascii "blockNumber"
L_bw_k_tidx:    .ascii "transactionIndex"
L_bw_k_egp:     .ascii "effectiveGasPrice"
L_bw_k_bgu:     .ascii "blobGasUsed"
L_bw_k_bgp:     .ascii "blobGasPrice"
L_bw_k_txh:     .ascii "transactionHash"
L_bw_k_blkh:    .ascii "blockHash"

.text

/* ========================================================================= *
 * 1. Low-level leaf & shared JSON-RPC wire helpers                          *
 * ========================================================================= */

/* 1. void mako_bwire_zero_qwords(u64 *dst, u64 count). Leaf. */
FN_BEGIN mako_bwire_zero_qwords
    mov     x2, #0
.Lbwzq_lp:
    cmp     x2, x1
    b.hs    .Lbwzq_done
    str     xzr, [x0, x2, lsl #3]
    add     x2, x2, #1
    b       .Lbwzq_lp
.Lbwzq_done:
    ret
FN_END mako_bwire_zero_qwords

/* 2. i64 mako_bwire_w_hdr(MakoJsonWriter *w, u64 req_id, const u8 *method, u64 mlen)
 *    -> MAKO_OK | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_w_hdr
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                             /* w */
    mov     x20, x1                             /* req_id */
    mov     x21, x2                             /* method */
    mov     x22, x3                             /* mlen */
    ADR_PAGE(x1, L_bw_hdr1)
    ADD_PAGEOFF(x1, L_bw_hdr1)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwh_err
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lbwh_err
    mov     x0, x19
    ADR_PAGE(x1, L_bw_hdr2)
    ADD_PAGEOFF(x1, L_bw_hdr2)
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwh_err
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwh_err
    mov     x0, x19
    ADR_PAGE(x1, L_bw_hdr3)
    ADD_PAGEOFF(x1, L_bw_hdr3)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwh_err
    mov     x0, #MAKO_OK
    b       .Lbwh_ret
.Lbwh_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbwh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bwire_w_hdr

/* 3. i64 mako_bwire_w_hex_bytes(MakoJsonWriter *w, const u8 *src, u64 len)
 *    Writes quoted "\"0x<2*len lower hex>\"" into writer w. -> MAKO_OK | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_w_hex_bytes
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                             /* w */
    mov     x20, x1                             /* src */
    mov     x21, x2                             /* len */
    movz    x3, #(BWIRE_MAX_HEX_BYTES >> 16), lsl #16
    cmp     x21, x3
    b.hi    .Lbwhx_err
    mov     x0, x19
    mov     x1, #JSON_W_BUF
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                             /* buf */
    mov     x0, x19
    mov     x1, #JSON_W_LEN
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                             /* cur */
    mov     x0, x19
    mov     x1, #JSON_W_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                             /* cap */
    cmp     x23, x24
    b.hi    .Lbwhx_err
    sub     x3, x24, x23                        /* avail */
    lsl     x4, x21, #1
    add     x4, x4, #4                          /* 2*len + 4 */
    cmp     x4, x3
    b.hi    .Lbwhx_err
    mov     x0, x19
    ADR_PAGE(x1, L_bw_0x)
    ADD_PAGEOFF(x1, L_bw_0x)
    mov     x2, #3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwhx_err
    cbz     x21, .Lbwhx_quote
    add     x0, x22, x23
    add     x0, x0, #3
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_hex_encode)
    add     x2, x23, #3
    add     x2, x2, x21, lsl #1
    mov     x0, x19
    mov     x1, #JSON_W_LEN
    bl      SYM(mako_channel_store_u64)
.Lbwhx_quote:
    mov     x0, x19
    mov     x1, #34                             /* '"' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lbwhx_err
    mov     x0, #MAKO_OK
    b       .Lbwhx_ret
.Lbwhx_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbwhx_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bwire_w_hex_bytes

/* 4. i64 mako_bwire_enc_zero_param(u64 req_id, const u8 *method, u64 mlen,
 *                                  u8 *out, u64 cap) -> byte len (>=0) | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_enc_zero_param
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoJsonWriter at [sp, #48..71] (24B) */
    mov     x19, x0                             /* req_id */
    mov     x20, x1                             /* method */
    mov     x21, x2                             /* mlen */
    add     x0, sp, #48
    mov     x1, x3                              /* out */
    mov     x2, x4                              /* cap */
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_bwire_w_hdr)
    cbnz    x0, .Lbwz_err
    add     x0, sp, #48
    ADR_PAGE(x1, L_bw_tail)
    ADD_PAGEOFF(x1, L_bw_tail)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwz_err
    ldr     x0, [sp, #48 + JSON_W_LEN]
    b       .Lbwz_ret
.Lbwz_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbwz_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_enc_zero_param

/* 5. i64 mako_bwire_extract_result(const u8 *resp, u64 resp_len,
 *                                  u64 *res_off_out, u64 *res_len_out, i64 *rpc_err_out)
 *    -> MAKO_OK | MAKO_ERR_NOT_FOUND ("result":null) | MAKO_ERR_INVALID. */
FN_BEGIN mako_bwire_extract_result
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* MakoRpcResp at [sp, #64..127] (64B) */
    mov     x19, x0                             /* resp */
    mov     x20, x1                             /* resp_len */
    mov     x21, x2                             /* res_off_out */
    mov     x22, x3                             /* res_len_out */
    mov     x23, x4                             /* rpc_err_out (nullable) */
    cbz     x23, .Lbwer_parse
    mov     x0, x23
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
.Lbwer_parse:
    mov     x0, x19
    mov     x1, #0
    mov     x2, x20
    bl      SYM(mako_json_skip_ws)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    add     x3, sp, #64
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lbwer_inv
    ldr     x4, [sp, #64 + RPC_RESP_FLAGS]
    cmp     x4, #RPC_RESP_FLAG_ERR
    b.eq    .Lbwer_rpc_err
    cmp     x4, #RPC_RESP_FLAG_OK
    b.ne    .Lbwer_inv
    ldr     x24, [sp, #64 + RPC_RESP_RESULT_OFF]
    ldr     x5, [sp, #64 + RPC_RESP_RESULT_LEN]
    cmp     x24, x20
    b.hi    .Lbwer_inv
    sub     x6, x20, x24
    cmp     x5, x6
    b.hi    .Lbwer_inv
    mov     x0, x21
    mov     x1, #0
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #0
    ldr     x2, [sp, #64 + RPC_RESP_RESULT_LEN]
    bl      SYM(mako_channel_store_u64)
    ldr     x5, [sp, #64 + RPC_RESP_RESULT_LEN]
    cmp     x5, #4
    b.ne    .Lbwer_ok
    add     x0, x19, x24
    ADR_PAGE(x1, L_bw_null)
    ADD_PAGEOFF(x1, L_bw_null)
    mov     x2, #4
    bl      SYM(mako_json_bytes_eq)
    cbnz    x0, .Lbwer_null
.Lbwer_ok:
    mov     x0, #MAKO_OK
    b       .Lbwer_ret
.Lbwer_null:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lbwer_ret
.Lbwer_rpc_err:
    cbz     x23, .Lbwer_inv
    ldr     x2, [sp, #64 + RPC_RESP_ERR_CODE]
    mov     x0, x23
    mov     x1, #0
    bl      SYM(mako_channel_store_u64)
.Lbwer_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwer_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_bwire_extract_result

/* 6. i64 mako_bwire_obj_get_u64(const u8 *buf, u64 obj_off, u64 buf_len,
 *                               const u8 *key, u64 key_len, u64 *out_u64)
 *    -> MAKO_OK | MAKO_ERR_NOT_FOUND (missing key) | MAKO_ERR_INVALID. */
FN_BEGIN mako_bwire_obj_get_u64
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=vo, [sp,#56]=vl */
    mov     x19, x0                             /* buf */
    mov     x20, x2                             /* buf_len */
    mov     x21, x5                             /* out_u64 */
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cmp     x0, #0
    b.lt    .Lbwgu_ret
    ldr     x2, [sp, #48]
    ldr     x3, [sp, #56]
    cmp     x2, x20
    b.hi    .Lbwgu_inv
    sub     x4, x20, x2
    cmp     x3, x4
    b.hi    .Lbwgu_inv
    add     x0, x19, x2
    mov     x1, x3
    mov     x2, x21
    bl      SYM(mako_brn_parse_u64_field)
    b       .Lbwgu_ret
.Lbwgu_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwgu_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_obj_get_u64

/* 7. i64 mako_bwire_obj_get_b256(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                const u8 *key, u64 key_len, u8 out32[32])
 *    -> MAKO_OK | MAKO_ERR_NOT_FOUND (missing key) | MAKO_ERR_INVALID. */
FN_BEGIN mako_bwire_obj_get_b256
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=vo, [sp,#56]=vl */
    mov     x19, x0                             /* buf */
    mov     x20, x2                             /* buf_len */
    mov     x21, x5                             /* out32 */
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cmp     x0, #0
    b.lt    .Lbwgb_ret
    ldr     x2, [sp, #48]
    ldr     x3, [sp, #56]
    cmp     x2, x20
    b.hi    .Lbwgb_inv
    sub     x4, x20, x2
    cmp     x3, x4
    b.hi    .Lbwgb_inv
    add     x0, x19, x2
    mov     x1, x3
    mov     x2, x21
    bl      SYM(mako_brn_parse_hex32_str)
    b       .Lbwgb_ret
.Lbwgb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwgb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_obj_get_b256

/* ========================================================================= *
 * 2. Request encoders (7 Ethereum L1/L2 JSON-RPC 2.0 methods)               *
 * ========================================================================= */

/* 8. i64 mako_bwire_enc_block_number(u64 req_id, u8 *out, u64 cap)
 *    -> encoded byte length (>=0) | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_enc_block_number
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x1
    mov     x4, x2
    ADR_PAGE(x1, L_bw_m_blknum)
    ADD_PAGEOFF(x1, L_bw_m_blknum)
    mov     x2, #15
    bl      SYM(mako_bwire_enc_zero_param)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bwire_enc_block_number

/* 9. i64 mako_bwire_enc_blob_base_fee(u64 req_id, u8 *out, u64 cap)
 *    -> encoded byte length (>=0) | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_enc_blob_base_fee
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x1
    mov     x4, x2
    ADR_PAGE(x1, L_bw_m_blobfee)
    ADD_PAGEOFF(x1, L_bw_m_blobfee)
    mov     x2, #15
    bl      SYM(mako_bwire_enc_zero_param)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bwire_enc_blob_base_fee

/* 10. i64 mako_bwire_enc_get_block_by_number(u64 req_id, u64 block_num, u64 full_txs,
 *                                            u8 *out, u64 cap) -> len | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_enc_get_block_by_number
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoJsonWriter at [sp, #48..71] */
    mov     x19, x0                             /* req_id */
    mov     x20, x1                             /* block_num */
    mov     x21, x2                             /* full_txs */
    add     x0, sp, #48
    mov     x1, x3                              /* out */
    mov     x2, x4                              /* cap */
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_bw_m_getblk)
    ADD_PAGEOFF(x2, L_bw_m_getblk)
    mov     x3, #20
    bl      SYM(mako_bwire_w_hdr)
    cbnz    x0, .Lbweg_err
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lbweg_err
    add     x0, sp, #48
    cbz     x21, .Lbweg_false
    ADR_PAGE(x1, L_bw_true)
    ADD_PAGEOFF(x1, L_bw_true)
    mov     x2, #7
    b       .Lbweg_tail
.Lbweg_false:
    ADR_PAGE(x1, L_bw_false)
    ADD_PAGEOFF(x1, L_bw_false)
    mov     x2, #8
.Lbweg_tail:
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbweg_err
    ldr     x0, [sp, #48 + JSON_W_LEN]
    b       .Lbweg_ret
.Lbweg_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbweg_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_enc_get_block_by_number

/* 11. i64 mako_bwire_enc_get_tx_count(u64 req_id, const u8 addr[20], u64 tag,
 *                                     u8 *out, u64 cap) -> len | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_enc_get_tx_count
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoJsonWriter at [sp, #48..71] */
    mov     x19, x0                             /* req_id */
    mov     x20, x1                             /* addr[20] */
    mov     x21, x2                             /* tag */
    add     x0, sp, #48
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_bw_m_txcnt)
    ADD_PAGEOFF(x2, L_bw_m_txcnt)
    mov     x3, #23
    bl      SYM(mako_bwire_w_hdr)
    cbnz    x0, .Lbwtc_err
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #20
    bl      SYM(mako_bwire_w_hex_bytes)
    cbnz    x0, .Lbwtc_err
    add     x0, sp, #48
    cmp     x21, #BWIRE_TAG_PENDING
    b.eq    .Lbwtc_pend
    cmp     x21, #BWIRE_TAG_FINALIZED
    b.eq    .Lbwtc_fin
    cmp     x21, #BWIRE_TAG_SAFE
    b.eq    .Lbwtc_safe
    ADR_PAGE(x1, L_bw_t_latest)
    ADD_PAGEOFF(x1, L_bw_t_latest)
    mov     x2, #11
    b       .Lbwtc_tail
.Lbwtc_pend:
    ADR_PAGE(x1, L_bw_t_pending)
    ADD_PAGEOFF(x1, L_bw_t_pending)
    mov     x2, #12
    b       .Lbwtc_tail
.Lbwtc_fin:
    ADR_PAGE(x1, L_bw_t_final)
    ADD_PAGEOFF(x1, L_bw_t_final)
    mov     x2, #14
    b       .Lbwtc_tail
.Lbwtc_safe:
    ADR_PAGE(x1, L_bw_t_safe)
    ADD_PAGEOFF(x1, L_bw_t_safe)
    mov     x2, #9
.Lbwtc_tail:
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwtc_err
    ldr     x0, [sp, #48 + JSON_W_LEN]
    b       .Lbwtc_ret
.Lbwtc_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbwtc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_enc_get_tx_count

/* 12. i64 mako_bwire_enc_get_tx_receipt(u64 req_id, const u8 tx_hash[32],
 *                                       u8 *out, u64 cap) -> len | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_enc_get_tx_receipt
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* MakoJsonWriter at [sp, #32..55] */
    mov     x19, x0                             /* req_id */
    mov     x20, x1                             /* tx_hash[32] */
    add     x0, sp, #32
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    mov     x1, x19
    ADR_PAGE(x2, L_bw_m_rcpt)
    ADD_PAGEOFF(x2, L_bw_m_rcpt)
    mov     x3, #25
    bl      SYM(mako_bwire_w_hdr)
    cbnz    x0, .Lbwrc_err
    add     x0, sp, #32
    mov     x1, x20
    mov     x2, #32
    bl      SYM(mako_bwire_w_hex_bytes)
    cbnz    x0, .Lbwrc_err
    add     x0, sp, #32
    ADR_PAGE(x1, L_bw_tail)
    ADD_PAGEOFF(x1, L_bw_tail)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwrc_err
    ldr     x0, [sp, #32 + JSON_W_LEN]
    b       .Lbwrc_ret
.Lbwrc_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbwrc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_enc_get_tx_receipt

/* 13. i64 mako_bwire_enc_send_raw_tx(u64 req_id, const u8 *rlp_tx, u64 rlp_len,
 *                                    u8 *out, u64 cap) -> len | MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bwire_enc_send_raw_tx
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoJsonWriter at [sp, #48..71] */
    mov     x19, x0                             /* req_id */
    mov     x20, x1                             /* rlp_tx */
    mov     x21, x2                             /* rlp_len */
    add     x0, sp, #48
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_bw_m_send)
    ADD_PAGEOFF(x2, L_bw_m_send)
    mov     x3, #22
    bl      SYM(mako_bwire_w_hdr)
    cbnz    x0, .Lbwsr_err
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bwire_w_hex_bytes)
    cbnz    x0, .Lbwsr_err
    add     x0, sp, #48
    ADR_PAGE(x1, L_bw_tail)
    ADD_PAGEOFF(x1, L_bw_tail)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwsr_err
    ldr     x0, [sp, #48 + JSON_W_LEN]
    b       .Lbwsr_ret
.Lbwsr_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbwsr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_enc_send_raw_tx

/* 14. i64 mako_bwire_enc_eth_call_batcher_hash(u64 req_id, const u8 syscfg_addr[20],
 *                                              u8 *out, u64 cap) -> len | MAKO_ERR_BOUNDS.
 *     Encodes eth_call for SystemConfig.batcherHash() selector 0xe81b2c6d at "latest". */
FN_BEGIN mako_bwire_enc_eth_call_batcher_hash
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* MakoJsonWriter at [sp, #32..55] */
    mov     x19, x0                             /* req_id */
    mov     x20, x1                             /* syscfg_addr[20] */
    add     x0, sp, #32
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    mov     x1, x19
    ADR_PAGE(x2, L_bw_m_call)
    ADD_PAGEOFF(x2, L_bw_m_call)
    mov     x3, #8
    bl      SYM(mako_bwire_w_hdr)
    cbnz    x0, .Lbwec_err
    add     x0, sp, #32
    ADR_PAGE(x1, L_bw_call_p1)
    ADD_PAGEOFF(x1, L_bw_call_p1)
    mov     x2, #6
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwec_err
    add     x0, sp, #32
    mov     x1, x20
    mov     x2, #20
    bl      SYM(mako_bwire_w_hex_bytes)
    cbnz    x0, .Lbwec_err
    add     x0, sp, #32
    ADR_PAGE(x1, L_bw_call_p2)
    ADD_PAGEOFF(x1, L_bw_call_p2)
    mov     x2, #32
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbwec_err
    ldr     x0, [sp, #32 + JSON_W_LEN]
    b       .Lbwec_ret
.Lbwec_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbwec_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_enc_eth_call_batcher_hash

/* ========================================================================= *
 * 3. Response parsers (u64, b256, SystemConfig, BlockByNumber, Receipt)     *
 * ========================================================================= */

/* 15. i64 mako_bwire_dec_u64_result(const u8 *resp, u64 resp_len,
 *                                   u64 *out_u64, i64 *rpc_err_out)
 *     -> MAKO_OK | MAKO_ERR_NOT_FOUND | MAKO_ERR_INVALID. */
FN_BEGIN mako_bwire_dec_u64_result
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=res_off, [sp,#56]=res_len */
    mov     x19, x0                             /* resp */
    mov     x20, x1                             /* resp_len */
    mov     x21, x2                             /* out_u64 */
    mov     x4, x3                              /* rpc_err_out */
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_bwire_extract_result)
    cmp     x0, #0
    b.lt    .Lbwdu_ret
    ldr     x2, [sp, #48]
    ldr     x3, [sp, #56]
    cmp     x2, x20
    b.hi    .Lbwdu_inv
    sub     x4, x20, x2
    cmp     x3, x4
    b.hi    .Lbwdu_inv
    add     x0, x19, x2
    mov     x1, x3
    mov     x2, x21
    bl      SYM(mako_brn_parse_u64_field)
    b       .Lbwdu_ret
.Lbwdu_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwdu_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bwire_dec_u64_result

/* 16. i64 mako_bwire_dec_b256_result(const u8 *resp, u64 resp_len,
 *                                    u8 out32[32], i64 *rpc_err_out)
 *     -> MAKO_OK | MAKO_ERR_NOT_FOUND | MAKO_ERR_INVALID. */
FN_BEGIN mako_bwire_dec_b256_result
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=res_off, [sp,#56]=res_len */
    mov     x19, x0                             /* resp */
    mov     x20, x1                             /* resp_len */
    mov     x21, x2                             /* out32 */
    mov     x4, x3                              /* rpc_err_out */
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_bwire_extract_result)
    cmp     x0, #0
    b.lt    .Lbwdb_ret
    ldr     x2, [sp, #48]
    ldr     x3, [sp, #56]
    cmp     x2, x20
    b.hi    .Lbwdb_inv
    sub     x4, x20, x2
    cmp     x3, x4
    b.hi    .Lbwdb_inv
    add     x0, x19, x2
    mov     x1, x3
    mov     x2, x21
    bl      SYM(mako_brn_parse_hex32_str)
    b       .Lbwdb_ret
.Lbwdb_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwdb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bwire_dec_b256_result

/* 17. i64 mako_bwire_dec_batcher_hash(const u8 *resp, u64 resp_len,
 *                                     u8 out_addr20[20], i64 *rpc_err_out)
 *     -> MAKO_OK | MAKO_ERR_NOT_FOUND | MAKO_ERR_INVALID.
 *     Decodes eth_call bytes32 response and validates canonical 12-zero-byte prefix. */
FN_BEGIN mako_bwire_dec_batcher_hash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* word32 at [sp, #32..63] */
    mov     x19, x2                             /* out_addr20 */
    add     x2, sp, #32
    bl      SYM(mako_bwire_dec_b256_result)
    cmp     x0, #0
    b.lt    .Lbwbh_ret
    add     x0, sp, #32
    mov     x1, x19
    bl      SYM(mako_bsyc_decode_batcher_hash)
.Lbwbh_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bwire_dec_batcher_hash

/* 18. i64 mako_bwire_parse_tx_elem(const u8 *buf, u64 elem_off, u64 elem_len,
 *                                  u64 buf_len, u8 out32[32])
 *     Parses either a quoted "\"0x<64hex>\"" tx hash OR a full tx object {"hash":"0x..."}. */
FN_BEGIN mako_bwire_parse_tx_elem
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                             /* buf */
    mov     x20, x1                             /* elem_off */
    mov     x21, x2                             /* elem_len */
    mov     x22, x3                             /* buf_len */
    mov     x23, x4                             /* out32 */
    cmp     x20, x22
    b.hi    .Lbwte_inv
    sub     x5, x22, x20
    cmp     x21, x5
    b.hi    .Lbwte_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                             /* '"' -> hash string */
    b.eq    .Lbwte_str
    cmp     x0, #123                            /* '{' -> full tx object */
    b.ne    .Lbwte_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    ADR_PAGE(x3, L_bw_k_hash)
    ADD_PAGEOFF(x3, L_bw_k_hash)
    mov     x4, #4
    mov     x5, x23
    bl      SYM(mako_bwire_obj_get_b256)
    cmp     x0, #0
    b.ne    .Lbwte_inv
    b       .Lbwte_ret
.Lbwte_str:
    add     x0, x19, x20
    mov     x1, x21
    mov     x2, x23
    bl      SYM(mako_brn_parse_hex32_str)
    b       .Lbwte_ret
.Lbwte_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwte_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bwire_parse_tx_elem

/* 19. i64 mako_bwire_parse_block_txs(const u8 *buf, u64 arr_off, u64 buf_len,
 *                                    u8 *tx_hashes_out, u64 max_hashes,
 *                                    u64 *total_out, u64 *stored_out)
 *     -> MAKO_OK | MAKO_ERR_INVALID. */
FN_BEGIN mako_bwire_parse_block_txs
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96]=cursor, [sp,#104]=elem_off, [sp,#112]=elem_len */
    mov     x19, x0                             /* buf */
    mov     x20, x2                             /* buf_len */
    mov     x21, x3                             /* tx_hashes_out (nullable) */
    mov     x22, x4                             /* max_hashes */
    mov     x23, x5                             /* total_out */
    mov     x24, x6                             /* stored_out */
    mov     x25, #0                             /* total = 0 */
    mov     x26, #0                             /* stored = 0 */
    add     x3, sp, #96
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lbwpt_inv
    ldr     x27, [sp, #96]                      /* prev_cursor */
    cmp     x27, x20
    b.hi    .Lbwpt_inv
.Lbwpt_lp:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #96
    add     x3, sp, #104
    add     x4, sp, #112
    bl      SYM(mako_json_arr_next)
    cmp     x0, #0
    b.lt    .Lbwpt_inv
    cbz     x0, .Lbwpt_done
    ldr     x28, [sp, #96]                      /* new_cursor */
    cmp     x28, x27
    b.ls    .Lbwpt_inv                          /* strict progress check */
    cmp     x28, x20
    b.hi    .Lbwpt_inv
    mov     x27, x28
    adds    x25, x25, #1
    csinv   x25, x25, xzr, cc
    cbz     x21, .Lbwpt_lp
    cmp     x26, x22
    b.hs    .Lbwpt_lp
    mov     x0, x19
    ldr     x1, [sp, #104]
    ldr     x2, [sp, #112]
    mov     x3, x20
    add     x4, x21, x26, lsl #5                /* tx_hashes_out + stored * 32 */
    bl      SYM(mako_bwire_parse_tx_elem)
    cbnz    x0, .Lbwpt_inv
    add     x26, x26, #1
    b       .Lbwpt_lp
.Lbwpt_done:
    mov     x0, x23
    mov     x1, #0
    mov     x2, x25
    bl      SYM(mako_channel_store_u64)
    mov     x0, x24
    mov     x1, #0
    mov     x2, x26
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lbwpt_ret
.Lbwpt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwpt_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_bwire_parse_block_txs

/* 20. i64 mako_bwire_parse_block_req_fields(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                           BWireBlockHeader *out_blk) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bwire_parse_block_req_fields
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                             /* buf */
    mov     x20, x1                             /* obj_off */
    mov     x21, x2                             /* buf_len */
    mov     x22, x3                             /* out_blk */
    ADR_PAGE(x3, L_bw_k_num)
    ADD_PAGEOFF(x3, L_bw_k_num)
    mov     x4, #6
    add     x5, x22, #BWIRE_BLK_NUMBER
    bl      SYM(mako_bwire_obj_get_u64)
    cbnz    x0, .Lbwbr_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_ts)
    ADD_PAGEOFF(x3, L_bw_k_ts)
    mov     x4, #9
    add     x5, x22, #BWIRE_BLK_TIMESTAMP
    bl      SYM(mako_bwire_obj_get_u64)
    cbnz    x0, .Lbwbr_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_hash)
    ADD_PAGEOFF(x3, L_bw_k_hash)
    mov     x4, #4
    add     x5, x22, #BWIRE_BLK_HASH
    bl      SYM(mako_bwire_obj_get_b256)
    cbnz    x0, .Lbwbr_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_phash)
    ADD_PAGEOFF(x3, L_bw_k_phash)
    mov     x4, #10
    add     x5, x22, #BWIRE_BLK_PARENT_HASH
    bl      SYM(mako_bwire_obj_get_b256)
    cbnz    x0, .Lbwbr_inv
    mov     x0, #MAKO_OK
    b       .Lbwbr_ret
.Lbwbr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwbr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bwire_parse_block_req_fields

/* 21. i64 mako_bwire_parse_block_opt_fields(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                           BWireBlockHeader *out_blk,
 *                                           u8 *tx_hashes_out, u64 max_hashes)
 *     -> MAKO_OK | MAKO_ERR_INVALID. Parses optional stateRoot, gasUsed, baseFeePerGas, txs. */
FN_BEGIN mako_bwire_parse_block_opt_fields
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=vo, [sp,#72]=vl */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4                             /* tx_hashes_out */
    mov     x24, x5                             /* max_hashes */
    ADR_PAGE(x3, L_bw_k_gas)
    ADD_PAGEOFF(x3, L_bw_k_gas)
    mov     x4, #7
    add     x5, x22, #BWIRE_BLK_GAS_USED
    bl      SYM(mako_bwire_obj_get_u64)
    cbz     x0, .Lbwbo_bfee
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbwbo_inv
.Lbwbo_bfee:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_bfee)
    ADD_PAGEOFF(x3, L_bw_k_bfee)
    mov     x4, #13
    add     x5, x22, #BWIRE_BLK_BASE_FEE
    bl      SYM(mako_bwire_obj_get_u64)
    cbz     x0, .Lbwbo_sroot
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbwbo_inv
.Lbwbo_sroot:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_sroot)
    ADD_PAGEOFF(x3, L_bw_k_sroot)
    mov     x4, #9
    add     x5, x22, #BWIRE_BLK_STATE_ROOT
    bl      SYM(mako_bwire_obj_get_b256)
    cbz     x0, .Lbwbo_txs
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbwbo_inv
.Lbwbo_txs:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_txs)
    ADD_PAGEOFF(x3, L_bw_k_txs)
    mov     x4, #12
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lbwbo_ok
    cbnz    x0, .Lbwbo_inv
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x21
    mov     x3, x23
    mov     x4, x24
    add     x5, x22, #BWIRE_BLK_TX_COUNT
    add     x6, x22, #BWIRE_BLK_TX_HASH_CNT
    bl      SYM(mako_bwire_parse_block_txs)
    cbnz    x0, .Lbwbo_inv
.Lbwbo_ok:
    mov     x0, #MAKO_OK
    b       .Lbwbo_ret
.Lbwbo_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwbo_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bwire_parse_block_opt_fields

/* 22. i64 mako_bwire_dec_block_by_number(const u8 *resp, u64 resp_len,
 *                                        BWireBlockHeader *out_blk,
 *                                        u8 *tx_hashes_out, u64 max_hashes,
 *                                        i64 *rpc_err_out)
 *     -> MAKO_OK | MAKO_ERR_NOT_FOUND ("result":null) | MAKO_ERR_INVALID. */
FN_BEGIN mako_bwire_dec_block_by_number
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=res_off, [sp,#72]=res_len */
    mov     x19, x0                             /* resp */
    mov     x20, x1                             /* resp_len */
    mov     x21, x2                             /* out_blk */
    mov     x22, x3                             /* tx_hashes_out */
    mov     x23, x4                             /* max_hashes */
    mov     x24, x5                             /* rpc_err_out */
    mov     x0, x21
    mov     x1, #BWIRE_BLK_QWORDS
    bl      SYM(mako_bwire_zero_qwords)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    mov     x4, x24
    bl      SYM(mako_bwire_extract_result)
    cmp     x0, #0
    b.lt    .Lbwdbn_ret
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_bwire_parse_block_req_fields)
    cbnz    x0, .Lbwdbn_ret
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_bwire_parse_block_opt_fields)
.Lbwdbn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_bwire_dec_block_by_number

/* 23. i64 mako_bwire_parse_rcpt_core(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                    BWireReceipt *out_rcpt) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bwire_parse_rcpt_core
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x3, L_bw_k_stat)
    ADD_PAGEOFF(x3, L_bw_k_stat)
    mov     x4, #6
    add     x5, x22, #BWIRE_RCPT_STATUS
    bl      SYM(mako_bwire_obj_get_u64)
    cbnz    x0, .Lbwrc1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_bnum)
    ADD_PAGEOFF(x3, L_bw_k_bnum)
    mov     x4, #11
    add     x5, x22, #BWIRE_RCPT_BLOCK_NUM
    bl      SYM(mako_bwire_obj_get_u64)
    cbnz    x0, .Lbwrc1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_tidx)
    ADD_PAGEOFF(x3, L_bw_k_tidx)
    mov     x4, #16
    add     x5, x22, #BWIRE_RCPT_TX_INDEX
    bl      SYM(mako_bwire_obj_get_u64)
    cbnz    x0, .Lbwrc1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_gas)
    ADD_PAGEOFF(x3, L_bw_k_gas)
    mov     x4, #7
    add     x5, x22, #BWIRE_RCPT_GAS_USED
    bl      SYM(mako_bwire_obj_get_u64)
    cbnz    x0, .Lbwrc1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_txh)
    ADD_PAGEOFF(x3, L_bw_k_txh)
    mov     x4, #15
    add     x5, x22, #BWIRE_RCPT_TX_HASH
    bl      SYM(mako_bwire_obj_get_b256)
    cbnz    x0, .Lbwrc1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bw_k_blkh)
    ADD_PAGEOFF(x3, L_bw_k_blkh)
    mov     x4, #9
    add     x5, x22, #BWIRE_RCPT_BLOCK_HASH
    bl      SYM(mako_bwire_obj_get_b256)
    cbnz    x0, .Lbwrc1_inv
    mov     x0, #MAKO_OK
    b       .Lbwrc1_ret
.Lbwrc1_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwrc1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bwire_parse_rcpt_core

/* 24. i64 mako_bwire_dec_tx_receipt(const u8 *resp, u64 resp_len,
 *                                   BWireReceipt *out_rcpt, i64 *rpc_err_out)
 *     -> MAKO_OK (FOUND=1) | MAKO_ERR_NOT_FOUND ("result":null, FOUND=0) | INVALID. */
FN_BEGIN mako_bwire_dec_tx_receipt
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=res_off, [sp,#56]=res_len */
    mov     x19, x0                             /* resp */
    mov     x20, x1                             /* resp_len */
    mov     x21, x2                             /* out_rcpt */
    mov     x22, x3                             /* rpc_err_out */
    mov     x0, x21
    mov     x1, #BWIRE_RCPT_QWORDS
    bl      SYM(mako_bwire_zero_qwords)
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #48
    add     x3, sp, #56
    mov     x4, x22
    bl      SYM(mako_bwire_extract_result)
    cmp     x0, #0
    b.lt    .Lbwdtr_ret
    mov     x0, x19
    ldr     x1, [sp, #48]
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_bwire_parse_rcpt_core)
    cbnz    x0, .Lbwdtr_ret
    mov     x0, x19
    ldr     x1, [sp, #48]
    mov     x2, x20
    ADR_PAGE(x3, L_bw_k_egp)
    ADD_PAGEOFF(x3, L_bw_k_egp)
    mov     x4, #17
    add     x5, x21, #BWIRE_RCPT_EFF_GAS_P
    bl      SYM(mako_bwire_obj_get_u64)
    cbz     x0, .Lbwdtr_bgu
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbwdtr_inv
.Lbwdtr_bgu:
    mov     x0, x19
    ldr     x1, [sp, #48]
    mov     x2, x20
    ADR_PAGE(x3, L_bw_k_bgu)
    ADD_PAGEOFF(x3, L_bw_k_bgu)
    mov     x4, #11
    add     x5, x21, #BWIRE_RCPT_BLOB_GAS_U
    bl      SYM(mako_bwire_obj_get_u64)
    cbz     x0, .Lbwdtr_bgp
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbwdtr_inv
.Lbwdtr_bgp:
    mov     x0, x19
    ldr     x1, [sp, #48]
    mov     x2, x20
    ADR_PAGE(x3, L_bw_k_bgp)
    ADD_PAGEOFF(x3, L_bw_k_bgp)
    mov     x4, #12
    add     x5, x21, #BWIRE_RCPT_BLOB_GAS_P
    bl      SYM(mako_bwire_obj_get_u64)
    cbz     x0, .Lbwdtr_ok
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbwdtr_inv
.Lbwdtr_ok:
    mov     x0, x21
    mov     x1, #BWIRE_RCPT_FOUND
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lbwdtr_ret
.Lbwdtr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbwdtr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bwire_dec_tx_receipt
