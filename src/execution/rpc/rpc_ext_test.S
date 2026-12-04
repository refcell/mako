/* Unit, vector, batch, HTTP, and fuzz tests for src/execution/rpc/ext.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc.inc"

.text

/* Helper: NUL-terminated ASCII length (x0) -> x0. */
extt_cstrlen:
    mov     x1, #0
.Lxt_sl:
    ldrb    w2, [x0, x1]
    cbz     w2, .Lxt_sl_done
    add     x1, x1, #1
    b       .Lxt_sl
.Lxt_sl_done:
    mov     x0, x1
    ret

/* Helper: find needle[0..nlen) in hay[0..hlen) -> 1 or 0. */
extt_contains:
    cbz     x3, .Lxt_yes
    cmp     x1, x3
    b.lo    .Lxt_no
    sub     x4, x1, x3
    mov     x5, #0
.Lxt_out:
    cmp     x5, x4
    b.hi    .Lxt_no
    mov     x6, #0
.Lxt_in:
    cmp     x6, x3
    b.hs    .Lxt_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Lxt_nxt
    add     x6, x6, #1
    b       .Lxt_in
.Lxt_nxt:
    add     x5, x5, #1
    b       .Lxt_out
.Lxt_yes:
    mov     x0, #1
    ret
.Lxt_no:
    mov     x0, #0
    ret

/* Helper: call mako_ethrpc_handle_rpc on NUL-terminated req (x0) -> resp_len (x0). */
extt_call_rpc:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      extt_cstrlen
    mov     x2, x0                          /* req_len */
    ADR_PAGE(x0, g_xt_srv)
    ADD_PAGEOFF(x0, g_xt_srv)
    mov     x1, x19
    ADR_PAGE(x3, g_xt_resp)
    ADD_PAGEOFF(x3, g_xt_resp)
    movz    x4, #8192
    ADR_PAGE(x5, g_xt_tmp)
    ADD_PAGEOFF(x5, g_xt_tmp)
    movz    x6, #4096
    bl      SYM(mako_ethrpc_handle_rpc)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: check g_xt_resp[0..x0) contains NUL-terminated needle (x1) -> 1 or 0. */
extt_resp_has:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* resp_len */
    mov     x20, x1                         /* needle */
    mov     x0, x20
    bl      extt_cstrlen
    mov     x3, x0
    ADR_PAGE(x0, g_xt_resp)
    ADD_PAGEOFF(x0, g_xt_resp)
    mov     x1, x19
    mov     x2, x20
    bl      extt_contains
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: fill 32B buffer (x0) with repeated byte (w1). */
extt_fill32:
    mov     x2, #0
.Lxt_f32:
    cmp     x2, #32
    b.hs    .Lxt_f32_done
    strb    w1, [x0, x2]
    add     x2, x2, #1
    b       .Lxt_f32
.Lxt_f32_done:
    ret

/* Helper: initialize g_xt_srv with 3 blocks (0,1,2) and 3 receipts (2 in blk1, 1 in blk2). */
extt_setup_chain:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    ADR_PAGE(x19, g_xt_srv)
    ADD_PAGEOFF(x19, g_xt_srv)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    movz    x3, #8453
    bl      SYM(mako_ethrpc_server_init)
    mov     x0, x19
    ADR_PAGE(x1, g_xt_blks)
    ADD_PAGEOFF(x1, g_xt_blks)
    mov     x2, #8
    ADR_PAGE(x3, g_xt_rcpts)
    ADD_PAGEOFF(x3, g_xt_rcpts)
    mov     x4, #8
    ADR_PAGE(x5, g_xt_txh)
    ADD_PAGEOFF(x5, g_xt_txh)
    mov     x6, #16
    bl      SYM(mako_ethrpc_bind_store)
    /* Store Block 0: num=0, gl=30000000, gu=0, bf=1000000000, tx_count=0, hash=0x10.. */
    ADR_PAGE(x20, g_xt_hdr)
    ADD_PAGEOFF(x20, g_xt_hdr)
    mov     x0, x20
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x21, #0xc380                    /* 30000000 */
    movk    x21, #0x01c9, lsl #16
    movz    x22, #0xca00                    /* 1000000000 = 0x3b9aca00 */
    movk    x22, #0x3b9a, lsl #16
    str     xzr, [x20, #HDR_NUMBER]
    str     x21, [x20, #HDR_GAS_LIMIT]
    str     xzr, [x20, #HDR_GAS_USED]
    str     x22, [x20, #HDR_BASE_FEE]
    ADR_PAGE(x0, g_xt_h0)
    ADD_PAGEOFF(x0, g_xt_h0)
    mov     w1, #0x10
    bl      extt_fill32
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, g_xt_h0)
    ADD_PAGEOFF(x2, g_xt_h0)
    mov     x3, #0
    mov     x4, #0
    mov     x5, #512
    bl      SYM(mako_ethrpc_store_block)
    /* Store Block 1: num=1, gl=30000000, gu=15000000, bf=1000000000, tx_count=2, hash=0x11.. */
    mov     x8, #1
    str     x8, [x20, #HDR_NUMBER]
    movz    x8, #0xe1c0                     /* 15000000 */
    movk    x8, #0x00e4, lsl #16
    str     x8, [x20, #HDR_GAS_USED]
    ADR_PAGE(x0, g_xt_h1)
    ADD_PAGEOFF(x0, g_xt_h1)
    mov     w1, #0x11
    bl      extt_fill32
    ADR_PAGE(x0, g_xt_txs)
    ADD_PAGEOFF(x0, g_xt_txs)
    mov     w1, #0xa1
    bl      extt_fill32
    ADR_PAGE(x0, g_xt_txs)
    ADD_PAGEOFF(x0, g_xt_txs)
    add     x0, x0, #32
    mov     w1, #0xa2
    bl      extt_fill32
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, g_xt_h1)
    ADD_PAGEOFF(x2, g_xt_h1)
    ADR_PAGE(x3, g_xt_txs)
    ADD_PAGEOFF(x3, g_xt_txs)
    mov     x4, #2
    mov     x5, #768
    bl      SYM(mako_ethrpc_store_block)
    /* Store Block 2: num=2, gl=30000000, gu=30000000, bf=1000000000, tx_count=3, hash=0x22.. */
    mov     x8, #2
    str     x8, [x20, #HDR_NUMBER]
    str     x21, [x20, #HDR_GAS_USED]
    ADR_PAGE(x0, g_xt_h2)
    ADD_PAGEOFF(x0, g_xt_h2)
    mov     w1, #0x22
    bl      extt_fill32
    ADR_PAGE(x0, g_xt_txs)
    ADD_PAGEOFF(x0, g_xt_txs)
    add     x0, x0, #64
    mov     w1, #0xb1
    bl      extt_fill32
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, g_xt_h2)
    ADD_PAGEOFF(x2, g_xt_h2)
    ADR_PAGE(x3, g_xt_txs)
    ADD_PAGEOFF(x3, g_xt_txs)
    mov     x4, #3
    mov     x5, #1024
    bl      SYM(mako_ethrpc_store_block)
    /* Store 2 receipts for Block 1 (tx 0xa1.. & 0xa2..) and 1 receipt for Block 2 (tx 0xb1..). */
    ADR_PAGE(x20, g_xt_rcpt_tmp)
    ADD_PAGEOFF(x20, g_xt_rcpt_tmp)
    mov     x0, x20
    mov     x1, #ETH_RCPT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x20
    mov     w1, #0xa1
    bl      extt_fill32
    add     x0, x20, #ETH_RCPT_BLK_HASH
    mov     w1, #0x11
    bl      extt_fill32
    mov     x8, #1
    str     x8, [x20, #ETH_RCPT_BLK_NUM]
    str     xzr, [x20, #ETH_RCPT_TX_INDEX]
    movz    x8, #21000
    str     x8, [x20, #ETH_RCPT_GAS_USED]
    str     x8, [x20, #ETH_RCPT_CUM_GAS]
    mov     x8, #1
    str     x8, [x20, #ETH_RCPT_STATUS]
    mov     x8, #ETH_RCPT_F_VALID
    str     x8, [x20, #ETH_RCPT_FLAGS]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_store_receipt)
    /* Receipt 1: tx 0xa2.. in Block 1 */
    mov     x0, x20
    mov     w1, #0xa2
    bl      extt_fill32
    mov     x8, #1
    str     x8, [x20, #ETH_RCPT_TX_INDEX]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_store_receipt)
    /* Receipt 2: tx 0xb1.. in Block 2 */
    mov     x0, x20
    mov     w1, #0xb1
    bl      extt_fill32
    add     x0, x20, #ETH_RCPT_BLK_HASH
    mov     w1, #0x22
    bl      extt_fill32
    mov     x8, #2
    str     x8, [x20, #ETH_RCPT_BLK_NUM]
    str     xzr, [x20, #ETH_RCPT_TX_INDEX]
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_store_receipt)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* ============================================================================
 * Test 1: Extended method routing & scalar metadata RPCs
 * ============================================================================ */
FN_BEGIN mako_test_ethrpc_ext_meta_and_routing
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      extt_setup_chain
    /* Route all 8 extended method names via mako_ethrpc_route_method. */
    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_syncing))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_syncing))
    mov     x1, #11
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_SYNCING
    b.ne    .Lt1_fail
    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_blob_bf))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_blob_bf))
    mov     x1, #15
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_BLOB_BASE_FEE
    b.ne    .Lt1_fail
    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_proto_ver))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_proto_ver))
    mov     x1, #19
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_PROTO_VER
    b.ne    .Lt1_fail
    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_net_listen))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_net_listen))
    mov     x1, #13
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_NET_LISTENING
    b.ne    .Lt1_fail
    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_fee_hist))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_fee_hist))
    mov     x1, #14
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_FEE_HISTORY
    b.ne    .Lt1_fail
    /* eth_syncing -> "result":false */
    ADR_PAGE(x0, s_req_syncing)
    ADD_PAGEOFF(x0, s_req_syncing)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt1_fail
    ADR_PAGE(x1, s_exp_false)
    ADD_PAGEOFF(x1, s_exp_false)
    bl      extt_resp_has
    cbz     x0, .Lt1_fail
    /* eth_blobBaseFee -> "result":"0x1" */
    ADR_PAGE(x0, s_req_blob_bf)
    ADD_PAGEOFF(x0, s_req_blob_bf)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt1_fail
    ADR_PAGE(x1, s_exp_0x1)
    ADD_PAGEOFF(x1, s_exp_0x1)
    bl      extt_resp_has
    cbz     x0, .Lt1_fail
    /* eth_protocolVersion -> "result":"0x44" */
    ADR_PAGE(x0, s_req_proto)
    ADD_PAGEOFF(x0, s_req_proto)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt1_fail
    ADR_PAGE(x1, s_exp_0x44)
    ADD_PAGEOFF(x1, s_exp_0x44)
    bl      extt_resp_has
    cbz     x0, .Lt1_fail
    /* net_listening -> "result":true */
    ADR_PAGE(x0, s_req_listen)
    ADD_PAGEOFF(x0, s_req_listen)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt1_fail
    ADR_PAGE(x1, s_exp_true)
    ADD_PAGEOFF(x1, s_exp_true)
    bl      extt_resp_has
    cbz     x0, .Lt1_fail
    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_ethrpc_ext_meta_and_routing

/* ============================================================================
 * Test 2: eth_getBlockTransactionCountBy{Number,Hash} & eth_getBlockReceipts
 * ============================================================================ */
FN_BEGIN mako_test_ethrpc_ext_block_txc_and_receipts
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      extt_setup_chain
    /* txCountByNumber("latest") -> "0x3" */
    ADR_PAGE(x0, s_req_txcn_latest)
    ADD_PAGEOFF(x0, s_req_txcn_latest)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    ADR_PAGE(x1, s_exp_0x3)
    ADD_PAGEOFF(x1, s_exp_0x3)
    bl      extt_resp_has
    cbz     x0, .Lt2_fail
    /* txCountByNumber("0x99") -> null */
    ADR_PAGE(x0, s_req_txcn_miss)
    ADD_PAGEOFF(x0, s_req_txcn_miss)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    ADR_PAGE(x1, s_exp_null)
    ADD_PAGEOFF(x1, s_exp_null)
    bl      extt_resp_has
    cbz     x0, .Lt2_fail
    /* txCountByHash(0x11..11) -> "0x2" */
    ADR_PAGE(x0, s_req_txch_b1)
    ADD_PAGEOFF(x0, s_req_txch_b1)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    ADR_PAGE(x1, s_exp_0x2)
    ADD_PAGEOFF(x1, s_exp_0x2)
    bl      extt_resp_has
    cbz     x0, .Lt2_fail
    /* getBlockReceipts("0x1") -> contains a1a1.. and a2a2.., NOT b1b1.. */
    ADR_PAGE(x0, s_req_rcpts_b1)
    ADD_PAGEOFF(x0, s_req_rcpts_b1)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    mov     x19, x0
    ADR_PAGE(x1, s_exp_tx_a1)
    ADD_PAGEOFF(x1, s_exp_tx_a1)
    bl      extt_resp_has
    cbz     x0, .Lt2_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_tx_a2)
    ADD_PAGEOFF(x1, s_exp_tx_a2)
    bl      extt_resp_has
    cbz     x0, .Lt2_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_tx_b1)
    ADD_PAGEOFF(x1, s_exp_tx_b1)
    bl      extt_resp_has
    cbnz    x0, .Lt2_fail
    /* getBlockReceipts(0x11..11) by block hash -> contains a1a1.. & a2a2.. */
    ADR_PAGE(x0, s_req_rcpts_h1)
    ADD_PAGEOFF(x0, s_req_rcpts_h1)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    ADR_PAGE(x1, s_exp_tx_a2)
    ADD_PAGEOFF(x1, s_exp_tx_a2)
    bl      extt_resp_has
    cbz     x0, .Lt2_fail
    /* getBlockReceipts("0x0") -> "result":[] */
    ADR_PAGE(x0, s_req_rcpts_b0)
    ADD_PAGEOFF(x0, s_req_rcpts_b0)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    ADR_PAGE(x1, s_exp_empty_arr)
    ADD_PAGEOFF(x1, s_exp_empty_arr)
    bl      extt_resp_has
    cbz     x0, .Lt2_fail
    /* getBlockReceipts("0x99") -> "result":null */
    ADR_PAGE(x0, s_req_rcpts_miss)
    ADD_PAGEOFF(x0, s_req_rcpts_miss)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    ADR_PAGE(x1, s_exp_null)
    ADD_PAGEOFF(x1, s_exp_null)
    bl      extt_resp_has
    cbz     x0, .Lt2_fail
    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_ethrpc_ext_block_txc_and_receipts

/* ============================================================================
 * Test 3: EIP-1559 + EIP-4844 eth_feeHistory (Base Canyon elasticity=6, denom=250)
 * ============================================================================ */
FN_BEGIN mako_test_ethrpc_ext_fee_history
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      extt_setup_chain
    /* [2, "latest"] -> oldest=0x1, baseFees=[0x3b9aca00,0x3b9aca00,0x3ccbf700],
     * gasUsedRatio=[0.5000,1], blob fields, NO reward field. */
    ADR_PAGE(x0, s_req_fh_2)
    ADD_PAGEOFF(x0, s_req_fh_2)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    mov     x19, x0
    ADR_PAGE(x1, s_exp_fh_2)
    ADD_PAGEOFF(x1, s_exp_fh_2)
    bl      extt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_fh_rew_k)
    ADD_PAGEOFF(x1, s_exp_fh_rew_k)
    bl      extt_resp_has
    cbnz    x0, .Lt3_fail
    /* ["0x10", "latest", [25, 50, 75]] -> clamps avail=3, oldest=0x0, includes reward. */
    ADR_PAGE(x0, s_req_fh_rew)
    ADD_PAGEOFF(x0, s_req_fh_rew)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    mov     x19, x0
    ADR_PAGE(x1, s_exp_fh_old0)
    ADD_PAGEOFF(x1, s_exp_fh_old0)
    bl      extt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_fh_rew_v)
    ADD_PAGEOFF(x1, s_exp_fh_rew_v)
    bl      extt_resp_has
    cbz     x0, .Lt3_fail
    /* [1, "0x1", null] -> valid, no reward key. */
    ADR_PAGE(x0, s_req_fh_null)
    ADD_PAGEOFF(x0, s_req_fh_null)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    mov     x19, x0
    ADR_PAGE(x1, s_exp_fh_r05)
    ADD_PAGEOFF(x1, s_exp_fh_r05)
    bl      extt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_fh_rew_k)
    ADD_PAGEOFF(x1, s_exp_fh_rew_k)
    bl      extt_resp_has
    cbnz    x0, .Lt3_fail
    /* [0, "latest"] -> -32602 */
    ADR_PAGE(x0, s_req_fh_zero)
    ADD_PAGEOFF(x0, s_req_fh_zero)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    ADR_PAGE(x1, s_exp_err_invp)
    ADD_PAGEOFF(x1, s_exp_err_invp)
    bl      extt_resp_has
    cbz     x0, .Lt3_fail
    /* 17 percentiles -> -32602 */
    ADR_PAGE(x0, s_req_fh_17p)
    ADD_PAGEOFF(x0, s_req_fh_17p)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    ADR_PAGE(x1, s_exp_err_invp)
    ADD_PAGEOFF(x1, s_exp_err_invp)
    bl      extt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_ethrpc_ext_fee_history

/* ============================================================================
 * Test 4: JSON-RPC 2.0 Batching (mixed, HTTP, errors, 65-item limit) + PRNG Fuzz
 * ============================================================================ */
FN_BEGIN mako_test_ethrpc_ext_batch_and_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #64
    bl      extt_setup_chain
    /* 1. 4-item mixed batch: chainId + syncing + blobBaseFee + unknown method. */
    ADR_PAGE(x0, s_req_batch_4)
    ADD_PAGEOFF(x0, s_req_batch_4)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt4_fail
    mov     x19, x0
    ADR_PAGE(x1, g_xt_resp)
    ADD_PAGEOFF(x1, g_xt_resp)
    ldrb    w2, [x1]
    cmp     w2, #91                         /* '[' */
    b.ne    .Lt4_fail
    sub     x3, x19, #1
    ldrb    w2, [x1, x3]
    cmp     w2, #93                         /* ']' */
    b.ne    .Lt4_fail
    ADR_PAGE(x1, s_exp_0x2105)
    ADD_PAGEOFF(x1, s_exp_0x2105)
    bl      extt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_false)
    ADD_PAGEOFF(x1, s_exp_false)
    bl      extt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_err_mnf)
    ADD_PAGEOFF(x1, s_exp_err_mnf)
    bl      extt_resp_has
    cbz     x0, .Lt4_fail
    /* 2. Empty batch [] -> -32600. */
    ADR_PAGE(x0, s_req_batch_empty)
    ADD_PAGEOFF(x0, s_req_batch_empty)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt4_fail
    ADR_PAGE(x1, s_exp_err_invr)
    ADD_PAGEOFF(x1, s_exp_err_invr)
    bl      extt_resp_has
    cbz     x0, .Lt4_fail
    /* 3. Malformed batch -> -32700 (clean single error JSON, starts with '{'). */
    ADR_PAGE(x0, s_req_batch_bad)
    ADD_PAGEOFF(x0, s_req_batch_bad)
    bl      extt_call_rpc
    tbnz    x0, #63, .Lt4_fail
    mov     x19, x0
    ADR_PAGE(x1, g_xt_resp)
    ADD_PAGEOFF(x1, g_xt_resp)
    ldrb    w2, [x1]
    cmp     w2, #123                        /* '{' */
    b.ne    .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_err_parse)
    ADD_PAGEOFF(x1, s_exp_err_parse)
    bl      extt_resp_has
    cbz     x0, .Lt4_fail
    /* 4. 65-item batch -> -32005 (ETH_ERR_LIMIT_EXCEEDED). */
    ADR_PAGE(x20, g_xt_big_batch)
    ADD_PAGEOFF(x20, g_xt_big_batch)
    mov     x0, sp
    mov     x1, x20
    movz    x2, #8192
    bl      SYM(mako_json_w_init)
    mov     x0, sp
    mov     x1, #91
    bl      SYM(mako_json_w_byte)
    mov     x21, #0
.Lt4_b65:
    cmp     x21, #65
    b.hs    .Lt4_b65_end
    cbz     x21, .Lt4_b65_item
    mov     x0, sp
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
.Lt4_b65_item:
    mov     x0, sp
    ADR_PAGE(x1, s_req_syncing)
    ADD_PAGEOFF(x1, s_req_syncing)
    mov     x2, #47
    bl      SYM(mako_json_w_raw)
    add     x21, x21, #1
    b       .Lt4_b65
.Lt4_b65_end:
    mov     x0, sp
    mov     x1, #93
    bl      SYM(mako_json_w_byte)
    ADR_PAGE(x0, g_xt_srv)
    ADD_PAGEOFF(x0, g_xt_srv)
    mov     x1, x20
    ldr     x2, [sp, #JSON_W_LEN]
    ADR_PAGE(x3, g_xt_resp)
    ADD_PAGEOFF(x3, g_xt_resp)
    movz    x4, #8192
    ADR_PAGE(x5, g_xt_tmp)
    ADD_PAGEOFF(x5, g_xt_tmp)
    movz    x6, #4096
    bl      SYM(mako_ethrpc_handle_rpc)
    tbnz    x0, #63, .Lt4_fail
    ADR_PAGE(x1, s_exp_err_lim)
    ADD_PAGEOFF(x1, s_exp_err_lim)
    bl      extt_resp_has
    cbz     x0, .Lt4_fail
    /* 5. HTTP POST batch end-to-end via mako_ethrpc_handle_http. */
    ADR_PAGE(x0, s_http_batch)
    ADD_PAGEOFF(x0, s_http_batch)
    bl      extt_cstrlen
    mov     x2, x0
    ADR_PAGE(x0, g_xt_srv)
    ADD_PAGEOFF(x0, g_xt_srv)
    ADR_PAGE(x1, s_http_batch)
    ADD_PAGEOFF(x1, s_http_batch)
    ADR_PAGE(x3, g_xt_resp)
    ADD_PAGEOFF(x3, g_xt_resp)
    movz    x4, #8192
    ADR_PAGE(x5, g_xt_tmp)
    ADD_PAGEOFF(x5, g_xt_tmp)
    movz    x6, #4096
    bl      SYM(mako_ethrpc_handle_http)
    tbnz    x0, #63, .Lt4_fail
    mov     x19, x0
    ADR_PAGE(x1, s_exp_http_200)
    ADD_PAGEOFF(x1, s_exp_http_200)
    bl      extt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, s_exp_0x44)
    ADD_PAGEOFF(x1, s_exp_0x44)
    bl      extt_resp_has
    cbz     x0, .Lt4_fail
    /* 6. Deterministic PRNG fuzz (128 iters): write_ratio_4dp + parse_u64_flex. */
    add     x20, sp, #32                    /* prng state at sp+32 */
    movz    x8, #0x1337
    str     x8, [x20]
    mov     x21, #0
.Lt4_fuzz:
    cmp     x21, #128
    b.hs    .Lt4_ok
    mov     x0, x20
    bl      SYM(mako_prng_next)
    mov     x22, x0                         /* gas_used */
    mov     x0, x20
    bl      SYM(mako_prng_next)
    mov     x23, x0                         /* gas_limit */
    mov     x0, sp
    ADR_PAGE(x1, g_xt_tmp)
    ADD_PAGEOFF(x1, g_xt_tmp)
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    mov     x0, sp
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_ethrpc_write_ratio_4dp)
    cbnz    x0, .Lt4_fail
    ldr     x24, [sp, #JSON_W_LEN]
    ADR_PAGE(x8, g_xt_tmp)
    ADD_PAGEOFF(x8, g_xt_tmp)
    cbz     x23, .Lt4_fz_zero
    cbz     x22, .Lt4_fz_zero
    cmp     x22, x23
    b.hs    .Lt4_fz_one
    cmp     x24, #6
    b.ne    .Lt4_fail
    ldrb    w9, [x8, #0]
    cmp     w9, #48                         /* '0' */
    b.ne    .Lt4_fail
    ldrb    w9, [x8, #1]
    cmp     w9, #46                         /* '.' */
    b.ne    .Lt4_fail
    b       .Lt4_fz_u64
.Lt4_fz_zero:
    cmp     x24, #1
    b.ne    .Lt4_fail
    ldrb    w9, [x8, #0]
    cmp     w9, #48
    b.ne    .Lt4_fail
    b       .Lt4_fz_u64
.Lt4_fz_one:
    cmp     x24, #1
    b.ne    .Lt4_fail
    ldrb    w9, [x8, #0]
    cmp     w9, #49
    b.ne    .Lt4_fail
.Lt4_fz_u64:
    /* Round-trip hex u64 via mako_json_w_hex_u64 -> mako_ethrpc_parse_u64_flex. */
    mov     x0, sp
    ADR_PAGE(x1, g_xt_tmp)
    ADD_PAGEOFF(x1, g_xt_tmp)
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    mov     x0, sp
    mov     x1, x22
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x0, g_xt_tmp)
    ADD_PAGEOFF(x0, g_xt_tmp)
    ldr     x1, [sp, #JSON_W_LEN]
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_u64_flex)
    cbnz    x0, .Lt4_fail
    ldr     x9, [sp, #48]
    cmp     x9, x22
    b.ne    .Lt4_fail
    add     x21, x21, #1
    b       .Lt4_fuzz
.Lt4_ok:
    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #1
.Lt4_ret:
    add     sp, sp, #64
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_ethrpc_ext_batch_and_fuzz

/* ============================================================================
 * Test Vectors & Static Arenas
 * ============================================================================ */
SECTION_RODATA
s_req_syncing:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_syncing\"}"
s_req_blob_bf:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_blobBaseFee\"}"
s_req_proto:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_protocolVersion\"}"
s_req_listen:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"net_listening\"}"
s_req_txcn_latest:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_getBlockTransactionCountByNumber\","
    .asciz "\"params\":[\"latest\"]}"
s_req_txcn_miss:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_getBlockTransactionCountByNumber\","
    .asciz "\"params\":[\"0x99\"]}"
s_req_txch_b1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_getBlockTransactionCountByHash\","
    .asciz "\"params\":[\"0x1111111111111111111111111111111111111111111111111111111111111111\"]}"
s_req_rcpts_b1:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"eth_getBlockReceipts\",\"params\":[\"0x1\"]}"
s_req_rcpts_h1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_getBlockReceipts\","
    .asciz "\"params\":[\"0x1111111111111111111111111111111111111111111111111111111111111111\"]}"
s_req_rcpts_b0:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"eth_getBlockReceipts\","
    .asciz "\"params\":[\"0x0\"]}"
s_req_rcpts_miss:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"eth_getBlockReceipts\","
    .asciz "\"params\":[\"0x99\"]}"
s_req_fh_2:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"eth_feeHistory\",\"params\":[2,\"latest\"]}"
s_req_fh_rew:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"eth_feeHistory\","
    .asciz "\"params\":[\"0x10\",\"latest\",[25,50,75]]}"
s_req_fh_null:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"eth_feeHistory\","
    .asciz "\"params\":[1,\"0x1\",null]}"
s_req_fh_zero:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":15,\"method\":\"eth_feeHistory\",\"params\":[0,\"latest\"]}"
s_req_fh_17p:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":16,\"method\":\"eth_feeHistory\","
    .asciz "\"params\":[1,\"latest\",[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17]]}"
s_req_batch_4:
    .ascii "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\"},"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_syncing\"},"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_blobBaseFee\"},"
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_doesNotExist\"}]"
s_req_batch_empty:
    .asciz "[]"
s_req_batch_bad:
    .asciz "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\","
s_http_batch:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 107\r\n\r\n"
    .ascii "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_protocolVersion\"},"
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"net_listening\"}]"

s_exp_false:      .asciz "\"result\":false"
s_exp_true:       .asciz "\"result\":true"
s_exp_0x1:        .asciz "\"result\":\"0x1\""
s_exp_0x2:        .asciz "\"result\":\"0x2\""
s_exp_0x3:        .asciz "\"result\":\"0x3\""
s_exp_0x44:       .asciz "\"result\":\"0x44\""
s_exp_0x2105:     .asciz "\"result\":\"0x2105\""
s_exp_null:       .asciz "\"result\":null"
s_exp_empty_arr:  .asciz "\"result\":[]"
s_exp_tx_a1:      .asciz "0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
s_exp_tx_a2:      .asciz "0xa2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
s_exp_tx_b1:      .asciz "0xb1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
s_exp_fh_2:
    .ascii "{\"oldestBlock\":\"0x1\","
    .ascii "\"baseFeePerGas\":[\"0x3b9aca00\",\"0x3b9aca00\",\"0x3ccbf700\"],"
    .ascii "\"gasUsedRatio\":[0.5000,1],"
    .ascii "\"baseFeePerBlobGas\":[\"0x1\",\"0x1\",\"0x1\"],"
    .asciz "\"blobGasUsedRatio\":[0,0]}"
s_exp_fh_old0:    .asciz "\"oldestBlock\":\"0x0\""
s_exp_fh_rew_k:   .asciz "\"reward\":"
s_exp_fh_rew_v:   .asciz "\"reward\":[[\"0xf4240\",\"0xf4240\",\"0xf4240\"]"
s_exp_fh_r05:     .asciz "\"gasUsedRatio\":[0.5000]"
s_exp_err_parse:  .asciz "-32700"
s_exp_err_invr:   .asciz "-32600"
s_exp_err_mnf:    .asciz "-32601"
s_exp_err_invp:   .asciz "-32602"
s_exp_err_lim:    .asciz "-32005"
s_exp_http_200:   .asciz "HTTP/1.1 200 OK"

.bss
.p2align 4
g_xt_srv:         .skip ETHS_SIZE
g_xt_blks:        .skip 8 * ETH_BLK_SIZE
g_xt_rcpts:       .skip 8 * ETH_RCPT_SIZE
g_xt_txh:         .skip 16 * 32
g_xt_hdr:         .skip HDR_SIZE
g_xt_rcpt_tmp:    .skip ETH_RCPT_SIZE
g_xt_h0:          .skip 32
g_xt_h1:          .skip 32
g_xt_h2:          .skip 32
g_xt_txs:         .skip 96
g_xt_resp:        .skip 8192
g_xt_tmp:         .skip 4096
g_xt_big_batch:   .skip 8192
