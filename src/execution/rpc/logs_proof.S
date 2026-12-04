/* Extended Ethereum JSON-RPC 2.0 Phase 2 (pure AArch64 assembly):
 *   - web3_sha3      (MID 25): Keccak-256 over hex-encoded byte payload
 *   - net_peerCount  (MID 26): connected peer count hex quantity
 *   - eth_getLogs    (MID 27): EIP-234 blockHash & fromBlock..toBlock address/topic log filter
 *   - eth_getProof   (MID 28): EIP-1186 Merkle Patricia Trie account + multi-slot storage proofs
 * Zero .rodata (literals in rpc_strings.S), zero heap allocation, TigerStyle bounded loops. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc.inc"

.text

/* ============================================================================
 * Group A -- Extension State Binding, Routing & Simple Methods (MIDs 25..26)
 * ============================================================================ */

/* 1. void mako_ethrpc_bind_ext(MakoEthRpcServer *srv, MakoEthRpcExt *ext). */
FN_BEGIN mako_ethrpc_bind_ext
    str     x1, [x0, #ETHS_EXT]
    ret
FN_END mako_ethrpc_bind_ext

/* 2. void mako_ethrpc_ext_init(MakoEthRpcExt *ext, MakoEthLogRec *logs, u64 log_cap,
 *                              u8 *log_data, u64 log_data_cap). */
FN_BEGIN mako_ethrpc_ext_init
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x1, #ETHEXT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    stp     x1, x2, [x0, #ETHEXT_LOGS]
    stp     x3, x4, [x0, #ETHEXT_LOG_DATA]
    ret
FN_END mako_ethrpc_ext_init

/* 3. void mako_ethrpc_ext_bind_proof(MakoEthRpcExt *ext, const MakoStateRootScratch *sr,
 *                                    Slice *pnodes, u64 max_nodes, u8 *arena, u64 arena_cap). */
FN_BEGIN mako_ethrpc_ext_bind_proof
    str     x1, [x0, #ETHEXT_PROOF_SR]
    stp     x2, x3, [x0, #ETHEXT_PROOF_NODES]
    stp     x4, x5, [x0, #ETHEXT_PROOF_ARENA]
    ret
FN_END mako_ethrpc_ext_bind_proof

/* 4. void mako_ethrpc_ext_set_peers(MakoEthRpcExt *ext, u64 peer_count). */
FN_BEGIN mako_ethrpc_ext_set_peers
    str     x1, [x0, #ETHEXT_PEER_COUNT]
    ret
FN_END mako_ethrpc_ext_set_peers

/* 5. u64 mako_ethrpc_route_ext2(const u8 *name, u64 len) -> ETH_MID_* (25..28) or 0. */
FN_BEGIN mako_ethrpc_route_ext2
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_web3_sha3))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_web3_sha3))
    mov     x3, #9
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx2_25
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_net_peers))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_net_peers))
    mov     x3, #13
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx2_26
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_get_logs))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_get_logs))
    mov     x3, #11
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx2_27
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_get_proof))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_get_proof))
    mov     x3, #12
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrx2_28
    mov     x0, #0
    b       .Lrx2_ret
.Lrx2_25:
    mov     x0, #ETH_MID_WEB3_SHA3
    b       .Lrx2_ret
.Lrx2_26:
    mov     x0, #ETH_MID_NET_PEER_COUNT
    b       .Lrx2_ret
.Lrx2_27:
    mov     x0, #ETH_MID_GET_LOGS
    b       .Lrx2_ret
.Lrx2_28:
    mov     x0, #ETH_MID_GET_PROOF
.Lrx2_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_route_ext2

/* 6. u64 mako_ethrpc_get_peer_count(const MakoEthRpcServer *srv) -> peer count (0 if unbound). */
FN_BEGIN mako_ethrpc_get_peer_count
    ldr     x1, [x0, #ETHS_EXT]
    cbz     x1, .Lgpc_zero
    ldr     x0, [x1, #ETHEXT_PEER_COUNT]
    ret
.Lgpc_zero:
    mov     x0, #0
    ret
FN_END mako_ethrpc_get_peer_count

/* 7. i64 mako_ethrpc_handle_net_peer_count(const MakoEthRpcServer *srv, MakoJsonWriter *out)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ethrpc_handle_net_peer_count
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1
    bl      SYM(mako_ethrpc_get_peer_count)
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_json_w_hex_u64)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_handle_net_peer_count

/* 8. i64 mako_ethrpc_handle_web3_sha3(const MakoEthRpcServer *srv, const u8 *params, u64 plen,
 *                                     MakoJsonWriter *out) -> MAKO_OK or RPC/ETH err. */
FN_BEGIN mako_ethrpc_handle_web3_sha3
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#0]=cur, [sp,#8]=off, [sp,#16]=len, [sp,#32..63]=digest[32] */
    sub     sp, sp, #64
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lws_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lws_ret
    ldp     x2, x3, [x19, #ETHS_SCRATCH]
    cbz     x2, .Lws_internal
    ldp     x4, x1, [sp, #8]
    add     x0, x20, x4
    bl      SYM(mako_exec_eng_parse_hex_bytes_q)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.eq    .Lws_limit
    tbnz    x0, #63, .Lws_inv
    mov     x2, x0
    ldr     x1, [x19, #ETHS_SCRATCH]
    add     x0, sp, #32
    bl      SYM(mako_keccak256)
    mov     x0, x22
    add     x1, sp, #32
    mov     x2, #32
    bl      SYM(mako_ethrpc_write_hex_bytes)
    b       .Lws_ret
.Lws_limit:
    movn    x0, #0x7d04                     /* ETH_ERR_LIMIT_EXCEEDED (-32005) */
    b       .Lws_ret
.Lws_internal:
    movn    x0, #0x7f5a                     /* RPC_ERR_INTERNAL (-32603) */
    b       .Lws_ret
.Lws_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lws_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_web3_sha3

/* ============================================================================
 * Group B -- Log Storage & eth_getLogs (EIP-234, MID 27)
 * ============================================================================ */

/* 9. MakoEthLogRec *mako_ethrpc_alloc_log_slot(MakoEthRpcServer *srv, MakoEthRpcExt **ext_out,
 *                                              u64 *idx_out) -> slot ptr or 0 if unbound/full. */
FN_BEGIN mako_ethrpc_alloc_log_slot
    ldr     x3, [x0, #ETHS_EXT]
    cbz     x3, .Lals_null
    ldp     x4, x5, [x3, #ETHEXT_LOGS]      /* x4=logs, x5=cap */
    cbz     x4, .Lals_null
    ldr     x6, [x3, #ETHEXT_LOG_LEN]
    mov     x7, #ETH_RPC_MAX_LOGS
    cmp     x5, x7
    csel    x5, x5, x7, lo                  /* eff_cap = min(cap, 256) */
    cmp     x6, x5
    b.hs    .Lals_null
    mov     x7, #ETH_LOG_SIZE
    madd    x0, x6, x7, x4
    str     x3, [x1]
    str     x6, [x2]
    ret
.Lals_null:
    mov     x0, #0
    ret
FN_END mako_ethrpc_alloc_log_slot

/* 10. void mako_ethrpc_copy_log_data(MakoEthRpcExt *ext, MakoEthLogRec *dst).
 * Copies log payload bytes into ext->log_data arena if bound and space allows. */
FN_BEGIN mako_ethrpc_copy_log_data
    ldp     x2, x3, [x1, #LOG_DATA]         /* x2=src_ptr, x3=src_len */
    cbz     x2, .Lcld_fast
    cbz     x3, .Lcld_fast
    ldp     x4, x5, [x0, #ETHEXT_LOG_DATA]  /* x4=arena, x5=cap */
    ldr     x6, [x0, #ETHEXT_LOG_DATA_USED]
    cbz     x4, .Lcld_fast
    cmp     x6, x5
    b.hi    .Lcld_fast
    sub     x7, x5, x6
    cmp     x3, x7
    b.hi    .Lcld_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* ext */
    mov     x20, x1                         /* dst */
    add     x21, x4, x6                     /* dst_data = arena + used */
    add     x22, x6, x3                     /* new_used */
    mov     x0, x21
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x2, [x1, #LOG_DATA]
    str     x3, [x0, #ETHEXT_LOG_DATA_USED]
.Lcld_fast:
    ret
FN_END mako_ethrpc_copy_log_data

/* 11. i64 mako_ethrpc_store_log(MakoEthRpcServer *srv, const MakoEthLogRec *rec)
 *       -> stored log index (>= 0) or MAKO_ERR_FULL. */
FN_BEGIN mako_ethrpc_store_log
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=ext, [sp,#56]=idx */
    mov     x19, x1                         /* rec */
    add     x1, sp, #48
    add     x2, sp, #56
    bl      SYM(mako_ethrpc_alloc_log_slot)
    cbz     x0, .Lsl_full
    mov     x20, x0                         /* dst slot */
    ldr     x21, [sp, #48]                  /* ext */
    ldr     x22, [sp, #56]                  /* idx */
    mov     x1, x19
    mov     x2, #ETH_LOG_SIZE
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_ethrpc_copy_log_data)
    mov     x3, x20                         /* dst */
    mov     x4, x21                         /* ext */
    mov     x0, x22                         /* idx */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ldr     x5, [x3, #ETH_LOG_FLAGS]
    orr     x5, x5, #ETH_LOG_F_VALID
    str     x5, [x3, #ETH_LOG_FLAGS]
    add     x6, x0, #1
    str     x6, [x4, #ETHEXT_LOG_LEN]
    ret
.Lsl_full:
    mov     x0, #MAKO_ERR_FULL
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_store_log

/* 12. u64 mako_ethrpc_log_count(const MakoEthRpcServer *srv) -> bounded count (0..256). */
FN_BEGIN mako_ethrpc_log_count
    ldr     x1, [x0, #ETHS_EXT]
    cbz     x1, .Llc_zero
    ldp     x2, x3, [x1, #ETHEXT_LOGS]      /* x2=logs, x3=cap */
    cbz     x2, .Llc_zero
    ldr     x4, [x1, #ETHEXT_LOG_LEN]
    mov     x5, #ETH_RPC_MAX_LOGS
    cmp     x3, x5
    csel    x3, x3, x5, lo
    cmp     x4, x3
    csel    x0, x4, x3, lo
    ret
.Llc_zero:
    mov     x0, #0
    ret
FN_END mako_ethrpc_log_count

/* 13. const MakoEthLogRec *mako_ethrpc_log_slot(const MakoEthRpcServer *srv, u64 idx)
 *       -> slot ptr or 0 if unbound / out of bounds. */
FN_BEGIN mako_ethrpc_log_slot
    ldr     x2, [x0, #ETHS_EXT]
    cbz     x2, .Lls_null
    ldp     x3, x4, [x2, #ETHEXT_LOGS]
    cbz     x3, .Lls_null
    ldr     x5, [x2, #ETHEXT_LOG_LEN]
    mov     x6, #ETH_RPC_MAX_LOGS
    cmp     x4, x6
    csel    x4, x4, x6, lo
    cmp     x5, x4
    csel    x5, x5, x4, lo
    cmp     x1, x5
    b.hs    .Lls_null
    mov     x6, #ETH_LOG_SIZE
    madd    x0, x1, x6, x3
    ret
.Lls_null:
    mov     x0, #0
    ret
FN_END mako_ethrpc_log_slot

/* 14. u64 mako_ethrpc_blk_num_at(const MakoEthRpcServer *srv, u64 idx)
 *       -> blocks[idx].hdr.number or 0 if unbound / out of range. */
FN_BEGIN mako_ethrpc_blk_num_at
    ldr     x2, [x0, #ETHS_BLOCKS]
    cbz     x2, .Lbna_zero
    ldr     x3, [x0, #ETHS_BLOCK_LEN]
    cmp     x1, x3
    b.hs    .Lbna_zero
    mov     x4, #ETH_BLK_SIZE
    madd    x5, x1, x4, x2
    ldr     x0, [x5, #HDR_NUMBER]
    ret
.Lbna_zero:
    mov     x0, #0
    ret
FN_END mako_ethrpc_blk_num_at

/* 15. void mako_ethrpc_tag_nums(const MakoEthRpcServer *srv, u64 *latest_out,
 *                               u64 *safe_out, u64 *fin_out). */
FN_BEGIN mako_ethrpc_tag_nums
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ldr     x1, [x19, #ETHS_HEAD_IDX]
    bl      SYM(mako_ethrpc_blk_num_at)
    mov     x23, x0
    mov     x0, x19
    ldr     x1, [x19, #ETHS_SAFE_IDX]
    bl      SYM(mako_ethrpc_blk_num_at)
    mov     x24, x0
    mov     x0, x19
    ldr     x1, [x19, #ETHS_FIN_IDX]
    bl      SYM(mako_ethrpc_blk_num_at)
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x4, [x1]
    str     x5, [x2]
    str     x0, [x3]
    ret
FN_END mako_ethrpc_tag_nums

/* 16. i64 mako_ethrpc_write_log_topics(MakoJsonWriter *w, const MakoEthLogRec *rec)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits ,"topics":["0x...",...]. */
FN_BEGIN mako_ethrpc_write_log_topics
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, SYM(mako_ethrpc_s_topics))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_topics))
    mov     x2, #6
    mov     x3, #1
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwlt_ret
    mov     x0, x19
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwlt_ret
    ldr     x21, [x20, #LOG_NUM_TOPICS]
    mov     x2, #FLT_MAX_TOPIC_POS
    cmp     x21, x2
    csel    x21, x21, x2, lo                /* cnt = min(num_topics, 4) */
    mov     x22, #0
.Lwlt_loop:
    cmp     x22, x21
    b.hs    .Lwlt_close
    cbz     x22, .Lwlt_item
    mov     x0, x19
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwlt_ret
.Lwlt_item:
    mov     x0, x19
    add     x1, x20, #LOG_TOPICS
    add     x1, x1, x22, lsl #5
    mov     x2, #32
    bl      SYM(mako_ethrpc_write_hex_bytes)
    cbnz    x0, .Lwlt_ret
    add     x22, x22, #1
    b       .Lwlt_loop
.Lwlt_close:
    mov     x0, x19
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
.Lwlt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_write_log_topics

/* 17. i64 mako_ethrpc_write_log_p1(MakoJsonWriter *w, const MakoEthLogRec *rec)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits {"address":"0x...","topics":[...],"data":"0x...". */
FN_BEGIN mako_ethrpc_write_log_p1
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #123                        /* '{' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwlp1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_address))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_address))
    mov     x2, #7
    add     x3, x20, #LOG_ADDR
    mov     x4, #20
    mov     x5, #0
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwlp1_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_write_log_topics)
    cbnz    x0, .Lwlp1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_data))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_data))
    mov     x2, #4
    ldp     x3, x4, [x20, #LOG_DATA]
    cmp     x3, #0
    csel    x4, x4, xzr, ne                 /* ptr == 0 => len = 0 ("0x") */
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
.Lwlp1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_log_p1

/* 18. i64 mako_ethrpc_write_log_rec(MakoJsonWriter *w, const MakoEthLogRec *rec)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits full EIP-1474 Ethereum log JSON object. */
FN_BEGIN mako_ethrpc_write_log_rec
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_ethrpc_write_log_p1)
    cbnz    x0, .Lwlr_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_blk_num))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_blk_num))
    mov     x2, #11
    ldr     x3, [x20, #ETH_LOG_BLK_NUM]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwlr_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_tx_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_tx_hash))
    mov     x2, #15
    add     x3, x20, #ETH_LOG_TX_HASH
    mov     x4, #32
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwlr_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_tx_index))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_tx_index))
    mov     x2, #16
    ldr     x3, [x20, #ETH_LOG_TX_INDEX]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwlr_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_blk_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_blk_hash))
    mov     x2, #9
    add     x3, x20, #ETH_LOG_BLK_HASH
    mov     x4, #32
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwlr_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_log_index))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_log_index))
    mov     x2, #8
    ldr     x3, [x20, #ETH_LOG_LOG_INDEX]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwlr_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_removed))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_removed))
    mov     x2, #7
    mov     x3, #1
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwlr_ret
    ldr     x3, [x20, #ETH_LOG_FLAGS]
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_false))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_false))
    mov     x2, #5
    tbz     x3, #1, .Lwlr_bool              /* ETH_LOG_F_REMOVED (bit 1) */
    ADR_PAGE(x1, SYM(mako_ethrpc_s_true))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_true))
    mov     x2, #4
.Lwlr_bool:
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwlr_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lwlr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_log_rec

/* 19. u64 mako_ethrpc_log_matches_blk(const MakoLogFilter *flt, const MakoEthLogRec *rec,
 *                                     u64 from_blk, u64 to_blk) -> 1 or 0. */
FN_BEGIN mako_ethrpc_log_matches_blk
    ldr     x4, [x1, #ETH_LOG_FLAGS]
    tbz     x4, #0, .Llmb_no                /* ETH_LOG_F_VALID */
    ldr     x5, [x0, #FLT_FLAGS]
    tbnz    x5, #2, .Llmb_hash              /* FLT_FLAG_HAS_BLOCK_HASH */
    ldr     x6, [x1, #ETH_LOG_BLK_NUM]
    cmp     x6, x2
    b.lo    .Llmb_no
    cmp     x6, x3
    b.hi    .Llmb_no
    mov     x0, #1
    ret
.Llmb_hash:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x2, x0, #FLT_BLOCK_HASH
    add     x0, x1, #ETH_LOG_BLK_HASH
    mov     x1, x2
    bl      SYM(mako_trie_eq32)
    ldp     x29, x30, [sp], #16
    ret
.Llmb_no:
    mov     x0, #0
    ret
FN_END mako_ethrpc_log_matches_blk

/* 20. i64 mako_ethrpc_emit_filtered_logs(const MakoEthRpcServer *srv, const MakoLogFilter *flt,
 *                                        u64 from_blk, u64 to_blk, MakoJsonWriter *out)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ethrpc_emit_filtered_logs
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, xzr, [sp, #80]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* flt */
    mov     x21, x2                         /* from_blk */
    mov     x22, x3                         /* to_blk */
    mov     x23, x4                         /* out */
    mov     x0, x23
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lefl_ret
    mov     x0, x19
    bl      SYM(mako_ethrpc_log_count)
    mov     x24, x0                         /* n <= 256 */
    mov     x25, #0                         /* i */
    mov     x26, #0                         /* emitted */
.Lefl_loop:
    cmp     x25, x24
    b.hs    .Lefl_close
    mov     x0, x19
    mov     x1, x25
    bl      SYM(mako_ethrpc_log_slot)
    cbz     x0, .Lefl_next
    mov     x27, x0                         /* rec */
    mov     x0, x20
    mov     x1, x27
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_ethrpc_log_matches_blk)
    cbz     x0, .Lefl_next
    mov     x0, x20
    mov     x1, x27
    bl      SYM(mako_flt_matches_log)
    cbz     x0, .Lefl_next
    cbz     x26, .Lefl_write
    mov     x0, x23
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lefl_ret
.Lefl_write:
    mov     x0, x23
    mov     x1, x27
    bl      SYM(mako_ethrpc_write_log_rec)
    cbnz    x0, .Lefl_ret
    add     x26, x26, #1
.Lefl_next:
    add     x25, x25, #1
    b       .Lefl_loop
.Lefl_close:
    mov     x0, x23
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
.Lefl_ret:
    ldp     x27, xzr, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_ethrpc_emit_filtered_logs

/* 21. i64 mako_ethrpc_resolve_log_filter(const MakoEthRpcServer *srv, const MakoLogFilter *flt,
 *                                        u64 *from_out, u64 *to_out) -> MAKO_OK or RPC/ETH err. */
FN_BEGIN mako_ethrpc_resolve_log_filter
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=latest, [sp,#56]=safe, [sp,#64]=fin */
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* flt */
    mov     x21, x2                         /* from_out */
    mov     x22, x3                         /* to_out */
    ldr     x4, [x20, #FLT_FLAGS]
    tbnz    x4, #2, .Lrlf_hash              /* FLT_FLAG_HAS_BLOCK_HASH */
    add     x1, sp, #48
    add     x2, sp, #56
    add     x3, sp, #64
    bl      SYM(mako_ethrpc_tag_nums)
    mov     x0, x20
    ldr     x1, [sp, #48]
    ldr     x2, [sp, #56]
    ldr     x3, [sp, #64]
    mov     x4, #ETH_RPC_MAX_LOG_RANGE
    mov     x5, x21
    mov     x6, x22
    bl      SYM(mako_flt_resolve_range)
    cbz     x0, .Lrlf_ret
    cmp     x0, #MAKO_ERR_BOUNDS
    b.eq    .Lrlf_limit
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
    b       .Lrlf_ret
.Lrlf_hash:
    add     x1, x20, #FLT_BLOCK_HASH
    bl      SYM(mako_ethrpc_find_block_by_hash)
    tbnz    x0, #63, .Lrlf_nf
    mov     x1, x21
    mov     x2, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     xzr, [x1]
    str     xzr, [x2]
    mov     x0, #MAKO_OK
    ret
.Lrlf_nf:
    movn    x0, #0x7d00                     /* ETH_ERR_RESOURCE_NOT_FOUND (-32001) */
    b       .Lrlf_ret
.Lrlf_limit:
    movn    x0, #0x7d04                     /* ETH_ERR_LIMIT_EXCEEDED (-32005) */
.Lrlf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_resolve_log_filter

/* 22. i64 mako_ethrpc_handle_get_logs(const MakoEthRpcServer *srv, const u8 *params, u64 plen,
 *                                     MakoJsonWriter *out) -> MAKO_OK or RPC/ETH err. */
FN_BEGIN mako_ethrpc_handle_get_logs
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#0..1519]=MakoLogFilter, +1520=cur, +1528=off, +1536=len, +1544=from, +1552=to */
    sub     sp, sp, #1568
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #1520
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhgl_ret
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #1520
    add     x3, sp, #1528
    add     x4, sp, #1536
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhgl_ret
    ldr     x3, [sp, #1528]
    ldr     x1, [sp, #1536]
    add     x0, x20, x3
    mov     x2, sp
    bl      SYM(mako_flt_parse_json)
    cmp     x0, #MAKO_ERR_FULL
    b.eq    .Lhgl_limit
    cbnz    x0, .Lhgl_inv
    mov     x0, x19
    mov     x1, sp
    add     x2, sp, #1544
    add     x3, sp, #1552
    bl      SYM(mako_ethrpc_resolve_log_filter)
    cbnz    x0, .Lhgl_ret
    mov     x0, x19
    mov     x1, sp
    ldr     x2, [sp, #1544]
    ldr     x3, [sp, #1552]
    mov     x4, x22
    bl      SYM(mako_ethrpc_emit_filtered_logs)
    b       .Lhgl_ret
.Lhgl_limit:
    movn    x0, #0x7d04                     /* ETH_ERR_LIMIT_EXCEEDED (-32005) */
    b       .Lhgl_ret
.Lhgl_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lhgl_ret:
    add     sp, sp, #1568
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_logs

/* ============================================================================
 * Group C -- EIP-1186 eth_getProof Over Live StateDB & MPT Proofs (MID 28)
 * ============================================================================ */

/* 23. i64 mako_ethrpc_parse_stor_key_q(const u8 *tok, u64 len, U256 *out) -> MAKO_OK or -1.
 * Accepts either 32-byte zero-padded DATA hash ("0x" + 64 hex) or minimal QUANTITY ("0x..."). */
FN_BEGIN mako_ethrpc_parse_stor_key_q
    cmp     x1, #68
    b.eq    .Lpsk_b256
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_ethrpc_parse_u256_q)
    ldp     x29, x30, [sp], #16
    ret
.Lpsk_b256:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..63]=be[32] */
    mov     x19, x2
    add     x2, sp, #32
    bl      SYM(mako_ethrpc_parse_b256_q)
    cbnz    x0, .Lpsk_ret
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_u256_from_be)
    mov     x0, #MAKO_OK
.Lpsk_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_parse_stor_key_q

/* 24. i64 mako_ethrpc_parse_proof_keys(const u8 *tok, u64 len, U256 *keys, u64 max_keys,
 *                                      u64 *cnt_out) -> MAKO_OK, INVALID_PARAMS, or LIMIT. */
FN_BEGIN mako_ethrpc_parse_proof_keys
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=cur, [sp,#72]=off, [sp,#80]=elen */
    mov     x19, x0                         /* tok */
    mov     x20, x1                         /* len */
    mov     x21, x2                         /* keys */
    mov     x5, #ETH_RPC_MAX_PROOF_KEYS
    cmp     x3, x5
    csel    x22, x3, x5, lo                 /* eff_max = min(max_keys, 16) */
    mov     x23, x4                         /* cnt_out */
    mov     x24, #0                         /* cnt */
    mov     x2, x1
    mov     x1, #0
    add     x3, sp, #64
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lppk_inv
.Lppk_loop:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_json_arr_next)
    tbnz    x0, #63, .Lppk_inv
    cbz     x0, .Lppk_ok
    cmp     x24, x22
    b.hs    .Lppk_limit
    ldr     x3, [sp, #72]
    ldr     x1, [sp, #80]
    add     x0, x19, x3
    add     x2, x21, x24, lsl #5
    bl      SYM(mako_ethrpc_parse_stor_key_q)
    cbnz    x0, .Lppk_inv
    add     x24, x24, #1
    b       .Lppk_loop
.Lppk_ok:
    mov     x1, x23
    mov     x2, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lppk_limit:
    movn    x0, #0x7d04                     /* ETH_ERR_LIMIT_EXCEEDED (-32005) */
    b       .Lppk_ret
.Lppk_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lppk_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_ethrpc_parse_proof_keys

/* 25. i64 mako_ethrpc_parse_proof_params(const u8 *params, u64 plen, u8 addr_out[20],
 *                                        U256 *keys_out, u64 *cnt_out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_parse_proof_params
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#0]=cur, [sp,#8]=off, [sp,#16]=len, [sp,#24..39]=MakoEthBlockTag */
    sub     sp, sp, #48
    mov     x19, x0                         /* params */
    mov     x20, x1                         /* plen */
    mov     x21, x2                         /* addr_out */
    mov     x22, x3                         /* keys_out */
    mov     x23, x4                         /* cnt_out */
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lppp_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lppp_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x19, x3
    mov     x2, x21
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lppp_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lppp_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x19, x3
    mov     x2, x22
    mov     x3, #ETH_RPC_MAX_PROOF_KEYS
    mov     x4, x23
    bl      SYM(mako_ethrpc_parse_proof_keys)
    cbnz    x0, .Lppp_ret
    /* Optional param 2: block tag (validated if present). */
    mov     x0, x19
    mov     x1, x20
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_json_arr_next)
    tbnz    x0, #63, .Lppp_inv
    cbz     x0, .Lppp_ok
    ldp     x3, x1, [sp, #8]
    add     x0, x19, x3
    add     x2, sp, #24
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Lppp_inv
.Lppp_ok:
    mov     x0, #MAKO_OK
    b       .Lppp_ret
.Lppp_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lppp_ret:
    add     sp, sp, #48
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_parse_proof_params

/* 26. i64 mako_ethrpc_get_proof_ctx(const MakoEthRpcServer *srv,
 *                                   const MakoStateRootScratch **sr_out,
 *                                   MakoEthAccountProof *ap) -> MAKO_OK or RPC_ERR_INTERNAL. */
FN_BEGIN mako_ethrpc_get_proof_ctx
    ldr     x3, [x0, #ETHS_EXT]
    cbz     x3, .Lgpcx_err
    ldr     x4, [x3, #ETHEXT_PROOF_SR]
    cbz     x4, .Lgpcx_err
    ldp     x5, x6, [x3, #ETHEXT_PROOF_NODES]
    cbz     x5, .Lgpcx_err
    cbz     x6, .Lgpcx_err
    ldp     x7, x8, [x3, #ETHEXT_PROOF_ARENA]
    cbz     x7, .Lgpcx_err
    cbz     x8, .Lgpcx_err
    str     x4, [x1]
    stp     x5, x6, [x2, #EP_ACC_PNODES]
    stp     x7, x8, [x2, #EP_ACC_ARENA]
    mov     x0, #MAKO_OK
    ret
.Lgpcx_err:
    movn    x0, #0x7f5a                     /* RPC_ERR_INTERNAL (-32603) */
    ret
FN_END mako_ethrpc_get_proof_ctx

/* 27. i64 mako_ethrpc_bind_stor_proof_buf(const MakoEthRpcServer *srv,
 *                                         MakoEthStorageProof *sp) -> MAKO_OK or INTERNAL. */
FN_BEGIN mako_ethrpc_bind_stor_proof_buf
    ldr     x2, [x0, #ETHS_EXT]
    cbz     x2, .Lbspb_err
    ldp     x3, x4, [x2, #ETHEXT_PROOF_NODES]
    cbz     x3, .Lbspb_err
    cbz     x4, .Lbspb_err
    ldp     x5, x6, [x2, #ETHEXT_PROOF_ARENA]
    cbz     x5, .Lbspb_err
    cbz     x6, .Lbspb_err
    stp     x3, x4, [x1, #EP_STOR_PNODES]
    stp     x5, x6, [x1, #EP_STOR_ARENA]
    mov     x0, #MAKO_OK
    ret
.Lbspb_err:
    movn    x0, #0x7f5a                     /* RPC_ERR_INTERNAL (-32603) */
    ret
FN_END mako_ethrpc_bind_stor_proof_buf

/* 28. const MakoDbAccount *mako_ethrpc_db_acct_ptr(const MakoStateDb *db, u64 idx) -> ptr or 0. */
FN_BEGIN mako_ethrpc_db_acct_ptr
    ldr     x2, [x0, #DB_ACC_PTR]
    cbz     x2, .Ldap_null
    ldr     x3, [x0, #DB_ACC_LEN]
    cmp     x1, x3
    b.hs    .Ldap_null
    add     x0, x2, x1, lsl #DB_ACC_SHIFT
    ret
.Ldap_null:
    mov     x0, #0
    ret
FN_END mako_ethrpc_db_acct_ptr

/* 29. void mako_ethrpc_fill_acct_fields(const MakoStateDb *db, const u8 stor_root[32],
 *                                       MakoEthAccountProof *ap). */
FN_BEGIN mako_ethrpc_fill_acct_fields
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* stor_root */
    mov     x21, x2                         /* ap */
    add     x1, x21, #EP_ACC_ADDR
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lfaf_empty
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_ethrpc_db_acct_ptr)
    cbz     x0, .Lfaf_empty
    mov     x22, x0                         /* acc */
    ldrb    w3, [x22, #DB_ACC_FLAGS]
    tbz     w3, #0, .Lfaf_empty             /* DB_ACC_F_LIVE */
    tbnz    w3, #3, .Lfaf_empty             /* DB_ACC_F_DESTROYED */
    bl      SYM(mako_db_account_is_empty)
    cbnz    x0, .Lfaf_empty
    mov     x3, #1
    str     x3, [x21, #EP_ACC_EXISTS]
    ldr     x4, [x22, #DB_ACC_NONCE]
    str     x4, [x21, #EP_ACC_NONCE]
    add     x0, x21, #EP_ACC_BALANCE
    add     x1, x22, #DB_ACC_BALANCE
    bl      SYM(mako_db_copy32)
    add     x0, x21, #EP_ACC_SHASH
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    add     x0, x21, #EP_ACC_CHASH
    add     x1, x22, #DB_ACC_CHASH
    bl      SYM(mako_db_copy32)
    b       .Lfaf_ret
.Lfaf_empty:
    mov     x0, x21
    bl      SYM(mako_trie_set_empty_account)
.Lfaf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_fill_acct_fields

/* 30. i64 mako_ethrpc_populate_acct_proof(MakoStateDb *db, const MakoStateRootScratch *sr,
 *                                         MakoEthAccountProof *ap) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_populate_acct_proof
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#0..31]=state_root_tmp, [sp,#32..63]=stor_root_tmp */
    sub     sp, sp, #64
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* sr */
    mov     x21, x2                         /* ap */
    mov     x1, sp
    mov     x2, x20
    bl      SYM(mako_db_compute_state_root)
    tbnz    x0, #63, .Lpap_ret
    mov     x0, x19
    add     x1, x21, #EP_ACC_ADDR
    add     x2, sp, #32
    ldr     x3, [x20, #DB_SR_STOR_MPT]
    ldp     x4, x5, [x20, #DB_SR_STOR_NODES]
    bl      SYM(mako_db_compute_storage_root)
    tbnz    x0, #63, .Lpap_ret
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x21
    bl      SYM(mako_ethrpc_fill_acct_fields)
    ldr     x0, [x20, #DB_SR_ACCT_MPT]
    mov     x1, x21
    bl      SYM(mako_trie_gen_account_proof)
    tbnz    x0, #63, .Lpap_ret
    mov     x0, #MAKO_OK
.Lpap_ret:
    add     sp, sp, #64
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_populate_acct_proof

/* 31. i64 mako_ethrpc_write_proof_nodes(MakoJsonWriter *w, const Slice *pnodes, u64 pcount)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits ["0x...",...]. */
FN_BEGIN mako_ethrpc_write_proof_nodes
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* pnodes */
    mov     x3, #ETH_RPC_MAX_PROOF_NODES
    cmp     x2, x3
    csel    x21, x2, x3, lo                 /* cnt = min(pcount, 64) */
    mov     x22, #0
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwpn_ret
.Lwpn_loop:
    cmp     x22, x21
    b.hs    .Lwpn_close
    cbz     x22, .Lwpn_item
    mov     x0, x19
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwpn_ret
.Lwpn_item:
    add     x3, x20, x22, lsl #4
    ldp     x1, x2, [x3]                    /* ptr, len */
    mov     x0, x19
    bl      SYM(mako_ethrpc_write_hex_bytes)
    cbnz    x0, .Lwpn_ret
    add     x22, x22, #1
    b       .Lwpn_loop
.Lwpn_close:
    mov     x0, x19
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
.Lwpn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_write_proof_nodes

/* 32. i64 mako_ethrpc_write_acct_proof_hdr(MakoJsonWriter *w, const MakoEthAccountProof *ap)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits opening fields up through "storageProof":[. */
FN_BEGIN mako_ethrpc_write_acct_proof_hdr
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #123                        /* '{' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_address))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_address))
    mov     x2, #7
    add     x3, x20, #EP_ACC_ADDR
    mov     x4, #20
    mov     x5, #0
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_acct_proof))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_acct_proof))
    mov     x2, #12
    mov     x3, #1
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    ldr     x1, [x20, #EP_ACC_PNODES]
    ldr     x2, [x20, #EP_ACC_PCOUNT]
    bl      SYM(mako_ethrpc_write_proof_nodes)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_balance))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_balance))
    mov     x2, #7
    mov     x3, #1
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    add     x1, x20, #EP_ACC_BALANCE
    bl      SYM(mako_ethrpc_write_hex_u256)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_code_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_code_hash))
    mov     x2, #8
    add     x3, x20, #EP_ACC_CHASH
    mov     x4, #32
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_nonce))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_nonce))
    mov     x2, #5
    ldr     x3, [x20, #EP_ACC_NONCE]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_stor_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_stor_hash))
    mov     x2, #11
    add     x3, x20, #EP_ACC_SHASH
    mov     x4, #32
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_stor_proof))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_stor_proof))
    mov     x2, #12
    mov     x3, #1
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwaph_ret
    mov     x0, x19
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
.Lwaph_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_acct_proof_hdr

/* 33. i64 mako_ethrpc_write_stor_proof_item(MakoJsonWriter *w, const MakoEthStorageProof *sp)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits {"key":"0x...","value":"0x...","proof":[...]}. */
FN_BEGIN mako_ethrpc_write_stor_proof_item
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #123                        /* '{' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwspi_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_key))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_key))
    mov     x2, #3
    mov     x3, #0
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwspi_ret
    mov     x0, x19
    add     x1, x20, #EP_STOR_KEY
    bl      SYM(mako_ethrpc_write_hex_u256)
    cbnz    x0, .Lwspi_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_value))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_value))
    mov     x2, #5
    mov     x3, #1
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwspi_ret
    mov     x0, x19
    add     x1, x20, #EP_STOR_VAL
    bl      SYM(mako_ethrpc_write_hex_u256)
    cbnz    x0, .Lwspi_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_proof))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_proof))
    mov     x2, #5
    mov     x3, #1
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwspi_ret
    mov     x0, x19
    ldr     x1, [x20, #EP_STOR_PNODES]
    ldr     x2, [x20, #EP_STOR_PCOUNT]
    bl      SYM(mako_ethrpc_write_proof_nodes)
    cbnz    x0, .Lwspi_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lwspi_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_stor_proof_item

/* 34. i64 mako_ethrpc_emit_storage_proof_one(const MakoEthRpcServer *srv,
 *                                            const MakoStateRootScratch *sr, const u8 addr[20],
 *                                            const U256 *key, MakoJsonWriter *out) -> OK or err. */
FN_BEGIN mako_ethrpc_emit_storage_proof_one
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#0..127]=MakoEthStorageProof, [sp,#128..159]=val_be[32] */
    sub     sp, sp, #160
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* sr */
    mov     x21, x2                         /* addr */
    mov     x22, x3                         /* key */
    mov     x23, x4                         /* out */
    mov     x0, sp
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    ldr     x0, [x19, #ETHS_DB]
    mov     x1, x21
    mov     x2, x22
    add     x3, sp, #128
    bl      SYM(mako_ethrpc_read_slot_be)
    add     x0, sp, #EP_STOR_VAL
    add     x1, sp, #128
    bl      SYM(mako_u256_from_be)
    mov     x0, x19
    mov     x1, sp
    bl      SYM(mako_ethrpc_bind_stor_proof_buf)
    cbnz    x0, .Lespo_ret
    ldr     x0, [x20, #DB_SR_STOR_MPT]
    mov     x1, sp
    bl      SYM(mako_trie_gen_storage_proof)
    tbnz    x0, #63, .Lespo_internal
    mov     x0, x23
    mov     x1, sp
    bl      SYM(mako_ethrpc_write_stor_proof_item)
    b       .Lespo_ret
.Lespo_internal:
    movn    x0, #0x7f5a                     /* RPC_ERR_INTERNAL (-32603) */
.Lespo_ret:
    add     sp, sp, #160
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_emit_storage_proof_one

/* 35. i64 mako_ethrpc_emit_storage_proofs(const MakoEthRpcServer *srv,
 *                                         const MakoStateRootScratch *sr, const u8 addr[20],
 *                                         const U256 *keys, u64 cnt, MakoJsonWriter *out)
 *       -> MAKO_OK or err. Emits storageProof items and closes "]}". */
FN_BEGIN mako_ethrpc_emit_storage_proofs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* sr */
    mov     x21, x2                         /* addr */
    mov     x22, x3                         /* keys */
    mov     x6, #ETH_RPC_MAX_PROOF_KEYS
    cmp     x4, x6
    csel    x23, x4, x6, lo                 /* n = min(cnt, 16) */
    mov     x24, x5                         /* out */
    mov     x25, #0                         /* i */
.Lesps_loop:
    cmp     x25, x23
    b.hs    .Lesps_close
    cbz     x25, .Lesps_item
    mov     x0, x24
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lesps_ret
.Lesps_item:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, x22, x25, lsl #5
    mov     x4, x24
    bl      SYM(mako_ethrpc_emit_storage_proof_one)
    cbnz    x0, .Lesps_ret
    add     x25, x25, #1
    b       .Lesps_loop
.Lesps_close:
    mov     x0, x24
    ADR_PAGE(x1, SYM(mako_ethrpc_s_fh_end))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_fh_end))
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lesps_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_emit_storage_proofs

/* 36. i64 mako_ethrpc_handle_get_proof(MakoEthRpcServer *srv, const u8 *params, u64 plen,
 *                                      MakoJsonWriter *out) -> MAKO_OK or RPC/ETH err. */
FN_BEGIN mako_ethrpc_handle_get_proof
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#0..191]=MakoEthAccountProof, [sp,#192..703]=U256 keys[16], +704=cnt, +712=sr */
    sub     sp, sp, #720
    mov     x19, x0                         /* srv */
    mov     x20, x3                         /* out */
    mov     x0, x1
    mov     x1, x2
    add     x2, sp, #EP_ACC_ADDR
    add     x3, sp, #192
    add     x4, sp, #704
    bl      SYM(mako_ethrpc_parse_proof_params)
    cbnz    x0, .Lhgp_ret
    mov     x0, x19
    add     x1, sp, #712
    mov     x2, sp
    bl      SYM(mako_ethrpc_get_proof_ctx)
    cbnz    x0, .Lhgp_ret
    ldr     x0, [x19, #ETHS_DB]
    cbz     x0, .Lhgp_internal
    ldr     x21, [sp, #712]                 /* sr */
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_populate_acct_proof)
    tbnz    x0, #63, .Lhgp_internal
    mov     x0, x20
    mov     x1, sp
    bl      SYM(mako_ethrpc_write_acct_proof_hdr)
    cbnz    x0, .Lhgp_ret
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #EP_ACC_ADDR
    add     x3, sp, #192
    ldr     x4, [sp, #704]
    mov     x5, x20
    bl      SYM(mako_ethrpc_emit_storage_proofs)
    b       .Lhgp_ret
.Lhgp_internal:
    movn    x0, #0x7f5a                     /* RPC_ERR_INTERNAL (-32603) */
.Lhgp_ret:
    add     sp, sp, #720
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_proof

/* ============================================================================
 * Group D -- Phase 2 Extended Dispatcher (MIDs 25..28)
 * ============================================================================ */

/* 37. i64 mako_ethrpc_dispatch_ext2(MakoEthRpcServer *srv, u64 mid, const u8 *params, u64 plen,
 *                                   MakoJsonWriter *out) -> MAKO_OK or err. Handles MID 25..28. */
FN_BEGIN mako_ethrpc_dispatch_ext2
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #ETH_MID_WEB3_SHA3
    b.eq    .Ldx2_sha3
    cmp     x1, #ETH_MID_NET_PEER_COUNT
    b.eq    .Ldx2_peers
    cmp     x1, #ETH_MID_GET_LOGS
    b.eq    .Ldx2_logs
    /* ETH_MID_GET_PROOF (28) */
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_proof)
    b       .Ldx2_ret
.Ldx2_sha3:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_web3_sha3)
    b       .Ldx2_ret
.Ldx2_peers:
    mov     x1, x4
    bl      SYM(mako_ethrpc_handle_net_peer_count)
    b       .Ldx2_ret
.Ldx2_logs:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_logs)
.Ldx2_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_dispatch_ext2
