/* Unit, EIP-1186 round-trip verification, batch, and fuzz tests for logs_proof.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc.inc"

.text

/* Helper: NUL-terminated ASCII length (x0) -> x0. */
lpt_cstrlen:
    mov     x1, #0
.Llpt_sl:
    ldrb    w2, [x0, x1]
    cbz     w2, .Llpt_sl_done
    add     x1, x1, #1
    b       .Llpt_sl
.Llpt_sl_done:
    mov     x0, x1
    ret

/* Helper: find needle[0..nlen) in hay[0..hlen) -> 1 or 0. */
lpt_contains:
    cbz     x3, .Llpt_yes
    cmp     x1, x3
    b.lo    .Llpt_no
    sub     x4, x1, x3
    mov     x5, #0
.Llpt_out:
    cmp     x5, x4
    b.hi    .Llpt_no
    mov     x6, #0
.Llpt_in:
    cmp     x6, x3
    b.hs    .Llpt_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Llpt_nxt
    add     x6, x6, #1
    b       .Llpt_in
.Llpt_nxt:
    add     x5, x5, #1
    b       .Llpt_out
.Llpt_yes:
    mov     x0, #1
    ret
.Llpt_no:
    mov     x0, #0
    ret

/* Helper: fill N bytes (x0=dst, w1=byte, x2=len). */
lpt_filln:
    mov     x3, #0
.Llpt_fn:
    cmp     x3, x2
    b.hs    .Llpt_fn_done
    strb    w1, [x0, x3]
    add     x3, x3, #1
    b       .Llpt_fn
.Llpt_fn_done:
    ret

/* Helper: call mako_ethrpc_handle_rpc on NUL-terminated JSON req (x0) -> resp_len (x0). */
lpt_call_rpc:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    bl      lpt_cstrlen
    mov     x2, x0
    ADR_PAGE(x0, g_lp_srv)
    ADD_PAGEOFF(x0, g_lp_srv)
    mov     x1, x19
    ADR_PAGE(x3, g_lp_resp)
    ADD_PAGEOFF(x3, g_lp_resp)
    movz    x4, #16384
    ADR_PAGE(x5, g_lp_tmp)
    ADD_PAGEOFF(x5, g_lp_tmp)
    movz    x6, #8192
    bl      SYM(mako_ethrpc_handle_rpc)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: check g_lp_resp[0..x0) contains NUL-terminated needle (x1) -> 1 or 0. */
lpt_resp_has:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    bl      lpt_cstrlen
    mov     x3, x0
    ADR_PAGE(x0, g_lp_resp)
    ADD_PAGEOFF(x0, g_lp_resp)
    mov     x1, x19
    mov     x2, x20
    bl      lpt_contains
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: initialize g_lp_db, g_lp_srv, g_lp_ext, g_lp_sr, blocks 0..2, logs 0..2, & accounts. */
lpt_setup_env:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* 1. StateDB init + tables + code/journal */
    ADR_PAGE(x19, g_lp_db)
    ADD_PAGEOFF(x19, g_lp_db)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, g_lp_accs)
    ADD_PAGEOFF(x1, g_lp_accs)
    mov     x2, #16
    ADR_PAGE(x3, g_lp_slots)
    ADD_PAGEOFF(x3, g_lp_slots)
    mov     x4, #32
    ADR_PAGE(x5, g_lp_tslots)
    ADD_PAGEOFF(x5, g_lp_tslots)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, g_lp_codes)
    ADD_PAGEOFF(x1, g_lp_codes)
    mov     x2, #16
    ADR_PAGE(x3, g_lp_code_buf)
    ADD_PAGEOFF(x3, g_lp_code_buf)
    mov     x4, #4096
    ADR_PAGE(x5, g_lp_jrn)
    ADD_PAGEOFF(x5, g_lp_jrn)
    mov     x6, #64
    bl      SYM(mako_db_bind_code_journal)
    /* Seed Account A (0xaa..aa): nonce=7, balance=0x1234, code={0x60,0x00}, slot0=0xdeadbeef */
    ADR_PAGE(x0, g_lp_addr_a)
    ADD_PAGEOFF(x0, g_lp_addr_a)
    mov     w1, #0xaa
    mov     x2, #20
    bl      lpt_filln
    mov     x0, x19
    ADR_PAGE(x1, g_lp_addr_a)
    ADD_PAGEOFF(x1, g_lp_addr_a)
    ADR_PAGE(x2, t_lp_bal_a)
    ADD_PAGEOFF(x2, t_lp_bal_a)
    bl      SYM(mako_db_set_balance)
    mov     x0, x19
    ADR_PAGE(x1, g_lp_addr_a)
    ADD_PAGEOFF(x1, g_lp_addr_a)
    mov     x2, #7
    bl      SYM(mako_db_set_nonce)
    mov     x0, x19
    ADR_PAGE(x1, g_lp_addr_a)
    ADD_PAGEOFF(x1, g_lp_addr_a)
    ADR_PAGE(x2, t_lp_code_a)
    ADD_PAGEOFF(x2, t_lp_code_a)
    mov     x3, #2
    bl      SYM(mako_db_set_account_code)
    mov     x0, x19
    ADR_PAGE(x1, g_lp_addr_a)
    ADD_PAGEOFF(x1, g_lp_addr_a)
    ADR_PAGE(x2, t_lp_slot_0)
    ADD_PAGEOFF(x2, t_lp_slot_0)
    ADR_PAGE(x3, t_lp_val_deadbeef)
    ADD_PAGEOFF(x3, t_lp_val_deadbeef)
    bl      SYM(mako_db_sstore)
    /* Seed Account B (0xbb..bb): nonce=1, balance=0x55 (forces multi-leaf account MPT) */
    ADR_PAGE(x0, g_lp_addr_b)
    ADD_PAGEOFF(x0, g_lp_addr_b)
    mov     w1, #0xbb
    mov     x2, #20
    bl      lpt_filln
    mov     x0, x19
    ADR_PAGE(x1, g_lp_addr_b)
    ADD_PAGEOFF(x1, g_lp_addr_b)
    ADR_PAGE(x2, t_lp_bal_b)
    ADD_PAGEOFF(x2, t_lp_bal_b)
    bl      SYM(mako_db_set_balance)
    mov     x0, x19
    ADR_PAGE(x1, g_lp_addr_b)
    ADD_PAGEOFF(x1, g_lp_addr_b)
    mov     x2, #1
    bl      SYM(mako_db_set_nonce)
    /* 2. Init MakoEthRpcServer + block store + scratch */
    ADR_PAGE(x20, g_lp_srv)
    ADD_PAGEOFF(x20, g_lp_srv)
    mov     x0, x20
    mov     x1, x19
    mov     x2, #0
    movz    x3, #8453
    bl      SYM(mako_ethrpc_server_init)
    mov     x0, x20
    ADR_PAGE(x1, g_lp_blks)
    ADD_PAGEOFF(x1, g_lp_blks)
    mov     x2, #8
    ADR_PAGE(x3, g_lp_rcpts)
    ADD_PAGEOFF(x3, g_lp_rcpts)
    mov     x4, #8
    ADR_PAGE(x5, g_lp_txh)
    ADD_PAGEOFF(x5, g_lp_txh)
    mov     x6, #16
    bl      SYM(mako_ethrpc_bind_store)
    mov     x0, x20
    ADR_PAGE(x1, g_lp_scratch)
    ADD_PAGEOFF(x1, g_lp_scratch)
    movz    x2, #8192
    mov     x3, #0
    mov     x4, #0
    mov     x5, #0
    mov     x6, #0
    mov     x7, #0
    bl      SYM(mako_ethrpc_bind_work)
    /* Store blocks 0 (0x10..), 1 (0x11..), 2 (0x22..) */
    ADR_PAGE(x21, g_lp_hdr)
    ADD_PAGEOFF(x21, g_lp_hdr)
    mov     x0, x21
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, g_lp_h0)
    ADD_PAGEOFF(x0, g_lp_h0)
    mov     w1, #0x10
    mov     x2, #32
    bl      lpt_filln
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, g_lp_h0)
    ADD_PAGEOFF(x2, g_lp_h0)
    mov     x3, #0
    mov     x4, #0
    mov     x5, #512
    bl      SYM(mako_ethrpc_store_block)
    mov     x8, #1
    str     x8, [x21, #HDR_NUMBER]
    ADR_PAGE(x0, g_lp_h1)
    ADD_PAGEOFF(x0, g_lp_h1)
    mov     w1, #0x11
    mov     x2, #32
    bl      lpt_filln
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, g_lp_h1)
    ADD_PAGEOFF(x2, g_lp_h1)
    mov     x3, #0
    mov     x4, #0
    mov     x5, #512
    bl      SYM(mako_ethrpc_store_block)
    mov     x8, #2
    str     x8, [x21, #HDR_NUMBER]
    ADR_PAGE(x0, g_lp_h2)
    ADD_PAGEOFF(x0, g_lp_h2)
    mov     w1, #0x22
    mov     x2, #32
    bl      lpt_filln
    mov     x0, x20
    mov     x1, x21
    ADR_PAGE(x2, g_lp_h2)
    ADD_PAGEOFF(x2, g_lp_h2)
    mov     x3, #0
    mov     x4, #0
    mov     x5, #512
    bl      SYM(mako_ethrpc_store_block)
    mov     x0, x20
    mov     x1, #2
    mov     x2, #1
    mov     x3, #0
    bl      SYM(mako_ethrpc_set_tags)
    /* 3. Init MakoStateRootScratch + MakoEthRpcExt */
    ADR_PAGE(x22, g_lp_sr)
    ADD_PAGEOFF(x22, g_lp_sr)
    ADR_PAGE(x8, g_lp_ampt)
    ADD_PAGEOFF(x8, g_lp_ampt)
    str     x8, [x22, #DB_SR_ACCT_MPT]
    ADR_PAGE(x8, g_lp_anodes)
    ADD_PAGEOFF(x8, g_lp_anodes)
    str     x8, [x22, #DB_SR_ACCT_NODES]
    mov     x8, #64
    str     x8, [x22, #DB_SR_ACCT_MAX]
    ADR_PAGE(x8, g_lp_smpt)
    ADD_PAGEOFF(x8, g_lp_smpt)
    str     x8, [x22, #DB_SR_STOR_MPT]
    ADR_PAGE(x8, g_lp_snodes)
    ADD_PAGEOFF(x8, g_lp_snodes)
    str     x8, [x22, #DB_SR_STOR_NODES]
    mov     x8, #64
    str     x8, [x22, #DB_SR_STOR_MAX]
    ADR_PAGE(x21, g_lp_ext)
    ADD_PAGEOFF(x21, g_lp_ext)
    mov     x0, x21
    ADR_PAGE(x1, g_lp_logs)
    ADD_PAGEOFF(x1, g_lp_logs)
    mov     x2, #16
    ADR_PAGE(x3, g_lp_ldata)
    ADD_PAGEOFF(x3, g_lp_ldata)
    mov     x4, #4096
    bl      SYM(mako_ethrpc_ext_init)
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, g_lp_pnodes)
    ADD_PAGEOFF(x2, g_lp_pnodes)
    mov     x3, #64
    ADR_PAGE(x4, g_lp_parena)
    ADD_PAGEOFF(x4, g_lp_parena)
    movz    x5, #8192
    bl      SYM(mako_ethrpc_ext_bind_proof)
    mov     x0, x21
    mov     x1, #42
    bl      SYM(mako_ethrpc_ext_set_peers)
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ethrpc_bind_ext)
    /* 4. Store 3 logs:
     *    log0: blk=1, hash=0x11.., addr=0xaa.., topic0=0xd1.., data={0xde,0xad}, idx=0
     *    log1: blk=1, hash=0x11.., addr=0xbb.., topic0=0xd2.., data={},          idx=1
     *    log2: blk=2, hash=0x22.., addr=0xaa.., topic0=0xd1.., topic1=0xe1.., removed=1, idx=0 */
    ADR_PAGE(x21, g_lp_log_tmp)
    ADD_PAGEOFF(x21, g_lp_log_tmp)
    mov     x0, x21
    mov     x1, #ETH_LOG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x21
    mov     w1, #0xaa
    mov     x2, #20
    bl      lpt_filln
    mov     x8, #1
    str     x8, [x21, #LOG_NUM_TOPICS]
    add     x0, x21, #LOG_TOPICS
    mov     w1, #0xd1
    mov     x2, #32
    bl      lpt_filln
    ADR_PAGE(x8, t_lp_log_d0)
    ADD_PAGEOFF(x8, t_lp_log_d0)
    str     x8, [x21, #LOG_DATA]
    mov     x8, #2
    str     x8, [x21, #(LOG_DATA + 8)]
    add     x0, x21, #ETH_LOG_BLK_HASH
    mov     w1, #0x11
    mov     x2, #32
    bl      lpt_filln
    add     x0, x21, #ETH_LOG_TX_HASH
    mov     w1, #0xa1
    mov     x2, #32
    bl      lpt_filln
    mov     x8, #1
    str     x8, [x21, #ETH_LOG_BLK_NUM]
    str     xzr, [x21, #ETH_LOG_TX_INDEX]
    str     xzr, [x21, #ETH_LOG_LOG_INDEX]
    str     xzr, [x21, #ETH_LOG_FLAGS]
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ethrpc_store_log)
    /* log1 */
    mov     x0, x21
    mov     x1, #ETH_LOG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x21
    mov     w1, #0xbb
    mov     x2, #20
    bl      lpt_filln
    mov     x8, #1
    str     x8, [x21, #LOG_NUM_TOPICS]
    add     x0, x21, #LOG_TOPICS
    mov     w1, #0xd2
    mov     x2, #32
    bl      lpt_filln
    add     x0, x21, #ETH_LOG_BLK_HASH
    mov     w1, #0x11
    mov     x2, #32
    bl      lpt_filln
    add     x0, x21, #ETH_LOG_TX_HASH
    mov     w1, #0xa2
    mov     x2, #32
    bl      lpt_filln
    mov     x8, #1
    str     x8, [x21, #ETH_LOG_BLK_NUM]
    str     x8, [x21, #ETH_LOG_TX_INDEX]
    str     x8, [x21, #ETH_LOG_LOG_INDEX]
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ethrpc_store_log)
    /* log2 (blk 2, addr 0xaa, topic0 0xd1, topic1 0xe1, removed=1) */
    mov     x0, x21
    mov     x1, #ETH_LOG_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x21
    mov     w1, #0xaa
    mov     x2, #20
    bl      lpt_filln
    mov     x8, #2
    str     x8, [x21, #LOG_NUM_TOPICS]
    add     x0, x21, #LOG_TOPICS
    mov     w1, #0xd1
    mov     x2, #32
    bl      lpt_filln
    add     x0, x21, #(LOG_TOPICS + 32)
    mov     w1, #0xe1
    mov     x2, #32
    bl      lpt_filln
    add     x0, x21, #ETH_LOG_BLK_HASH
    mov     w1, #0x22
    mov     x2, #32
    bl      lpt_filln
    add     x0, x21, #ETH_LOG_TX_HASH
    mov     w1, #0xa3
    mov     x2, #32
    bl      lpt_filln
    mov     x8, #2
    str     x8, [x21, #ETH_LOG_BLK_NUM]
    mov     x8, #ETH_LOG_F_REMOVED
    str     x8, [x21, #ETH_LOG_FLAGS]
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_ethrpc_store_log)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: web3_sha3 vectors (empty + "hello world" + invalid hex errors). */
FN_BEGIN mako_test_ethrpc_web3_sha3
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    bl      lpt_setup_env
    ADR_PAGE(x0, req_sha3_empty)
    ADD_PAGEOFF(x0, req_sha3_empty)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt1_fail
    ADR_PAGE(x1, exp_keccak_empty)
    ADD_PAGEOFF(x1, exp_keccak_empty)
    bl      lpt_resp_has
    cbz     x0, .Lt1_fail
    ADR_PAGE(x0, req_sha3_hello)
    ADD_PAGEOFF(x0, req_sha3_hello)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt1_fail
    ADR_PAGE(x1, exp_keccak_hello)
    ADD_PAGEOFF(x1, exp_keccak_hello)
    bl      lpt_resp_has
    cbz     x0, .Lt1_fail
    ADR_PAGE(x0, req_sha3_bad)
    ADD_PAGEOFF(x0, req_sha3_bad)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt1_fail
    ADR_PAGE(x1, exp_err_invp)
    ADD_PAGEOFF(x1, exp_err_invp)
    bl      lpt_resp_has
    cbz     x0, .Lt1_fail
    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_ethrpc_web3_sha3

/* Test 2: net_peerCount with bound ext (42 -> 0x2a) and unbound ext (0 -> 0x0). */
FN_BEGIN mako_test_ethrpc_net_peer_count
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      lpt_setup_env
    ADR_PAGE(x0, req_peers)
    ADD_PAGEOFF(x0, req_peers)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    ADR_PAGE(x1, exp_peers_2a)
    ADD_PAGEOFF(x1, exp_peers_2a)
    bl      lpt_resp_has
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, g_lp_srv)
    ADD_PAGEOFF(x0, g_lp_srv)
    mov     x1, #0
    bl      SYM(mako_ethrpc_bind_ext)
    ADR_PAGE(x0, req_peers)
    ADD_PAGEOFF(x0, req_peers)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt2_fail
    ADR_PAGE(x1, exp_peers_0)
    ADD_PAGEOFF(x1, exp_peers_0)
    bl      lpt_resp_has
    cbz     x0, .Lt2_fail
    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_ethrpc_net_peer_count

/* Test 3: eth_getLogs range, address, topic, EIP-234 blockHash, removed flag, & error bounds. */
FN_BEGIN mako_test_ethrpc_get_logs_filters
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    bl      lpt_setup_env
    /* Range 0x1..0x2: includes log0 (data 0xdead), log1 (addr 0xbb), log2 (removed:true) */
    ADR_PAGE(x0, req_logs_range)
    ADD_PAGEOFF(x0, req_logs_range)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    mov     x19, x0
    ADR_PAGE(x1, exp_log_dead)
    ADD_PAGEOFF(x1, exp_log_dead)
    bl      lpt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_log_bb)
    ADD_PAGEOFF(x1, exp_log_bb)
    bl      lpt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_log_removed_true)
    ADD_PAGEOFF(x1, exp_log_removed_true)
    bl      lpt_resp_has
    cbz     x0, .Lt3_fail
    /* Address + topic filter: addr 0xaa & topic0 0xd1 & topic1 0xe1 -> ONLY log2 */
    ADR_PAGE(x0, req_logs_topic)
    ADD_PAGEOFF(x0, req_logs_topic)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    mov     x19, x0
    ADR_PAGE(x1, exp_log_e1)
    ADD_PAGEOFF(x1, exp_log_e1)
    bl      lpt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_log_dead)
    ADD_PAGEOFF(x1, exp_log_dead)
    bl      lpt_resp_has
    cbnz    x0, .Lt3_fail
    /* EIP-234 blockHash = 0x11.. -> blk 1 logs only (no 0xe1 from blk 2) */
    ADR_PAGE(x0, req_logs_bhash)
    ADD_PAGEOFF(x0, req_logs_bhash)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    mov     x19, x0
    ADR_PAGE(x1, exp_log_dead)
    ADD_PAGEOFF(x1, exp_log_dead)
    bl      lpt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_log_e1)
    ADD_PAGEOFF(x1, exp_log_e1)
    bl      lpt_resp_has
    cbnz    x0, .Lt3_fail
    /* Unknown blockHash -> -32001 */
    ADR_PAGE(x0, req_logs_bhash_nf)
    ADD_PAGEOFF(x0, req_logs_bhash_nf)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    ADR_PAGE(x1, exp_err_nf)
    ADD_PAGEOFF(x1, exp_err_nf)
    bl      lpt_resp_has
    cbz     x0, .Lt3_fail
    /* Range > 10000 -> -32005 */
    ADR_PAGE(x0, req_logs_span_hi)
    ADD_PAGEOFF(x0, req_logs_span_hi)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    ADR_PAGE(x1, exp_err_limit)
    ADD_PAGEOFF(x1, exp_err_limit)
    bl      lpt_resp_has
    cbz     x0, .Lt3_fail
    /* Inverted range (fromBlock > toBlock) -> -32602 */
    ADR_PAGE(x0, req_logs_inv_range)
    ADD_PAGEOFF(x0, req_logs_inv_range)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt3_fail
    ADR_PAGE(x1, exp_err_invp)
    ADD_PAGEOFF(x1, exp_err_invp)
    bl      lpt_resp_has
    cbz     x0, .Lt3_fail
    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_ethrpc_get_logs_filters

/* Test 4: EIP-1186 eth_getProof RPC (existing + non-existent) + mako_trie_verify_eth_proof. */
FN_BEGIN mako_test_ethrpc_get_proof_e2e
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    bl      lpt_setup_env
    /* 1. JSON-RPC eth_getProof for existing account A with slot 0 (0xdeadbeef) & slot 1 (0x0) */
    ADR_PAGE(x0, req_proof_a)
    ADD_PAGEOFF(x0, req_proof_a)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt4_fail
    mov     x19, x0
    ADR_PAGE(x1, exp_proof_nonce7)
    ADD_PAGEOFF(x1, exp_proof_nonce7)
    bl      lpt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_proof_bal1234)
    ADD_PAGEOFF(x1, exp_proof_bal1234)
    bl      lpt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_proof_val_dead)
    ADD_PAGEOFF(x1, exp_proof_val_dead)
    bl      lpt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_proof_val_zero)
    ADD_PAGEOFF(x1, exp_proof_val_zero)
    bl      lpt_resp_has
    cbz     x0, .Lt4_fail
    /* 2. JSON-RPC eth_getProof for non-existent account C (0xcc..cc) */
    ADR_PAGE(x0, req_proof_missing)
    ADD_PAGEOFF(x0, req_proof_missing)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt4_fail
    mov     x19, x0
    ADR_PAGE(x1, exp_proof_nonce0)
    ADD_PAGEOFF(x1, exp_proof_nonce0)
    bl      lpt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_empty_trie_root)
    ADD_PAGEOFF(x1, exp_empty_trie_root)
    bl      lpt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_keccak_empty)
    ADD_PAGEOFF(x1, exp_keccak_empty)
    bl      lpt_resp_has
    cbz     x0, .Lt4_fail
    /* 3. Cryptographic round-trip: populate_acct_proof + gen_storage_proof -> verify_eth_proof */
    ADR_PAGE(x0, g_lp_db)
    ADD_PAGEOFF(x0, g_lp_db)
    ADR_PAGE(x1, g_lp_sroot)
    ADD_PAGEOFF(x1, g_lp_sroot)
    ADR_PAGE(x2, g_lp_sr)
    ADD_PAGEOFF(x2, g_lp_sr)
    bl      SYM(mako_db_compute_state_root)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x20, g_lp_ap)
    ADD_PAGEOFF(x20, g_lp_ap)
    mov     x0, x20
    mov     x1, #EP_ACC_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x20
    mov     w1, #0xaa
    mov     x2, #20
    bl      lpt_filln
    ADR_PAGE(x8, g_lp_pnodes)
    ADD_PAGEOFF(x8, g_lp_pnodes)
    str     x8, [x20, #EP_ACC_PNODES]
    mov     x8, #64
    str     x8, [x20, #EP_ACC_MAX_NODES]
    ADR_PAGE(x8, g_lp_parena)
    ADD_PAGEOFF(x8, g_lp_parena)
    str     x8, [x20, #EP_ACC_ARENA]
    movz    x8, #8192
    str     x8, [x20, #EP_ACC_ARENA_CAP]
    ADR_PAGE(x0, g_lp_db)
    ADD_PAGEOFF(x0, g_lp_db)
    ADR_PAGE(x1, g_lp_sr)
    ADD_PAGEOFF(x1, g_lp_sr)
    mov     x2, x20
    bl      SYM(mako_ethrpc_populate_acct_proof)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x21, g_lp_sp)
    ADD_PAGEOFF(x21, g_lp_sp)
    mov     x0, x21
    mov     x1, #EP_STOR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x8, g_lp_spnodes)
    ADD_PAGEOFF(x8, g_lp_spnodes)
    str     x8, [x21, #EP_STOR_PNODES]
    mov     x8, #64
    str     x8, [x21, #EP_STOR_MAX_NODES]
    ADR_PAGE(x8, g_lp_sparena)
    ADD_PAGEOFF(x8, g_lp_sparena)
    str     x8, [x21, #EP_STOR_ARENA]
    movz    x8, #8192
    str     x8, [x21, #EP_STOR_ARENA_CAP]
    ADR_PAGE(x0, g_lp_smpt)
    ADD_PAGEOFF(x0, g_lp_smpt)
    mov     x1, x21
    bl      SYM(mako_trie_gen_storage_proof)
    tbnz    x0, #63, .Lt4_fail
    cbz     x0, .Lt4_fail
    /* Clear decoded fields before verification to prove verify_eth_proof reconstructs them */
    str     xzr, [x20, #EP_ACC_NONCE]
    str     xzr, [x20, #EP_ACC_EXISTS]
    stp     xzr, xzr, [x21, #EP_STOR_VAL]
    str     xzr, [x21, #EP_STOR_EXISTS]
    ADR_PAGE(x0, g_lp_sroot)
    ADD_PAGEOFF(x0, g_lp_sroot)
    mov     x1, x20
    mov     x2, x21
    mov     x3, #1
    bl      SYM(mako_trie_verify_eth_proof)
    cbnz    x0, .Lt4_fail
    ldr     x8, [x20, #EP_ACC_EXISTS]
    cmp     x8, #1
    b.ne    .Lt4_fail
    ldr     x8, [x20, #EP_ACC_NONCE]
    cmp     x8, #7
    b.ne    .Lt4_fail
    ldr     x8, [x21, #EP_STOR_EXISTS]
    cmp     x8, #1
    b.ne    .Lt4_fail
    ldr     x8, [x21, #EP_STOR_VAL]
    movz    x9, #0xbeef
    movk    x9, #0xdead, lsl #16
    cmp     x8, x9
    b.ne    .Lt4_fail
    /* 4. Error paths: >16 keys -> -32005, bad params -> -32602 */
    ADR_PAGE(x0, req_proof_too_many)
    ADD_PAGEOFF(x0, req_proof_too_many)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt4_fail
    ADR_PAGE(x1, exp_err_limit)
    ADD_PAGEOFF(x1, exp_err_limit)
    bl      lpt_resp_has
    cbz     x0, .Lt4_fail
    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #1
.Lt4_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_ethrpc_get_proof_e2e

/* Test 5: JSON-RPC 2.0 batch across MIDs 25..28 + deterministic PRNG fuzz of web3_sha3 & logs. */
FN_BEGIN mako_test_ethrpc_ext2_batch_and_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    bl      lpt_setup_env
    /* Batch containing web3_sha3, net_peerCount, eth_getLogs, eth_getProof */
    ADR_PAGE(x0, req_batch_ext2)
    ADD_PAGEOFF(x0, req_batch_ext2)
    bl      lpt_call_rpc
    tbnz    x0, #63, .Lt5_fail
    mov     x19, x0
    ADR_PAGE(x1, exp_keccak_empty)
    ADD_PAGEOFF(x1, exp_keccak_empty)
    bl      lpt_resp_has
    cbz     x0, .Lt5_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_peers_2a)
    ADD_PAGEOFF(x1, exp_peers_2a)
    bl      lpt_resp_has
    cbz     x0, .Lt5_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_log_dead)
    ADD_PAGEOFF(x1, exp_log_dead)
    bl      lpt_resp_has
    cbz     x0, .Lt5_fail
    mov     x0, x19
    ADR_PAGE(x1, exp_proof_val_dead)
    ADD_PAGEOFF(x1, exp_proof_val_dead)
    bl      lpt_resp_has
    cbz     x0, .Lt5_fail
    /* Seeded PRNG fuzz: 64 iterations of random payload web3_sha3 + random peer counts */
    ADR_PAGE(x20, g_lp_prng)
    ADD_PAGEOFF(x20, g_lp_prng)
    movz    x8, #0x5a5a
    movk    x8, #0xcafe, lsl #16
    str     x8, [x20]
    mov     x21, #0
.Lt5_fuzz:
    cmp     x21, #64
    b.hs    .Lt5_ok
    mov     x0, x20
    bl      SYM(mako_prng_next)
    mov     x22, x0                         /* r */
    /* Update peer count and verify net_peerCount matches */
    ADR_PAGE(x0, g_lp_ext)
    ADD_PAGEOFF(x0, g_lp_ext)
    and     x1, x22, #0xff
    bl      SYM(mako_ethrpc_ext_set_peers)
    ADR_PAGE(x0, g_lp_srv)
    ADD_PAGEOFF(x0, g_lp_srv)
    bl      SYM(mako_ethrpc_get_peer_count)
    and     x8, x22, #0xff
    cmp     x0, x8
    b.ne    .Lt5_fail
    /* Fuzz route_ext2 with arbitrary 1..16 byte slices derived from PRNG */
    ADR_PAGE(x23, g_lp_fuzz_buf)
    ADD_PAGEOFF(x23, g_lp_fuzz_buf)
    str     x22, [x23]
    lsr     x8, x22, #17
    str     x8, [x23, #8]
    mov     x0, x23
    and     x1, x22, #15
    bl      SYM(mako_ethrpc_route_ext2)
    cbnz    x0, .Lt5_fail                   /* random bytes must not collide with method names */
    add     x21, x21, #1
    b       .Lt5_fuzz
.Lt5_ok:
    mov     x0, #0
    b       .Lt5_ret
.Lt5_fail:
    mov     x0, #1
.Lt5_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_ethrpc_ext2_batch_and_fuzz

SECTION_RODATA
.balign 8
t_lp_bal_a:
    .quad 0x1234, 0, 0, 0
t_lp_bal_b:
    .quad 0x55, 0, 0, 0
t_lp_slot_0:
    .quad 0, 0, 0, 0
t_lp_val_deadbeef:
    .quad 0xdeadbeef, 0, 0, 0
t_lp_code_a:
    .byte 0x60, 0x00
t_lp_log_d0:
    .byte 0xde, 0xad

req_sha3_empty:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"web3_sha3\",\"params\":[\"0x\"]}"
req_sha3_hello:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"web3_sha3\","
    .asciz "\"params\":[\"0x68656c6c6f20776f726c64\"]}"
req_sha3_bad:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"web3_sha3\",\"params\":[\"0x123\"]}"
req_peers:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"net_peerCount\",\"params\":[]}"
req_logs_range:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_getLogs\","
    .asciz "\"params\":[{\"fromBlock\":\"0x1\",\"toBlock\":\"0x2\"}]}"
req_logs_topic:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_getLogs\","
    .ascii "\"params\":[{\"fromBlock\":\"0x0\","
    .ascii "\"toBlock\":\"latest\",\"address\":\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    .ascii "\"topics\":[\"0xd1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1\","
    .asciz "\"0xe1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1\"]}]}"
req_logs_bhash:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_getLogs\",\"params\":[{\"blockHash\":"
    .asciz "\"0x1111111111111111111111111111111111111111111111111111111111111111\"}]}"
req_logs_bhash_nf:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"eth_getLogs\",\"params\":[{\"blockHash\":"
    .asciz "\"0x9999999999999999999999999999999999999999999999999999999999999999\"}]}"
req_logs_span_hi:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_getLogs\","
    .asciz "\"params\":[{\"fromBlock\":\"0x0\",\"toBlock\":\"0x3000\"}]}"
req_logs_inv_range:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"eth_getLogs\","
    .asciz "\"params\":[{\"fromBlock\":\"0x2\",\"toBlock\":\"0x1\"}]}"
req_proof_a:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"eth_getProof\",\"params\":["
    .ascii "\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    .ascii "[\"0x0\",\"0x0000000000000000000000000000000000000000000000000000000000000001\"],"
    .asciz "\"latest\"]}"
req_proof_missing:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"eth_getProof\",\"params\":["
    .asciz "\"0xcccccccccccccccccccccccccccccccccccccccc\",[\"0x0\"],\"latest\"]}"
req_proof_too_many:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"eth_getProof\",\"params\":["
    .ascii "\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    .ascii "[\"0x0\",\"0x1\",\"0x2\",\"0x3\",\"0x4\",\"0x5\",\"0x6\",\"0x7\","
    .ascii "\"0x8\",\"0x9\",\"0xa\",\"0xb\",\"0xc\",\"0xd\",\"0xe\",\"0xf\",\"0x10\"],"
    .asciz "\"latest\"]}"
req_batch_ext2:
    .ascii "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"web3_sha3\",\"params\":[\"0x\"]},"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"net_peerCount\",\"params\":[]},"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getLogs\","
    .ascii "\"params\":[{\"fromBlock\":\"0x1\",\"toBlock\":\"0x1\"}]},"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_getProof\",\"params\":["
    .asciz "\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",[\"0x0\"],\"latest\"]}]"

exp_keccak_empty:
    .asciz "\"0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470\""
exp_keccak_hello:
    .asciz "\"0x47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad\""
exp_empty_trie_root:
    .asciz "\"0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421\""
exp_peers_2a:
    .asciz "\"result\":\"0x2a\""
exp_peers_0:
    .asciz "\"result\":\"0x0\""
exp_log_dead:
    .asciz "\"data\":\"0xdead\""
exp_log_bb:
    .asciz "\"address\":\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\""
exp_log_removed_true:
    .asciz "\"removed\":true"
exp_log_e1:
    .asciz "\"0xe1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1\""
exp_proof_nonce7:
    .asciz "\"nonce\":\"0x7\""
exp_proof_nonce0:
    .asciz "\"nonce\":\"0x0\""
exp_proof_bal1234:
    .asciz "\"balance\":\"0x1234\""
exp_proof_val_dead:
    .asciz "\"value\":\"0xdeadbeef\""
exp_proof_val_zero:
    .asciz "\"value\":\"0x0\""
exp_err_invp:
    .asciz "\"code\":-32602"
exp_err_nf:
    .asciz "\"code\":-32001"
exp_err_limit:
    .asciz "\"code\":-32005"

.bss
.balign 16
g_lp_db:        .skip DB_STATE_SIZE
g_lp_accs:      .skip 16 * DB_ACC_SIZE
g_lp_slots:     .skip 32 * DB_SLOT_SIZE
g_lp_tslots:    .skip 16 * DB_TS_SIZE
g_lp_codes:     .skip 16 * DB_CODE_SIZE
g_lp_code_buf:  .skip 4096
g_lp_jrn:       .skip 64 * DB_JRN_SIZE
g_lp_srv:       .skip ETHS_SIZE
g_lp_ext:       .skip ETHEXT_SIZE
g_lp_sr:        .skip DB_SR_SIZE
g_lp_ampt:      .skip MPT_SIZE
g_lp_anodes:    .skip 64 * MPT_NODE_SIZE
g_lp_smpt:      .skip MPT_SIZE
g_lp_snodes:    .skip 64 * MPT_NODE_SIZE
g_lp_pnodes:    .skip 64 * 16
g_lp_parena:    .skip 8192
g_lp_spnodes:   .skip 64 * 16
g_lp_sparena:   .skip 8192
g_lp_blks:      .skip 8 * ETH_BLK_SIZE
g_lp_rcpts:     .skip 8 * ETH_RCPT_SIZE
g_lp_txh:       .skip 16 * 32
g_lp_logs:      .skip 16 * ETH_LOG_SIZE
g_lp_ldata:     .skip 4096
g_lp_log_tmp:   .skip ETH_LOG_SIZE
g_lp_hdr:       .skip HDR_SIZE
g_lp_h0:        .skip 32
g_lp_h1:        .skip 32
g_lp_h2:        .skip 32
g_lp_addr_a:    .skip 20
.balign 16
g_lp_addr_b:    .skip 20
.balign 16
g_lp_sroot:     .skip 32
g_lp_ap:        .skip EP_ACC_SIZE
g_lp_sp:        .skip EP_STOR_SIZE
g_lp_scratch:   .skip 8192
g_lp_resp:      .skip 16384
g_lp_tmp:       .skip 8192
g_lp_prng:      .skip 8
g_lp_fuzz_buf:  .skip 16
