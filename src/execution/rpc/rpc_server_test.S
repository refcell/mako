/* Unit, vector, EVM simulation, signed-tx, HTTP, and fuzz tests for src/execution/rpc/server.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc.inc"

.text

/* Helper: NUL-terminated ASCII length (x0) -> x0. */
eths_cstrlen:
    mov     x1, #0
.Lsl_loop:
    ldrb    w2, [x0, x1]
    cbz     w2, .Lsl_done
    add     x1, x1, #1
    b       .Lsl_loop
.Lsl_done:
    mov     x0, x1
    ret

/* Helper: find needle[0..nlen) inside hay[0..hlen) -> 1 if found, 0 if not. */
eths_contains:
    cmp     x3, #0
    b.eq    .Lsc_yes
    cmp     x1, x3
    b.lo    .Lsc_no
    sub     x4, x1, x3
    mov     x5, #0
.Lsc_outer:
    cmp     x5, x4
    b.hi    .Lsc_no
    mov     x6, #0
.Lsc_inner:
    cmp     x6, x3
    b.hs    .Lsc_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Lsc_next
    add     x6, x6, #1
    b       .Lsc_inner
.Lsc_next:
    add     x5, x5, #1
    b       .Lsc_outer
.Lsc_yes:
    mov     x0, #1
    ret
.Lsc_no:
    mov     x0, #0
    ret

/* Helper: initialize g_sr_srv, g_sr_db, g_sr_pool and bind all static arenas. */
eths_setup_env:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    ADR_PAGE(x0, g_sr_db)
    ADD_PAGEOFF(x0, g_sr_db)
    mov     x19, x0
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, g_sr_accs)
    ADD_PAGEOFF(x1, g_sr_accs)
    mov     x2, #16
    ADR_PAGE(x3, g_sr_slots)
    ADD_PAGEOFF(x3, g_sr_slots)
    mov     x4, #32
    ADR_PAGE(x5, g_sr_tslots)
    ADD_PAGEOFF(x5, g_sr_tslots)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, g_sr_codes)
    ADD_PAGEOFF(x1, g_sr_codes)
    mov     x2, #16
    ADR_PAGE(x3, g_sr_code_buf)
    ADD_PAGEOFF(x3, g_sr_code_buf)
    mov     x4, #4096
    ADR_PAGE(x5, g_sr_jrn)
    ADD_PAGEOFF(x5, g_sr_jrn)
    mov     x6, #64
    bl      SYM(mako_db_bind_code_journal)
    ADR_PAGE(x0, g_sr_pool)
    ADD_PAGEOFF(x0, g_sr_pool)
    ADR_PAGE(x1, g_sr_ptxs)
    ADD_PAGEOFF(x1, g_sr_ptxs)
    mov     x2, #16
    bl      SYM(mako_txpool_init)
    ADR_PAGE(x20, g_sr_srv)
    ADD_PAGEOFF(x20, g_sr_srv)
    mov     x0, x20
    mov     x1, x19
    ADR_PAGE(x2, g_sr_pool)
    ADD_PAGEOFF(x2, g_sr_pool)
    movz    x3, #8453
    bl      SYM(mako_ethrpc_server_init)
    mov     x0, x20
    ADR_PAGE(x1, g_sr_blocks)
    ADD_PAGEOFF(x1, g_sr_blocks)
    mov     x2, #8
    ADR_PAGE(x3, g_sr_rcpts)
    ADD_PAGEOFF(x3, g_sr_rcpts)
    mov     x4, #8
    ADR_PAGE(x5, g_sr_tx_hashes)
    ADD_PAGEOFF(x5, g_sr_tx_hashes)
    mov     x6, #16
    bl      SYM(mako_ethrpc_bind_store)
    mov     x0, x20
    ADR_PAGE(x1, g_sr_evm_stack)
    ADD_PAGEOFF(x1, g_sr_evm_stack)
    ADR_PAGE(x2, g_sr_evm_mem)
    ADD_PAGEOFF(x2, g_sr_evm_mem)
    mov     x3, #4096
    ADR_PAGE(x4, g_sr_evm_jd)
    ADD_PAGEOFF(x4, g_sr_evm_jd)
    ADR_PAGE(x5, g_sr_evm_rd)
    ADD_PAGEOFF(x5, g_sr_evm_rd)
    mov     x6, #1024
    bl      SYM(mako_ethrpc_bind_evm_arena)
    mov     x0, x20
    ADR_PAGE(x1, g_sr_scratch)
    ADD_PAGEOFF(x1, g_sr_scratch)
    mov     x2, #8192
    ADR_PAGE(x3, g_sr_work_tx)
    ADD_PAGEOFF(x3, g_sr_work_tx)
    ADR_PAGE(x4, g_sr_work_frame)
    ADD_PAGEOFF(x4, g_sr_work_frame)
    ADR_PAGE(x5, g_sr_work_env)
    ADD_PAGEOFF(x5, g_sr_work_env)
    ADR_PAGE(x6, g_sr_work_hvt)
    ADD_PAGEOFF(x6, g_sr_work_hvt)
    ADR_PAGE(x7, g_sr_work_hctx)
    ADD_PAGEOFF(x7, g_sr_work_hctx)
    bl      SYM(mako_ethrpc_bind_work)
    mov     x0, x20
    ADR_PAGE(x1, g_sr_work_call)
    ADD_PAGEOFF(x1, g_sr_work_call)
    ADR_PAGE(x2, g_sr_tx_arena)
    ADD_PAGEOFF(x2, g_sr_tx_arena)
    mov     x3, #4096
    mov     x4, #0
    bl      SYM(mako_ethrpc_bind_extra)
    /* Seed Alice (0x...aa01): balance=0x123456789abcdef01, nonce=7 */
    mov     x0, x19
    ADR_PAGE(x1, t_addr_alice)
    ADD_PAGEOFF(x1, t_addr_alice)
    ADR_PAGE(x2, t_bal_alice)
    ADD_PAGEOFF(x2, t_bal_alice)
    bl      SYM(mako_db_set_balance)
    mov     x0, x19
    ADR_PAGE(x1, t_addr_alice)
    ADD_PAGEOFF(x1, t_addr_alice)
    mov     x2, #7
    bl      SYM(mako_db_set_nonce)
    /* Seed Contract 1 (0x...cc01): returns 0x2a, slot 1 = 0xdeadbeef */
    mov     x0, x19
    ADR_PAGE(x1, t_addr_c1)
    ADD_PAGEOFF(x1, t_addr_c1)
    ADR_PAGE(x2, t_code_ret42)
    ADD_PAGEOFF(x2, t_code_ret42)
    mov     x3, #10
    bl      SYM(mako_db_set_account_code)
    mov     x0, x19
    ADR_PAGE(x1, t_addr_c1)
    ADD_PAGEOFF(x1, t_addr_c1)
    ADR_PAGE(x2, t_slot_1)
    ADD_PAGEOFF(x2, t_slot_1)
    ADR_PAGE(x3, t_val_deadbeef)
    ADD_PAGEOFF(x3, t_val_deadbeef)
    bl      SYM(mako_db_sstore)
    /* Seed Contract 2 (0x...cc02): SSTORE slot 2 = 0x99, SLOAD, RETURN (tests rollback) */
    mov     x0, x19
    ADR_PAGE(x1, t_addr_c2)
    ADD_PAGEOFF(x1, t_addr_c2)
    ADR_PAGE(x2, t_code_sstore)
    ADD_PAGEOFF(x2, t_code_sstore)
    mov     x3, #16
    bl      SYM(mako_db_set_account_code)
    /* Seed Contract 3 (0x...cc03): REVERT */
    mov     x0, x19
    ADR_PAGE(x1, t_addr_c3)
    ADD_PAGEOFF(x1, t_addr_c3)
    ADR_PAGE(x2, t_code_revert)
    ADD_PAGEOFF(x2, t_code_revert)
    mov     x3, #5
    bl      SYM(mako_db_set_account_code)
    /* Store genesis block #0 and head block #10 (baseFee = 1 gwei) */
    ADR_PAGE(x0, g_sr_hdr)
    ADD_PAGEOFF(x0, g_sr_hdr)
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x1, g_sr_hdr)
    ADD_PAGEOFF(x1, g_sr_hdr)
    mov     x0, x20
    ADR_PAGE(x2, t_hash_b0)
    ADD_PAGEOFF(x2, t_hash_b0)
    mov     x3, #0
    mov     x4, #0
    mov     x5, #512
    bl      SYM(mako_ethrpc_store_block)
    ADR_PAGE(x1, g_sr_hdr)
    ADD_PAGEOFF(x1, g_sr_hdr)
    mov     x2, #10
    str     x2, [x1, #HDR_NUMBER]
    movz    x2, #0xca00
    movk    x2, #0x3b9a, lsl #16
    str     x2, [x1, #HDR_BASE_FEE]
    movz    x2, #0xc380
    movk    x2, #0x01c9, lsl #16
    str     x2, [x1, #HDR_GAS_LIMIT]
    mov     x0, x20
    ADR_PAGE(x2, t_hash_b10)
    ADD_PAGEOFF(x2, t_hash_b10)
    ADR_PAGE(x3, t_hash_tx0)
    ADD_PAGEOFF(x3, t_hash_tx0)
    mov     x4, #1
    mov     x5, #777
    bl      SYM(mako_ethrpc_store_block)
    mov     x0, x20
    mov     x1, #1
    mov     x2, #1
    mov     x3, #0
    bl      SYM(mako_ethrpc_set_tags)
    /* Store 1 receipt for t_hash_tx0 */
    ADR_PAGE(x0, g_sr_rcpt_tmp)
    ADD_PAGEOFF(x0, g_sr_rcpt_tmp)
    mov     x1, #ETH_RCPT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x19, g_sr_rcpt_tmp)
    ADD_PAGEOFF(x19, g_sr_rcpt_tmp)
    mov     x0, x19
    ADR_PAGE(x1, t_hash_tx0)
    ADD_PAGEOFF(x1, t_hash_tx0)
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ETH_RCPT_BLK_HASH
    ADR_PAGE(x1, t_hash_b10)
    ADD_PAGEOFF(x1, t_hash_b10)
    bl      SYM(mako_db_copy32)
    mov     x1, #10
    str     x1, [x19, #ETH_RCPT_BLK_NUM]
    mov     x1, #21000
    str     x1, [x19, #ETH_RCPT_GAS_USED]
    str     x1, [x19, #ETH_RCPT_CUM_GAS]
    mov     x1, #1
    str     x1, [x19, #ETH_RCPT_STATUS]
    mov     x1, #2
    str     x1, [x19, #ETH_RCPT_TX_TYPE]
    mov     x1, #(ETH_RCPT_F_VALID | ETH_RCPT_F_HAS_TO)
    str     x1, [x19, #ETH_RCPT_FLAGS]
    mov     x0, x20
    mov     x1, x19
    bl      SYM(mako_ethrpc_store_receipt)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: invoke mako_ethrpc_handle_rpc on cstr req (x0), expect cstr needle (x1). */
eths_rpc_expect:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* req cstr */
    mov     x20, x1                         /* needle cstr */
    bl      eths_cstrlen
    mov     x21, x0                         /* req_len */
    mov     x0, x20
    bl      eths_cstrlen
    mov     x22, x0                         /* needle_len */
    ADR_PAGE(x0, g_sr_srv)
    ADD_PAGEOFF(x0, g_sr_srv)
    mov     x1, x19
    mov     x2, x21
    ADR_PAGE(x3, g_sr_resp)
    ADD_PAGEOFF(x3, g_sr_resp)
    mov     x4, #8192
    ADR_PAGE(x5, g_sr_res_tmp)
    ADD_PAGEOFF(x5, g_sr_res_tmp)
    mov     x6, #4096
    bl      SYM(mako_ethrpc_handle_rpc)
    tbnz    x0, #63, .Lre_fail
    mov     x1, x0
    ADR_PAGE(x0, g_sr_resp)
    ADD_PAGEOFF(x0, g_sr_resp)
    mov     x2, x20
    mov     x3, x22
    bl      eths_contains
    cbz     x0, .Lre_fail
    mov     x0, #0
    b       .Lre_ret
.Lre_fail:
    mov     x0, #1
.Lre_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: Chain metadata & StateDB read methods (10 RPC methods). */
FN_BEGIN mako_test_ethrpc_srv_meta_and_state
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      eths_setup_env
    ADR_PAGE(x0, t_req_chain_id)
    ADD_PAGEOFF(x0, t_req_chain_id)
    ADR_PAGE(x1, t_exp_chain_id)
    ADD_PAGEOFF(x1, t_exp_chain_id)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_blk_num)
    ADD_PAGEOFF(x0, t_req_blk_num)
    ADR_PAGE(x1, t_exp_blk_num)
    ADD_PAGEOFF(x1, t_exp_blk_num)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_gas_price)
    ADD_PAGEOFF(x0, t_req_gas_price)
    ADR_PAGE(x1, t_exp_gas_price)
    ADD_PAGEOFF(x1, t_exp_gas_price)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_prio_fee)
    ADD_PAGEOFF(x0, t_req_prio_fee)
    ADR_PAGE(x1, t_exp_prio_fee)
    ADD_PAGEOFF(x1, t_exp_prio_fee)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_client_ver)
    ADD_PAGEOFF(x0, t_req_client_ver)
    ADR_PAGE(x1, t_exp_client_ver)
    ADD_PAGEOFF(x1, t_exp_client_ver)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_net_ver)
    ADD_PAGEOFF(x0, t_req_net_ver)
    ADR_PAGE(x1, t_exp_net_ver)
    ADD_PAGEOFF(x1, t_exp_net_ver)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_bal_alice)
    ADD_PAGEOFF(x0, t_req_bal_alice)
    ADR_PAGE(x1, t_exp_bal_alice)
    ADD_PAGEOFF(x1, t_exp_bal_alice)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_nonce_alice)
    ADD_PAGEOFF(x0, t_req_nonce_alice)
    ADR_PAGE(x1, t_exp_nonce_alice)
    ADD_PAGEOFF(x1, t_exp_nonce_alice)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_code_c1)
    ADD_PAGEOFF(x0, t_req_code_c1)
    ADR_PAGE(x1, t_exp_code_c1)
    ADD_PAGEOFF(x1, t_exp_code_c1)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_code_eoa)
    ADD_PAGEOFF(x0, t_req_code_eoa)
    ADR_PAGE(x1, t_exp_empty_hex)
    ADD_PAGEOFF(x1, t_exp_empty_hex)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, t_req_slot_c1)
    ADD_PAGEOFF(x0, t_req_slot_c1)
    ADR_PAGE(x1, t_exp_slot_c1)
    ADD_PAGEOFF(x1, t_exp_slot_c1)
    bl      eths_rpc_expect
    cbnz    x0, .Lt1_fail
    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_ethrpc_srv_meta_and_state

/* Test 2: Block & receipt lookup methods + unknown method rejection. */
FN_BEGIN mako_test_ethrpc_srv_blocks_and_rcpt
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      eths_setup_env
    ADR_PAGE(x0, t_req_blk_latest)
    ADD_PAGEOFF(x0, t_req_blk_latest)
    ADR_PAGE(x1, t_exp_blk_num10)
    ADD_PAGEOFF(x1, t_exp_blk_num10)
    bl      eths_rpc_expect
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x0, t_req_blk_fin)
    ADD_PAGEOFF(x0, t_req_blk_fin)
    ADR_PAGE(x1, t_exp_blk_num0)
    ADD_PAGEOFF(x1, t_exp_blk_num0)
    bl      eths_rpc_expect
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x0, t_req_blk_miss)
    ADD_PAGEOFF(x0, t_req_blk_miss)
    ADR_PAGE(x1, t_exp_res_null)
    ADD_PAGEOFF(x1, t_exp_res_null)
    bl      eths_rpc_expect
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x0, t_req_blk_hash)
    ADD_PAGEOFF(x0, t_req_blk_hash)
    ADR_PAGE(x1, t_exp_blk_num10)
    ADD_PAGEOFF(x1, t_exp_blk_num10)
    bl      eths_rpc_expect
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x0, t_req_rcpt)
    ADD_PAGEOFF(x0, t_req_rcpt)
    ADR_PAGE(x1, t_exp_rcpt_ok)
    ADD_PAGEOFF(x1, t_exp_rcpt_ok)
    bl      eths_rpc_expect
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x0, t_req_unknown)
    ADD_PAGEOFF(x0, t_req_unknown)
    ADR_PAGE(x1, t_exp_err_mnf)
    ADD_PAGEOFF(x1, t_exp_err_mnf)
    bl      eths_rpc_expect
    cbnz    x0, .Lt2_fail
    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_ethrpc_srv_blocks_and_rcpt

/* Test 3: EVM eth_call (return, state rollback, revert) and eth_estimateGas. */
FN_BEGIN mako_test_ethrpc_srv_evm_call_and_est
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      eths_setup_env
    ADR_PAGE(x0, t_req_call_c1)
    ADD_PAGEOFF(x0, t_req_call_c1)
    ADR_PAGE(x1, t_exp_call_c1)
    ADD_PAGEOFF(x1, t_exp_call_c1)
    bl      eths_rpc_expect
    mov     x9, #1
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, t_req_call_c2)
    ADD_PAGEOFF(x0, t_req_call_c2)
    ADR_PAGE(x1, t_exp_call_c2)
    ADD_PAGEOFF(x1, t_exp_call_c2)
    bl      eths_rpc_expect
    mov     x9, #2
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, t_req_slot2_c2)
    ADD_PAGEOFF(x0, t_req_slot2_c2)
    ADR_PAGE(x1, t_exp_slot_zero)
    ADD_PAGEOFF(x1, t_exp_slot_zero)
    bl      eths_rpc_expect
    mov     x9, #3
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, t_req_call_c3)
    ADD_PAGEOFF(x0, t_req_call_c3)
    ADR_PAGE(x1, t_exp_err_rev)
    ADD_PAGEOFF(x1, t_exp_err_rev)
    bl      eths_rpc_expect
    mov     x9, #4
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, t_req_est_eoa)
    ADD_PAGEOFF(x0, t_req_est_eoa)
    ADR_PAGE(x1, t_exp_est_eoa)
    ADD_PAGEOFF(x1, t_exp_est_eoa)
    bl      eths_rpc_expect
    mov     x9, #5
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, t_req_est_c3)
    ADD_PAGEOFF(x0, t_req_est_c3)
    ADR_PAGE(x1, t_exp_err_rev)
    ADD_PAGEOFF(x1, t_exp_err_rev)
    bl      eths_rpc_expect
    mov     x9, #6
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, t_req_est_c1)
    ADD_PAGEOFF(x0, t_req_est_c1)
    ADR_PAGE(x1, t_exp_res_hex)
    ADD_PAGEOFF(x1, t_exp_res_hex)
    bl      eths_rpc_expect
    mov     x9, #7
    cbnz    x0, .Lt3_fail
    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, x9
.Lt3_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_ethrpc_srv_evm_call_and_est

/* Helper: append NUL-terminated cstr (x1) to MakoJsonWriter (x0). */
eths_jw_cstr:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x0, x1
    bl      eths_cstrlen
    mov     x2, x0
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test 4: Real signed EIP-1559 eth_sendRawTransaction over HTTP POST + HTTP 405/incomplete. */
FN_BEGIN mako_test_ethrpc_srv_send_raw_tx_and_http
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #512
    bl      eths_setup_env
    add     x0, sp, #112
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_TX_EIP1559
    str     x9, [sp, #(112 + TX_TYPE)]
    mov     x9, #(TX_FLAGS_HAS_TO | TX_FLAGS_HAS_CHAIN_ID)
    str     x9, [sp, #(112 + TX_FLAGS)]
    movz    x9, #8453
    str     x9, [sp, #(112 + TX_CHAIN_ID)]
    mov     x9, #50000
    str     x9, [sp, #(112 + TX_GAS_LIMIT)]
    movz    x9, #0xca00
    movk    x9, #0x3b9a, lsl #16
    str     x9, [sp, #(112 + TX_MAX_FEE)]
    movz    x9, #0x4240
    movk    x9, #0x000f, lsl #16
    str     x9, [sp, #(112 + TX_MAX_PRIO_FEE)]
    mov     x9, #1000
    str     x9, [sp, #(112 + TX_VALUE)]
    add     x0, sp, #(112 + TX_TO)
    ADR_PAGE(x1, t_addr_alice)
    ADD_PAGEOFF(x1, t_addr_alice)
    bl      SYM(mako_db_copy20)
    mov     x0, sp
    add     x1, sp, #112
    ADR_PAGE(x2, g_sr_sign_tmp)
    ADD_PAGEOFF(x2, g_sr_sign_tmp)
    mov     x3, #2048
    add     x4, x2, #2048
    mov     x5, #2048
    bl      SYM(mako_tx_signing_hash)
    cbnz    x0, .Lt4_fail
    add     x0, sp, #32
    mov     x1, sp
    ADR_PAGE(x2, t_priv_key)
    ADD_PAGEOFF(x2, t_priv_key)
    ADR_PAGE(x3, t_k_nonce)
    ADD_PAGEOFF(x3, t_k_nonce)
    bl      SYM(mako_secp_ecdsa_sign)
    cbz     x0, .Lt4_fail
    add     x0, sp, #(112 + TX_SIG_R)
    add     x1, sp, #32
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #(112 + TX_SIG_S)
    add     x1, sp, #64
    bl      SYM(mako_u256_from_be)
    ldrb    w9, [sp, #96]
    sub     x9, x9, #27
    str     x9, [sp, #(112 + TX_V)]
    ADR_PAGE(x0, g_sr_raw_tx)
    ADD_PAGEOFF(x0, g_sr_raw_tx)
    mov     x1, #1024
    add     x2, sp, #112
    ADR_PAGE(x3, g_sr_sign_tmp)
    ADD_PAGEOFF(x3, g_sr_sign_tmp)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    tbnz    x0, #63, .Lt4_fail
    mov     x19, x0
    ADR_PAGE(x20, g_sr_jw)
    ADD_PAGEOFF(x20, g_sr_jw)
    mov     x0, x20
    ADR_PAGE(x1, g_sr_json_req)
    ADD_PAGEOFF(x1, g_sr_json_req)
    mov     x2, #2048
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    ADR_PAGE(x1, t_send_pfx)
    ADD_PAGEOFF(x1, t_send_pfx)
    bl      eths_jw_cstr
    mov     x0, x20
    ADR_PAGE(x1, g_sr_raw_tx)
    ADD_PAGEOFF(x1, g_sr_raw_tx)
    mov     x2, x19
    bl      SYM(mako_ethrpc_write_hex_bytes)
    mov     x0, x20
    ADR_PAGE(x1, t_send_sfx)
    ADD_PAGEOFF(x1, t_send_sfx)
    bl      eths_jw_cstr
    ldr     x21, [x20, #JSON_W_LEN]
    mov     x0, x20
    ADR_PAGE(x1, g_sr_http_req)
    ADD_PAGEOFF(x1, g_sr_http_req)
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    ADR_PAGE(x1, t_http_post_pfx)
    ADD_PAGEOFF(x1, t_http_post_pfx)
    bl      eths_jw_cstr
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    mov     x0, x20
    ADR_PAGE(x1, t_http_crlf2)
    ADD_PAGEOFF(x1, t_http_crlf2)
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    mov     x0, x20
    ADR_PAGE(x1, g_sr_json_req)
    ADD_PAGEOFF(x1, g_sr_json_req)
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    ldr     x22, [x20, #JSON_W_LEN]
    ADR_PAGE(x0, g_sr_srv)
    ADD_PAGEOFF(x0, g_sr_srv)
    ADR_PAGE(x1, g_sr_http_req)
    ADD_PAGEOFF(x1, g_sr_http_req)
    mov     x2, x22
    ADR_PAGE(x3, g_sr_resp)
    ADD_PAGEOFF(x3, g_sr_resp)
    mov     x4, #8192
    ADR_PAGE(x5, g_sr_res_tmp)
    ADD_PAGEOFF(x5, g_sr_res_tmp)
    mov     x6, #4096
    bl      SYM(mako_ethrpc_handle_http)
    tbnz    x0, #63, .Lt4_fail
    mov     x21, x0
    ADR_PAGE(x0, t_exp_http_200)
    ADD_PAGEOFF(x0, t_exp_http_200)
    bl      eths_cstrlen
    mov     x3, x0
    ADR_PAGE(x0, g_sr_resp)
    ADD_PAGEOFF(x0, g_sr_resp)
    mov     x1, x21
    ADR_PAGE(x2, t_exp_http_200)
    ADD_PAGEOFF(x2, t_exp_http_200)
    bl      eths_contains
    cbz     x0, .Lt4_fail
    ADR_PAGE(x0, g_sr_pool)
    ADD_PAGEOFF(x0, g_sr_pool)
    ldr     x1, [x0, #POOL_COUNT]
    cmp     x1, #1
    b.ne    .Lt4_fail
    ADR_PAGE(x0, g_sr_srv)
    ADD_PAGEOFF(x0, g_sr_srv)
    ldr     x2, [x0, #ETHS_TX_ARENA_USED]
    cmp     x2, x19
    b.ne    .Lt4_fail
    /* GET -> HTTP 405 */
    ADR_PAGE(x0, t_http_get)
    ADD_PAGEOFF(x0, t_http_get)
    bl      eths_cstrlen
    mov     x2, x0
    ADR_PAGE(x0, g_sr_srv)
    ADD_PAGEOFF(x0, g_sr_srv)
    ADR_PAGE(x1, t_http_get)
    ADD_PAGEOFF(x1, t_http_get)
    ADR_PAGE(x3, g_sr_resp)
    ADD_PAGEOFF(x3, g_sr_resp)
    mov     x4, #8192
    ADR_PAGE(x5, g_sr_res_tmp)
    ADD_PAGEOFF(x5, g_sr_res_tmp)
    mov     x6, #4096
    bl      SYM(mako_ethrpc_handle_http)
    tbnz    x0, #63, .Lt4_fail
    mov     x21, x0
    ADR_PAGE(x0, t_exp_http_405)
    ADD_PAGEOFF(x0, t_exp_http_405)
    bl      eths_cstrlen
    mov     x3, x0
    ADR_PAGE(x0, g_sr_resp)
    ADD_PAGEOFF(x0, g_sr_resp)
    mov     x1, x21
    ADR_PAGE(x2, t_exp_http_405)
    ADD_PAGEOFF(x2, t_exp_http_405)
    bl      eths_contains
    cbz     x0, .Lt4_fail
    /* Partial HTTP -> MAKO_ERR_NOT_FOUND (-13) */
    ADR_PAGE(x0, t_http_partial)
    ADD_PAGEOFF(x0, t_http_partial)
    bl      eths_cstrlen
    mov     x2, x0
    ADR_PAGE(x0, g_sr_srv)
    ADD_PAGEOFF(x0, g_sr_srv)
    ADR_PAGE(x1, t_http_partial)
    ADD_PAGEOFF(x1, t_http_partial)
    ADR_PAGE(x3, g_sr_resp)
    ADD_PAGEOFF(x3, g_sr_resp)
    mov     x4, #8192
    ADR_PAGE(x5, g_sr_res_tmp)
    ADD_PAGEOFF(x5, g_sr_res_tmp)
    mov     x6, #4096
    bl      SYM(mako_ethrpc_handle_http)
    cmn     x0, #13
    b.ne    .Lt4_fail
    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #1
.Lt4_ret:
    add     sp, sp, #512
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_ethrpc_srv_send_raw_tx_and_http

/* Test 5: 500-iteration deterministic PRNG fuzz over handle_rpc and handle_http. */
FN_BEGIN mako_test_ethrpc_srv_fuzz
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #32
    bl      eths_setup_env
    mov     x0, sp
    movz    x1, #0xbeef
    movk    x1, #0xcafe, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0
.Ltf_loop:
    cmp     x19, #500
    b.hs    .Ltf_ok
    mov     x0, sp
    bl      SYM(mako_prng_next)
    and     x20, x0, #0x7f
    ADR_PAGE(x21, g_sr_fuzz_in)
    ADD_PAGEOFF(x21, g_sr_fuzz_in)
    mov     x22, #0
.Ltf_fill:
    cmp     x22, x20
    b.hs    .Ltf_call
    mov     x0, sp
    bl      SYM(mako_prng_next)
    strb    w0, [x21, x22]
    add     x22, x22, #1
    b       .Ltf_fill
.Ltf_call:
    ADR_PAGE(x0, g_sr_srv)
    ADD_PAGEOFF(x0, g_sr_srv)
    mov     x1, x21
    mov     x2, x20
    ADR_PAGE(x3, g_sr_resp)
    ADD_PAGEOFF(x3, g_sr_resp)
    mov     x4, #8192
    ADR_PAGE(x5, g_sr_res_tmp)
    ADD_PAGEOFF(x5, g_sr_res_tmp)
    mov     x6, #4096
    bl      SYM(mako_ethrpc_handle_rpc)
    tbnz    x0, #63, .Ltf_http
    cmp     x0, #8192
    b.hi    .Ltf_fail
.Ltf_http:
    ADR_PAGE(x0, g_sr_srv)
    ADD_PAGEOFF(x0, g_sr_srv)
    mov     x1, x21
    mov     x2, x20
    ADR_PAGE(x3, g_sr_resp)
    ADD_PAGEOFF(x3, g_sr_resp)
    mov     x4, #8192
    ADR_PAGE(x5, g_sr_res_tmp)
    ADD_PAGEOFF(x5, g_sr_res_tmp)
    mov     x6, #4096
    bl      SYM(mako_ethrpc_handle_http)
    tbnz    x0, #63, .Ltf_next
    cmp     x0, #8192
    b.hi    .Ltf_fail
.Ltf_next:
    add     x19, x19, #1
    b       .Ltf_loop
.Ltf_ok:
    mov     x0, #0
    b       .Ltf_ret
.Ltf_fail:
    mov     x0, #1
.Ltf_ret:
    add     sp, sp, #32
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_ethrpc_srv_fuzz

/* Helper: bind g_sr_bevm full multi-frame EVM arena onto g_sr_srv and seed nested contract c4. */
eths_setup_full_evm:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      eths_setup_env
    ADR_PAGE(x19, g_sr_bevm)
    ADD_PAGEOFF(x19, g_sr_bevm)
    ADR_PAGE(x0, g_sr_bevm_state)
    ADD_PAGEOFF(x0, g_sr_bevm_state)
    str     x0, [x19, #BEVM_STATE]
    ADR_PAGE(x0, g_sr_bevm_host)
    ADD_PAGEOFF(x0, g_sr_bevm_host)
    str     x0, [x19, #BEVM_HOST]
    ADR_PAGE(x0, g_sr_bevm_vt)
    ADD_PAGEOFF(x0, g_sr_bevm_vt)
    str     x0, [x19, #BEVM_VT]
    ADR_PAGE(x0, g_sr_bevm_env)
    ADD_PAGEOFF(x0, g_sr_bevm_env)
    str     x0, [x19, #BEVM_ENV]
    ADR_PAGE(x0, g_sr_bevm_accts)
    ADD_PAGEOFF(x0, g_sr_bevm_accts)
    mov     x1, #32
    stp     x0, x1, [x19, #BEVM_ACCTS]
    ADR_PAGE(x0, g_sr_bevm_slots)
    ADD_PAGEOFF(x0, g_sr_bevm_slots)
    mov     x1, #32
    stp     x0, x1, [x19, #BEVM_SLOTS]
    ADR_PAGE(x0, g_sr_bevm_trans)
    ADD_PAGEOFF(x0, g_sr_bevm_trans)
    mov     x1, #16
    stp     x0, x1, [x19, #BEVM_TRANS]
    ADR_PAGE(x0, g_sr_bevm_jrn)
    ADD_PAGEOFF(x0, g_sr_bevm_jrn)
    mov     x1, #64
    stp     x0, x1, [x19, #BEVM_JRN]
    ADR_PAGE(x0, g_sr_bevm_logs)
    ADD_PAGEOFF(x0, g_sr_bevm_logs)
    mov     x1, #16
    stp     x0, x1, [x19, #BEVM_LOGS]
    ADR_PAGE(x0, g_sr_bevm_frames)
    ADD_PAGEOFF(x0, g_sr_bevm_frames)
    movz    x1, #((4 * EVM_CHILD_ARENA_STRIDE) & 0xffff)
    movk    x1, #(((4 * EVM_CHILD_ARENA_STRIDE) >> 16) & 0xffff), lsl #16
    stp     x0, x1, [x19, #BEVM_FRAME_ARENA]
    ADR_PAGE(x0, g_sr_bevm_code)
    ADD_PAGEOFF(x0, g_sr_bevm_code)
    mov     x1, #8192
    stp     x0, x1, [x19, #BEVM_CODE_ARENA]
    ADR_PAGE(x0, g_sr_bevm_rlp)
    ADD_PAGEOFF(x0, g_sr_bevm_rlp)
    mov     x1, #4096
    stp     x0, x1, [x19, #BEVM_LOG_RLP]
    ADR_PAGE(x0, g_sr_bevm_ldata)
    ADD_PAGEOFF(x0, g_sr_bevm_ldata)
    mov     x1, #4096
    stp     x0, x1, [x19, #BEVM_LOG_DATA_BUF]
    stp     xzr, xzr, [x19, #BEVM_RESERVED0]
    /* Seed Contract 4 (0x...cc04): STATICCALL c1 (0x2a), ADD 1, RETURN 0x2b */
    ADR_PAGE(x0, g_sr_db)
    ADD_PAGEOFF(x0, g_sr_db)
    ADR_PAGE(x1, t_addr_c4)
    ADD_PAGEOFF(x1, t_addr_c4)
    ADR_PAGE(x2, t_code_nested_c4)
    ADD_PAGEOFF(x2, t_code_nested_c4)
    mov     x3, #19
    bl      SYM(mako_db_set_account_code)
    ADR_PAGE(x0, g_sr_srv)
    ADD_PAGEOFF(x0, g_sr_srv)
    mov     x1, x19
    bl      SYM(mako_ethrpc_bind_block_evm)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test 6: Full multi-frame EVM JSON-RPC bridge (nested STATICCALL, precompile, CREATE, gas). */
FN_BEGIN mako_test_ethrpc_srv_full_evm_bridge
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      eths_setup_full_evm
    /* 6a. Nested STATICCALL c4 -> c1 -> returns 0x2b */
    ADR_PAGE(x0, t_req_call_c4)
    ADD_PAGEOFF(x0, t_req_call_c4)
    ADR_PAGE(x1, t_exp_call_c4)
    ADD_PAGEOFF(x1, t_exp_call_c4)
    bl      eths_rpc_expect
    mov     x9, #1
    cbnz    x0, .Lt6_fail
    /* 6b. Precompile SHA-256 (0x02) on empty input -> exact SHA256("") digest */
    ADR_PAGE(x0, t_req_call_sha2)
    ADD_PAGEOFF(x0, t_req_call_sha2)
    ADR_PAGE(x1, t_exp_call_sha2)
    ADD_PAGEOFF(x1, t_exp_call_sha2)
    bl      eths_rpc_expect
    mov     x9, #2
    cbnz    x0, .Lt6_fail
    /* 6c. Contract CREATE via eth_call (no `to`) -> returns deployed runtime 0x602a00 */
    ADR_PAGE(x0, t_req_call_create)
    ADD_PAGEOFF(x0, t_req_call_create)
    ADR_PAGE(x1, t_exp_call_create)
    ADD_PAGEOFF(x1, t_exp_call_create)
    bl      eths_rpc_expect
    mov     x9, #3
    cbnz    x0, .Lt6_fail
    /* 6d. State-mutating SSTORE c2 returns 0x99 AND StateDB slot 2 stays strictly 0 */
    ADR_PAGE(x0, t_req_call_c2)
    ADD_PAGEOFF(x0, t_req_call_c2)
    ADR_PAGE(x1, t_exp_call_c2)
    ADD_PAGEOFF(x1, t_exp_call_c2)
    bl      eths_rpc_expect
    mov     x9, #4
    cbnz    x0, .Lt6_fail
    ADR_PAGE(x0, t_req_slot2_c2)
    ADD_PAGEOFF(x0, t_req_slot2_c2)
    ADR_PAGE(x1, t_exp_slot_zero)
    ADD_PAGEOFF(x1, t_exp_slot_zero)
    bl      eths_rpc_expect
    mov     x9, #5
    cbnz    x0, .Lt6_fail
    /* 6e. Revert contract c3 returns -32000 for both eth_call and eth_estimateGas */
    ADR_PAGE(x0, t_req_call_c3)
    ADD_PAGEOFF(x0, t_req_call_c3)
    ADR_PAGE(x1, t_exp_err_rev)
    ADD_PAGEOFF(x1, t_exp_err_rev)
    bl      eths_rpc_expect
    mov     x9, #6
    cbnz    x0, .Lt6_fail
    ADR_PAGE(x0, t_req_est_c3)
    ADD_PAGEOFF(x0, t_req_est_c3)
    ADR_PAGE(x1, t_exp_err_rev)
    ADD_PAGEOFF(x1, t_exp_err_rev)
    bl      eths_rpc_expect
    mov     x9, #7
    cbnz    x0, .Lt6_fail
    /* 6f. eth_estimateGas: EOA -> exact 0x5208; nested STATICCALL c4 -> hex gas */
    ADR_PAGE(x0, t_req_est_eoa)
    ADD_PAGEOFF(x0, t_req_est_eoa)
    ADR_PAGE(x1, t_exp_est_eoa)
    ADD_PAGEOFF(x1, t_exp_est_eoa)
    bl      eths_rpc_expect
    mov     x9, #8
    cbnz    x0, .Lt6_fail
    ADR_PAGE(x0, t_req_est_c4)
    ADD_PAGEOFF(x0, t_req_est_c4)
    ADR_PAGE(x1, t_exp_res_hex)
    ADD_PAGEOFF(x1, t_exp_res_hex)
    bl      eths_rpc_expect
    mov     x9, #9
    cbnz    x0, .Lt6_fail
    mov     x0, #0
    b       .Lt6_ret
.Lt6_fail:
    mov     x0, x9
.Lt6_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_ethrpc_srv_full_evm_bridge

/* ============================================================================
 * Read-only test vectors
 * ============================================================================ */
#ifdef __APPLE__
.section __TEXT,__const
#else
.section .rodata
#endif
.balign 8

t_addr_alice:   .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xaa,0x01
t_addr_c1:      .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xcc,0x01
t_addr_c2:      .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xcc,0x02
t_addr_c3:      .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xcc,0x03
t_addr_c4:      .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xcc,0x04

.balign 8
t_bal_alice:    .quad 0x23456789abcdef01, 0x0000000000000001, 0, 0
t_bal_zero:     .quad 0, 0, 0, 0
t_slot_1:       .quad 1, 0, 0, 0
t_val_deadbeef: .quad 0xdeadbeef, 0, 0, 0

t_code_ret42:
    .byte 0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3
t_code_sstore:
    .byte 0x60, 0x99, 0x60, 0x02, 0x55, 0x60, 0x02, 0x54
    .byte 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3
t_code_revert:
    .byte 0x60, 0x00, 0x60, 0x00, 0xfd
t_code_nested_c4:
    /* PUSH1 0x20, PUSH0, PUSH0, PUSH0, PUSH2 0xcc01, GAS, STATICCALL, */
    /* PUSH0, MLOAD, ADD, PUSH0, MSTORE, PUSH1 0x20, PUSH0, RETURN */
    .byte 0x60, 0x20, 0x5f, 0x5f, 0x5f, 0x61, 0xcc, 0x01, 0x5a, 0xfa
    .byte 0x5f, 0x51, 0x01, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3

t_hash_b0:      .fill 31, 1, 0x00
                .byte 0xb0
t_hash_b10:     .fill 31, 1, 0x00
                .byte 0x10
t_hash_tx0:     .fill 31, 1, 0x00
                .byte 0xee
t_priv_key:     .fill 31, 1, 0x00
                .byte 0x07
t_k_nonce:      .fill 31, 1, 0x00
                .byte 0x11

t_req_chain_id:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":[]}"
t_exp_chain_id:   .asciz "\"result\":\"0x2105\""
t_req_blk_num:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_blockNumber\",\"params\":[]}"
t_exp_blk_num:    .asciz "\"result\":\"0xa\""
t_req_gas_price:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_gasPrice\",\"params\":[]}"
t_exp_gas_price:  .asciz "\"result\":\"0x3baa0c40\""
t_req_prio_fee:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_maxPriorityFeePerGas\"}"
t_exp_prio_fee:   .asciz "\"result\":\"0xf4240\""
t_req_client_ver:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"web3_clientVersion\"}"
t_exp_client_ver: .asciz "\"result\":\"mako/v0.5.0/arm64\""
t_req_net_ver:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"net_version\"}"
t_exp_net_ver:    .asciz "\"result\":\"8453\""
t_req_bal_alice:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_getBalance\","
    .asciz "\"params\":[\"0x000000000000000000000000000000000000aa01\",\"latest\"]}"
t_exp_bal_alice:  .asciz "\"result\":\"0x123456789abcdef01\""
t_req_nonce_alice:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"eth_getTransactionCount\","
    .asciz "\"params\":[\"0x000000000000000000000000000000000000aa01\",\"latest\"]}"
t_exp_nonce_alice: .asciz "\"result\":\"0x7\""
t_req_code_c1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_getCode\","
    .asciz "\"params\":[\"0x000000000000000000000000000000000000cc01\",\"latest\"]}"
t_exp_code_c1:    .asciz "\"result\":\"0x602a60005260206000f3\""
t_req_code_eoa:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"eth_getCode\","
    .asciz "\"params\":[\"0x000000000000000000000000000000000000aa01\",\"latest\"]}"
t_exp_empty_hex:  .asciz "\"result\":\"0x\""
t_req_slot_c1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"eth_getStorageAt\","
    .asciz "\"params\":[\"0x000000000000000000000000000000000000cc01\",\"0x1\",\"latest\"]}"
t_exp_slot_c1:
    .asciz "\"result\":\"0x00000000000000000000000000000000000000000000000000000000deadbeef\""

t_req_blk_latest:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\","
    .asciz "\"params\":[\"latest\",false]}"
t_exp_blk_num10:  .asciz "\"number\":\"0xa\""
t_req_blk_fin:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_getBlockByNumber\","
    .asciz "\"params\":[\"finalized\",false]}"
t_exp_blk_num0:   .asciz "\"number\":\"0x0\""
t_req_blk_miss:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getBlockByNumber\","
    .asciz "\"params\":[\"0x99\",false]}"
t_exp_res_null:   .asciz "\"result\":null"
t_req_blk_hash:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_getBlockByHash\","
    .ascii "\"params\":[\"0x0000000000000000000000000000000000000000000000000000000000000010\","
    .asciz "false]}"
t_req_rcpt:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_getTransactionReceipt\","
    .asciz "\"params\":[\"0x00000000000000000000000000000000000000000000000000000000000000ee\"]}"
t_exp_rcpt_ok:    .asciz "\"status\":\"0x1\""
t_req_unknown:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_noSuchMethod\",\"params\":[]}"
t_exp_err_mnf:    .asciz "-32601"

t_req_call_c1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_call\","
    .asciz "\"params\":[{\"to\":\"0x000000000000000000000000000000000000cc01\"},\"latest\"]}"
t_exp_call_c1:
    .asciz "\"result\":\"0x000000000000000000000000000000000000000000000000000000000000002a\""
t_req_call_c2:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_call\","
    .asciz "\"params\":[{\"to\":\"0x000000000000000000000000000000000000cc02\"},\"latest\"]}"
t_exp_call_c2:
    .asciz "\"result\":\"0x0000000000000000000000000000000000000000000000000000000000000099\""
t_req_slot2_c2:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getStorageAt\","
    .asciz "\"params\":[\"0x000000000000000000000000000000000000cc02\",\"0x2\",\"latest\"]}"
t_exp_slot_zero:
    .asciz "\"result\":\"0x0000000000000000000000000000000000000000000000000000000000000000\""
t_req_call_c3:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_call\","
    .asciz "\"params\":[{\"to\":\"0x000000000000000000000000000000000000cc03\"},\"latest\"]}"
t_exp_err_rev:    .asciz "-32000"
t_req_est_eoa:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_estimateGas\","
    .asciz "\"params\":[{\"to\":\"0x000000000000000000000000000000000000aa01\"}]}"
t_exp_est_eoa:    .asciz "\"result\":\"0x5208\""
t_req_est_c3:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_estimateGas\","
    .asciz "\"params\":[{\"to\":\"0x000000000000000000000000000000000000cc03\"}]}"
t_req_est_c1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_estimateGas\","
    .asciz "\"params\":[{\"to\":\"0x000000000000000000000000000000000000cc01\"}]}"
t_exp_res_hex:    .asciz "\"result\":\"0x"
t_req_call_c4:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"eth_call\","
    .asciz "\"params\":[{\"to\":\"0x000000000000000000000000000000000000cc04\"},\"latest\"]}"
t_exp_call_c4:
    .asciz "\"result\":\"0x000000000000000000000000000000000000000000000000000000000000002b\""
t_req_call_sha2:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_call\","
    .ascii "\"params\":[{\"to\":\"0x0000000000000000000000000000000000000002\","
    .asciz "\"data\":\"0x\"},\"latest\"]}"
t_exp_call_sha2:
    .asciz "\"result\":\"0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\""
t_req_call_create:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"eth_call\","
    .asciz "\"params\":[{\"data\":\"0x6003600c60003960036000f3602a00\"},\"latest\"]}"
t_exp_call_create:
    .asciz "\"result\":\"0x602a00\""
t_req_est_c4:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"eth_estimateGas\","
    .asciz "\"params\":[{\"to\":\"0x000000000000000000000000000000000000cc04\"}]}"

t_send_pfx:
    .asciz "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_sendRawTransaction\",\"params\":["
t_send_sfx:       .asciz "]}"
t_http_post_pfx:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
    .asciz "Content-Length: "
t_http_crlf2:     .ascii "\r\n\r\n"
t_exp_http_200:   .asciz "HTTP/1.1 200 OK"
t_http_get:       .asciz "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
t_exp_http_405:   .asciz "HTTP/1.1 405"
t_http_partial:   .asciz "POST / HTTP/1.1\r\nContent-Length: 99\r\n\r\n{}"

/* ============================================================================
 * Static zero-initialized test arenas (.bss)
 * ============================================================================ */
.bss
.balign 16
g_sr_srv:        .skip ETHS_SIZE
g_sr_db:         .skip DB_STATE_SIZE
g_sr_accs:       .skip (16 * DB_ACC_SIZE)
g_sr_slots:      .skip (32 * DB_SLOT_SIZE)
g_sr_tslots:     .skip (16 * DB_TS_SIZE)
g_sr_codes:      .skip (16 * DB_CODE_SIZE)
g_sr_code_buf:   .skip 4096
g_sr_jrn:        .skip (64 * DB_JRN_SIZE)
g_sr_pool:       .skip POOL_SIZE
g_sr_ptxs:       .skip (16 * PTX_SIZE)
g_sr_blocks:     .skip (8 * ETH_BLK_SIZE)
g_sr_rcpts:      .skip (8 * ETH_RCPT_SIZE)
g_sr_tx_hashes:  .skip (16 * 32)
g_sr_evm_stack:  .skip EVM_STACK_BYTES
g_sr_evm_mem:    .skip 4096
g_sr_evm_jd:     .skip EVM_MAX_CODE_SIZE
g_sr_evm_rd:     .skip 1024
g_sr_scratch:    .skip 8192
g_sr_tx_arena:   .skip 4096
g_sr_work_tx:    .skip TX_SIZE
g_sr_work_frame: .skip EVM_FRAME_SIZE
g_sr_work_env:   .skip EVM_ENV_SIZE
g_sr_work_hvt:   .skip EVM_HVT_SIZE
g_sr_work_hctx:  .skip DB_HOST_SIZE
g_sr_work_call:  .skip ETH_CALL_SIZE
g_sr_hdr:        .skip HDR_SIZE
g_sr_rcpt_tmp:   .skip ETH_RCPT_SIZE
g_sr_sign_tmp:   .skip 4096
g_sr_raw_tx:     .skip 1024
g_sr_jw:         .skip JSON_W_SIZE
g_sr_json_req:   .skip 2048
g_sr_http_req:   .skip 4096
g_sr_resp:       .skip 8192
g_sr_res_tmp:    .skip 4096
g_sr_fuzz_in:    .skip 256
.balign 16
g_sr_bevm:       .skip BEVM_SIZE
g_sr_bevm_state: .skip EVM_STATE_SIZE
g_sr_bevm_host:  .skip BEVH_SIZE
g_sr_bevm_vt:    .skip EVM_HVT_SIZE
g_sr_bevm_env:   .skip EVM_ENV_SIZE
g_sr_bevm_accts: .skip (32 * EVM_AE_SIZE)
g_sr_bevm_slots: .skip (32 * EVM_SE_SIZE)
g_sr_bevm_trans: .skip (16 * EVM_TE_SIZE)
g_sr_bevm_jrn:   .skip (64 * EVM_JE_SIZE)
g_sr_bevm_logs:  .skip (16 * EVM_LE_SIZE)
g_sr_bevm_frames:.skip (4 * EVM_CHILD_ARENA_STRIDE)
g_sr_bevm_code:  .skip 8192
g_sr_bevm_rlp:   .skip 4096
g_sr_bevm_ldata: .skip 4096
