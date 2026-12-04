/* Unit, JWT auth, V3/V4 wire interop, rollback, and PRNG fuzz tests for
 * src/execution/engine/ (Execution-layer Engine API V3/V4 server & codec). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../trie/trie.inc"
#include "../txpool/txpool.inc"
#include "../../utilities/json/json_defs.inc"
#include "engine.inc"
#include "../evm/evm_layout.inc"
#include "../node/evm_bridge.inc"

SECTION_BSS
    .p2align 4
g_xe_db_canon:     .space DB_STATE_SIZE
g_xe_acc_c:        .space (DB_ACC_SIZE * 64)
g_xe_slot_c:       .space (DB_SLOT_SIZE * 128)
g_xe_ts_c:         .space (DB_TS_SIZE * 16)
g_xe_code_c:       .space (DB_CODE_SIZE * 8)
g_xe_cbuf_c:       .space 1024
g_xe_jrn_c:        .space (DB_JRN_SIZE * 128)

g_xe_db_work:      .space DB_STATE_SIZE
g_xe_acc_w:        .space (DB_ACC_SIZE * 64)
g_xe_slot_w:       .space (DB_SLOT_SIZE * 128)
g_xe_ts_w:         .space (DB_TS_SIZE * 16)
g_xe_code_w:       .space (DB_CODE_SIZE * 8)
g_xe_cbuf_w:       .space 1024
g_xe_jrn_w:        .space (DB_JRN_SIZE * 128)

g_xe_sr_scr:       .space DB_SR_SIZE
g_xe_trie:         .space TRIE_BLD_SIZE
g_xe_acct_mpt:     .space MPT_SIZE
g_xe_acct_nodes:   .space (256 * 384)
g_xe_stor_mpt:     .space MPT_SIZE
g_xe_stor_nodes:   .space (256 * 384)
g_xe_hdr_rlp:      .space 2048
g_xe_rlp_tmp:      .space 4096
g_xe_l1p:          .space 128
g_xe_io_vt:        .space IO_VT_SIZE
g_xe_pool:         .space POOL_SIZE
g_xe_pool_slots:   .space (PTX_SIZE * 16)
g_xe_pool_txs:     .space (SLICE_SIZE * 16)
g_xe_tx_order:     .space (SLICE_SIZE * 8)
g_xe_flz_htab:     .space (8192 * 4)
g_xe_pscr:         .space PSCR_SIZE

g_xe_srv:          .space ENGS_SIZE
g_xe_blocks:       .space (ENGBLK_SIZE * 8)
g_xe_jobs:         .space (ENGJOB_SIZE * 4)
g_xe_work_txs:     .space (SLICE_SIZE * 32)
g_xe_work_arena:   .space 16384
g_xe_job_txs:      .space (SLICE_SIZE * 64)
g_xe_job_arena:    .space 32768
g_xe_rcpt_slices:  .space (SLICE_SIZE * 32)
g_xe_rcpt_arena:   .space 16384

g_xe_gen_hdr:      .space HDR_SIZE
g_xe_fcu:          .space FCU_SIZE
g_xe_eattr:        .space ENGATTR_SIZE
g_xe_fcu_res:      .space ENGF_SIZE
g_xe_pstat:        .space ENGST_SIZE
g_xe_dep_tx:       .space 512
g_xe_dep_slice:    .space ENGTX_SIZE
g_xe_rpc_buf:      .space 16384
g_xe_http_buf:     .space 18432
g_xe_resp_buf:     .space 32768
g_xe_tmp_buf:      .space 32768
g_xe_ep_copy:      .space 16384
g_xe_prng:         .space PRNG_SIZE
g_xe_fuzz_bytes:   .space 256
g_xe_fuzz_out:     .space 256
g_xe_evm_arena:    .space BEVM_SIZE
g_xe_evm_state:    .space EVM_STATE_SIZE
g_xe_evm_host:     .space BEVH_SIZE
g_xe_evm_vt:       .space EVM_HVT_SIZE
g_xe_evm_env:      .space EVM_ENV_SIZE
g_xe_evm_accts:    .space (EVM_AE_SIZE * 64)
g_xe_evm_slots:    .space (EVM_SE_SIZE * 128)
g_xe_evm_trans:    .space (EVM_TE_SIZE * 32)
g_xe_evm_jrn:      .space (EVM_JE_SIZE * 256)
g_xe_evm_logs:     .space (EVM_LE_SIZE * 64)
g_xe_evm_frames:   .space (EVM_CHILD_ARENA_STRIDE * 2)
g_xe_evm_code:     .space 8192
g_xe_evm_log_rlp:  .space 4096
g_xe_evm_log_data: .space 4096
g_xe_dep_addr:     .space 32
g_xe_sload_key:    .space 32
g_xe_sload_val:    .space 32

SECTION_RODATA
    .balign 8
g_xe_jwt_secret:
    .byte 0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88
g_xe_jwt_wrong:
    .byte 0xff,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe
    .byte 0xde,0xad,0xbe,0xef,0xca,0xfe,0xba,0xbe,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88
g_xe_addr_bob:
    .byte 0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb
    .byte 0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0xbb,0x02
g_xe_addr_coinbase:
    .byte 0x42,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x11
g_xe_addr_dep_from:
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad
    .byte 0xde,0xad,0xde,0xad,0xde,0xad,0xde,0xad,0xde,0x01
g_xe_beacon_root:
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0x00
    .byte 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10
g_xe_prev_randao:
    .byte 0x55,0x44,0x33,0x22,0x11,0x00,0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99,0x88,0x77,0x66
    .byte 0x01,0x12,0x23,0x34,0x45,0x56,0x67,0x78,0x89,0x9a,0xab,0xbc,0xcd,0xde,0xef,0xf0
g_xe_src_hash:
    .byte 0x7e,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    .byte 0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
g_xe_src_hash2:
    .byte 0x7e,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
    .byte 0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f
g_xe_initcode:
    .byte 0x64,0x5f,0x35,0x5f,0x55,0x00,0x5f,0x52,0x60,0x05,0x60,0x1b,0xf3
g_xe_runtime:
    .byte 0x5f,0x35,0x5f,0x55,0x00
g_xe_calldata:
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00
    .byte 0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xde,0xad,0xbe,0xef
g_xe_unknown_hash:
    .byte 0x99,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00,0xaa,0xbb,0xcc,0xdd,0xee,0xff
    .byte 0xde,0xad,0xc0,0xde,0xfe,0xed,0xfa,0xce,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
g_xe_host:       .ascii "127.0.0.1:8551"
g_xe_get_req:    .ascii "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
g_xe_bad_http:   .ascii "BADLINE\r\n\r\n"
g_xe_part_http:  .ascii "POST / HTTP/1.1\r\nContent-Length: 50\r\n\r\n{\"a\":1}"
g_xe_noauth_req:
    .ascii "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 75\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"engine_exchangeCapabilities\",\"params\":[]}"
g_xe_caps_body:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":"
    .ascii "\"engine_exchangeCapabilities\",\"params\":[[]]}"
g_xe_unk_method:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"engine_doesNotExist\",\"params\":[]}"
g_xe_bad_json:   .ascii "{not valid json"
g_xe_unk_pid:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":"
    .ascii "\"engine_getPayloadV3\",\"params\":[\"0x0300000000000099\"]}"
g_xe_np_v3_pfx:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"engine_newPayloadV3\",\"params\":["
g_xe_np_v4_pfx:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"engine_newPayloadV4\",\"params\":["
g_xe_np_mid:     .ascii ",[],"
g_xe_np_v3_sfx:  .ascii "]}"
g_xe_np_v4_sfx:  .ascii ",[]]}"
g_xe_k_res:      .ascii "result"
g_xe_k_err:      .ascii "error"
g_xe_k_code:     .ascii "code"
g_xe_k_ep:       .ascii "executionPayload"
g_xe_k_bv:       .ascii "blockValue"
g_xe_k_bb:       .ascii "blobsBundle"
g_xe_k_er:       .ascii "executionRequests"
g_xe_k_bh:       .ascii "blockHash"
g_xe_k_ph:       .ascii "parentHash"
g_xe_k_sr:       .ascii "stateRoot"

.text

xe_mock_clock:
    movz    x0, #0x9680
    movk    x0, #0x0098, lsl #16
    ret

/* Helper: initialize DBs, scratch, pool, genesis block, and MakoEngineServer with flags x0. */
xe_init_fixture:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x22, x0                         /* eng_flags */
    /* Init canonical DB */
    ADR_PAGE(x19, g_xe_db_canon)
    ADD_PAGEOFF(x19, g_xe_db_canon)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, g_xe_acc_c)
    ADD_PAGEOFF(x1, g_xe_acc_c)
    mov     x2, #64
    ADR_PAGE(x3, g_xe_slot_c)
    ADD_PAGEOFF(x3, g_xe_slot_c)
    mov     x4, #128
    ADR_PAGE(x5, g_xe_ts_c)
    ADD_PAGEOFF(x5, g_xe_ts_c)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, g_xe_code_c)
    ADD_PAGEOFF(x1, g_xe_code_c)
    mov     x2, #8
    ADR_PAGE(x3, g_xe_cbuf_c)
    ADD_PAGEOFF(x3, g_xe_cbuf_c)
    mov     x4, #1024
    ADR_PAGE(x5, g_xe_jrn_c)
    ADD_PAGEOFF(x5, g_xe_jrn_c)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)
    /* Init work DB */
    ADR_PAGE(x20, g_xe_db_work)
    ADD_PAGEOFF(x20, g_xe_db_work)
    mov     x0, x20
    bl      SYM(mako_db_init)
    mov     x0, x20
    ADR_PAGE(x1, g_xe_acc_w)
    ADD_PAGEOFF(x1, g_xe_acc_w)
    mov     x2, #64
    ADR_PAGE(x3, g_xe_slot_w)
    ADD_PAGEOFF(x3, g_xe_slot_w)
    mov     x4, #128
    ADR_PAGE(x5, g_xe_ts_w)
    ADD_PAGEOFF(x5, g_xe_ts_w)
    mov     x6, #16
    bl      SYM(mako_db_bind_tables)
    mov     x0, x20
    ADR_PAGE(x1, g_xe_code_w)
    ADD_PAGEOFF(x1, g_xe_code_w)
    mov     x2, #8
    ADR_PAGE(x3, g_xe_cbuf_w)
    ADD_PAGEOFF(x3, g_xe_cbuf_w)
    mov     x4, #1024
    ADR_PAGE(x5, g_xe_jrn_w)
    ADD_PAGEOFF(x5, g_xe_jrn_w)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)
    /* Init sr_scr + trie + io_vt + pscr + l1p + txpool */
    ADR_PAGE(x21, g_xe_sr_scr)
    ADD_PAGEOFF(x21, g_xe_sr_scr)
    ADR_PAGE(x9, g_xe_acct_mpt)
    ADD_PAGEOFF(x9, g_xe_acct_mpt)
    ADR_PAGE(x10, g_xe_acct_nodes)
    ADD_PAGEOFF(x10, g_xe_acct_nodes)
    stp     x9, x10, [x21, #DB_SR_ACCT_MPT]
    mov     x9, #256
    str     x9, [x21, #DB_SR_ACCT_MAX]
    ADR_PAGE(x9, g_xe_stor_mpt)
    ADD_PAGEOFF(x9, g_xe_stor_mpt)
    ADR_PAGE(x10, g_xe_stor_nodes)
    ADD_PAGEOFF(x10, g_xe_stor_nodes)
    stp     x9, x10, [x21, #DB_SR_STOR_MPT]
    mov     x9, #256
    str     x9, [x21, #DB_SR_STOR_MAX]
    ADR_PAGE(x9, g_xe_io_vt)
    ADD_PAGEOFF(x9, g_xe_io_vt)
    ADR_PAGE(x10, xe_mock_clock)
    ADD_PAGEOFF(x10, xe_mock_clock)
    str     x10, [x9, #IO_VT_CLOCK_NS]
    ADR_PAGE(x9, g_xe_l1p)
    ADD_PAGEOFF(x9, g_xe_l1p)
    mov     x0, x9
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, g_xe_l1p)
    ADD_PAGEOFF(x9, g_xe_l1p)
    mov     x10, #100
    str     x10, [x9, #0]
    mov     x10, #10
    str     x10, [x9, #8]
    mov     x10, #1000
    str     x10, [x9, #16]
    mov     x10, #500
    str     x10, [x9, #24]
    mov     x10, #50
    str     x10, [x9, #56]
    mov     x10, #25
    str     x10, [x9, #64]
    mov     x10, #160
    str     x10, [x9, #72]
    ADR_PAGE(x21, g_xe_pscr)
    ADD_PAGEOFF(x21, g_xe_pscr)
    ADR_PAGE(x9, g_xe_trie)
    ADD_PAGEOFF(x9, g_xe_trie)
    ADR_PAGE(x10, g_xe_sr_scr)
    ADD_PAGEOFF(x10, g_xe_sr_scr)
    stp     x9, x10, [x21, #PSCR_TRIE_BLD]
    ADR_PAGE(x9, g_xe_hdr_rlp)
    ADD_PAGEOFF(x9, g_xe_hdr_rlp)
    mov     x10, #2048
    stp     x9, x10, [x21, #PSCR_HDR_RLP_BUF]
    ADR_PAGE(x9, g_xe_rlp_tmp)
    ADD_PAGEOFF(x9, g_xe_rlp_tmp)
    mov     x10, #4096
    stp     x9, x10, [x21, #PSCR_RLP_TMP_BUF]
    ADR_PAGE(x9, g_xe_io_vt)
    ADD_PAGEOFF(x9, g_xe_io_vt)
    ADR_PAGE(x10, g_xe_flz_htab)
    ADD_PAGEOFF(x10, g_xe_flz_htab)
    stp     x9, x10, [x21, #PSCR_IO_VT]
    ADR_PAGE(x9, g_xe_pool_txs)
    ADD_PAGEOFF(x9, g_xe_pool_txs)
    mov     x10, #16
    stp     x9, x10, [x21, #PSCR_POOL_TXS]
    /* Init txpool */
    ADR_PAGE(x0, g_xe_pool)
    ADD_PAGEOFF(x0, g_xe_pool)
    ADR_PAGE(x1, g_xe_pool_slots)
    ADD_PAGEOFF(x1, g_xe_pool_slots)
    mov     x2, #16
    mov     x3, #8453
    bl      SYM(mako_txpool_init)
    /* Build genesis header (block 0) with valid stateRoot and real RLP blockHash */
    ADR_PAGE(x21, g_xe_gen_hdr)
    ADD_PAGEOFF(x21, g_xe_gen_hdr)
    mov     x0, x21
    bl      SYM(mako_exec_eng_init_pos_hdr)
    mov     x0, x19
    add     x1, x21, #HDR_STATE_ROOT
    ADR_PAGE(x2, g_xe_sr_scr)
    ADD_PAGEOFF(x2, g_xe_sr_scr)
    bl      SYM(mako_db_compute_state_root)
    movz    x9, #0x4240                     /* 30_000_000 = 0x01c9c380 */
    movz    x9, #0xc380
    movk    x9, #0x01c9, lsl #16
    str     x9, [x21, #HDR_GAS_LIMIT]
    movz    x9, #0xca00                     /* 1_000_000_000 = 0x3b9aca00 */
    movk    x9, #0x3b9a, lsl #16
    str     x9, [x21, #HDR_BASE_FEE]
    movz    x9, #0x2400                     /* 1_700_000_000 = 0x6553f100 */
    movz    x9, #0xf100
    movk    x9, #0x6553, lsl #16
    str     x9, [x21, #HDR_TIMESTAMP]
    mov     x9, #31
    tst     x22, #ENG_F_ISTHMUS_V4
    b.eq    .Lxef_gflags
    mov     x9, #63
.Lxef_gflags:
    str     x9, [x21, #HDR_FLAGS]
    ADR_PAGE(x0, g_xe_hdr_rlp)
    ADD_PAGEOFF(x0, g_xe_hdr_rlp)
    mov     x1, #2048
    mov     x2, x21
    ADR_PAGE(x3, g_xe_rlp_tmp)
    ADD_PAGEOFF(x3, g_xe_rlp_tmp)
    mov     x4, #4096
    bl      SYM(mako_header_encode)
    mov     x2, x0
    add     x0, x21, #HDR_HASH
    ADR_PAGE(x1, g_xe_hdr_rlp)
    ADD_PAGEOFF(x1, g_xe_hdr_rlp)
    bl      SYM(mako_keccak256)
    /* Wire MakoEngineServer */
    ADR_PAGE(x19, g_xe_srv)
    ADD_PAGEOFF(x19, g_xe_srv)
    mov     x0, x19
    mov     x1, #ENGS_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, g_xe_blocks)
    ADD_PAGEOFF(x9, g_xe_blocks)
    mov     x10, #8
    stp     x9, x10, [x19, #ENGS_BLOCKS]
    ADR_PAGE(x9, g_xe_jobs)
    ADD_PAGEOFF(x9, g_xe_jobs)
    mov     x10, #4
    stp     x9, x10, [x19, #ENGS_JOBS]
    ADR_PAGE(x9, g_xe_db_canon)
    ADD_PAGEOFF(x9, g_xe_db_canon)
    ADR_PAGE(x10, g_xe_db_work)
    ADD_PAGEOFF(x10, g_xe_db_work)
    stp     x9, x10, [x19, #ENGS_DB]
    ADR_PAGE(x9, g_xe_pool)
    ADD_PAGEOFF(x9, g_xe_pool)
    ADR_PAGE(x10, g_xe_pscr)
    ADD_PAGEOFF(x10, g_xe_pscr)
    stp     x9, x10, [x19, #ENGS_TXPOOL]
    ADR_PAGE(x9, g_xe_sr_scr)
    ADD_PAGEOFF(x9, g_xe_sr_scr)
    ADR_PAGE(x10, g_xe_io_vt)
    ADD_PAGEOFF(x10, g_xe_io_vt)
    stp     x9, x10, [x19, #ENGS_SR]
    ADR_PAGE(x9, g_xe_l1p)
    ADD_PAGEOFF(x9, g_xe_l1p)
    ADR_PAGE(x10, g_xe_jwt_secret)
    ADD_PAGEOFF(x10, g_xe_jwt_secret)
    stp     x9, x10, [x19, #ENGS_L1_FEE_PARAMS]
    mov     x9, #8453
    str     x9, [x19, #ENGS_CHAIN_ID]
    str     x22, [x19, #ENGS_FLAGS]
    mov     x9, #1                          /* Bedrock+ default */
    tst     x22, #ENG_F_ISTHMUS_V4
    b.eq    .Lxef_upg
    mov     x9, #4                          /* Jovian */
.Lxef_upg:
    str     x9, [x19, #ENGS_UPG_ID]
    ADR_PAGE(x9, g_xe_work_txs)
    ADD_PAGEOFF(x9, g_xe_work_txs)
    mov     x10, #32
    stp     x9, x10, [x19, #ENGS_WORK_TX_SLICES]
    ADR_PAGE(x9, g_xe_work_arena)
    ADD_PAGEOFF(x9, g_xe_work_arena)
    mov     x10, #16384
    stp     x9, x10, [x19, #ENGS_WORK_TX_ARENA]
    ADR_PAGE(x9, g_xe_job_txs)
    ADD_PAGEOFF(x9, g_xe_job_txs)
    mov     x10, #64
    stp     x9, x10, [x19, #ENGS_JOB_TX_SLICES]
    ADR_PAGE(x9, g_xe_job_arena)
    ADD_PAGEOFF(x9, g_xe_job_arena)
    mov     x10, #32768
    stp     x9, x10, [x19, #ENGS_JOB_TX_ARENA]
    ADR_PAGE(x9, g_xe_rcpt_slices)
    ADD_PAGEOFF(x9, g_xe_rcpt_slices)
    ADR_PAGE(x10, g_xe_rcpt_arena)
    ADD_PAGEOFF(x10, g_xe_rcpt_arena)
    stp     x9, x10, [x19, #ENGS_RCPT_SLICES]
    mov     x9, #16384
    str     x9, [x19, #ENGS_RCPT_ARENA_CAP]
    mov     x0, x19
    mov     x1, x21
    add     x2, x21, #HDR_HASH
    bl      SYM(mako_exec_eng_init)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Helper: encode a valid EIP-2718 0x7e deposit tx into g_xe_dep_tx -> encoded len. */
xe_make_deposit_tx:
    sub     sp, sp, #416
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    add     x0, sp, #32
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #0x7e                       /* EIP-2718 OP deposit */
    str     x9, [sp, #(32 + TX_TYPE)]
    mov     x9, #TX_FLAGS_HAS_TO
    str     x9, [sp, #(32 + TX_FLAGS)]
    mov     x9, #50000
    str     x9, [sp, #(32 + TX_GAS_LIMIT)]
    mov     x9, #1000
    str     x9, [sp, #(32 + TX_VALUE)]
    str     x9, [sp, #(32 + TX_MINT_LO)]
    add     x0, sp, #(32 + TX_SOURCE_HASH)
    ADR_PAGE(x1, g_xe_src_hash)
    ADD_PAGEOFF(x1, g_xe_src_hash)
    bl      SYM(mako_db_copy32)
    add     x0, sp, #(32 + TX_FROM)
    ADR_PAGE(x1, g_xe_addr_dep_from)
    ADD_PAGEOFF(x1, g_xe_addr_dep_from)
    bl      SYM(mako_db_copy20)
    add     x0, sp, #(32 + TX_TO)
    ADR_PAGE(x1, g_xe_addr_bob)
    ADD_PAGEOFF(x1, g_xe_addr_bob)
    bl      SYM(mako_db_copy20)
    ADR_PAGE(x0, g_xe_dep_tx)
    ADD_PAGEOFF(x0, g_xe_dep_tx)
    mov     x1, #512
    add     x2, sp, #32
    ADR_PAGE(x3, g_xe_rlp_tmp)
    ADD_PAGEOFF(x3, g_xe_rlp_tmp)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #416
    ret

/* Helper: check HTTP status code (3-digit u64 in x2) and return body offset in x0 (-1 on err). */
xe_check_http_status:
    cmp     x1, #16
    b.lo    .Lxhs_fail
    ldrb    w3, [x0, #9]
    sub     w3, w3, #'0'
    ldrb    w4, [x0, #10]
    sub     w4, w4, #'0'
    ldrb    w5, [x0, #11]
    sub     w5, w5, #'0'
    mov     w6, #100
    mul     w3, w3, w6
    mov     w6, #10
    madd    w3, w4, w6, w3
    add     w3, w3, w5
    cmp     x3, x2
    b.ne    .Lxhs_fail
    mov     x3, #12
.Lxhs_scan:
    add     x4, x3, #4
    cmp     x4, x1
    b.hi    .Lxhs_fail
    ldrb    w5, [x0, x3]
    cmp     w5, #13
    b.ne    .Lxhs_next
    ldrb    w5, [x0, x3]
    add     x6, x3, #1
    ldrb    w5, [x0, x6]
    cmp     w5, #10
    b.ne    .Lxhs_next
    add     x6, x3, #2
    ldrb    w5, [x0, x6]
    cmp     w5, #13
    b.ne    .Lxhs_next
    add     x6, x3, #3
    ldrb    w5, [x0, x6]
    cmp     w5, #10
    b.ne    .Lxhs_next
    mov     x0, x4
    ret
.Lxhs_next:
    add     x3, x3, #1
    b       .Lxhs_scan
.Lxhs_fail:
    mov     x0, #-1
    ret

/* Helper: extract JSON-RPC "error"."code" as signed i64 from buf(x0, len x1) -> x0 (0 on miss). */
xe_get_rpc_err_code:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x2, x1
    mov     x1, #0
    ADR_PAGE(x3, g_xe_k_err)
    ADD_PAGEOFF(x3, g_xe_k_err)
    mov     x4, #5
    add     x5, sp, #32
    add     x6, sp, #40
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lxge_miss
    mov     x0, x19
    ldr     x1, [sp, #32]
    mov     x2, x20
    ADR_PAGE(x3, g_xe_k_code)
    ADD_PAGEOFF(x3, g_xe_k_code)
    mov     x4, #4
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lxge_miss
    ldr     x1, [sp, #48]
    ldr     x2, [sp, #56]
    cmp     x2, #2
    b.lo    .Lxge_miss
    add     x0, x19, x1
    ldrb    w3, [x0]
    cmp     w3, #'-'
    b.ne    .Lxge_miss
    add     x0, x0, #1
    sub     x1, x2, #1
    add     x2, sp, #48
    bl      SYM(mako_exec_eng_parse_u64_flex)
    cbnz    x0, .Lxge_miss
    ldr     x0, [sp, #48]
    neg     x0, x0
    b       .Lxge_ret
.Lxge_miss:
    mov     x0, #0
.Lxge_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Test 1: HTTP framing, JWT HS256 enforcement, exchangeCapabilities, and RPC error codes. */
FN_BEGIN mako_test_exec_engine_jwt_and_caps
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* writer=[sp,#48..71] */
    mov     x0, #(ENG_F_REQUIRE_JWT | ENG_F_EIP4788 | ENG_F_EIP2935)
    bl      xe_init_fixture
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x19, g_xe_srv)
    ADD_PAGEOFF(x19, g_xe_srv)
    ADR_PAGE(x20, g_xe_resp_buf)
    ADD_PAGEOFF(x20, g_xe_resp_buf)
    movz    x21, #0xf100                    /* now_secs = 1700000000 */
    movk    x21, #0x6553, lsl #16

    /* 1a. GET / -> 405 Method Not Allowed */
    mov     x0, x19
    ADR_PAGE(x1, g_xe_get_req)
    ADD_PAGEOFF(x1, g_xe_get_req)
    mov     x2, #35
    mov     x3, x21
    mov     x4, x20
    mov     x5, #32768
    ADR_PAGE(x6, g_xe_tmp_buf)
    ADD_PAGEOFF(x6, g_xe_tmp_buf)
    mov     x7, #32768
    bl      SYM(mako_exec_eng_handle_http)
    tbnz    x0, #63, .Lt1_fail
    mov     x1, x0
    mov     x0, x20
    mov     x2, #405
    bl      xe_check_http_status
    tbnz    x0, #63, .Lt1_fail

    /* 1b. Truncated HTTP -> MAKO_ERR_NOT_FOUND */
    mov     x0, x19
    ADR_PAGE(x1, g_xe_part_http)
    ADD_PAGEOFF(x1, g_xe_part_http)
    mov     x2, #46
    mov     x3, x21
    mov     x4, x20
    mov     x5, #32768
    ADR_PAGE(x6, g_xe_tmp_buf)
    ADD_PAGEOFF(x6, g_xe_tmp_buf)
    mov     x7, #32768
    bl      SYM(mako_exec_eng_handle_http)
    cmn     x0, #13
    b.ne    .Lt1_fail

    /* 1c. Malformed HTTP -> 400 Bad Request */
    mov     x0, x19
    ADR_PAGE(x1, g_xe_bad_http)
    ADD_PAGEOFF(x1, g_xe_bad_http)
    mov     x2, #11
    mov     x3, x21
    mov     x4, x20
    mov     x5, #32768
    ADR_PAGE(x6, g_xe_tmp_buf)
    ADD_PAGEOFF(x6, g_xe_tmp_buf)
    mov     x7, #32768
    bl      SYM(mako_exec_eng_handle_http)
    tbnz    x0, #63, .Lt1_fail
    mov     x1, x0
    mov     x0, x20
    mov     x2, #400
    bl      xe_check_http_status
    tbnz    x0, #63, .Lt1_fail

    /* 1d. Missing Bearer header -> 401 Unauthorized */
    mov     x0, x19
    ADR_PAGE(x1, g_xe_noauth_req)
    ADD_PAGEOFF(x1, g_xe_noauth_req)
    mov     x2, #131
    mov     x3, x21
    mov     x4, x20
    mov     x5, #32768
    ADR_PAGE(x6, g_xe_tmp_buf)
    ADD_PAGEOFF(x6, g_xe_tmp_buf)
    mov     x7, #32768
    bl      SYM(mako_exec_eng_handle_http)
    tbnz    x0, #63, .Lt1_fail
    mov     x1, x0
    mov     x0, x20
    mov     x2, #401
    bl      xe_check_http_status
    tbnz    x0, #63, .Lt1_fail

    /* 1e. Wrong JWT secret -> 401 Unauthorized */
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_http_buf)
    ADD_PAGEOFF(x1, g_xe_http_buf)
    mov     x2, #18432
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_host)
    ADD_PAGEOFF(x1, g_xe_host)
    mov     x2, #14
    ADR_PAGE(x3, g_xe_jwt_wrong)
    ADD_PAGEOFF(x3, g_xe_jwt_wrong)
    mov     x4, x21
    ADR_PAGE(x5, g_xe_caps_body)
    ADD_PAGEOFF(x5, g_xe_caps_body)
    mov     x6, #77
    bl      SYM(mako_http_write_engine_req)
    cbnz    x0, .Lt1_fail
    mov     x0, x19
    ADR_PAGE(x1, g_xe_http_buf)
    ADD_PAGEOFF(x1, g_xe_http_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    mov     x3, x21
    mov     x4, x20
    mov     x5, #32768
    ADR_PAGE(x6, g_xe_tmp_buf)
    ADD_PAGEOFF(x6, g_xe_tmp_buf)
    mov     x7, #32768
    bl      SYM(mako_exec_eng_handle_http)
    tbnz    x0, #63, .Lt1_fail
    mov     x1, x0
    mov     x0, x20
    mov     x2, #401
    bl      xe_check_http_status
    tbnz    x0, #63, .Lt1_fail

    /* 1f. Stale JWT (iat = now - 120s) -> 401 Unauthorized */
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_http_buf)
    ADD_PAGEOFF(x1, g_xe_http_buf)
    mov     x2, #18432
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_host)
    ADD_PAGEOFF(x1, g_xe_host)
    mov     x2, #14
    ADR_PAGE(x3, g_xe_jwt_secret)
    ADD_PAGEOFF(x3, g_xe_jwt_secret)
    sub     x4, x21, #120
    ADR_PAGE(x5, g_xe_caps_body)
    ADD_PAGEOFF(x5, g_xe_caps_body)
    mov     x6, #77
    bl      SYM(mako_http_write_engine_req)
    cbnz    x0, .Lt1_fail
    mov     x0, x19
    ADR_PAGE(x1, g_xe_http_buf)
    ADD_PAGEOFF(x1, g_xe_http_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    mov     x3, x21
    mov     x4, x20
    mov     x5, #32768
    ADR_PAGE(x6, g_xe_tmp_buf)
    ADD_PAGEOFF(x6, g_xe_tmp_buf)
    mov     x7, #32768
    bl      SYM(mako_exec_eng_handle_http)
    tbnz    x0, #63, .Lt1_fail
    mov     x1, x0
    mov     x0, x20
    mov     x2, #401
    bl      xe_check_http_status
    tbnz    x0, #63, .Lt1_fail

    /* 1g. Valid JWT + engine_exchangeCapabilities -> 200 OK with JSON result */
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_http_buf)
    ADD_PAGEOFF(x1, g_xe_http_buf)
    mov     x2, #18432
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_host)
    ADD_PAGEOFF(x1, g_xe_host)
    mov     x2, #14
    ADR_PAGE(x3, g_xe_jwt_secret)
    ADD_PAGEOFF(x3, g_xe_jwt_secret)
    mov     x4, x21
    ADR_PAGE(x5, g_xe_caps_body)
    ADD_PAGEOFF(x5, g_xe_caps_body)
    mov     x6, #77
    bl      SYM(mako_http_write_engine_req)
    cbnz    x0, .Lt1_fail
    mov     x0, x19
    ADR_PAGE(x1, g_xe_http_buf)
    ADD_PAGEOFF(x1, g_xe_http_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    mov     x3, x21
    mov     x4, x20
    mov     x5, #32768
    ADR_PAGE(x6, g_xe_tmp_buf)
    ADD_PAGEOFF(x6, g_xe_tmp_buf)
    mov     x7, #32768
    bl      SYM(mako_exec_eng_handle_http)
    tbnz    x0, #63, .Lt1_fail
    mov     x22, x0
    mov     x1, x0
    mov     x0, x20
    mov     x2, #200
    bl      xe_check_http_status
    tbnz    x0, #63, .Lt1_fail
    add     x1, x20, x0
    sub     x2, x22, x0
    /* Verify "result" array present */
    mov     x0, x1
    mov     x1, #0
    ADR_PAGE(x3, g_xe_k_res)
    ADD_PAGEOFF(x3, g_xe_k_res)
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lt1_fail

    /* 1h. Unknown method -> -32601 */
    mov     x0, x19
    ADR_PAGE(x1, g_xe_unk_method)
    ADD_PAGEOFF(x1, g_xe_unk_method)
    mov     x2, #67
    mov     x3, x20
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lt1_fail
    mov     x1, x0
    mov     x0, x20
    bl      xe_get_rpc_err_code
    movz    x1, #32601
    neg     x1, x1
    cmp     x0, x1
    b.ne    .Lt1_fail

    /* 1i. Malformed JSON -> -32700 */
    mov     x0, x19
    ADR_PAGE(x1, g_xe_bad_json)
    ADD_PAGEOFF(x1, g_xe_bad_json)
    mov     x2, #15
    mov     x3, x20
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lt1_fail
    mov     x1, x0
    mov     x0, x20
    bl      xe_get_rpc_err_code
    movz    x1, #32700
    neg     x1, x1
    cmp     x0, x1
    b.ne    .Lt1_fail

    /* 1j. Unknown payloadId -> -38001 */
    mov     x0, x19
    ADR_PAGE(x1, g_xe_unk_pid)
    ADD_PAGEOFF(x1, g_xe_unk_pid)
    mov     x2, #87
    mov     x3, x20
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lt1_fail
    mov     x1, x0
    mov     x0, x20
    bl      xe_get_rpc_err_code
    movz    x1, #38001
    neg     x1, x1
    cmp     x0, x1
    b.ne    .Lt1_fail

    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_exec_engine_jwt_and_caps

/* Helper: run FCU V3 with 1 deposit tx -> returns payload_id in x0 (0 on failure).
 * x0 = ts_delta, x1 = min_base_fee (0 = omit), x2 = parent_hash_ptr. */
xe_run_fcu_build:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* writer=[sp,#64..87] */
    mov     x19, x0                         /* ts_delta */
    mov     x20, x1                         /* min_base_fee */
    mov     x21, x2                         /* parent_hash_ptr */
    bl      xe_make_deposit_tx
    tbnz    x0, #63, .Lrfb_fail
    ADR_PAGE(x9, g_xe_dep_slice)
    ADD_PAGEOFF(x9, g_xe_dep_slice)
    ADR_PAGE(x10, g_xe_dep_tx)
    ADD_PAGEOFF(x10, g_xe_dep_tx)
    stp     x10, x0, [x9, #0]
    /* Populate ForkchoiceState */
    ADR_PAGE(x22, g_xe_fcu)
    ADD_PAGEOFF(x22, g_xe_fcu)
    add     x0, x22, #FCU_HEAD_HASH
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    add     x0, x22, #FCU_SAFE_HASH
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    add     x0, x22, #FCU_FINALIZED_HASH
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    /* Populate EnginePayloadAttrs */
    ADR_PAGE(x23, g_xe_eattr)
    ADD_PAGEOFF(x23, g_xe_eattr)
    mov     x0, x23
    mov     x1, #ENGATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, g_xe_gen_hdr)
    ADD_PAGEOFF(x9, g_xe_gen_hdr)
    ldr     x9, [x9, #HDR_TIMESTAMP]
    add     x9, x9, x19
    str     x9, [x23, #ENGATTR_TIMESTAMP]
    add     x0, x23, #ENGATTR_PREV_RANDAO
    ADR_PAGE(x1, g_xe_prev_randao)
    ADD_PAGEOFF(x1, g_xe_prev_randao)
    bl      SYM(mako_db_copy32)
    add     x0, x23, #ENGATTR_FEE_RECIPIENT
    ADR_PAGE(x1, g_xe_addr_coinbase)
    ADD_PAGEOFF(x1, g_xe_addr_coinbase)
    bl      SYM(mako_db_copy20)
    add     x0, x23, #ENGATTR_BEACON_ROOT
    ADR_PAGE(x1, g_xe_beacon_root)
    ADD_PAGEOFF(x1, g_xe_beacon_root)
    bl      SYM(mako_db_copy32)
    ADR_PAGE(x9, g_xe_dep_slice)
    ADD_PAGEOFF(x9, g_xe_dep_slice)
    mov     x10, #1
    stp     x9, x10, [x23, #ENGATTR_TXS_PTR]
    movz    x9, #0xc380
    movk    x9, #0x01c9, lsl #16            /* 30_000_000 */
    str     x9, [x23, #ENGATTR_GAS_LIMIT]
    mov     x9, #(MAKO_ATTR_HAS_TXS | MAKO_ATTR_HAS_NO_TX_POOL)
    orr     x9, x9, #(MAKO_ATTR_NO_TX_POOL_VAL | MAKO_ATTR_HAS_GAS_LIMIT)
    cbz     x20, .Lrfb_no_mbf
    str     x20, [x23, #ENGATTR_MIN_BASE_FEE]
    orr     x9, x9, #MAKO_ATTR_HAS_MIN_BASE_FEE
.Lrfb_no_mbf:
    str     x9, [x23, #ENGATTR_FLAGS]
    /* Encode FCU V3 JSON-RPC request using consensus/engine/wire.S */
    add     x0, sp, #64
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, #1
    mov     x2, #MAKO_ENG_API_V3
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_eng_build_fcu_req)
    cbnz    x0, .Lrfb_fail
    /* Dispatch over handle_rpc */
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(64 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lrfb_fail
    mov     x22, x0                         /* resp_len */
    /* Extract "result" and parse via consensus/engine/wire.S mako_eng_parse_fcu_resp */
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, g_xe_k_res)
    ADD_PAGEOFF(x3, g_xe_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lrfb_fail
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    ldr     x1, [sp, #64]
    mov     x2, x22
    ADR_PAGE(x3, g_xe_fcu_res)
    ADD_PAGEOFF(x3, g_xe_fcu_res)
    bl      SYM(mako_eng_parse_fcu_resp)
    cbnz    x0, .Lrfb_fail
    ADR_PAGE(x9, g_xe_fcu_res)
    ADD_PAGEOFF(x9, g_xe_fcu_res)
    ldr     x10, [x9, #ENGF_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_VALID
    b.ne    .Lrfb_fail
    ldr     x10, [x9, #ENGF_HAS_PAYLOAD_ID]
    cmp     x10, #1
    b.ne    .Lrfb_fail
    ldr     x0, [x9, #ENGF_PAYLOAD_ID]
    b       .Lrfb_ret
.Lrfb_fail:
    mov     x0, #0
.Lrfb_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

/* Helper: call getPayloadV{x0}(pid=x1) and copy executionPayload JSON into g_xe_ep_copy -> len. */
xe_fetch_ep_json:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* ver (3 or 4) */
    mov     x20, x1                         /* pid */
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, #2
    mov     x2, x19
    mov     x3, x20
    bl      SYM(mako_eng_build_get_payload_req)
    cbnz    x0, .Lfep_fail
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lfep_fail
    mov     x21, x0                         /* resp_len */
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, #0
    mov     x2, x21
    ADR_PAGE(x3, g_xe_k_res)
    ADD_PAGEOFF(x3, g_xe_k_res)
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lfep_fail
    ldr     x22, [sp, #48]                  /* result_off */
    /* Verify blockValue and blobsBundle present (and executionRequests for V4) */
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, x22
    mov     x2, x21
    ADR_PAGE(x3, g_xe_k_bv)
    ADD_PAGEOFF(x3, g_xe_k_bv)
    mov     x4, #10
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lfep_fail
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, x22
    mov     x2, x21
    ADR_PAGE(x3, g_xe_k_bb)
    ADD_PAGEOFF(x3, g_xe_k_bb)
    mov     x4, #11
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lfep_fail
    cmp     x19, #MAKO_ENG_API_V4
    b.ne    .Lfep_get_ep
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, x22
    mov     x2, x21
    ADR_PAGE(x3, g_xe_k_er)
    ADD_PAGEOFF(x3, g_xe_k_er)
    mov     x4, #17
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lfep_fail
.Lfep_get_ep:
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, x22
    mov     x2, x21
    ADR_PAGE(x3, g_xe_k_ep)
    ADD_PAGEOFF(x3, g_xe_k_ep)
    mov     x4, #16
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lfep_fail
    ldp     x1, x2, [sp, #48]               /* ep_off, ep_len */
    cmp     x2, #16384
    b.hi    .Lfep_fail
    ADR_PAGE(x0, g_xe_ep_copy)
    ADD_PAGEOFF(x0, g_xe_ep_copy)
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    add     x1, x3, x1
    mov     x20, x2
    bl      SYM(mako_bytes_copy)
    mov     x0, x20
    b       .Lfep_ret
.Lfep_fail:
    mov     x0, #-1
.Lfep_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Helper: send engine_newPayloadV{x0} with g_xe_ep_copy[0..x1) and parse PayloadStatus into
 * g_xe_pstat -> returns MAKO_OK or -1. */
xe_send_new_payload:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* ver (3 or 4) */
    mov     x20, x1                         /* ep_len */
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    cmp     x19, #MAKO_ENG_API_V4
    b.eq    .Lsnp_p4
    ADR_PAGE(x1, g_xe_np_v3_pfx)
    ADD_PAGEOFF(x1, g_xe_np_v3_pfx)
    b       .Lsnp_wpfx
.Lsnp_p4:
    ADR_PAGE(x1, g_xe_np_v4_pfx)
    ADD_PAGEOFF(x1, g_xe_np_v4_pfx)
.Lsnp_wpfx:
    mov     x2, #65
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsnp_fail
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_ep_copy)
    ADD_PAGEOFF(x1, g_xe_ep_copy)
    mov     x2, x20
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsnp_fail
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_np_mid)
    ADD_PAGEOFF(x1, g_xe_np_mid)
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsnp_fail
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_beacon_root)
    ADD_PAGEOFF(x1, g_xe_beacon_root)
    mov     x2, #32
    bl      SYM(mako_eng_w_hex_data)
    cbnz    x0, .Lsnp_fail
    add     x0, sp, #48
    cmp     x19, #MAKO_ENG_API_V4
    b.eq    .Lsnp_s4
    ADR_PAGE(x1, g_xe_np_v3_sfx)
    ADD_PAGEOFF(x1, g_xe_np_v3_sfx)
    mov     x2, #2
    b       .Lsnp_wsfx
.Lsnp_s4:
    ADR_PAGE(x1, g_xe_np_v4_sfx)
    ADD_PAGEOFF(x1, g_xe_np_v4_sfx)
    mov     x2, #5
.Lsnp_wsfx:
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lsnp_fail
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lsnp_fail
    mov     x21, x0
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, #0
    mov     x2, x21
    ADR_PAGE(x3, g_xe_k_res)
    ADD_PAGEOFF(x3, g_xe_k_res)
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsnp_fail
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    ldr     x1, [sp, #48]
    mov     x2, x21
    ADR_PAGE(x3, g_xe_pstat)
    ADD_PAGEOFF(x3, g_xe_pstat)
    bl      SYM(mako_eng_parse_payload_status)
    cbnz    x0, .Lsnp_fail
    mov     x0, #MAKO_OK
    b       .Lsnp_ret
.Lsnp_fail:
    mov     x0, #-1
.Lsnp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test 2: Full V3 wire interop: FCU(attrs) -> getPayloadV3 -> newPayloadV3 -> FCU advance. */
FN_BEGIN mako_test_exec_engine_fcu_get_new_v3_interop
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x0, #(ENG_F_EIP4788 | ENG_F_EIP2935)
    bl      xe_init_fixture
    cbnz    x0, .Lt2_fail

    /* 2a. FCU V3 with payloadAttributes -> builds block 1, returns non-zero V3 payloadId */
    mov     x0, #2                          /* ts = genesis + 2 */
    mov     x1, #0                          /* no minBaseFee */
    ADR_PAGE(x2, g_xe_gen_hdr)
    ADD_PAGEOFF(x2, g_xe_gen_hdr)
    add     x2, x2, #HDR_HASH
    bl      xe_run_fcu_build
    cbz     x0, .Lt2_fail
    mov     x19, x0                         /* pid */
    lsr     x9, x19, #56
    cmp     x9, #ENG_PID_V3_VERSION
    b.ne    .Lt2_fail

    /* 2b. getPayloadV3(pid) -> valid executionPayload + blockValue + blobsBundle */
    mov     x0, #MAKO_ENG_API_V3
    mov     x1, x19
    bl      xe_fetch_ep_json
    tbnz    x0, #63, .Lt2_fail
    mov     x20, x0                         /* ep_len */

    /* 2c. newPayloadV3 -> VALID, latestValidHash == block1.hash, block_len == 2 */
    mov     x0, #MAKO_ENG_API_V3
    mov     x1, x20
    bl      xe_send_new_payload
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x9, g_xe_pstat)
    ADD_PAGEOFF(x9, g_xe_pstat)
    ldr     x10, [x9, #ENGST_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt2_fail
    ldr     x10, [x9, #ENGST_HAS_VALID_HASH]
    cmp     x10, #1
    b.ne    .Lt2_fail
    ADR_PAGE(x11, g_xe_srv)
    ADD_PAGEOFF(x11, g_xe_srv)
    ldr     x12, [x11, #ENGS_BLOCK_LEN]
    cmp     x12, #2
    b.ne    .Lt2_fail
    /* Check latestValidHash == g_xe_blocks[1].HDR_HASH */
    add     x0, x9, #ENGST_LATEST_VALID_HASH
    ADR_PAGE(x1, g_xe_blocks)
    ADD_PAGEOFF(x1, g_xe_blocks)
    add     x1, x1, #(ENGBLK_SIZE + HDR_HASH)
    bl      SYM(mako_b256_eq)
    cbz     x0, .Lt2_fail

    /* 2d. FCU V3 advancing head/safe/finalized to block 1 (payloadAttributes: null) */
    ADR_PAGE(x21, g_xe_fcu)
    ADD_PAGEOFF(x21, g_xe_fcu)
    ADR_PAGE(x22, g_xe_blocks)
    ADD_PAGEOFF(x22, g_xe_blocks)
    add     x22, x22, #(ENGBLK_SIZE + HDR_HASH)
    add     x0, x21, #FCU_HEAD_HASH
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    add     x0, x21, #FCU_SAFE_HASH
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    add     x0, x21, #FCU_FINALIZED_HASH
    mov     x1, x22
    bl      SYM(mako_db_copy32)
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, #5
    mov     x2, #MAKO_ENG_API_V3
    mov     x3, x21
    mov     x4, #0                          /* attrs = null */
    bl      SYM(mako_eng_build_fcu_req)
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lt2_fail
    mov     x20, x0
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, g_xe_k_res)
    ADD_PAGEOFF(x3, g_xe_k_res)
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    ldr     x1, [sp, #48]
    mov     x2, x20
    ADR_PAGE(x3, g_xe_fcu_res)
    ADD_PAGEOFF(x3, g_xe_fcu_res)
    bl      SYM(mako_eng_parse_fcu_resp)
    cbnz    x0, .Lt2_fail
    ADR_PAGE(x9, g_xe_fcu_res)
    ADD_PAGEOFF(x9, g_xe_fcu_res)
    ldr     x10, [x9, #ENGF_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt2_fail
    ldr     x10, [x9, #ENGF_HAS_PAYLOAD_ID]
    cbnz    x10, .Lt2_fail
    ADR_PAGE(x11, g_xe_srv)
    ADD_PAGEOFF(x11, g_xe_srv)
    ldr     x12, [x11, #ENGS_HEAD_IDX]
    cmp     x12, #1
    b.ne    .Lt2_fail

    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_exec_engine_fcu_get_new_v3_interop

/* Helper: flip one hex character of JSON field (key x0, klen x1) in g_xe_ep_copy[0..x2). */
xe_flip_ep_field_hex:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    mov     x3, x0
    mov     x4, x1
    ADR_PAGE(x0, g_xe_ep_copy)
    ADD_PAGEOFF(x0, g_xe_ep_copy)
    mov     x1, #0
    add     x5, sp, #16
    add     x6, sp, #24
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lfeh_ret
    ldr     x1, [sp, #16]
    add     x1, x1, #4                      /* inside "0x..." hex digits */
    ADR_PAGE(x2, g_xe_ep_copy)
    ADD_PAGEOFF(x2, g_xe_ep_copy)
    ldrb    w3, [x2, x1]
    cmp     w3, #'0'
    mov     w4, #'1'
    mov     w5, #'0'
    csel    w3, w4, w5, eq
    strb    w3, [x2, x1]
    mov     x0, #0
.Lfeh_ret:
    ldp     x29, x30, [sp], #48
    ret

/* Test 3: Isthmus/Jovian V4 flow, tamper INVALID rollback, SYNCING, -38002, -38003. */
FN_BEGIN mako_test_exec_engine_v4_and_invalid_rollback
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x0, #(ENG_F_EIP4788 | ENG_F_EIP2935 | ENG_F_JOVIAN_DA | ENG_F_ISTHMUS_V4)
    bl      xe_init_fixture
    cbnz    x0, .Lt3_fail

    /* 3a. V4 FCU + minBaseFee -> getPayloadV4 -> newPayloadV4 -> VALID */
    mov     x0, #2
    mov     x1, #1000                       /* Jovian minBaseFee */
    ADR_PAGE(x2, g_xe_gen_hdr)
    ADD_PAGEOFF(x2, g_xe_gen_hdr)
    add     x2, x2, #HDR_HASH
    bl      xe_run_fcu_build
    cbz     x0, .Lt3_fail
    mov     x19, x0
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x19
    bl      xe_fetch_ep_json
    tbnz    x0, #63, .Lt3_fail
    mov     x20, x0
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x20
    bl      xe_send_new_payload
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x9, g_xe_pstat)
    ADD_PAGEOFF(x9, g_xe_pstat)
    ldr     x10, [x9, #ENGST_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt3_fail
    ADR_PAGE(x11, g_xe_srv)
    ADD_PAGEOFF(x11, g_xe_srv)
    ldr     x12, [x11, #ENGS_BLOCK_LEN]
    cmp     x12, #2
    b.ne    .Lt3_fail

    /* 3b. Build block 2, tamper blockHash -> INVALID, canonical DB & block_len unchanged */
    mov     x0, #4
    mov     x1, #0
    ADR_PAGE(x2, g_xe_blocks)
    ADD_PAGEOFF(x2, g_xe_blocks)
    add     x2, x2, #(ENGBLK_SIZE + HDR_HASH)
    bl      xe_run_fcu_build
    cbz     x0, .Lt3_fail
    mov     x19, x0
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x19
    bl      xe_fetch_ep_json
    tbnz    x0, #63, .Lt3_fail
    mov     x20, x0
    ADR_PAGE(x0, g_xe_k_bh)
    ADD_PAGEOFF(x0, g_xe_k_bh)
    mov     x1, #9
    mov     x2, x20
    bl      xe_flip_ep_field_hex
    cbnz    x0, .Lt3_fail
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x20
    bl      xe_send_new_payload
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x9, g_xe_pstat)
    ADD_PAGEOFF(x9, g_xe_pstat)
    ldr     x10, [x9, #ENGST_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_INVALID
    b.ne    .Lt3_fail
    ADR_PAGE(x11, g_xe_srv)
    ADD_PAGEOFF(x11, g_xe_srv)
    ldr     x12, [x11, #ENGS_BLOCK_LEN]
    cmp     x12, #2
    b.ne    .Lt3_fail

    /* 3c. Unknown parentHash -> SYNCING */
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x19
    bl      xe_fetch_ep_json
    tbnz    x0, #63, .Lt3_fail
    mov     x20, x0
    ADR_PAGE(x0, g_xe_k_ph)
    ADD_PAGEOFF(x0, g_xe_k_ph)
    mov     x1, #10
    mov     x2, x20
    bl      xe_flip_ep_field_hex
    cbnz    x0, .Lt3_fail
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x20
    bl      xe_send_new_payload
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x9, g_xe_pstat)
    ADD_PAGEOFF(x9, g_xe_pstat)
    ldr     x10, [x9, #ENGST_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_SYNCING
    b.ne    .Lt3_fail

    /* 3d. FCU with zero headBlockHash -> -38002 Invalid forkchoice state */
    ADR_PAGE(x21, g_xe_fcu)
    ADD_PAGEOFF(x21, g_xe_fcu)
    mov     x0, x21
    mov     x1, #FCU_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, #6
    mov     x2, #MAKO_ENG_API_V3
    mov     x3, x21
    mov     x4, #0
    bl      SYM(mako_eng_build_fcu_req)
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lt3_fail
    mov     x1, x0
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    bl      xe_get_rpc_err_code
    movz    x1, #38002
    neg     x1, x1
    cmp     x0, x1
    b.ne    .Lt3_fail

    /* 3e. FCU with unknown headBlockHash -> SYNCING */
    add     x0, x21, #FCU_HEAD_HASH
    ADR_PAGE(x1, g_xe_unknown_hash)
    ADD_PAGEOFF(x1, g_xe_unknown_hash)
    bl      SYM(mako_db_copy32)
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, #7
    mov     x2, #MAKO_ENG_API_V3
    mov     x3, x21
    mov     x4, #0
    bl      SYM(mako_eng_build_fcu_req)
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lt3_fail
    mov     x20, x0
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, #0
    mov     x2, x20
    ADR_PAGE(x3, g_xe_k_res)
    ADD_PAGEOFF(x3, g_xe_k_res)
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    ldr     x1, [sp, #48]
    mov     x2, x20
    ADR_PAGE(x3, g_xe_fcu_res)
    ADD_PAGEOFF(x3, g_xe_fcu_res)
    bl      SYM(mako_eng_parse_fcu_resp)
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x9, g_xe_fcu_res)
    ADD_PAGEOFF(x9, g_xe_fcu_res)
    ldr     x10, [x9, #ENGF_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_SYNCING
    b.ne    .Lt3_fail

    /* 3f. FCU with timestamp <= head.timestamp -> -38003 Invalid payload attributes */
    ADR_PAGE(x22, g_xe_gen_hdr)
    ADD_PAGEOFF(x22, g_xe_gen_hdr)
    add     x0, x21, #FCU_HEAD_HASH
    add     x1, x22, #HDR_HASH
    bl      SYM(mako_db_copy32)
    add     x0, x21, #FCU_SAFE_HASH
    add     x1, x22, #HDR_HASH
    bl      SYM(mako_db_copy32)
    add     x0, x21, #FCU_FINALIZED_HASH
    add     x1, x22, #HDR_HASH
    bl      SYM(mako_db_copy32)
    ADR_PAGE(x19, g_xe_eattr)
    ADD_PAGEOFF(x19, g_xe_eattr)
    ldr     x9, [x22, #HDR_TIMESTAMP]       /* equal to parent timestamp -> invalid */
    str     x9, [x19, #ENGATTR_TIMESTAMP]
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, #8
    mov     x2, #MAKO_ENG_API_V3
    mov     x3, x21
    mov     x4, x19
    bl      SYM(mako_eng_build_fcu_req)
    cbnz    x0, .Lt3_fail
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lt3_fail
    mov     x1, x0
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    bl      xe_get_rpc_err_code
    movz    x1, #38003
    neg     x1, x1
    cmp     x0, x1
    b.ne    .Lt3_fail

    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_exec_engine_v4_and_invalid_rollback

/* Test 4: 16-round deterministic PRNG fuzz of hex/u64/bytes codecs, derive_pid, and handle_rpc. */
FN_BEGIN mako_test_exec_engine_fuzz
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* writer=[sp,#64..87], val_out=[sp,#88] */
    mov     x0, #0
    bl      xe_init_fixture
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x19, g_xe_prng)
    ADD_PAGEOFF(x19, g_xe_prng)
    mov     x0, x19
    movz    x1, #0x4e67
    movk    x1, #0xcafe, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x20, #0
.Lt4_loop:
    cmp     x20, #16
    b.hs    .Lt4_ok
    /* 4a. Fuzz hex QUANTITY u64 encode + parse_hex_u64_q & parse_u64_flex roundtrip */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x21, x0
    add     x0, sp, #64
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x0, g_xe_rpc_buf)
    ADD_PAGEOFF(x0, g_xe_rpc_buf)
    ldr     x1, [sp, #(64 + JSON_W_LEN)]
    add     x2, sp, #88
    bl      SYM(mako_exec_eng_parse_hex_u64_q)
    cbnz    x0, .Lt4_fail
    ldr     x1, [sp, #88]
    cmp     x1, x21
    b.ne    .Lt4_fail
    ADR_PAGE(x0, g_xe_rpc_buf)
    ADD_PAGEOFF(x0, g_xe_rpc_buf)
    ldr     x1, [sp, #(64 + JSON_W_LEN)]
    add     x2, sp, #88
    bl      SYM(mako_exec_eng_parse_u64_flex)
    cbnz    x0, .Lt4_fail
    ldr     x1, [sp, #88]
    cmp     x1, x21
    b.ne    .Lt4_fail

    /* 4b. Fuzz decimal u64 encode + parse_u64_flex roundtrip */
    add     x0, sp, #64
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, x21
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x0, g_xe_rpc_buf)
    ADD_PAGEOFF(x0, g_xe_rpc_buf)
    ldr     x1, [sp, #(64 + JSON_W_LEN)]
    add     x2, sp, #88
    bl      SYM(mako_exec_eng_parse_u64_flex)
    cbnz    x0, .Lt4_fail
    ldr     x1, [sp, #88]
    cmp     x1, x21
    b.ne    .Lt4_fail

    /* 4c. Fuzz hex bytes encode + parse_hex_bytes_q roundtrip (0..64 bytes) */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    and     x22, x0, #63                    /* blen in 0..63 */
    ADR_PAGE(x23, g_xe_fuzz_bytes)
    ADD_PAGEOFF(x23, g_xe_fuzz_bytes)
    mov     x9, #0
.Lt4_fill:
    cmp     x9, x22
    b.hs    .Lt4_fenc
    eor     x10, x21, x9
    add     x10, x10, x20
    strb    w10, [x23, x9]
    add     x9, x9, #1
    b       .Lt4_fill
.Lt4_fenc:
    add     x0, sp, #64
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, x23
    mov     x2, x22
    bl      SYM(mako_eng_w_hex_data)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x0, g_xe_rpc_buf)
    ADD_PAGEOFF(x0, g_xe_rpc_buf)
    ldr     x1, [sp, #(64 + JSON_W_LEN)]
    ADR_PAGE(x2, g_xe_fuzz_out)
    ADD_PAGEOFF(x2, g_xe_fuzz_out)
    mov     x3, #256
    bl      SYM(mako_exec_eng_parse_hex_bytes_q)
    cmp     x0, x22
    b.ne    .Lt4_fail
    mov     x0, x23
    ADR_PAGE(x1, g_xe_fuzz_out)
    ADD_PAGEOFF(x1, g_xe_fuzz_out)
    mov     x2, x22
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lt4_fail

    /* 4d. Fuzz derive_pid: always non-zero with top byte == 0x03 and deterministic */
    ADR_PAGE(x23, g_xe_eattr)
    ADD_PAGEOFF(x23, g_xe_eattr)
    str     x21, [x23, #PATTR_TIMESTAMP]
    ADR_PAGE(x0, g_xe_gen_hdr)
    ADD_PAGEOFF(x0, g_xe_gen_hdr)
    add     x0, x0, #HDR_HASH
    mov     x1, x23
    bl      SYM(mako_exec_eng_derive_pid)
    cbz     x0, .Lt4_fail
    lsr     x9, x0, #56
    cmp     x9, #ENG_PID_V3_VERSION
    b.ne    .Lt4_fail
    mov     x22, x0
    ADR_PAGE(x0, g_xe_gen_hdr)
    ADD_PAGEOFF(x0, g_xe_gen_hdr)
    add     x0, x0, #HDR_HASH
    mov     x1, x23
    bl      SYM(mako_exec_eng_derive_pid)
    cmp     x0, x22
    b.ne    .Lt4_fail

    /* 4e. Fuzz handle_rpc on random byte buffers: must never crash */
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_fuzz_bytes)
    ADD_PAGEOFF(x1, g_xe_fuzz_bytes)
    mov     x2, #32
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lt4_fail

    add     x20, x20, #1
    b       .Lt4_loop
.Lt4_ok:
    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #1
.Lt4_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_exec_engine_fuzz

/* Helper: wire static g_xe_evm_arena and bind it to g_xe_srv. */
xe_bind_evm_arena:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x8, g_xe_evm_arena)
    ADD_PAGEOFF(x8, g_xe_evm_arena)
    ADR_PAGE(x9, g_xe_evm_state)
    ADD_PAGEOFF(x9, g_xe_evm_state)
    str     x9, [x8, #BEVM_STATE]
    ADR_PAGE(x9, g_xe_evm_host)
    ADD_PAGEOFF(x9, g_xe_evm_host)
    str     x9, [x8, #BEVM_HOST]
    ADR_PAGE(x9, g_xe_evm_vt)
    ADD_PAGEOFF(x9, g_xe_evm_vt)
    str     x9, [x8, #BEVM_VT]
    ADR_PAGE(x9, g_xe_evm_env)
    ADD_PAGEOFF(x9, g_xe_evm_env)
    str     x9, [x8, #BEVM_ENV]
    ADR_PAGE(x9, g_xe_evm_accts)
    ADD_PAGEOFF(x9, g_xe_evm_accts)
    mov     x10, #64
    stp     x9, x10, [x8, #BEVM_ACCTS]
    ADR_PAGE(x9, g_xe_evm_slots)
    ADD_PAGEOFF(x9, g_xe_evm_slots)
    mov     x10, #128
    stp     x9, x10, [x8, #BEVM_SLOTS]
    ADR_PAGE(x9, g_xe_evm_trans)
    ADD_PAGEOFF(x9, g_xe_evm_trans)
    mov     x10, #32
    stp     x9, x10, [x8, #BEVM_TRANS]
    ADR_PAGE(x9, g_xe_evm_jrn)
    ADD_PAGEOFF(x9, g_xe_evm_jrn)
    mov     x10, #256
    stp     x9, x10, [x8, #BEVM_JRN]
    ADR_PAGE(x9, g_xe_evm_logs)
    ADD_PAGEOFF(x9, g_xe_evm_logs)
    mov     x10, #64
    stp     x9, x10, [x8, #BEVM_LOGS]
    ADR_PAGE(x9, g_xe_evm_frames)
    ADD_PAGEOFF(x9, g_xe_evm_frames)
    movz    x10, #((EVM_CHILD_ARENA_STRIDE * 2) & 0xffff)
    movk    x10, #(((EVM_CHILD_ARENA_STRIDE * 2) >> 16) & 0xffff), lsl #16
    stp     x9, x10, [x8, #BEVM_FRAME_ARENA]
    ADR_PAGE(x9, g_xe_evm_code)
    ADD_PAGEOFF(x9, g_xe_evm_code)
    mov     x10, #8192
    stp     x9, x10, [x8, #BEVM_CODE_ARENA]
    ADR_PAGE(x9, g_xe_evm_log_rlp)
    ADD_PAGEOFF(x9, g_xe_evm_log_rlp)
    mov     x10, #4096
    stp     x9, x10, [x8, #BEVM_LOG_RLP]
    ADR_PAGE(x9, g_xe_evm_log_data)
    ADD_PAGEOFF(x9, g_xe_evm_log_data)
    mov     x10, #4096
    stp     x9, x10, [x8, #BEVM_LOG_DATA_BUF]
    stp     xzr, xzr, [x8, #BEVM_RESERVED0]
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    mov     x1, x8
    bl      SYM(mako_exec_eng_bind_evm_arena)
    ldp     x29, x30, [sp], #16
    ret

/* Helper: encode custom deposit into g_xe_dep_tx -> encoded len.
 * x0=to_ptr (0=CREATE), x1=gas_limit, x2=data_ptr, x3=data_len, x4=src_hash_ptr. */
xe_make_deposit_custom:
    sub     sp, sp, #464
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    add     x0, sp, #64
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #0x7e
    str     x9, [sp, #(64 + TX_TYPE)]
    str     x20, [sp, #(64 + TX_GAS_LIMIT)]
    str     x21, [sp, #(64 + TX_INPUT + SLICE_PTR)]
    str     x22, [sp, #(64 + TX_INPUT + SLICE_LEN)]
    add     x0, sp, #(64 + TX_SOURCE_HASH)
    mov     x1, x23
    bl      SYM(mako_db_copy32)
    add     x0, sp, #(64 + TX_FROM)
    ADR_PAGE(x1, g_xe_addr_dep_from)
    ADD_PAGEOFF(x1, g_xe_addr_dep_from)
    bl      SYM(mako_db_copy20)
    cbz     x19, .Lmdc_enc
    mov     x9, #TX_FLAGS_HAS_TO
    str     x9, [sp, #(64 + TX_FLAGS)]
    add     x0, sp, #(64 + TX_TO)
    mov     x1, x19
    bl      SYM(mako_db_copy20)
.Lmdc_enc:
    ADR_PAGE(x0, g_xe_dep_tx)
    ADD_PAGEOFF(x0, g_xe_dep_tx)
    mov     x1, #512
    add     x2, sp, #64
    ADR_PAGE(x3, g_xe_rlp_tmp)
    ADD_PAGEOFF(x3, g_xe_rlp_tmp)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #464
    ret

/* Helper: run FCU V3 with g_xe_dep_tx[0..x2) -> payload_id in x0 (0 on failure).
 * x0 = ts_delta, x1 = parent_hash_ptr, x2 = dep_len. */
xe_run_fcu_custom:
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x9, g_xe_dep_slice)
    ADD_PAGEOFF(x9, g_xe_dep_slice)
    ADR_PAGE(x10, g_xe_dep_tx)
    ADD_PAGEOFF(x10, g_xe_dep_tx)
    stp     x10, x21, [x9, #0]
    ADR_PAGE(x22, g_xe_fcu)
    ADD_PAGEOFF(x22, g_xe_fcu)
    add     x0, x22, #FCU_HEAD_HASH
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    add     x0, x22, #FCU_SAFE_HASH
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    add     x0, x22, #FCU_FINALIZED_HASH
    mov     x1, x20
    bl      SYM(mako_db_copy32)
    ADR_PAGE(x23, g_xe_eattr)
    ADD_PAGEOFF(x23, g_xe_eattr)
    mov     x0, x23
    mov     x1, #ENGATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, g_xe_gen_hdr)
    ADD_PAGEOFF(x9, g_xe_gen_hdr)
    ldr     x9, [x9, #HDR_TIMESTAMP]
    add     x9, x9, x19
    str     x9, [x23, #ENGATTR_TIMESTAMP]
    add     x0, x23, #ENGATTR_PREV_RANDAO
    ADR_PAGE(x1, g_xe_prev_randao)
    ADD_PAGEOFF(x1, g_xe_prev_randao)
    bl      SYM(mako_db_copy32)
    add     x0, x23, #ENGATTR_FEE_RECIPIENT
    ADR_PAGE(x1, g_xe_addr_coinbase)
    ADD_PAGEOFF(x1, g_xe_addr_coinbase)
    bl      SYM(mako_db_copy20)
    add     x0, x23, #ENGATTR_BEACON_ROOT
    ADR_PAGE(x1, g_xe_beacon_root)
    ADD_PAGEOFF(x1, g_xe_beacon_root)
    bl      SYM(mako_db_copy32)
    ADR_PAGE(x9, g_xe_dep_slice)
    ADD_PAGEOFF(x9, g_xe_dep_slice)
    mov     x10, #1
    stp     x9, x10, [x23, #ENGATTR_TXS_PTR]
    movz    x9, #0xc380
    movk    x9, #0x01c9, lsl #16
    str     x9, [x23, #ENGATTR_GAS_LIMIT]
    mov     x9, #(MAKO_ATTR_HAS_TXS | MAKO_ATTR_HAS_NO_TX_POOL)
    orr     x9, x9, #(MAKO_ATTR_NO_TX_POOL_VAL | MAKO_ATTR_HAS_GAS_LIMIT)
    str     x9, [x23, #ENGATTR_FLAGS]
    add     x0, sp, #64
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, #1
    mov     x2, #MAKO_ENG_API_V3
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_eng_build_fcu_req)
    cbnz    x0, .Lrfc_fail
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(64 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lrfc_fail
    mov     x22, x0
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, g_xe_k_res)
    ADD_PAGEOFF(x3, g_xe_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lrfc_fail
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    ldr     x1, [sp, #64]
    mov     x2, x22
    ADR_PAGE(x3, g_xe_fcu_res)
    ADD_PAGEOFF(x3, g_xe_fcu_res)
    bl      SYM(mako_eng_parse_fcu_resp)
    cbnz    x0, .Lrfc_fail
    ADR_PAGE(x9, g_xe_fcu_res)
    ADD_PAGEOFF(x9, g_xe_fcu_res)
    ldr     x10, [x9, #ENGF_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_VALID
    b.ne    .Lrfc_fail
    ldr     x10, [x9, #ENGF_HAS_PAYLOAD_ID]
    cmp     x10, #1
    b.ne    .Lrfc_fail
    ldr     x0, [x9, #ENGF_PAYLOAD_ID]
    b       .Lrfc_ret
.Lrfc_fail:
    mov     x0, #0
.Lrfc_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret

/* Helper: send FCU V3 advancing head/safe/finalized to hash x0 (attrs=null) -> 0 on VALID. */
xe_advance_head:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    ADR_PAGE(x20, g_xe_fcu)
    ADD_PAGEOFF(x20, g_xe_fcu)
    add     x0, x20, #FCU_HEAD_HASH
    mov     x1, x19
    bl      SYM(mako_db_copy32)
    add     x0, x20, #FCU_SAFE_HASH
    mov     x1, x19
    bl      SYM(mako_db_copy32)
    add     x0, x20, #FCU_FINALIZED_HASH
    mov     x1, x19
    bl      SYM(mako_db_copy32)
    add     x0, sp, #48
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    mov     x2, #16384
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, #5
    mov     x2, #MAKO_ENG_API_V3
    mov     x3, x20
    mov     x4, #0
    bl      SYM(mako_eng_build_fcu_req)
    cbnz    x0, .Lah_fail
    ADR_PAGE(x0, g_xe_srv)
    ADD_PAGEOFF(x0, g_xe_srv)
    ADR_PAGE(x1, g_xe_rpc_buf)
    ADD_PAGEOFF(x1, g_xe_rpc_buf)
    ldr     x2, [sp, #(48 + JSON_W_LEN)]
    ADR_PAGE(x3, g_xe_resp_buf)
    ADD_PAGEOFF(x3, g_xe_resp_buf)
    mov     x4, #32768
    ADR_PAGE(x5, g_xe_tmp_buf)
    ADD_PAGEOFF(x5, g_xe_tmp_buf)
    mov     x6, #32768
    bl      SYM(mako_exec_eng_handle_rpc)
    tbnz    x0, #63, .Lah_fail
    mov     x19, x0
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    mov     x1, #0
    mov     x2, x19
    ADR_PAGE(x3, g_xe_k_res)
    ADD_PAGEOFF(x3, g_xe_k_res)
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lah_fail
    ADR_PAGE(x0, g_xe_resp_buf)
    ADD_PAGEOFF(x0, g_xe_resp_buf)
    ldr     x1, [sp, #48]
    mov     x2, x19
    ADR_PAGE(x3, g_xe_fcu_res)
    ADD_PAGEOFF(x3, g_xe_fcu_res)
    bl      SYM(mako_eng_parse_fcu_resp)
    cbnz    x0, .Lah_fail
    ADR_PAGE(x9, g_xe_fcu_res)
    ADD_PAGEOFF(x9, g_xe_fcu_res)
    ldr     x10, [x9, #ENGF_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_VALID
    b.ne    .Lah_fail
    mov     x0, #0
    b       .Lah_ret
.Lah_fail:
    mov     x0, #-1
.Lah_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret

/* Test 5: Multi-block Engine API V4 EVM contract CREATE + CALL + SSTORE + tamper rollback. */
FN_BEGIN mako_test_exec_engine_evm_contract_v3_v4
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x0, #(ENG_F_EIP4788 | ENG_F_EIP2935 | ENG_F_JOVIAN_DA | ENG_F_ISTHMUS_V4)
    bl      xe_init_fixture
    cbnz    x0, .Lt5_fail
    bl      xe_bind_evm_arena
    /* Compute CREATE address for (g_xe_addr_dep_from, nonce=0). */
    ADR_PAGE(x0, g_xe_addr_dep_from)
    ADD_PAGEOFF(x0, g_xe_addr_dep_from)
    mov     x1, #0
    ADR_PAGE(x2, g_xe_dep_addr)
    ADD_PAGEOFF(x2, g_xe_dep_addr)
    bl      SYM(mako_evm_create_addr)

    /* Block 1: FCU V3 builds CREATE payload -> getPayloadV4 -> newPayloadV4 -> advance head. */
    mov     x0, #0
    movz    x1, #0x0d40
    movk    x1, #0x0003, lsl #16            /* 200000 gas */
    ADR_PAGE(x2, g_xe_initcode)
    ADD_PAGEOFF(x2, g_xe_initcode)
    mov     x3, #13
    ADR_PAGE(x4, g_xe_src_hash)
    ADD_PAGEOFF(x4, g_xe_src_hash)
    bl      xe_make_deposit_custom
    tbnz    x0, #63, .Lt5_fail
    mov     x2, x0
    mov     x0, #2
    ADR_PAGE(x1, g_xe_gen_hdr)
    ADD_PAGEOFF(x1, g_xe_gen_hdr)
    add     x1, x1, #HDR_HASH
    bl      xe_run_fcu_custom
    cbz     x0, .Lt5_fail
    mov     x1, x0
    mov     x0, #MAKO_ENG_API_V4
    bl      xe_fetch_ep_json
    tbnz    x0, #63, .Lt5_fail
    mov     x1, x0
    mov     x0, #MAKO_ENG_API_V4
    bl      xe_send_new_payload
    cbnz    x0, .Lt5_fail
    ADR_PAGE(x9, g_xe_pstat)
    ADD_PAGEOFF(x9, g_xe_pstat)
    ldr     x10, [x9, #ENGST_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt5_fail
    ADR_PAGE(x0, g_xe_blocks)
    ADD_PAGEOFF(x0, g_xe_blocks)
    add     x0, x0, #(ENGBLK_SIZE + HDR_HASH)
    bl      xe_advance_head
    cbnz    x0, .Lt5_fail

    /* Verify deployed 5-byte EVM runtime is committed in g_xe_db_canon. */
    ADR_PAGE(x19, g_xe_db_canon)
    ADD_PAGEOFF(x19, g_xe_db_canon)
    mov     x0, x19
    ADR_PAGE(x1, g_xe_dep_addr)
    ADD_PAGEOFF(x1, g_xe_dep_addr)
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lt5_fail
    ldr     x9, [x19, #DB_ACC_PTR]
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     x0, x19
    add     x1, x9, #DB_ACC_CHASH
    add     x2, sp, #48
    bl      SYM(mako_db_get_code)
    cmp     x0, #5
    b.ne    .Lt5_fail
    ldr     x0, [sp, #48]
    ADR_PAGE(x1, g_xe_runtime)
    ADD_PAGEOFF(x1, g_xe_runtime)
    mov     x2, #5
    bl      SYM(mako_bytes_eq)
    cbz     x0, .Lt5_fail

    /* Block 2: CALL deployed contract with 0xdeadbeef -> SSTORE(0, 0xdeadbeef). */
    ADR_PAGE(x0, g_xe_dep_addr)
    ADD_PAGEOFF(x0, g_xe_dep_addr)
    movz    x1, #0x86a0
    movk    x1, #0x0001, lsl #16            /* 100000 gas */
    ADR_PAGE(x2, g_xe_calldata)
    ADD_PAGEOFF(x2, g_xe_calldata)
    mov     x3, #32
    ADR_PAGE(x4, g_xe_src_hash2)
    ADD_PAGEOFF(x4, g_xe_src_hash2)
    bl      xe_make_deposit_custom
    tbnz    x0, #63, .Lt5_fail
    mov     x2, x0
    mov     x0, #4
    ADR_PAGE(x1, g_xe_blocks)
    ADD_PAGEOFF(x1, g_xe_blocks)
    add     x1, x1, #(ENGBLK_SIZE + HDR_HASH)
    bl      xe_run_fcu_custom
    cbz     x0, .Lt5_fail
    mov     x21, x0                         /* pid2 */
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x21
    bl      xe_fetch_ep_json
    tbnz    x0, #63, .Lt5_fail
    mov     x20, x0                         /* ep2_len */

    /* Tamper check: flip 1 hex digit of stateRoot -> newPayloadV4 MUST return INVALID. */
    ADR_PAGE(x0, g_xe_k_sr)
    ADD_PAGEOFF(x0, g_xe_k_sr)
    mov     x1, #9
    mov     x2, x20
    bl      xe_flip_ep_field_hex
    cbnz    x0, .Lt5_fail
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x20
    bl      xe_send_new_payload
    cbnz    x0, .Lt5_fail
    ADR_PAGE(x9, g_xe_pstat)
    ADD_PAGEOFF(x9, g_xe_pstat)
    ldr     x10, [x9, #ENGST_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_INVALID
    b.ne    .Lt5_fail

    /* Re-fetch clean cached payload via getPayloadV4, send newPayloadV4 -> VALID. */
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x21
    bl      xe_fetch_ep_json
    tbnz    x0, #63, .Lt5_fail
    mov     x20, x0
    mov     x0, #MAKO_ENG_API_V4
    mov     x1, x20
    bl      xe_send_new_payload
    cbnz    x0, .Lt5_fail
    ADR_PAGE(x9, g_xe_pstat)
    ADD_PAGEOFF(x9, g_xe_pstat)
    ldr     x10, [x9, #ENGST_STATUS]
    cmp     x10, #MAKO_ENG_STATUS_VALID
    b.ne    .Lt5_fail
    ADR_PAGE(x0, g_xe_blocks)
    ADD_PAGEOFF(x0, g_xe_blocks)
    add     x0, x0, #((ENGBLK_SIZE * 2) + HDR_HASH)
    bl      xe_advance_head
    cbnz    x0, .Lt5_fail

    /* Verify SSTORE persisted slot 0 == 0xdeadbeef in g_xe_db_canon & gas_used > 40000. */
    ADR_PAGE(x0, g_xe_sload_key)
    ADD_PAGEOFF(x0, g_xe_sload_key)
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    ADR_PAGE(x1, g_xe_dep_addr)
    ADD_PAGEOFF(x1, g_xe_dep_addr)
    ADR_PAGE(x2, g_xe_sload_key)
    ADD_PAGEOFF(x2, g_xe_sload_key)
    ADR_PAGE(x3, g_xe_sload_val)
    ADD_PAGEOFF(x3, g_xe_sload_val)
    bl      SYM(mako_db_sload)
    tbnz    x0, #63, .Lt5_fail
    ADR_PAGE(x9, g_xe_sload_val)
    ADD_PAGEOFF(x9, g_xe_sload_val)
    ldr     x10, [x9]
    movz    x11, #0xbeef
    movk    x11, #0xdead, lsl #16
    cmp     x10, x11
    b.ne    .Lt5_fail
    ldp     x10, x11, [x9, #8]
    orr     x10, x10, x11
    ldr     x11, [x9, #24]
    orr     x10, x10, x11
    cbnz    x10, .Lt5_fail
    ADR_PAGE(x9, g_xe_blocks)
    ADD_PAGEOFF(x9, g_xe_blocks)
    add     x9, x9, #(ENGBLK_SIZE * 2)
    ldr     x10, [x9, #HDR_GAS_USED]
    movz    x11, #40000
    cmp     x10, x11
    b.ls    .Lt5_fail

    mov     x0, #0
    b       .Lt5_ret
.Lt5_fail:
    mov     x0, #1
.Lt5_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_exec_engine_evm_contract_v3_v4
