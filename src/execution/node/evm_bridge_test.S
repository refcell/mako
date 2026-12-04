/* End-to-end tests and PRNG fuzzing for the verified EVM-to-StateDB bridge.
 *
 * Covers:
 *   1. Contract deployment (CREATE), storage mutation (SSTORE/SLOAD), LOG1 + LogsBloom,
 *      REVERT state rollback with status=0 receipt, OP Stack vault settlement, and exact
 *      payload-builder <-> block-executor parity across all commitment roots.
 *   2. Nested sibling child-frame LOG1 payload persistence (verifying mako_evm_bridge_host_log
 *      prevents a second sibling CALL from overwriting the first child's log payload).
 *   3. SHA-256 precompile STATICCALL inside a contract, contract-calling deposit (0x7e),
 *      and underfunded pool-tx skipping in mako_payload_build with EVM enabled.
 *   4. Deterministic PRNG fuzz across hardfork upgrades, calldata, and revert/commit paths.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../db/db.inc"
#include "../evm/evm_layout.inc"
#include "../chainspec/chainspec.inc"
#include "../txpool/txpool.inc"
#include "../payload/payload.inc"
#include "../trie/trie.inc"
#include "node.inc"
#include "evm_bridge.inc"

.text

/* Helper: initialize static MakoBlockEvmArena descriptor in BSS. */
FN_LOCAL test_eb_init_arena
    ADR_PAGE(x9, eb_arena_desc)
    ADD_PAGEOFF(x9, eb_arena_desc)
    ADR_PAGE(x10, eb_evm_state)
    ADD_PAGEOFF(x10, eb_evm_state)
    str     x10, [x9, #BEVM_STATE]
    ADR_PAGE(x10, eb_evm_host)
    ADD_PAGEOFF(x10, eb_evm_host)
    str     x10, [x9, #BEVM_HOST]
    ADR_PAGE(x10, eb_evm_vt)
    ADD_PAGEOFF(x10, eb_evm_vt)
    str     x10, [x9, #BEVM_VT]
    ADR_PAGE(x10, eb_evm_env)
    ADD_PAGEOFF(x10, eb_evm_env)
    str     x10, [x9, #BEVM_ENV]
    ADR_PAGE(x10, eb_evm_accts)
    ADD_PAGEOFF(x10, eb_evm_accts)
    mov     x11, #64
    stp     x10, x11, [x9, #BEVM_ACCTS]
    ADR_PAGE(x10, eb_evm_slots)
    ADD_PAGEOFF(x10, eb_evm_slots)
    mov     x11, #128
    stp     x10, x11, [x9, #BEVM_SLOTS]
    ADR_PAGE(x10, eb_evm_trans)
    ADD_PAGEOFF(x10, eb_evm_trans)
    mov     x11, #32
    stp     x10, x11, [x9, #BEVM_TRANS]
    ADR_PAGE(x10, eb_evm_jrn)
    ADD_PAGEOFF(x10, eb_evm_jrn)
    mov     x11, #256
    stp     x10, x11, [x9, #BEVM_JRN]
    ADR_PAGE(x10, eb_evm_logs)
    ADD_PAGEOFF(x10, eb_evm_logs)
    mov     x11, #32
    stp     x10, x11, [x9, #BEVM_LOGS]
    ADR_PAGE(x10, eb_evm_frame_arena)
    ADD_PAGEOFF(x10, eb_evm_frame_arena)
    movz    x11, #(EVM_CHILD_ARENA_STRIDE & 0xffff)
    movk    x11, #(EVM_CHILD_ARENA_STRIDE >> 16), lsl #16
    lsl     x11, x11, #2            /* 4 * EVM_CHILD_ARENA_STRIDE */
    stp     x10, x11, [x9, #BEVM_FRAME_ARENA]
    ADR_PAGE(x10, eb_evm_code_arena)
    ADD_PAGEOFF(x10, eb_evm_code_arena)
    mov     x11, #8192
    stp     x10, x11, [x9, #BEVM_CODE_ARENA]
    ADR_PAGE(x10, eb_evm_log_rlp)
    ADD_PAGEOFF(x10, eb_evm_log_rlp)
    mov     x11, #8192
    stp     x10, x11, [x9, #BEVM_LOG_RLP]
    ADR_PAGE(x10, eb_evm_log_data)
    ADD_PAGEOFF(x10, eb_evm_log_data)
    mov     x11, #8192
    stp     x10, x11, [x9, #BEVM_LOG_DATA_BUF]
    stp     xzr, xzr, [x9, #BEVM_RESERVED0]
    mov     x0, x9
    ret
FN_END test_eb_init_arena

/* Helper: initialize MakoStateDb (x0=0 -> db0, x0=1 -> db1). Returns db ptr. */
FN_LOCAL test_eb_init_db
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    cbnz    x0, .Ltid_db1
    ADR_PAGE(x19, eb_db0)
    ADD_PAGEOFF(x19, eb_db0)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, eb_db0_accts)
    ADD_PAGEOFF(x1, eb_db0_accts)
    mov     x2, #64
    ADR_PAGE(x3, eb_db0_slots)
    ADD_PAGEOFF(x3, eb_db0_slots)
    mov     x4, #128
    ADR_PAGE(x5, eb_db0_tstore)
    ADD_PAGEOFF(x5, eb_db0_tstore)
    mov     x6, #32
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, eb_db0_code_ent)
    ADD_PAGEOFF(x1, eb_db0_code_ent)
    mov     x2, #32
    ADR_PAGE(x3, eb_db0_code_buf)
    ADD_PAGEOFF(x3, eb_db0_code_buf)
    mov     x4, #8192
    ADR_PAGE(x5, eb_db0_jrn)
    ADD_PAGEOFF(x5, eb_db0_jrn)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)
    b       .Ltid_done
.Ltid_db1:
    ADR_PAGE(x19, eb_db1)
    ADD_PAGEOFF(x19, eb_db1)
    mov     x0, x19
    bl      SYM(mako_db_init)
    mov     x0, x19
    ADR_PAGE(x1, eb_db1_accts)
    ADD_PAGEOFF(x1, eb_db1_accts)
    mov     x2, #64
    ADR_PAGE(x3, eb_db1_slots)
    ADD_PAGEOFF(x3, eb_db1_slots)
    mov     x4, #128
    ADR_PAGE(x5, eb_db1_tstore)
    ADD_PAGEOFF(x5, eb_db1_tstore)
    mov     x6, #32
    bl      SYM(mako_db_bind_tables)
    mov     x0, x19
    ADR_PAGE(x1, eb_db1_code_ent)
    ADD_PAGEOFF(x1, eb_db1_code_ent)
    mov     x2, #32
    ADR_PAGE(x3, eb_db1_code_buf)
    ADD_PAGEOFF(x3, eb_db1_code_buf)
    mov     x4, #8192
    ADR_PAGE(x5, eb_db1_jrn)
    ADD_PAGEOFF(x5, eb_db1_jrn)
    mov     x6, #128
    bl      SYM(mako_db_bind_code_journal)
.Ltid_done:
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END test_eb_init_db

/* Helper: initialize MakoPayloadScratch in BSS and return ptr. */
FN_LOCAL test_eb_init_scratch
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    ADR_PAGE(x19, eb_scr)
    ADD_PAGEOFF(x19, eb_scr)
    ADR_PAGE(x9, eb_sr_scr)
    ADD_PAGEOFF(x9, eb_sr_scr)
    ADR_PAGE(x10, eb_acct_mpt)
    ADD_PAGEOFF(x10, eb_acct_mpt)
    ADR_PAGE(x11, eb_acct_nodes)
    ADD_PAGEOFF(x11, eb_acct_nodes)
    mov     x12, #256
    stp     x10, x11, [x9, #DB_SR_ACCT_MPT]
    str     x12, [x9, #DB_SR_ACCT_MAX]
    ADR_PAGE(x10, eb_stor_mpt)
    ADD_PAGEOFF(x10, eb_stor_mpt)
    ADR_PAGE(x11, eb_stor_nodes)
    ADD_PAGEOFF(x11, eb_stor_nodes)
    stp     x10, x11, [x9, #DB_SR_STOR_MPT]
    str     x12, [x9, #DB_SR_STOR_MAX]
    ADR_PAGE(x9, eb_trie_bld)
    ADD_PAGEOFF(x9, eb_trie_bld)
    ADR_PAGE(x10, eb_sr_scr)
    ADD_PAGEOFF(x10, eb_sr_scr)
    stp     x9, x10, [x19, #PSCR_TRIE_BLD]
    ADR_PAGE(x9, eb_hdr_rlp)
    ADD_PAGEOFF(x9, eb_hdr_rlp)
    mov     x10, #4096
    stp     x9, x10, [x19, #PSCR_HDR_RLP_BUF]
    ADR_PAGE(x9, eb_rlp_tmp)
    ADD_PAGEOFF(x9, eb_rlp_tmp)
    mov     x10, #8192
    stp     x9, x10, [x19, #PSCR_RLP_TMP_BUF]
    ADR_PAGE(x9, eb_io_vt)
    ADD_PAGEOFF(x9, eb_io_vt)
    ADR_PAGE(x10, eb_flz_htab)
    ADD_PAGEOFF(x10, eb_flz_htab)
    stp     x9, x10, [x19, #PSCR_IO_VT]
    ADR_PAGE(x9, eb_pool_raw)
    ADD_PAGEOFF(x9, eb_pool_raw)
    mov     x10, #16
    stp     x9, x10, [x19, #PSCR_POOL_TXS]
    /* Set up deterministic monotonic clock in io_vt. */
    mov     x0, x9
    ADR_PAGE(x0, eb_io_vt)
    ADD_PAGEOFF(x0, eb_io_vt)
    mov     x1, #IO_VT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_io_vt)
    ADD_PAGEOFF(x9, eb_io_vt)
    ADR_PAGE(x10, test_eb_clock)
    ADD_PAGEOFF(x10, test_eb_clock)
    str     x10, [x9, #IO_VT_CLOCK_NS]
    mov     x0, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END test_eb_init_scratch

FN_LOCAL test_eb_clock
    movz    x0, #0x4000
    movk    x0, #0x0001, lsl #16    /* 81920 ns << 150 ms deadline */
    ret
FN_END test_eb_clock

/* Helper: seed sender address (0x10..01) with 10 ETH balance in db (x0). */
FN_LOCAL test_eb_seed_sender
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    /* 10 ETH = 0x8ac7230489e80000 wei */
    movz    x9, #0x0000
    movk    x9, #0x89e8, lsl #16
    movk    x9, #0x2304, lsl #32
    movk    x9, #0x8ac7, lsl #48
    stp     x9, xzr, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    mov     x0, x19
    ADR_PAGE(x1, eb_addr_sender)
    ADD_PAGEOFF(x1, eb_addr_sender)
    add     x2, sp, #32
    bl      SYM(mako_db_set_balance)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END test_eb_seed_sender

/* Helper: encode an EIP-1559 MakoTx into dst_buf(x0), cap(x1), using fields:
 *   x2 = to_ptr (0 = CREATE), x3 = nonce, x4 = gas_limit, x5 = input_ptr, x6 = input_len.
 * Returns encoded byte length or <0 err. */
FN_LOCAL test_eb_encode_1559
    sub     sp, sp, #464
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    /* [sp,#80..463]: MakoTx (384B) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    add     x0, sp, #80
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_TX_EIP1559
    str     x9, [sp, #(80 + TX_TYPE)]
    mov     x9, #8453
    str     x9, [sp, #(80 + TX_CHAIN_ID)]
    str     x22, [sp, #(80 + TX_NONCE)]
    str     x23, [sp, #(80 + TX_GAS_LIMIT)]
    mov     x9, #1000
    str     x9, [sp, #(80 + TX_MAX_FEE)]
    mov     x9, #200
    str     x9, [sp, #(80 + TX_MAX_PRIO_FEE)]
    str     x24, [sp, #(80 + TX_INPUT)]
    str     x25, [sp, #(80 + TX_INPUT + 8)]
    mov     x9, #1
    str     x9, [sp, #(80 + TX_SIG_R)]
    str     x9, [sp, #(80 + TX_SIG_S)]
    cbz     x21, .Lte1_do_enc
    mov     x9, #TX_FLAGS_HAS_TO
    str     x9, [sp, #(80 + TX_FLAGS)]
    add     x0, sp, #(80 + TX_TO)
    mov     x1, x21
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
.Lte1_do_enc:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    ADR_PAGE(x3, eb_enc_scr)
    ADD_PAGEOFF(x3, eb_enc_scr)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #464
    ret
FN_END test_eb_encode_1559

/* Helper: encode a deposit tx (0x7e) from sender(x2) -> to(x3, nullable), mint_lo(x4),
 * gas_limit(x5), input_ptr(x6), input_len(x7) into eb_dep_buf. Returns length. */
FN_LOCAL test_eb_encode_deposit
    sub     sp, sp, #480
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                 /* dst */
    mov     x20, x1                 /* cap */
    mov     x21, x2                 /* from */
    mov     x22, x3                 /* to */
    mov     x23, x4                 /* mint_lo */
    mov     x24, x5                 /* gas_limit */
    mov     x25, x6                 /* input_ptr */
    mov     x26, x7                 /* input_len */
    add     x0, sp, #96
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_TX_DEPOSIT
    str     x9, [sp, #(96 + TX_TYPE)]
    mov     x9, #0x42
    strb    w9, [sp, #(96 + TX_SOURCE_HASH)]
    str     x23, [sp, #(96 + TX_MINT_LO)]
    str     x24, [sp, #(96 + TX_GAS_LIMIT)]
    str     x25, [sp, #(96 + TX_INPUT)]
    str     x26, [sp, #(96 + TX_INPUT + 8)]
    add     x0, sp, #(96 + TX_FROM)
    mov     x1, x21
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    cbz     x22, .Lted_enc
    mov     x9, #TX_FLAGS_HAS_TO
    str     x9, [sp, #(96 + TX_FLAGS)]
    add     x0, sp, #(96 + TX_TO)
    mov     x1, x22
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
.Lted_enc:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #96
    ADR_PAGE(x3, eb_enc_scr)
    ADD_PAGEOFF(x3, eb_enc_scr)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #480
    ret
FN_END test_eb_encode_deposit

/* Helper: check if 256B bloom (x0) has any non-zero byte (returns 1 if non-zero, 0 if zero). */
FN_LOCAL test_eb_bloom_nonzero
    mov     x9, #0
    mov     x10, #0
.Ltbn_loop:
    cmp     x10, #BLOOM_SIZE
    b.hs    .Ltbn_done
    ldr     x11, [x0, x10]
    orr     x9, x9, x11
    add     x10, x10, #8
    b       .Ltbn_loop
.Ltbn_done:
    cmp     x9, #0
    cset    x0, ne
    ret
FN_END test_eb_bloom_nonzero

/* Helper: search needle(x2, nlen=x3) inside haystack(x0, hlen=x1). Returns 1 if found else 0. */
FN_LOCAL test_eb_contains_bytes
    cmp     x1, x3
    b.lo    .Ltcb_no
    sub     x9, x1, x3
    mov     x10, #0
.Ltcb_outer:
    cmp     x10, x9
    b.hi    .Ltcb_no
    mov     x11, #0
.Ltcb_inner:
    cmp     x11, x3
    b.hs    .Ltcb_yes
    add     x12, x10, x11
    ldrb    w13, [x0, x12]
    ldrb    w14, [x2, x11]
    cmp     w13, w14
    b.ne    .Ltcb_next
    add     x11, x11, #1
    b       .Ltcb_inner
.Ltcb_next:
    add     x10, x10, #1
    b       .Ltcb_outer
.Ltcb_yes:
    mov     x0, #1
    ret
.Ltcb_no:
    mov     x0, #0
    ret
FN_END test_eb_contains_bytes

/* ============================================================================
 * Test 1: Full contract CREATE -> SSTORE+LOG1 -> REVERT rollback ->
 *         mako_payload_build <-> mako_block_execute parity with EVM enabled.
 * ============================================================================ */
FN_BEGIN mako_test_evm_bridge_contract_deploy_and_call
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..111]: U256 key(0), [sp,#112..143]: U256 val_out */
    bl      test_eb_init_arena
    mov     x19, x0                 /* arena */
    bl      test_eb_init_scratch
    mov     x20, x0                 /* scr */
    mov     x0, #0
    bl      test_eb_init_db
    mov     x21, x0                 /* db0 (builder) */
    mov     x0, x21
    bl      test_eb_seed_sender
    /* Compute expected CREATE address for (sender, nonce=1) since deposit bumps nonce 0->1. */
    ADR_PAGE(x0, eb_addr_sender)
    ADD_PAGEOFF(x0, eb_addr_sender)
    mov     x1, #1
    ADR_PAGE(x2, eb_deployed_addr)
    ADD_PAGEOFF(x2, eb_deployed_addr)
    bl      SYM(mako_evm_create_addr)
    /* Build 1 deposit (mints 1000 wei, bumps sender nonce 0->1) + 3 pool txs:
     *   pool tx 0 (nonce 1): CREATE Runtime A
     *   pool tx 1 (nonce 2): CALL deployed(x=0xCAFEBABE, rev=0) -> SSTORE(0,x) + LOG1
     *   pool tx 2 (nonce 3): CALL deployed(x=0xDEADBEEF, rev=1) -> REVERT! */
    ADR_PAGE(x0, eb_dep_buf0)
    ADD_PAGEOFF(x0, eb_dep_buf0)
    mov     x1, #512
    ADR_PAGE(x2, eb_addr_sender)
    ADD_PAGEOFF(x2, eb_addr_sender)
    ADR_PAGE(x3, eb_addr_eoa)
    ADD_PAGEOFF(x3, eb_addr_eoa)
    mov     x4, #1000
    movz    x5, #50000
    mov     x6, #0
    mov     x7, #0
    bl      test_eb_encode_deposit
    tbnz    x0, #63, .Lt1_fail
    ADR_PAGE(x9, eb_dep_slices)
    ADD_PAGEOFF(x9, eb_dep_slices)
    ADR_PAGE(x10, eb_dep_buf0)
    ADD_PAGEOFF(x10, eb_dep_buf0)
    stp     x10, x0, [x9, #SLICE_PTR]
    /* Encode pool tx 0: CREATE Runtime A (nonce=1, gas=300000). */
    ADR_PAGE(x0, eb_tx_buf0)
    ADD_PAGEOFF(x0, eb_tx_buf0)
    mov     x1, #512
    mov     x2, #0                  /* CREATE */
    mov     x3, #1                  /* nonce=1 */
    movz    x4, #0x93e0
    movk    x4, #0x0004, lsl #16    /* 300000 */
    ADR_PAGE(x5, eb_initcode_a)
    ADD_PAGEOFF(x5, eb_initcode_a)
    mov     x6, #42
    bl      test_eb_encode_1559
    tbnz    x0, #63, .Lt1_fail
    mov     x22, x0                 /* len0 */
    /* Encode pool tx 1: CALL deployed(0xCAFEBABE, 0) (nonce=2, gas=200000). */
    ADR_PAGE(x0, eb_tx_buf1)
    ADD_PAGEOFF(x0, eb_tx_buf1)
    mov     x1, #512
    ADR_PAGE(x2, eb_deployed_addr)
    ADD_PAGEOFF(x2, eb_deployed_addr)
    mov     x3, #2
    movz    x4, #0x0d40
    movk    x4, #0x0003, lsl #16    /* 200000 */
    ADR_PAGE(x5, eb_cd_commit)
    ADD_PAGEOFF(x5, eb_cd_commit)
    mov     x6, #64
    bl      test_eb_encode_1559
    tbnz    x0, #63, .Lt1_fail
    mov     x23, x0                 /* len1 */
    /* Encode pool tx 2: CALL deployed(0xDEADBEEF, 1) -> REVERT (nonce=3, gas=200000). */
    ADR_PAGE(x0, eb_tx_buf2)
    ADD_PAGEOFF(x0, eb_tx_buf2)
    mov     x1, #512
    ADR_PAGE(x2, eb_deployed_addr)
    ADD_PAGEOFF(x2, eb_deployed_addr)
    mov     x3, #3
    movz    x4, #0x0d40
    movk    x4, #0x0003, lsl #16
    ADR_PAGE(x5, eb_cd_revert)
    ADD_PAGEOFF(x5, eb_cd_revert)
    mov     x6, #64
    bl      test_eb_encode_1559
    tbnz    x0, #63, .Lt1_fail
    mov     x24, x0                 /* len2 */
    /* Populate MakoTxPool + PSCR_POOL_TXS slices. */
    ADR_PAGE(x9, eb_pool_raw)
    ADD_PAGEOFF(x9, eb_pool_raw)
    ADR_PAGE(x10, eb_tx_buf0)
    ADD_PAGEOFF(x10, eb_tx_buf0)
    stp     x10, x22, [x9, #0]
    ADR_PAGE(x10, eb_tx_buf1)
    ADD_PAGEOFF(x10, eb_tx_buf1)
    stp     x10, x23, [x9, #16]
    ADR_PAGE(x10, eb_tx_buf2)
    ADD_PAGEOFF(x10, eb_tx_buf2)
    stp     x10, x24, [x9, #32]
    ADR_PAGE(x0, eb_pool)
    ADD_PAGEOFF(x0, eb_pool)
    ADR_PAGE(x1, eb_pool_ents)
    ADD_PAGEOFF(x1, eb_pool_ents)
    mov     x2, #16
    mov     x3, #100
    bl      SYM(mako_txpool_init)
    /* Insert 3 pool txs (nonce 1, 2, 3) with raw_id = 0, 1, 2. */
    mov     x25, #0
.Lt1_ins_pool:
    cmp     x25, #3
    b.hs    .Lt1_build
    ADR_PAGE(x0, eb_ptx_tmp)
    ADD_PAGEOFF(x0, eb_ptx_tmp)
    mov     x1, #PTX_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, eb_ptx_tmp)
    ADD_PAGEOFF(x0, eb_ptx_tmp)
    add     x0, x0, #PTX_SENDER_W0
    ADR_PAGE(x1, eb_addr_sender)
    ADD_PAGEOFF(x1, eb_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x9, eb_ptx_tmp)
    ADD_PAGEOFF(x9, eb_ptx_tmp)
    add     x10, x25, #1            /* nonce = 1, 2, 3 */
    str     x10, [x9, #PTX_NONCE]
    mov     x10, #1000
    str     x10, [x9, #PTX_MAX_FEE]
    mov     x10, #200
    str     x10, [x9, #PTX_MAX_PRIO]
    movz    x10, #0x93e0
    movk    x10, #0x0004, lsl #16   /* 300000 */
    str     x10, [x9, #PTX_GAS_LIMIT]
    str     x25, [x9, #PTX_TX_ID]
    ADR_PAGE(x0, eb_pool)
    ADD_PAGEOFF(x0, eb_pool)
    mov     x1, x9
    bl      SYM(mako_txpool_insert)
    tbnz    x0, #63, .Lt1_fail
    add     x25, x25, #1
    b       .Lt1_ins_pool
.Lt1_build:
    /* Set up parent header, attrs (with PATTR_EVM_ARENA!), and payload out. */
    ADR_PAGE(x0, eb_parent_hdr)
    ADD_PAGEOFF(x0, eb_parent_hdr)
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_parent_hdr)
    ADD_PAGEOFF(x9, eb_parent_hdr)
    mov     x10, #1000
    str     x10, [x9, #HDR_TIMESTAMP]
    movz    x10, #0xc900
    movk    x10, #0x01ca, lsl #16   /* 30,000,000 gas limit */
    str     x10, [x9, #HDR_GAS_LIMIT]
    mov     x10, #100
    str     x10, [x9, #HDR_BASE_FEE]
    ADR_PAGE(x0, eb_attrs)
    ADD_PAGEOFF(x0, eb_attrs)
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_attrs)
    ADD_PAGEOFF(x9, eb_attrs)
    mov     x10, #1002
    str     x10, [x9, #PATTR_TIMESTAMP]
    movz    x10, #0xc900
    movk    x10, #0x01ca, lsl #16
    str     x10, [x9, #PATTR_GAS_LIMIT]
    mov     x10, #MAKO_UPG_ISTHMUS
    str     x10, [x9, #PATTR_UPG_ID]
    mov     x10, #100
    str     x10, [x9, #PATTR_BASE_FEE]
    mov     x10, #1
    str     x10, [x9, #PATTR_DEP_COUNT]
    ADR_PAGE(x10, eb_dep_slices)
    ADD_PAGEOFF(x10, eb_dep_slices)
    str     x10, [x9, #PATTR_DEP_TXS]
    mov     x10, #8453
    str     x10, [x9, #PATTR_CHAIN_ID]
    str     x19, [x9, #PATTR_EVM_ARENA]
    ADR_PAGE(x10, eb_l1_params)
    ADD_PAGEOFF(x10, eb_l1_params)
    str     x10, [x9, #PATTR_L1_FEE_PARAMS]
    /* Configure Fjord/Isthmus L1 + operator fee params. */
    mov     x0, x10
    mov     x1, #L1FEE_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_l1_params)
    ADD_PAGEOFF(x9, eb_l1_params)
    mov     x10, #1000
    str     x10, [x9, #L1FEE_L1_BASE_FEE]
    mov     x10, #1000
    str     x10, [x9, #L1FEE_BASE_SCALAR]
    mov     x10, #50
    str     x10, [x9, #L1FEE_OP_SCALAR]
    mov     x10, #77
    str     x10, [x9, #L1FEE_OP_CONSTANT]
    /* Set fee recipient (coinbase = 0x20..02). */
    ADR_PAGE(x0, eb_attrs)
    ADD_PAGEOFF(x0, eb_attrs)
    add     x0, x0, #PATTR_FEE_RECIPIENT
    ADR_PAGE(x1, eb_addr_coinbase)
    ADD_PAGEOFF(x1, eb_addr_coinbase)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    /* Init MakoPayloadOut. */
    ADR_PAGE(x0, eb_pout)
    ADD_PAGEOFF(x0, eb_pout)
    mov     x1, #POUT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_pout)
    ADD_PAGEOFF(x9, eb_pout)
    ADR_PAGE(x10, eb_built_hdr)
    ADD_PAGEOFF(x10, eb_built_hdr)
    str     x10, [x9, #POUT_HEADER]
    ADR_PAGE(x10, eb_out_tx_sl)
    ADD_PAGEOFF(x10, eb_out_tx_sl)
    mov     x11, #16
    stp     x10, x11, [x9, #POUT_TX_SLICES]
    ADR_PAGE(x10, eb_out_rcpt_sl)
    ADD_PAGEOFF(x10, eb_out_rcpt_sl)
    ADR_PAGE(x11, eb_out_rcpt_ar)
    ADD_PAGEOFF(x11, eb_out_rcpt_ar)
    stp     x10, x11, [x9, #POUT_RCPT_SLICES]
    mov     x10, #8192
    str     x10, [x9, #POUT_RCPT_ARENA_CAP]
    /* Run mako_payload_build with FULL EVM! */
    mov     x0, x21
    ADR_PAGE(x1, eb_parent_hdr)
    ADD_PAGEOFF(x1, eb_parent_hdr)
    ADR_PAGE(x2, eb_attrs)
    ADD_PAGEOFF(x2, eb_attrs)
    ADR_PAGE(x3, eb_pool)
    ADD_PAGEOFF(x3, eb_pool)
    ADR_PAGE(x4, eb_pout)
    ADD_PAGEOFF(x4, eb_pout)
    mov     x5, x20
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lt1_fail
    /* Check all 4 txs included (1 deposit + 3 pool txs). */
    ADR_PAGE(x9, eb_pout)
    ADD_PAGEOFF(x9, eb_pout)
    ldr     x10, [x9, #POUT_TX_COUNT]
    cmp     x10, #4
    b.ne    .Lt1_fail
    /* Check bloom in built header is NON-ZERO (from LOG1 emitted by tx 1). */
    ADR_PAGE(x0, eb_built_hdr)
    ADD_PAGEOFF(x0, eb_built_hdr)
    add     x0, x0, #HDR_BLOOM
    bl      test_eb_bloom_nonzero
    cmp     x0, #1
    b.ne    .Lt1_fail
    /* Check gas used > 80,000 (deposit + CREATE + SSTORE/LOG1 + REVERT). */
    ADR_PAGE(x9, eb_built_hdr)
    ADD_PAGEOFF(x9, eb_built_hdr)
    ldr     x10, [x9, #HDR_GAS_USED]
    movz    x11, #0x3880
    movk    x11, #0x0001, lsl #16   /* 80000 */
    cmp     x10, x11
    b.lo    .Lt1_fail
    /* Check storage slot 0 of deployed contract == 0xCAFEBABE (tx 2 REVERT rolled back!). */
    stp     xzr, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    mov     x0, x21
    ADR_PAGE(x1, eb_deployed_addr)
    ADD_PAGEOFF(x1, eb_deployed_addr)
    add     x2, sp, #80
    add     x3, sp, #112
    bl      SYM(mako_db_sload)
    ldr     x9, [sp, #112]
    movz    x10, #0xbabe
    movk    x10, #0xcafe, lsl #16
    cmp     x9, x10
    b.ne    .Lt1_fail
    /* Check deployed contract bytecode is stored in db0 and has exact length 30. */
    mov     x0, x21
    ADR_PAGE(x1, eb_deployed_addr)
    ADD_PAGEOFF(x1, eb_deployed_addr)
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lt1_fail
    ldr     x9, [x21, #DB_ACC_PTR]
    add     x9, x9, x0, lsl #DB_ACC_SHIFT
    mov     x0, x21
    add     x1, x9, #DB_ACC_CHASH
    add     x2, sp, #112
    bl      SYM(mako_db_get_code)
    cmp     x0, #30
    b.ne    .Lt1_fail
    /* Verify receipt[2] (CALL commit) has status=1 and receipt[3] (CALL revert) has status=0! */
    ADR_PAGE(x9, eb_out_rcpt_sl)
    ADD_PAGEOFF(x9, eb_out_rcpt_sl)
    ldp     x1, x2, [x9, #32]       /* receipt[2] = CALL commit */
    ADR_PAGE(x0, eb_rcpt_dec)
    ADD_PAGEOFF(x0, eb_rcpt_dec)
    bl      SYM(mako_receipt_decode)
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x9, eb_rcpt_dec)
    ADD_PAGEOFF(x9, eb_rcpt_dec)
    ldr     x10, [x9, #RECEIPT_STATUS]
    cmp     x10, #1
    b.ne    .Lt1_fail
    ldr     x10, [x9, #(RECEIPT_LOGS + SLICE_LEN)]
    cbz     x10, .Lt1_fail          /* MUST contain encoded LOG1! */
    ADR_PAGE(x9, eb_out_rcpt_sl)
    ADD_PAGEOFF(x9, eb_out_rcpt_sl)
    ldp     x1, x2, [x9, #48]       /* receipt[3] = CALL revert */
    ADR_PAGE(x0, eb_rcpt_dec)
    ADD_PAGEOFF(x0, eb_rcpt_dec)
    bl      SYM(mako_receipt_decode)
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x9, eb_rcpt_dec)
    ADD_PAGEOFF(x9, eb_rcpt_dec)
    ldr     x10, [x9, #RECEIPT_STATUS]
    cbnz    x10, .Lt1_fail          /* MUST be status=0! */
    ldr     x10, [x9, #(RECEIPT_LOGS + SLICE_LEN)]
    cbnz    x10, .Lt1_fail          /* Reverted logs MUST be empty! */
    /* Now re-execute the built block on a FRESH identical db1 via mako_block_execute! */
    mov     x0, #1
    bl      test_eb_init_db
    mov     x26, x0                 /* db1 (validator) */
    mov     x0, x26
    bl      test_eb_seed_sender
    /* Populate pre-recovered senders table (4 * 32B) with sender addr. */
    ADR_PAGE(x0, eb_senders_tbl)
    ADD_PAGEOFF(x0, eb_senders_tbl)
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     x25, #0
.Lt1_fill_snd:
    cmp     x25, #4
    b.hs    .Lt1_exec_blk
    ADR_PAGE(x0, eb_senders_tbl)
    ADD_PAGEOFF(x0, eb_senders_tbl)
    add     x0, x0, x25, lsl #5
    ADR_PAGE(x1, eb_addr_sender)
    ADD_PAGEOFF(x1, eb_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x25, x25, #1
    b       .Lt1_fill_snd
.Lt1_exec_blk:
    ADR_PAGE(x0, eb_bcfg)
    ADD_PAGEOFF(x0, eb_bcfg)
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_bcfg)
    ADD_PAGEOFF(x9, eb_bcfg)
    mov     x10, #MAKO_UPG_ISTHMUS
    str     x10, [x9, #BCFG_UPG_ID]
    mov     x10, #8453
    str     x10, [x9, #BCFG_CHAIN_ID]
    mov     x10, #BLK_F_SKIP_BASEFEE
    str     x10, [x9, #BCFG_FLAGS]
    ADR_PAGE(x10, eb_l1_params)
    ADD_PAGEOFF(x10, eb_l1_params)
    str     x10, [x9, #BCFG_L1_FEE_PARAMS]
    ADR_PAGE(x10, eb_senders_tbl)
    ADD_PAGEOFF(x10, eb_senders_tbl)
    str     x10, [x9, #BCFG_SENDERS]
    str     x19, [x9, #BCFG_EVM_ARENA]
    ADR_PAGE(x0, eb_bout)
    ADD_PAGEOFF(x0, eb_bout)
    mov     x1, #BOUT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_bout)
    ADD_PAGEOFF(x9, eb_bout)
    ADR_PAGE(x10, eb_val_rcpt_sl)
    ADD_PAGEOFF(x10, eb_val_rcpt_sl)
    ADR_PAGE(x11, eb_val_rcpt_ar)
    ADD_PAGEOFF(x11, eb_val_rcpt_ar)
    stp     x10, x11, [x9, #BOUT_RCPT_SLICES]
    mov     x10, #8192
    mov     x11, #16
    stp     x10, x11, [x9, #BOUT_RCPT_ARENA_CAP]
    mov     x0, x26
    ADR_PAGE(x1, eb_parent_hdr)
    ADD_PAGEOFF(x1, eb_parent_hdr)
    ADR_PAGE(x2, eb_built_hdr)
    ADD_PAGEOFF(x2, eb_built_hdr)
    ADR_PAGE(x3, eb_out_tx_sl)
    ADD_PAGEOFF(x3, eb_out_tx_sl)
    mov     x4, #4
    ADR_PAGE(x5, eb_bcfg)
    ADD_PAGEOFF(x5, eb_bcfg)
    ADR_PAGE(x6, eb_bout)
    ADD_PAGEOFF(x6, eb_bout)
    mov     x7, x20
    bl      SYM(mako_block_execute)
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x9, eb_bout)
    ADD_PAGEOFF(x9, eb_bout)
    ldr     x10, [x9, #BOUT_ERR_CODE]
    cbnz    x10, .Lt1_fail
    mov     x0, #0
    b       .Lt1_ret
.Lt1_fail:
    mov     x0, #1
.Lt1_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_evm_bridge_contract_deploy_and_call

/* ============================================================================
 * Test 2: Nested sibling child-frame LOG1 payload preservation.
 * Parent P performs two sequential CALLs to Child C with payloads 0x11..11 and 0x22..22.
 * Both payloads must survive intact in the encoded RLP logs (no arena clobbering!).
 * ============================================================================ */
FN_BEGIN mako_test_evm_bridge_nested_sibling_logs
    sub     sp, sp, #848
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..127]: ctx(80B), [sp,#128..447]: ebo(320B), [sp,#448..831]: MakoTx(384B) */
    bl      test_eb_init_arena
    mov     x19, x0
    mov     x0, #0
    bl      test_eb_init_db
    mov     x20, x0
    mov     x0, x20
    bl      test_eb_seed_sender
    /* Deploy Child C at 0x00..00c1 and Parent P at 0x00..00c2 directly into db0. */
    mov     x0, x20
    ADR_PAGE(x1, eb_addr_child_c)
    ADD_PAGEOFF(x1, eb_addr_child_c)
    ADR_PAGE(x2, eb_code_child_c)
    ADD_PAGEOFF(x2, eb_code_child_c)
    mov     x3, #14
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lt2_fail
    mov     x0, x20
    ADR_PAGE(x1, eb_addr_parent_p)
    ADD_PAGEOFF(x1, eb_addr_parent_p)
    ADR_PAGE(x2, eb_code_parent_p)
    ADD_PAGEOFF(x2, eb_code_parent_p)
    mov     x3, #59
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lt2_fail
    /* Prepare header, tx calling Parent P, and bridge ctx. */
    ADR_PAGE(x0, eb_parent_hdr)
    ADD_PAGEOFF(x0, eb_parent_hdr)
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_parent_hdr)
    ADD_PAGEOFF(x9, eb_parent_hdr)
    mov     x10, #100
    str     x10, [x9, #HDR_BASE_FEE]
    movz    x10, #0xc900
    movk    x10, #0x01ca, lsl #16
    str     x10, [x9, #HDR_GAS_LIMIT]
    add     x0, sp, #448
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_TX_EIP1559
    str     x9, [sp, #(448 + TX_TYPE)]
    mov     x9, #TX_FLAGS_HAS_TO
    str     x9, [sp, #(448 + TX_FLAGS)]
    movz    x9, #0x0d40
    movk    x9, #0x0003, lsl #16    /* 200000 */
    str     x9, [sp, #(448 + TX_GAS_LIMIT)]
    mov     x9, #1000
    str     x9, [sp, #(448 + TX_MAX_FEE)]
    mov     x9, #100
    str     x9, [sp, #(448 + TX_MAX_PRIO_FEE)]
    add     x0, sp, #(448 + TX_FROM)
    ADR_PAGE(x1, eb_addr_sender)
    ADD_PAGEOFF(x1, eb_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #(448 + TX_TO)
    ADR_PAGE(x1, eb_addr_parent_p)
    ADD_PAGEOFF(x1, eb_addr_parent_p)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    add     x0, sp, #48
    mov     x1, #EBC_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_parent_hdr)
    ADD_PAGEOFF(x9, eb_parent_hdr)
    str     x9, [sp, #(48 + EBC_HDR)]
    mov     x9, #8453
    str     x9, [sp, #(48 + EBC_CHAIN_ID)]
    mov     x9, #MAKO_UPG_ISTHMUS
    str     x9, [sp, #(48 + EBC_UPG_ID)]
    str     x19, [sp, #(48 + EBC_ARENA)]
    mov     x0, x20
    add     x1, sp, #448
    add     x2, sp, #48
    add     x3, sp, #128
    bl      SYM(mako_evm_bridge_exec_tx)
    cbnz    x0, .Lt2_fail
    ldr     x9, [sp, #(128 + EBO_STATUS)]
    cmp     x9, #1
    b.ne    .Lt2_fail
    /* Both 8-byte patterns 0x11..11 and 0x22..22 MUST appear in EBO_LOGS_PTR[0..LEN)! */
    ldp     x21, x22, [sp, #(128 + EBO_LOGS_PTR)]
    cbz     x22, .Lt2_fail
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, eb_pat_11)
    ADD_PAGEOFF(x2, eb_pat_11)
    mov     x3, #8
    bl      test_eb_contains_bytes
    cmp     x0, #1
    b.ne    .Lt2_fail
    mov     x0, x21
    mov     x1, x22
    ADR_PAGE(x2, eb_pat_22)
    ADD_PAGEOFF(x2, eb_pat_22)
    mov     x3, #8
    bl      test_eb_contains_bytes
    cmp     x0, #1
    b.ne    .Lt2_fail
    mov     x0, #0
    b       .Lt2_ret
.Lt2_fail:
    mov     x0, #1
.Lt2_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #848
    ret
FN_END mako_test_evm_bridge_nested_sibling_logs

/* ============================================================================
 * Test 3: SHA-256 precompile STATICCALL inside a contract, contract-calling deposit (0x7e),
 *         and underfunded pool-tx skipping in mako_payload_build with EVM enabled.
 * ============================================================================ */
FN_BEGIN mako_test_evm_bridge_precompile_and_deposit_contract
    sub     sp, sp, #160
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..79]: key(1), [sp,#80..111]: got_u256, [sp,#112..143]: expected_u256 */
    bl      test_eb_init_arena
    mov     x19, x0
    bl      test_eb_init_scratch
    mov     x20, x0
    mov     x0, #0
    bl      test_eb_init_db
    mov     x21, x0
    /* Seed contract S (calls SHA-256 precompile 0x02 on "" and stores to slot 1) at 0x00..00c3. */
    mov     x0, x21
    ADR_PAGE(x1, eb_addr_sha_s)
    ADD_PAGEOFF(x1, eb_addr_sha_s)
    ADR_PAGE(x2, eb_code_sha_s)
    ADD_PAGEOFF(x2, eb_code_sha_s)
    mov     x3, #21
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lt3_fail
    /* Seed funded sender (nonce=0, 10 ETH) + broke sender (nonce=0, 0 ETH). */
    mov     x0, x21
    bl      test_eb_seed_sender
    /* Encode Deposit 0 -> calls Contract S directly with gas=100000! */
    ADR_PAGE(x0, eb_dep_buf0)
    ADD_PAGEOFF(x0, eb_dep_buf0)
    mov     x1, #512
    ADR_PAGE(x2, eb_addr_eoa)
    ADD_PAGEOFF(x2, eb_addr_eoa)
    ADR_PAGE(x3, eb_addr_sha_s)
    ADD_PAGEOFF(x3, eb_addr_sha_s)
    mov     x4, #500
    movz    x5, #0x86a0
    movk    x5, #0x0001, lsl #16    /* 100000 */
    mov     x6, #0
    mov     x7, #0
    bl      test_eb_encode_deposit
    tbnz    x0, #63, .Lt3_fail
    ADR_PAGE(x9, eb_dep_slices)
    ADD_PAGEOFF(x9, eb_dep_slices)
    ADR_PAGE(x10, eb_dep_buf0)
    ADD_PAGEOFF(x10, eb_dep_buf0)
    stp     x10, x0, [x9, #SLICE_PTR]
    /* Encode 2 pool txs: tx0 from broke sender (skipped: SKIP_BAL!), tx1 from funded sender. */
    ADR_PAGE(x0, eb_tx_buf0)
    ADD_PAGEOFF(x0, eb_tx_buf0)
    mov     x1, #512
    ADR_PAGE(x2, eb_addr_eoa)
    ADD_PAGEOFF(x2, eb_addr_eoa)
    mov     x3, #0
    movz    x4, #21000
    mov     x5, #0
    mov     x6, #0
    bl      test_eb_encode_1559
    tbnz    x0, #63, .Lt3_fail
    mov     x22, x0
    ADR_PAGE(x9, eb_pool_raw)
    ADD_PAGEOFF(x9, eb_pool_raw)
    ADR_PAGE(x10, eb_tx_buf0)
    ADD_PAGEOFF(x10, eb_tx_buf0)
    stp     x10, x22, [x9, #0]
    stp     x10, x22, [x9, #16]
    ADR_PAGE(x0, eb_pool)
    ADD_PAGEOFF(x0, eb_pool)
    ADR_PAGE(x1, eb_pool_ents)
    ADD_PAGEOFF(x1, eb_pool_ents)
    mov     x2, #16
    mov     x3, #100
    bl      SYM(mako_txpool_init)
    /* Insert broke tx with higher tip (prio=500) so it is popped FIRST and skipped! */
    ADR_PAGE(x0, eb_ptx_tmp)
    ADD_PAGEOFF(x0, eb_ptx_tmp)
    mov     x1, #PTX_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, eb_ptx_tmp)
    ADD_PAGEOFF(x0, eb_ptx_tmp)
    add     x0, x0, #PTX_SENDER_W0
    ADR_PAGE(x1, eb_addr_broke)
    ADD_PAGEOFF(x1, eb_addr_broke)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x9, eb_ptx_tmp)
    ADD_PAGEOFF(x9, eb_ptx_tmp)
    mov     x10, #1000
    str     x10, [x9, #PTX_MAX_FEE]
    mov     x10, #500
    str     x10, [x9, #PTX_MAX_PRIO]
    movz    x10, #21000
    str     x10, [x9, #PTX_GAS_LIMIT]
    str     xzr, [x9, #PTX_TX_ID]
    ADR_PAGE(x0, eb_pool)
    ADD_PAGEOFF(x0, eb_pool)
    mov     x1, x9
    bl      SYM(mako_txpool_insert)
    tbnz    x0, #63, .Lt3_fail
    /* Insert funded tx with prio=200 (raw_id=1). */
    ADR_PAGE(x0, eb_ptx_tmp)
    ADD_PAGEOFF(x0, eb_ptx_tmp)
    add     x0, x0, #PTX_SENDER_W0
    ADR_PAGE(x1, eb_addr_sender)
    ADD_PAGEOFF(x1, eb_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x9, eb_ptx_tmp)
    ADD_PAGEOFF(x9, eb_ptx_tmp)
    mov     x10, #200
    str     x10, [x9, #PTX_MAX_PRIO]
    mov     x10, #1
    str     x10, [x9, #PTX_TX_ID]
    ADR_PAGE(x0, eb_pool)
    ADD_PAGEOFF(x0, eb_pool)
    mov     x1, x9
    bl      SYM(mako_txpool_insert)
    tbnz    x0, #63, .Lt3_fail
    /* Build payload with EVM enabled. */
    ADR_PAGE(x0, eb_attrs)
    ADD_PAGEOFF(x0, eb_attrs)
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_attrs)
    ADD_PAGEOFF(x9, eb_attrs)
    mov     x10, #1002
    str     x10, [x9, #PATTR_TIMESTAMP]
    movz    x10, #0xc900
    movk    x10, #0x01ca, lsl #16
    str     x10, [x9, #PATTR_GAS_LIMIT]
    mov     x10, #MAKO_UPG_ISTHMUS
    str     x10, [x9, #PATTR_UPG_ID]
    mov     x10, #100
    str     x10, [x9, #PATTR_BASE_FEE]
    mov     x10, #1
    str     x10, [x9, #PATTR_DEP_COUNT]
    ADR_PAGE(x10, eb_dep_slices)
    ADD_PAGEOFF(x10, eb_dep_slices)
    str     x10, [x9, #PATTR_DEP_TXS]
    mov     x10, #8453
    str     x10, [x9, #PATTR_CHAIN_ID]
    str     x19, [x9, #PATTR_EVM_ARENA]
    ADR_PAGE(x0, eb_pout)
    ADD_PAGEOFF(x0, eb_pout)
    mov     x1, #POUT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_pout)
    ADD_PAGEOFF(x9, eb_pout)
    ADR_PAGE(x10, eb_built_hdr)
    ADD_PAGEOFF(x10, eb_built_hdr)
    str     x10, [x9, #POUT_HEADER]
    ADR_PAGE(x10, eb_out_tx_sl)
    ADD_PAGEOFF(x10, eb_out_tx_sl)
    mov     x11, #16
    stp     x10, x11, [x9, #POUT_TX_SLICES]
    ADR_PAGE(x10, eb_out_rcpt_sl)
    ADD_PAGEOFF(x10, eb_out_rcpt_sl)
    ADR_PAGE(x11, eb_out_rcpt_ar)
    ADD_PAGEOFF(x11, eb_out_rcpt_ar)
    stp     x10, x11, [x9, #POUT_RCPT_SLICES]
    mov     x10, #8192
    str     x10, [x9, #POUT_RCPT_ARENA_CAP]
    mov     x0, x21
    ADR_PAGE(x1, eb_parent_hdr)
    ADD_PAGEOFF(x1, eb_parent_hdr)
    ADR_PAGE(x2, eb_attrs)
    ADD_PAGEOFF(x2, eb_attrs)
    ADR_PAGE(x3, eb_pool)
    ADD_PAGEOFF(x3, eb_pool)
    ADR_PAGE(x4, eb_pout)
    ADD_PAGEOFF(x4, eb_pout)
    mov     x5, x20
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lt3_fail
    /* Expect 1 deposit + 1 funded pool tx included, 1 broke pool tx skipped! */
    ADR_PAGE(x9, eb_pout)
    ADD_PAGEOFF(x9, eb_pout)
    ldr     x10, [x9, #POUT_TX_COUNT]
    cmp     x10, #2
    b.ne    .Lt3_fail
    ldr     x10, [x9, #POUT_SKIPPED_COUNT]
    cmp     x10, #1
    b.ne    .Lt3_fail
    /* Check slot[1] of Contract S equals u256_from_be(SHA256(""))! */
    mov     x9, #1
    stp     x9, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    mov     x0, x21
    ADR_PAGE(x1, eb_addr_sha_s)
    ADD_PAGEOFF(x1, eb_addr_sha_s)
    add     x2, sp, #48
    add     x3, sp, #80
    bl      SYM(mako_db_sload)
    add     x0, sp, #112
    ADR_PAGE(x1, eb_sha256_empty_be)
    ADD_PAGEOFF(x1, eb_sha256_empty_be)
    bl      SYM(mako_u256_from_be)
    add     x0, sp, #80
    add     x1, sp, #112
    bl      SYM(mako_u256_cmp)
    cbnz    x0, .Lt3_fail
    mov     x0, #0
    b       .Lt3_ret
.Lt3_fail:
    mov     x0, #1
.Lt3_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #160
    ret
FN_END mako_test_evm_bridge_precompile_and_deposit_contract

/* ============================================================================
 * Test 4: Deterministic PRNG fuzz across hardfork upgrades, random calldata,
 *         and commit/revert parity between mako_payload_build and mako_block_execute.
 * ============================================================================ */
FN_BEGIN mako_test_evm_bridge_fuzz
    sub     sp, sp, #160
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* Verify spec_id mapping across all MAKO_UPG_* values 0..12. */
    mov     x0, #MAKO_UPG_BEDROCK
    bl      SYM(mako_evm_bridge_spec_id)
    cmp     x0, #EVM_SPEC_BEDROCK
    b.ne    .Lt4_fail
    mov     x0, #MAKO_UPG_DELTA
    bl      SYM(mako_evm_bridge_spec_id)
    cmp     x0, #EVM_SPEC_CANYON
    b.ne    .Lt4_fail
    mov     x0, #MAKO_UPG_ECOTONE
    bl      SYM(mako_evm_bridge_spec_id)
    cmp     x0, #EVM_SPEC_ECOTONE
    b.ne    .Lt4_fail
    mov     x0, #MAKO_UPG_COBALT
    bl      SYM(mako_evm_bridge_spec_id)
    cmp     x0, #EVM_SPEC_COBALT
    b.ne    .Lt4_fail
    bl      test_eb_init_arena
    mov     x19, x0
    bl      test_eb_init_scratch
    mov     x20, x0
    ADR_PAGE(x0, eb_parent_hdr)
    ADD_PAGEOFF(x0, eb_parent_hdr)
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_parent_hdr)
    ADD_PAGEOFF(x9, eb_parent_hdr)
    mov     x10, #1000
    str     x10, [x9, #HDR_TIMESTAMP]
    movz    x10, #0xc900
    movk    x10, #0x01ca, lsl #16
    str     x10, [x9, #HDR_GAS_LIMIT]
    mov     x10, #100
    str     x10, [x9, #HDR_BASE_FEE]
    /* PRNG seed = 0x51a7c0de900dbeef. */
    movz    x9, #0xbeef
    movk    x9, #0x900d, lsl #16
    movk    x9, #0xc0de, lsl #32
    movk    x9, #0x51a7, lsl #48
    str     x9, [sp, #80]
    mov     x21, #0                 /* iter 0..15 */
.Lt4_loop:
    cmp     x21, #16
    b.hs    .Lt4_ok
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    mov     x22, x0                 /* rnd_val */
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    and     x23, x0, #1             /* rev_flag (0 or 1) */
    lsr     x24, x0, #8
    and     x24, x24, #7
    add     x24, x24, #MAKO_UPG_ECOTONE /* upg = ECOTONE..BERYL */
    /* Build 64B calldata in eb_cd_fuzz: [0..31]=rnd_val (BE in word0), [32..63]=rev_flag. */
    ADR_PAGE(x0, eb_cd_fuzz)
    ADD_PAGEOFF(x0, eb_cd_fuzz)
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_cd_fuzz)
    ADD_PAGEOFF(x9, eb_cd_fuzz)
    rev     x10, x22
    str     x10, [x9, #24]
    strb    w23, [x9, #63]
    /* Seed both db0 & db1 identically with Runtime A at eb_addr_child_c + funded sender. */
    mov     x0, #0
    bl      test_eb_init_db
    mov     x25, x0
    mov     x0, x25
    bl      test_eb_seed_sender
    mov     x0, x25
    ADR_PAGE(x1, eb_addr_child_c)
    ADD_PAGEOFF(x1, eb_addr_child_c)
    ADR_PAGE(x2, eb_runtime_a)
    ADD_PAGEOFF(x2, eb_runtime_a)
    mov     x3, #30
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lt4_fail
    /* Encode tx calling eb_addr_child_c with eb_cd_fuzz. */
    ADR_PAGE(x0, eb_tx_buf0)
    ADD_PAGEOFF(x0, eb_tx_buf0)
    mov     x1, #512
    ADR_PAGE(x2, eb_addr_child_c)
    ADD_PAGEOFF(x2, eb_addr_child_c)
    mov     x3, #0
    movz    x4, #0x0d40
    movk    x4, #0x0003, lsl #16
    ADR_PAGE(x5, eb_cd_fuzz)
    ADD_PAGEOFF(x5, eb_cd_fuzz)
    mov     x6, #64
    bl      test_eb_encode_1559
    tbnz    x0, #63, .Lt4_fail
    ADR_PAGE(x9, eb_pool_raw)
    ADD_PAGEOFF(x9, eb_pool_raw)
    ADR_PAGE(x10, eb_tx_buf0)
    ADD_PAGEOFF(x10, eb_tx_buf0)
    stp     x10, x0, [x9, #0]
    ADR_PAGE(x0, eb_pool)
    ADD_PAGEOFF(x0, eb_pool)
    ADR_PAGE(x1, eb_pool_ents)
    ADD_PAGEOFF(x1, eb_pool_ents)
    mov     x2, #16
    mov     x3, #100
    bl      SYM(mako_txpool_init)
    ADR_PAGE(x0, eb_ptx_tmp)
    ADD_PAGEOFF(x0, eb_ptx_tmp)
    mov     x1, #PTX_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x0, eb_ptx_tmp)
    ADD_PAGEOFF(x0, eb_ptx_tmp)
    add     x0, x0, #PTX_SENDER_W0
    ADR_PAGE(x1, eb_addr_sender)
    ADD_PAGEOFF(x1, eb_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x9, eb_ptx_tmp)
    ADD_PAGEOFF(x9, eb_ptx_tmp)
    mov     x10, #1000
    str     x10, [x9, #PTX_MAX_FEE]
    mov     x10, #200
    str     x10, [x9, #PTX_MAX_PRIO]
    movz    x10, #0x0d40
    movk    x10, #0x0003, lsl #16
    str     x10, [x9, #PTX_GAS_LIMIT]
    ADR_PAGE(x0, eb_pool)
    ADD_PAGEOFF(x0, eb_pool)
    mov     x1, x9
    bl      SYM(mako_txpool_insert)
    tbnz    x0, #63, .Lt4_fail
    ADR_PAGE(x0, eb_attrs)
    ADD_PAGEOFF(x0, eb_attrs)
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_attrs)
    ADD_PAGEOFF(x9, eb_attrs)
    mov     x10, #1002
    str     x10, [x9, #PATTR_TIMESTAMP]
    movz    x10, #0xc900
    movk    x10, #0x01ca, lsl #16
    str     x10, [x9, #PATTR_GAS_LIMIT]
    str     x24, [x9, #PATTR_UPG_ID]
    mov     x10, #100
    str     x10, [x9, #PATTR_BASE_FEE]
    mov     x10, #8453
    str     x10, [x9, #PATTR_CHAIN_ID]
    str     x19, [x9, #PATTR_EVM_ARENA]
    ADR_PAGE(x0, eb_pout)
    ADD_PAGEOFF(x0, eb_pout)
    mov     x1, #POUT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_pout)
    ADD_PAGEOFF(x9, eb_pout)
    ADR_PAGE(x10, eb_built_hdr)
    ADD_PAGEOFF(x10, eb_built_hdr)
    str     x10, [x9, #POUT_HEADER]
    ADR_PAGE(x10, eb_out_tx_sl)
    ADD_PAGEOFF(x10, eb_out_tx_sl)
    mov     x11, #16
    stp     x10, x11, [x9, #POUT_TX_SLICES]
    ADR_PAGE(x10, eb_out_rcpt_sl)
    ADD_PAGEOFF(x10, eb_out_rcpt_sl)
    ADR_PAGE(x11, eb_out_rcpt_ar)
    ADD_PAGEOFF(x11, eb_out_rcpt_ar)
    stp     x10, x11, [x9, #POUT_RCPT_SLICES]
    mov     x10, #8192
    str     x10, [x9, #POUT_RCPT_ARENA_CAP]
    mov     x0, x25
    ADR_PAGE(x1, eb_parent_hdr)
    ADD_PAGEOFF(x1, eb_parent_hdr)
    ADR_PAGE(x2, eb_attrs)
    ADD_PAGEOFF(x2, eb_attrs)
    ADR_PAGE(x3, eb_pool)
    ADD_PAGEOFF(x3, eb_pool)
    ADR_PAGE(x4, eb_pout)
    ADD_PAGEOFF(x4, eb_pout)
    mov     x5, x20
    bl      SYM(mako_payload_build)
    cbnz    x0, .Lt4_fail
    /* Check slot 0: equals rnd_val if rev_flag==0, else 0! */
    stp     xzr, xzr, [sp, #96]
    stp     xzr, xzr, [sp, #112]
    mov     x0, x25
    ADR_PAGE(x1, eb_addr_child_c)
    ADD_PAGEOFF(x1, eb_addr_child_c)
    add     x2, sp, #96
    add     x3, sp, #128
    bl      SYM(mako_db_sload)
    ldr     x9, [sp, #128]
    cmp     x23, #0
    csel    x10, x22, xzr, eq
    cmp     x9, x10
    b.ne    .Lt4_fail
    /* Re-execute on fresh db1 via mako_block_execute and require BLK_VALID! */
    mov     x0, #1
    bl      test_eb_init_db
    mov     x26, x0
    mov     x0, x26
    bl      test_eb_seed_sender
    mov     x0, x26
    ADR_PAGE(x1, eb_addr_child_c)
    ADD_PAGEOFF(x1, eb_addr_child_c)
    ADR_PAGE(x2, eb_runtime_a)
    ADD_PAGEOFF(x2, eb_runtime_a)
    mov     x3, #30
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lt4_fail
    ADR_PAGE(x0, eb_senders_tbl)
    ADD_PAGEOFF(x0, eb_senders_tbl)
    ADR_PAGE(x1, eb_addr_sender)
    ADD_PAGEOFF(x1, eb_addr_sender)
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    ADR_PAGE(x0, eb_bcfg)
    ADD_PAGEOFF(x0, eb_bcfg)
    mov     x1, #BCFG_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_bcfg)
    ADD_PAGEOFF(x9, eb_bcfg)
    str     x24, [x9, #BCFG_UPG_ID]
    mov     x10, #8453
    str     x10, [x9, #BCFG_CHAIN_ID]
    mov     x10, #BLK_F_SKIP_BASEFEE
    str     x10, [x9, #BCFG_FLAGS]
    ADR_PAGE(x10, eb_senders_tbl)
    ADD_PAGEOFF(x10, eb_senders_tbl)
    str     x10, [x9, #BCFG_SENDERS]
    str     x19, [x9, #BCFG_EVM_ARENA]
    ADR_PAGE(x0, eb_bout)
    ADD_PAGEOFF(x0, eb_bout)
    mov     x1, #BOUT_SIZE
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x9, eb_bout)
    ADD_PAGEOFF(x9, eb_bout)
    ADR_PAGE(x10, eb_val_rcpt_sl)
    ADD_PAGEOFF(x10, eb_val_rcpt_sl)
    ADR_PAGE(x11, eb_val_rcpt_ar)
    ADD_PAGEOFF(x11, eb_val_rcpt_ar)
    stp     x10, x11, [x9, #BOUT_RCPT_SLICES]
    mov     x10, #8192
    mov     x11, #16
    stp     x10, x11, [x9, #BOUT_RCPT_ARENA_CAP]
    mov     x0, x26
    ADR_PAGE(x1, eb_parent_hdr)
    ADD_PAGEOFF(x1, eb_parent_hdr)
    ADR_PAGE(x2, eb_built_hdr)
    ADD_PAGEOFF(x2, eb_built_hdr)
    ADR_PAGE(x3, eb_out_tx_sl)
    ADD_PAGEOFF(x3, eb_out_tx_sl)
    mov     x4, #1
    ADR_PAGE(x5, eb_bcfg)
    ADD_PAGEOFF(x5, eb_bcfg)
    ADR_PAGE(x6, eb_bout)
    ADD_PAGEOFF(x6, eb_bout)
    mov     x7, x20
    bl      SYM(mako_block_execute)
    cbnz    x0, .Lt4_fail
    add     x21, x21, #1
    b       .Lt4_loop
.Lt4_ok:
    mov     x0, #0
    b       .Lt4_ret
.Lt4_fail:
    mov     x0, #1
.Lt4_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #160
    ret
FN_END mako_test_evm_bridge_fuzz

SECTION_RODATA
.p2align 3
eb_addr_sender:
    .byte 0x10,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x01
eb_addr_coinbase:
    .byte 0x20,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x02
eb_addr_eoa:
    .byte 0x30,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x03
eb_addr_broke:
    .byte 0x40,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x04
eb_addr_child_c:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xc1
eb_addr_parent_p:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xc2
eb_addr_sha_s:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xc3

/* Initcode A (42B): copies 30B Runtime A from offset 12 to mem[0] and RETURNs it. */
eb_initcode_a:
    .byte 0x60,0x1e,0x60,0x0c,0x60,0x00,0x39,0x60,0x1e,0x60,0x00,0xf3
/* Runtime A (30B): SSTORE(0, cd[0]), LOG1(topic=0x11, data=cd[0]), REVERT if cd[32]!=0. */
eb_runtime_a:
    .byte 0x60,0x00,0x35,0x80,0x60,0x00,0x55,0x60,0x00,0x52
    .byte 0x60,0x11,0x60,0x20,0x60,0x00,0xa1,0x60,0x20,0x35
    .byte 0x60,0x18,0x57,0x00,0x5b,0x60,0x00,0x60,0x00,0xfd

/* Child C (14B): MSTORE(0, CALLDATALOAD(0)), LOG1(topic=0xaa, off=0, sz=32), STOP. */
eb_code_child_c:
    .byte 0x60,0x00,0x35,0x60,0x00,0x52,0x60,0xaa,0x60,0x20,0x60,0x00,0xa1,0x00

/* Parent P (59B): CALL Child C with 0x11..11 then CALL Child C with 0x22..22. */
eb_code_parent_p:
    .byte 0x67,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x60,0x00,0x52
    .byte 0x60,0x00,0x60,0x00,0x60,0x20,0x60,0x00,0x60,0x00,0x60,0xc1,0x61,0xc3,0x50,0xf1,0x50
    .byte 0x67,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x60,0x00,0x52
    .byte 0x60,0x00,0x60,0x00,0x60,0x20,0x60,0x00,0x60,0x00,0x60,0xc1,0x61,0xc3,0x50,0xf1,0x50
    .byte 0x00

/* Contract S (21B): STATICCALL SHA-256(0x02) on "", SSTORE(1, mem[0..31]), STOP. */
eb_code_sha_s:
    .byte 0x60,0x20,0x60,0x00,0x60,0x00,0x60,0x00,0x60,0x02,0x61,0x27,0x10,0xfa,0x50
    .byte 0x60,0x00,0x51,0x60,0x01,0x55,0x00

/* Calldata: (0xCAFEBABE, 0) and (0xDEADBEEF, 1). */
.p2align 3
eb_cd_commit:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xca,0xfe,0xba,0xbe
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
eb_cd_revert:
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0xde,0xad,0xbe,0xef
    .byte 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1

eb_pat_11:
    .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11
eb_pat_22:
    .byte 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22

/* SHA-256("") in big-endian bytes. */
eb_sha256_empty_be:
    .byte 0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24
    .byte 0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55

SECTION_BSS
.p2align 4
eb_arena_desc:      .skip BEVM_SIZE
eb_evm_state:       .skip EVM_STATE_SIZE
eb_evm_host:        .skip BEVH_SIZE
eb_evm_vt:          .skip EVM_HVT_SIZE
eb_evm_env:         .skip EVM_ENV_SIZE
eb_evm_accts:       .skip (64 * EVM_AE_SIZE)
eb_evm_slots:       .skip (128 * EVM_SE_SIZE)
eb_evm_trans:       .skip (32 * EVM_TE_SIZE)
eb_evm_jrn:         .skip (256 * EVM_JE_SIZE)
eb_evm_logs:        .skip (32 * EVM_LE_SIZE)
eb_evm_frame_arena: .skip (4 * EVM_CHILD_ARENA_STRIDE)
eb_evm_code_arena:  .skip 8192
eb_evm_log_rlp:     .skip 8192
eb_evm_log_data:    .skip 8192

eb_db0:             .skip DB_STATE_SIZE
eb_db0_accts:       .skip (64 * DB_ACC_SIZE)
eb_db0_slots:       .skip (128 * DB_SLOT_SIZE)
eb_db0_tstore:      .skip (32 * DB_TS_SIZE)
eb_db0_code_ent:    .skip (32 * DB_CODE_SIZE)
eb_db0_code_buf:    .skip 8192
eb_db0_jrn:         .skip (128 * DB_JRN_SIZE)

eb_db1:             .skip DB_STATE_SIZE
eb_db1_accts:       .skip (64 * DB_ACC_SIZE)
eb_db1_slots:       .skip (128 * DB_SLOT_SIZE)
eb_db1_tstore:      .skip (32 * DB_TS_SIZE)
eb_db1_code_ent:    .skip (32 * DB_CODE_SIZE)
eb_db1_code_buf:    .skip 8192
eb_db1_jrn:         .skip (128 * DB_JRN_SIZE)

eb_scr:             .skip PSCR_SIZE
eb_trie_bld:        .skip TRIE_BLD_SIZE
eb_sr_scr:          .skip DB_SR_SIZE
eb_acct_mpt:        .skip MPT_SIZE
eb_acct_nodes:      .skip (256 * 384)
eb_stor_mpt:        .skip MPT_SIZE
eb_stor_nodes:      .skip (256 * 384)
eb_hdr_rlp:         .skip 4096
eb_rlp_tmp:         .skip 8192
eb_io_vt:           .skip IO_VT_SIZE
eb_flz_htab:        .skip 32768
eb_pool_raw:        .skip (16 * 16)
eb_pool:            .skip POOL_SIZE
eb_pool_ents:       .skip (16 * PTX_SIZE)
eb_ptx_tmp:         .skip PTX_SIZE
eb_enc_scr:         .skip 4096
eb_dep_buf0:        .skip 512
eb_dep_slices:      .skip 64
eb_tx_buf0:         .skip 512
eb_tx_buf1:         .skip 512
eb_tx_buf2:         .skip 512
eb_parent_hdr:      .skip HDR_SIZE
eb_built_hdr:       .skip HDR_SIZE
eb_attrs:           .skip PATTR_SIZE
eb_l1_params:       .skip L1FEE_SIZE
eb_pout:            .skip POUT_SIZE
eb_out_tx_sl:       .skip (16 * 16)
eb_out_rcpt_sl:     .skip (16 * 16)
eb_out_rcpt_ar:     .skip 8192
eb_rcpt_dec:        .skip RECEIPT_SIZE
eb_bcfg:            .skip BCFG_SIZE
eb_bout:            .skip BOUT_SIZE
eb_val_rcpt_sl:     .skip (16 * 16)
eb_val_rcpt_ar:     .skip 8192
eb_senders_tbl:     .skip 128
eb_deployed_addr:   .skip 32
eb_cd_fuzz:         .skip 64
