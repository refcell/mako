/* Unit, fuzz, and live end-to-end Engine->EthRpc integration tests for rpc_sync.S.
 * Tests:
 *   1. mako_test_rpc_sync_ext_boot_and_proof: live boot_el MakoEthRpcExt wiring +
 *      web3_sha3 + net_peerCount + live EIP-1186 eth_getProof over CAR_DB.
 *   2. mako_test_rpc_sync_live_engine_tx_rcpt_logs: EVM contract (LOG1 + SSTORE) ->
 *      Deposit tx -> Engine build_and_cache + run_new_payload -> mako_node_sync_eng_to_rpc
 *      -> live HTTP JSON-RPC eth_blockNumber, eth_getBlockTransactionCountByNumber,
 *      eth_getBlockByNumber, eth_getTransactionReceipt, eth_getLogs, eth_getProof!
 *   3. mako_test_rpc_sync_fuzz_bounds: seeded PRNG fuzzing of bounds/null guards. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../engine/engine.inc"
#include "../rpc/rpc.inc"
#include "runtime.inc"

SECTION_RODATA
.p2align 3

L_rs_addr_from:
    .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11
    .byte 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11

L_rs_addr_ctr:
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42
    .byte 0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42

L_rs_src_hash:
    .byte 0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x07,0x18,0x29,0x3a,0x4b,0x5c,0x6d,0x7e,0x8f,0x90
    .byte 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xa0,0xb0,0xc0,0xd0,0xe0,0xf0,0x01

/* EVM runtime bytecode (18B):
 *   PUSH1 0xab; PUSH1 0x00; MSTORE8          (mem[0] = 0xab)
 *   PUSH1 0x77; PUSH1 0x01; PUSH1 0x00; LOG1 (emit LOG1 topic=0x77, data=0xab)
 *   PUSH1 0x55; PUSH1 0x02; SSTORE           (slot[2] = 0x55)
 *   STOP */
L_rs_evm_code:
    .byte 0x60,0xab,0x60,0x00,0x53
    .byte 0x60,0x77,0x60,0x01,0x60,0x00,0xa1
    .byte 0x60,0x55,0x60,0x02,0x55,0x00
.set L_rs_evm_code_len, . - L_rs_evm_code

L_rs_rpc_sha3:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"web3_sha3\",\"params\":[\"0x\"]}"
.set L_rs_rpc_sha3_len, . - L_rs_rpc_sha3

L_rs_exp_sha3:
    .ascii "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
.set L_rs_exp_sha3_len, . - L_rs_exp_sha3

L_rs_rpc_peers:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"net_peerCount\",\"params\":[]}"
.set L_rs_rpc_peers_len, . - L_rs_rpc_peers

L_rs_exp_p0:
    .ascii "\"result\":\"0x0\""
.set L_rs_exp_p0_len, . - L_rs_exp_p0

L_rs_exp_p7:
    .ascii "\"result\":\"0x7\""
.set L_rs_exp_p7_len, . - L_rs_exp_p7

L_rs_rpc_prf1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getProof\","
    .ascii "\"params\":[\"0x1111111111111111111111111111111111111111\",[\"0x1\"],\"latest\"]}"
.set L_rs_rpc_prf1_len, . - L_rs_rpc_prf1

L_rs_rpc_prf2:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_getProof\","
    .ascii "\"params\":[\"0x4242424242424242424242424242424242424242\",[\"0x2\"],\"latest\"]}"
.set L_rs_rpc_prf2_len, . - L_rs_rpc_prf2

L_rs_rpc_blknum:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_blockNumber\",\"params\":[]}"
.set L_rs_rpc_blknum_len, . - L_rs_rpc_blknum

L_rs_rpc_txcnt:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_getBlockTransactionCountByNumber\","
    .ascii "\"params\":[\"latest\"]}"
.set L_rs_rpc_txcnt_len, . - L_rs_rpc_txcnt

L_rs_rpc_blk:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_getBlockByNumber\","
    .ascii "\"params\":[\"latest\",false]}"
.set L_rs_rpc_blk_len, . - L_rs_rpc_blk

L_rs_rpc_logs:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"eth_getLogs\","
    .ascii "\"params\":[{\"fromBlock\":\"0x1\",\"toBlock\":\"0x1\"}]}"
.set L_rs_rpc_logs_len, . - L_rs_rpc_logs

#define RS_RCPT_PFX_LEN 74
#define RS_RCPT_SFX_LEN 3
L_rs_rcpt_pfx:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"0x"

L_rs_rcpt_sfx:
    .ascii "\"]}"

L_rs_k_acctprf: .ascii "\"accountProof\":["
.set L_rs_k_acctprf_len, . - L_rs_k_acctprf
L_rs_k_storprf: .ascii "\"storageProof\":["
.set L_rs_k_storprf_len, . - L_rs_k_storprf
L_rs_k_bal1000: .ascii "\"balance\":\"0x1000\""
.set L_rs_k_bal1000_len, . - L_rs_k_bal1000
L_rs_k_val42:   .ascii "\"value\":\"0x42\""
.set L_rs_k_val42_len, . - L_rs_k_val42
L_rs_k_val55:   .ascii "\"value\":\"0x55\""
.set L_rs_k_val55_len, . - L_rs_k_val55
L_rs_k_res1:    .ascii "\"result\":\"0x1\""
.set L_rs_k_res1_len, . - L_rs_k_res1
L_rs_k_st1:     .ascii "\"status\":\"0x1\""
.set L_rs_k_st1_len, . - L_rs_k_st1
L_rs_k_t7e:     .ascii "\"type\":\"0x7e\""
.set L_rs_k_t7e_len, . - L_rs_k_t7e
L_rs_k_bn1:     .ascii "\"blockNumber\":\"0x1\""
.set L_rs_k_bn1_len, . - L_rs_k_bn1
L_rs_k_from11:  .ascii "1111111111111111111111111111111111111111"
.set L_rs_k_from11_len, . - L_rs_k_from11
L_rs_k_ctr42:   .ascii "4242424242424242424242424242424242424242"
.set L_rs_k_ctr42_len, . - L_rs_k_ctr42
L_rs_k_top77:
    .ascii "0000000000000000000000000000000000000000000000000000000000000077"
.set L_rs_k_top77_len, . - L_rs_k_top77
L_rs_k_dab:     .ascii "\"data\":\"0xab\""
.set L_rs_k_dab_len, . - L_rs_k_dab
L_rs_k_li0:     .ascii "\"logIndex\":\"0x0\""
.set L_rs_k_li0_len, . - L_rs_k_li0
L_rs_k_remf:    .ascii "\"removed\":false"
.set L_rs_k_remf_len, . - L_rs_k_remf

.bss
.p2align 4
B_rs_resp:      .skip 16384
B_rs_tmp:       .skip 16384
B_rs_req:       .skip 512
B_rs_tx_raw:    .skip 512
B_rs_rlp_tmp:   .skip 4096
B_rs_pattr:     .skip PATTR_SIZE
B_rs_blk1_hdr:  .skip HDR_SIZE
B_rs_dep_sl:    .skip 16
B_rs_tx_hash:   .skip 32
B_rs_tx_hex:    .skip 64
B_rs_u256_k:    .skip 32
B_rs_u256_v:    .skip 32
B_rs_fake_eng:  .skip ENGS_SIZE
B_rs_fake_sl:   .skip 256
B_rs_fake_h:    .skip 512

.text

/* Helper: u64 L_rs_contains(const u8 *hay, u64 hlen, const u8 *ndl, u64 nlen) -> 1 or 0. */
L_rs_contains:
    cbz     x3, .Lrsc_yes
    cmp     x1, x3
    b.lo    .Lrsc_no
    sub     x4, x1, x3                      /* max start */
    mov     x5, #0
.Lrsc_out:
    cmp     x5, x4
    b.hi    .Lrsc_no
    mov     x6, #0
.Lrsc_in:
    cmp     x6, x3
    b.hs    .Lrsc_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Lrsc_next
    add     x6, x6, #1
    b       .Lrsc_in
.Lrsc_next:
    add     x5, x5, #1
    b       .Lrsc_out
.Lrsc_yes:
    mov     x0, #1
    ret
.Lrsc_no:
    mov     x0, #0
    ret

/* Helper: i64 L_rs_call_rpc(MakoEthRpcServer *rpc, const u8 *req, u64 rlen) -> resp_len. */
L_rs_call_rpc:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x3, B_rs_resp)
    ADD_PAGEOFF(x3, B_rs_resp)
    mov     x4, #16384
    ADR_PAGE(x5, B_rs_tmp)
    ADD_PAGEOFF(x5, B_rs_tmp)
    mov     x6, #16384
    bl      SYM(mako_ethrpc_handle_rpc)
    ldp     x29, x30, [sp], #16
    ret

/* ============================================================================
 * Test 1: Live boot_el binds MakoEthRpcExt + serves web3_sha3, net_peerCount,
 *         and live EIP-1186 eth_getProof over CAR_DB!
 * ============================================================================ */
FN_BEGIN mako_test_rpc_sync_ext_boot_and_proof
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    bl      SYM(mako_node_get_arena)
    mov     x19, x0                         /* arena */
    movz    x0, #NODE_MAINNET_CHAIN_ID
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lt1_fail
    mov     x2, x0
    mov     x0, x19
    movz    x1, #NODE_MAINNET_CHAIN_ID
    bl      SYM(mako_node_boot_el)
    cbnz    x0, .Lt1_fail

    /* Verify MakoEthRpcExt + proof scratch bindings. */
    add     x20, x19, #CAR_RPC_SRV
    CAR_PTR x21, x19, CAR_RPC_EXT
    ldr     x8, [x20, #ETHS_EXT]
    cmp     x8, x21
    b.ne    .Lt1_fail
    CAR_PTR x9, x19, CAR_ENG_SR
    ldr     x10, [x21, #ETHEXT_PROOF_SR]
    cmp     x10, x9
    b.ne    .Lt1_fail

    /* Seed account 0x1111..1111: nonce=3, balance=0x1000, slot[1]=0x42. */
    add     x0, x19, #CAR_DB
    ADR_PAGE(x1, L_rs_addr_from)
    ADD_PAGEOFF(x1, L_rs_addr_from)
    mov     x2, #3
    bl      SYM(mako_db_set_nonce)
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, B_rs_u256_v)
    ADD_PAGEOFF(x0, B_rs_u256_v)
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x8, B_rs_u256_v)
    ADD_PAGEOFF(x8, B_rs_u256_v)
    mov     x9, #0x1000
    str     x9, [x8, #0]                    /* U256 LE word 0 */
    add     x0, x19, #CAR_DB
    ADR_PAGE(x1, L_rs_addr_from)
    ADD_PAGEOFF(x1, L_rs_addr_from)
    mov     x2, x8
    bl      SYM(mako_db_set_balance)
    cbnz    x0, .Lt1_fail
    ADR_PAGE(x0, B_rs_u256_k)
    ADD_PAGEOFF(x0, B_rs_u256_k)
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    ADR_PAGE(x8, B_rs_u256_k)
    ADD_PAGEOFF(x8, B_rs_u256_k)
    mov     x9, #1
    str     x9, [x8, #0]
    ADR_PAGE(x10, B_rs_u256_v)
    ADD_PAGEOFF(x10, B_rs_u256_v)
    mov     x9, #0x42
    str     x9, [x10, #0]
    add     x0, x19, #CAR_DB
    ADR_PAGE(x1, L_rs_addr_from)
    ADD_PAGEOFF(x1, L_rs_addr_from)
    mov     x2, x8
    mov     x3, x10
    bl      SYM(mako_db_sstore)
    cbnz    x0, .Lt1_fail

    /* 1a. web3_sha3("0x") -> KECCAK_EMPTY. */
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_sha3)
    ADD_PAGEOFF(x1, L_rs_rpc_sha3)
    mov     x2, #L_rs_rpc_sha3_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt1_fail
    mov     x1, x0
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    ADR_PAGE(x2, L_rs_exp_sha3)
    ADD_PAGEOFF(x2, L_rs_exp_sha3)
    mov     x3, #L_rs_exp_sha3_len
    bl      L_rs_contains
    cbz     x0, .Lt1_fail

    /* 1b. net_peerCount: initially 0x0, after set_peers(7) -> 0x7. */
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_peers)
    ADD_PAGEOFF(x1, L_rs_rpc_peers)
    mov     x2, #L_rs_rpc_peers_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt1_fail
    mov     x1, x0
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    ADR_PAGE(x2, L_rs_exp_p0)
    ADD_PAGEOFF(x2, L_rs_exp_p0)
    mov     x3, #L_rs_exp_p0_len
    bl      L_rs_contains
    cbz     x0, .Lt1_fail

    mov     x0, x21
    mov     x1, #7
    bl      SYM(mako_ethrpc_ext_set_peers)
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_peers)
    ADD_PAGEOFF(x1, L_rs_rpc_peers)
    mov     x2, #L_rs_rpc_peers_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt1_fail
    mov     x1, x0
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    ADR_PAGE(x2, L_rs_exp_p7)
    ADD_PAGEOFF(x2, L_rs_exp_p7)
    mov     x3, #L_rs_exp_p7_len
    bl      L_rs_contains
    cbz     x0, .Lt1_fail

    /* 1c. Live EIP-1186 eth_getProof over CAR_DB. */
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_prf1)
    ADD_PAGEOFF(x1, L_rs_rpc_prf1)
    mov     x2, #L_rs_rpc_prf1_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt1_fail
    mov     x22, x0                         /* resp_len */
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x22
    ADR_PAGE(x2, L_rs_k_acctprf)
    ADD_PAGEOFF(x2, L_rs_k_acctprf)
    mov     x3, #L_rs_k_acctprf_len
    bl      L_rs_contains
    cbz     x0, .Lt1_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x22
    ADR_PAGE(x2, L_rs_k_storprf)
    ADD_PAGEOFF(x2, L_rs_k_storprf)
    mov     x3, #L_rs_k_storprf_len
    bl      L_rs_contains
    cbz     x0, .Lt1_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x22
    ADR_PAGE(x2, L_rs_k_bal1000)
    ADD_PAGEOFF(x2, L_rs_k_bal1000)
    mov     x3, #L_rs_k_bal1000_len
    bl      L_rs_contains
    cbz     x0, .Lt1_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x22
    ADR_PAGE(x2, L_rs_k_val42)
    ADD_PAGEOFF(x2, L_rs_k_val42)
    mov     x3, #L_rs_k_val42_len
    bl      L_rs_contains
    cbz     x0, .Lt1_fail

    mov     x0, #0
    b       .Lt1_done
.Lt1_fail:
    mov     x0, #1
.Lt1_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_rpc_sync_ext_boot_and_proof

/* ============================================================================
 * Test 2: Full live EVM block execution -> Engine newPayload -> sync ->
 *         eth_blockNumber + eth_getBlockByNumber + eth_getTransactionReceipt +
 *         eth_getLogs + EIP-1186 eth_getProof!
 * ============================================================================ */
FN_BEGIN mako_test_rpc_sync_live_engine_tx_rcpt_logs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#0..383] = MakoTx (384B), [sp,#384]=pid, [sp,#392]=blk_status */
    sub     sp, sp, #400

    /* A. Boot live EL on Base mainnet genesis. */
    bl      SYM(mako_node_get_arena)
    mov     x19, x0                         /* arena */
    movz    x0, #NODE_MAINNET_CHAIN_ID
    bl      SYM(mako_genesis_by_chain_id)
    cbz     x0, .Lt2_fail
    mov     x2, x0
    mov     x0, x19
    movz    x1, #NODE_MAINNET_CHAIN_ID
    bl      SYM(mako_node_boot_el)
    cbnz    x0, .Lt2_fail
    add     x20, x19, #CAR_RPC_SRV          /* rpc */
    CAR_PTR x21, x19, CAR_ENG_SRV           /* eng */

    /* B. Deploy real EVM contract (LOG1 + SSTORE) at 0x4242..4242 in CAR_DB. */
    add     x0, x19, #CAR_DB
    ADR_PAGE(x1, L_rs_addr_ctr)
    ADD_PAGEOFF(x1, L_rs_addr_ctr)
    ADR_PAGE(x2, L_rs_evm_code)
    ADD_PAGEOFF(x2, L_rs_evm_code)
    mov     x3, #L_rs_evm_code_len
    bl      SYM(mako_db_set_account_code)
    cbnz    x0, .Lt2_fail

    /* C. Encode EIP-2718 Deposit tx calling 0x4242..4242 from 0x1111..1111. */
    mov     x0, sp
    mov     x1, #TX_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x9, #MAKO_TX_DEPOSIT
    str     x9, [sp, #TX_TYPE]
    mov     x9, #TX_FLAGS_HAS_TO
    str     x9, [sp, #TX_FLAGS]
    movz    x9, #0x86a0
    movk    x9, #0x0001, lsl #16            /* gas_limit = 100000 */
    str     x9, [sp, #TX_GAS_LIMIT]
    add     x0, sp, #TX_SOURCE_HASH
    ADR_PAGE(x1, L_rs_src_hash)
    ADD_PAGEOFF(x1, L_rs_src_hash)
    bl      SYM(mako_db_copy32)
    add     x0, sp, #TX_FROM
    ADR_PAGE(x1, L_rs_addr_from)
    ADD_PAGEOFF(x1, L_rs_addr_from)
    bl      SYM(mako_db_copy20)
    add     x0, sp, #TX_TO
    ADR_PAGE(x1, L_rs_addr_ctr)
    ADD_PAGEOFF(x1, L_rs_addr_ctr)
    bl      SYM(mako_db_copy20)
    ADR_PAGE(x0, B_rs_tx_raw)
    ADD_PAGEOFF(x0, B_rs_tx_raw)
    mov     x1, #512
    mov     x2, sp
    ADR_PAGE(x3, B_rs_rlp_tmp)
    ADD_PAGEOFF(x3, B_rs_rlp_tmp)
    mov     x4, #4096
    bl      SYM(mako_tx_encode)
    cmp     x0, #1
    b.lt    .Lt2_fail
    mov     x22, x0                         /* raw_tx_len */

    /* Compute expected keccak256(raw_tx) + 64-byte lowercase hex. */
    ADR_PAGE(x0, B_rs_tx_hash)
    ADD_PAGEOFF(x0, B_rs_tx_hash)
    ADR_PAGE(x1, B_rs_tx_raw)
    ADD_PAGEOFF(x1, B_rs_tx_raw)
    mov     x2, x22
    bl      SYM(mako_keccak256)
    ADR_PAGE(x0, B_rs_tx_hex)
    ADD_PAGEOFF(x0, B_rs_tx_hex)
    ADR_PAGE(x1, B_rs_tx_hash)
    ADD_PAGEOFF(x1, B_rs_tx_hash)
    mov     x2, #32
    bl      SYM(mako_hex_encode)

    /* D. Build canonical block #1 via mako_exec_eng_build_and_cache. */
    ADR_PAGE(x23, B_rs_pattr)
    ADD_PAGEOFF(x23, B_rs_pattr)
    mov     x0, x23
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    add     x9, x19, #CAR_GEN_HDR
    ldr     x10, [x9, #HDR_TIMESTAMP]
    add     x10, x10, #2
    str     x10, [x23, #PATTR_TIMESTAMP]
    ldr     x10, [x9, #HDR_GAS_LIMIT]
    str     x10, [x23, #PATTR_GAS_LIMIT]
    mov     x10, #MAKO_UPG_JOVIAN
    str     x10, [x23, #PATTR_UPG_ID]
    mov     x10, #1
    str     x10, [x23, #PATTR_NO_TX_POOL]
    str     x10, [x23, #PATTR_DEP_COUNT]
    ADR_PAGE(x10, B_rs_dep_sl)
    ADD_PAGEOFF(x10, B_rs_dep_sl)
    ADR_PAGE(x11, B_rs_tx_raw)
    ADD_PAGEOFF(x11, B_rs_tx_raw)
    stp     x11, x22, [x10]
    str     x10, [x23, #PATTR_DEP_TXS]
    mov     x10, #(PATTR_F_EIP4788 | PATTR_F_EIP2935 | PATTR_F_JOVIAN_DA)
    str     x10, [x23, #PATTR_FLAGS]
    movz    x10, #NODE_MAINNET_CHAIN_ID
    str     x10, [x23, #PATTR_CHAIN_ID]
    CAR_PTR x10, x19, CAR_EVM_ARENA
    str     x10, [x23, #PATTR_EVM_ARENA]

    mov     x0, x21
    add     x1, x19, #CAR_GEN_HDR
    mov     x2, x23
    add     x3, sp, #384
    bl      SYM(mako_exec_eng_build_and_cache)
    cbnz    x0, .Lt2_fail

    /* build_and_cache must invalidate ENGS_LAST_TX_CNT. */
    mov     x0, x21
    bl      SYM(mako_node_eng_last_tx_cnt)
    cbnz    x0, .Lt2_fail

    /* Copy built block #1 header from ENGS_JOBS[0]. */
    ADR_PAGE(x0, B_rs_blk1_hdr)
    ADD_PAGEOFF(x0, B_rs_blk1_hdr)
    ldr     x1, [x21, #ENGS_JOBS]
    mov     x2, #HDR_SIZE
    bl      SYM(mako_bytes_copy)

    /* E. Commit block #1 via mako_exec_eng_run_new_payload (full EVM + receipt capture). */
    ldr     x9, [x21, #ENGS_WORK_TX_SLICES]
    ADR_PAGE(x10, B_rs_tx_raw)
    ADD_PAGEOFF(x10, B_rs_tx_raw)
    stp     x10, x22, [x9]
    mov     x0, x21
    add     x1, x19, #CAR_GEN_HDR
    ADR_PAGE(x2, B_rs_blk1_hdr)
    ADD_PAGEOFF(x2, B_rs_blk1_hdr)
    mov     x3, #1
    add     x4, sp, #392
    bl      SYM(mako_exec_eng_run_new_payload)
    cbnz    x0, .Lt2_fail
    ldr     x8, [sp, #392]
    cbnz    x8, .Lt2_fail

    /* Verify ENGS_LAST_TX_CNT == 1 and advance head hash. */
    mov     x0, x21
    bl      SYM(mako_node_eng_last_tx_cnt)
    cmp     x0, #1
    b.ne    .Lt2_fail
    add     x0, x21, #ENGS_HEAD_HASH
    ldr     x1, [x21, #ENGS_BLOCKS]
    add     x1, x1, #(ENGBLK_SIZE + ENGBLK_HASH)
    bl      SYM(mako_db_copy32)

    /* F. Sync Engine -> EthRpc TWICE (verify idempotency: no duplicate blocks/logs). */
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_node_sync_eng_to_rpc)
    cmp     x0, #2
    b.ne    .Lt2_fail
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_node_sync_eng_to_rpc)
    cmp     x0, #2
    b.ne    .Lt2_fail
    CAR_PTR x9, x19, CAR_RPC_EXT
    ldr     x10, [x9, #ETHEXT_LOG_LEN]
    cmp     x10, #1
    b.ne    .Lt2_fail

    /* G1. eth_blockNumber -> 0x1. */
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_blknum)
    ADD_PAGEOFF(x1, L_rs_rpc_blknum)
    mov     x2, #L_rs_rpc_blknum_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt2_fail
    mov     x1, x0
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    ADR_PAGE(x2, L_rs_k_res1)
    ADD_PAGEOFF(x2, L_rs_k_res1)
    mov     x3, #L_rs_k_res1_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail

    /* G2. eth_getBlockTransactionCountByNumber("latest") -> 0x1. */
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_txcnt)
    ADD_PAGEOFF(x1, L_rs_rpc_txcnt)
    mov     x2, #L_rs_rpc_txcnt_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt2_fail
    mov     x1, x0
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    ADR_PAGE(x2, L_rs_k_res1)
    ADD_PAGEOFF(x2, L_rs_k_res1)
    mov     x3, #L_rs_k_res1_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail

    /* G3. eth_getBlockByNumber("latest", false) contains canonical keccak256 tx hash. */
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_blk)
    ADD_PAGEOFF(x1, L_rs_rpc_blk)
    mov     x2, #L_rs_rpc_blk_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt2_fail
    mov     x1, x0
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    ADR_PAGE(x2, B_rs_tx_hex)
    ADD_PAGEOFF(x2, B_rs_tx_hex)
    mov     x3, #64
    bl      L_rs_contains
    cbz     x0, .Lt2_fail

    /* G4. eth_getTransactionReceipt(tx_hash) -> status 0x1, type 0x7e, block 0x1, from, to. */
    ADR_PAGE(x24, B_rs_req)
    ADD_PAGEOFF(x24, B_rs_req)
    mov     x0, x24
    ADR_PAGE(x1, L_rs_rcpt_pfx)
    ADD_PAGEOFF(x1, L_rs_rcpt_pfx)
    mov     x2, #RS_RCPT_PFX_LEN
    bl      SYM(mako_bytes_copy)
    add     x0, x24, #RS_RCPT_PFX_LEN
    ADR_PAGE(x1, B_rs_tx_hex)
    ADD_PAGEOFF(x1, B_rs_tx_hex)
    mov     x2, #64
    bl      SYM(mako_bytes_copy)
    add     x0, x24, #(RS_RCPT_PFX_LEN + 64)
    ADR_PAGE(x1, L_rs_rcpt_sfx)
    ADD_PAGEOFF(x1, L_rs_rcpt_sfx)
    mov     x2, #RS_RCPT_SFX_LEN
    bl      SYM(mako_bytes_copy)
    mov     x0, x20
    mov     x1, x24
    mov     x2, #(RS_RCPT_PFX_LEN + 64 + RS_RCPT_SFX_LEN)
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt2_fail
    mov     x25, x0                         /* resp_len */
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_st1)
    ADD_PAGEOFF(x2, L_rs_k_st1)
    mov     x3, #L_rs_k_st1_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_t7e)
    ADD_PAGEOFF(x2, L_rs_k_t7e)
    mov     x3, #L_rs_k_t7e_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_bn1)
    ADD_PAGEOFF(x2, L_rs_k_bn1)
    mov     x3, #L_rs_k_bn1_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_from11)
    ADD_PAGEOFF(x2, L_rs_k_from11)
    mov     x3, #L_rs_k_from11_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_ctr42)
    ADD_PAGEOFF(x2, L_rs_k_ctr42)
    mov     x3, #L_rs_k_ctr42_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail

    /* G5. eth_getLogs(0x1..0x1) -> emitted EVM LOG1 (addr, topic 0x77, data 0xab). */
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_logs)
    ADD_PAGEOFF(x1, L_rs_rpc_logs)
    mov     x2, #L_rs_rpc_logs_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt2_fail
    mov     x25, x0
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_ctr42)
    ADD_PAGEOFF(x2, L_rs_k_ctr42)
    mov     x3, #L_rs_k_ctr42_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_top77)
    ADD_PAGEOFF(x2, L_rs_k_top77)
    mov     x3, #L_rs_k_top77_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_dab)
    ADD_PAGEOFF(x2, L_rs_k_dab)
    mov     x3, #L_rs_k_dab_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_li0)
    ADD_PAGEOFF(x2, L_rs_k_li0)
    mov     x3, #L_rs_k_li0_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_remf)
    ADD_PAGEOFF(x2, L_rs_k_remf)
    mov     x3, #L_rs_k_remf_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail

    /* G6. eth_getProof(0x4242..4242, ["0x02"], "latest") -> slot[2] = 0x55 with MPT proofs! */
    mov     x0, x20
    ADR_PAGE(x1, L_rs_rpc_prf2)
    ADD_PAGEOFF(x1, L_rs_rpc_prf2)
    mov     x2, #L_rs_rpc_prf2_len
    bl      L_rs_call_rpc
    cmp     x0, #1
    b.lt    .Lt2_fail
    mov     x25, x0
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_acctprf)
    ADD_PAGEOFF(x2, L_rs_k_acctprf)
    mov     x3, #L_rs_k_acctprf_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail
    ADR_PAGE(x0, B_rs_resp)
    ADD_PAGEOFF(x0, B_rs_resp)
    mov     x1, x25
    ADR_PAGE(x2, L_rs_k_val55)
    ADD_PAGEOFF(x2, L_rs_k_val55)
    mov     x3, #L_rs_k_val55_len
    bl      L_rs_contains
    cbz     x0, .Lt2_fail

    mov     x0, #0
    b       .Lt2_done
.Lt2_fail:
    mov     x0, #1
.Lt2_done:
    add     sp, sp, #400
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_rpc_sync_live_engine_tx_rcpt_logs

/* ============================================================================
 * Test 3: Seeded deterministic fuzzing of bounds and null-pointer guards.
 * ============================================================================ */
FN_BEGIN mako_test_rpc_sync_fuzz_bounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=prng, [sp,#56]=Slice(16B? use 80B frame) */
    sub     sp, sp, #32
    movz    x9, #0x51a7
    movk    x9, #0x9e37, lsl #16
    str     x9, [sp, #0]                    /* prng state */
    ADR_PAGE(x19, B_rs_fake_eng)
    ADD_PAGEOFF(x19, B_rs_fake_eng)
    ADR_PAGE(x20, B_rs_fake_sl)
    ADD_PAGEOFF(x20, B_rs_fake_sl)
    mov     x21, #0
.Lt3_loop:
    cmp     x21, #64
    b.hs    .Lt3_ok
    mov     x0, x19
    mov     x1, #ENGS_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, sp
    bl      SYM(mako_prng_next)
    mov     x22, x0
    /* Randomize cap in [0..31], cnt in [0..31], null-or-nonnull pointers. */
    and     x8, x22, #31
    lsr     x9, x22, #5
    and     x9, x9, #31
    str     x8, [x19, #ENGS_WORK_TX_CAP]
    str     x9, [x19, #ENGS_LAST_TX_CNT]
    tst     x22, #(1 << 10)
    csel    x10, x20, xzr, ne
    str     x10, [x19, #ENGS_WORK_TX_SLICES]
    tst     x22, #(1 << 11)
    csel    x11, x20, xzr, ne
    str     x11, [x19, #ENGS_RCPT_SLICES]
    mov     x0, x19
    bl      SYM(mako_node_eng_last_tx_cnt)
    cmp     x0, #NODE_SYNC_MAX_TXS
    b.hi    .Lt3_fail
    /* Out-of-bounds index always returns MAKO_ERR_BOUNDS. */
    mov     x0, x19
    mov     x1, #NODE_SYNC_MAX_TXS
    add     x2, sp, #16
    bl      SYM(mako_node_eng_work_tx_at)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lt3_fail
    mov     x0, x19
    mov     x1, #NODE_SYNC_MAX_TXS
    add     x2, sp, #16
    bl      SYM(mako_node_eng_rcpt_at)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lt3_fail
    /* Null PSCR returns MAKO_ERR_INVALID from mako_node_eng_recover_sender. */
    add     x0, sp, #16
    mov     x1, x20
    mov     x2, x19
    bl      SYM(mako_node_eng_recover_sender)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lt3_fail
    add     x21, x21, #1
    b       .Lt3_loop
.Lt3_ok:
    mov     x0, #0
    b       .Lt3_done
.Lt3_fail:
    mov     x0, #1
.Lt3_done:
    add     sp, sp, #32
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_rpc_sync_fuzz_bounds
