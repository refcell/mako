/* Co-located unit + deterministic PRNG fuzz tests for src/batcher/service/rpc_wire.S. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_wire.inc"

.macro T_LOAD_ADDR reg, sym
#if defined(__APPLE__)
    adrp    \reg, \sym@PAGE
    add     \reg, \reg, \sym@PAGEOFF
#else
    adrp    \reg, \sym
    add     \reg, \reg, :lo12:\sym
#endif
.endm

SECTION_RODATA
T_exp_blknum:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_blockNumber\",\"params\":[]}"
.equ T_exp_blknum_len, . - T_exp_blknum

T_exp_blobfee:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"eth_blobBaseFee\",\"params\":[]}"
.equ T_exp_blobfee_len, . - T_exp_blobfee

T_exp_getblk_f:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"eth_getBlockByNumber\","
    .ascii "\"params\":[\"0x2a\",false]}"
.equ T_exp_getblk_f_len, . - T_exp_getblk_f

T_exp_getblk_t:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"eth_getBlockByNumber\","
    .ascii "\"params\":[\"0x0\",true]}"
.equ T_exp_getblk_t_len, . - T_exp_getblk_t

T_exp_txcnt_pend:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getTransactionCount\","
    .ascii "\"params\":[\"0x00112233445566778899aabbccddeeff01234567\",\"pending\"]}"
.equ T_exp_txcnt_pend_len, . - T_exp_txcnt_pend

T_exp_rcpt_req:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_getTransactionReceipt\","
    .ascii "\"params\":[\"0x"
    .ascii "aa000000000000000000000000000000000000000000000000000000000000bb\"]}"
.equ T_exp_rcpt_req_len, . - T_exp_rcpt_req

T_exp_send_req:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_sendRawTransaction\","
    .ascii "\"params\":[\"0x03deadbeef\"]}"
.equ T_exp_send_req_len, . - T_exp_send_req

T_exp_syscfg_req:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"eth_call\","
    .ascii "\"params\":[{\"to\":\"0x00112233445566778899aabbccddeeff01234567\","
    .ascii "\"data\":\"0xe81b2c6d\"},\"latest\"]}"
.equ T_exp_syscfg_req_len, . - T_exp_syscfg_req

T_resp_u64_hex:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x1234abcd\"}"
.equ T_resp_u64_hex_len, . - T_resp_u64_hex

T_resp_null:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}"
.equ T_resp_null_len, . - T_resp_null

T_resp_rpc_err:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"boom\"}}"
.equ T_resp_rpc_err_len, . - T_resp_rpc_err

T_resp_bhash_ok:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x"
    .ascii "00000000000000000000000000112233445566778899aabbccddeeff01234567\"}"
.equ T_resp_bhash_ok_len, . - T_resp_bhash_ok

T_resp_bhash_bad:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x"
    .ascii "01000000000000000000000000112233445566778899aabbccddeeff01234567\"}"
.equ T_resp_bhash_bad_len, . - T_resp_bhash_bad

T_resp_blk_hashes:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{"
    .ascii "\"number\":\"0x64\",\"timestamp\":\"0x65f00000\","
    .ascii "\"gasUsed\":\"0x5208\",\"baseFeePerGas\":\"0x3b9aca00\","
    .ascii "\"hash\":\"0x"
    .ascii "1111111111111111111111111111111111111111111111111111111111111111\","
    .ascii "\"parentHash\":\"0x"
    .ascii "2222222222222222222222222222222222222222222222222222222222222222\","
    .ascii "\"stateRoot\":\"0x"
    .ascii "3333333333333333333333333333333333333333333333333333333333333333\","
    .ascii "\"transactions\":["
    .ascii "\"0xaa00000000000000000000000000000000000000000000000000000000000001\","
    .ascii "\"0xbb00000000000000000000000000000000000000000000000000000000000002\""
    .ascii "]}}"
.equ T_resp_blk_hashes_len, . - T_resp_blk_hashes

T_resp_blk_objs:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{"
    .ascii "\"number\":\"0x65\",\"timestamp\":\"0x65f00001\","
    .ascii "\"hash\":\"0x"
    .ascii "4444444444444444444444444444444444444444444444444444444444444444\","
    .ascii "\"parentHash\":\"0x"
    .ascii "1111111111111111111111111111111111111111111111111111111111111111\","
    .ascii "\"transactions\":["
    .ascii "{\"from\":\"0x00\",\"hash\":\"0x"
    .ascii "cc00000000000000000000000000000000000000000000000000000000000003\"},"
    .ascii "{\"hash\":\"0x"
    .ascii "dd00000000000000000000000000000000000000000000000000000000000004\"}"
    .ascii "]}}"
.equ T_resp_blk_objs_len, . - T_resp_blk_objs

T_resp_blk_badopt:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{"
    .ascii "\"number\":\"0x1\",\"timestamp\":\"0x2\",\"gasUsed\":\"bad\","
    .ascii "\"hash\":\"0x"
    .ascii "1111111111111111111111111111111111111111111111111111111111111111\","
    .ascii "\"parentHash\":\"0x"
    .ascii "2222222222222222222222222222222222222222222222222222222222222222\"}}"
.equ T_resp_blk_badopt_len, . - T_resp_blk_badopt

T_resp_rcpt_blob:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{"
    .ascii "\"status\":\"0x1\",\"blockNumber\":\"0x100\",\"transactionIndex\":\"0x3\","
    .ascii "\"gasUsed\":\"0x5208\",\"effectiveGasPrice\":\"0x77359400\","
    .ascii "\"blobGasUsed\":\"0x20000\",\"blobGasPrice\":\"0x3e8\","
    .ascii "\"transactionHash\":\"0x"
    .ascii "aa000000000000000000000000000000000000000000000000000000000000bb\","
    .ascii "\"blockHash\":\"0x"
    .ascii "ee000000000000000000000000000000000000000000000000000000000000ff\"}}"
.equ T_resp_rcpt_blob_len, . - T_resp_rcpt_blob

T_resp_rcpt_rev:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{"
    .ascii "\"status\":\"0x0\",\"blockNumber\":\"0x101\",\"transactionIndex\":\"0x0\","
    .ascii "\"gasUsed\":\"0x5208\","
    .ascii "\"transactionHash\":\"0x"
    .ascii "aa000000000000000000000000000000000000000000000000000000000000bb\","
    .ascii "\"blockHash\":\"0x"
    .ascii "ee000000000000000000000000000000000000000000000000000000000000ff\"}}"
.equ T_resp_rcpt_rev_len, . - T_resp_rcpt_rev

T_addr20:
    .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99
    .byte 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01,0x23,0x45,0x67

T_raw_tx:
    .byte 0x03,0xde,0xad,0xbe,0xef

T_k_method:
    .ascii "method"

SECTION_BSS
.p2align 4
T_bw_buf:       .skip 512
T_bw_hash32:    .skip 32
T_bw_addr_out:  .skip 20
.p2align 4
T_bw_blk:       .skip BWIRE_BLK_SIZE
T_bw_rcpt:      .skip BWIRE_RCPT_SIZE
T_bw_txhashes:  .skip 128
T_bw_fuzz_in:   .skip 128
.p2align 4
T_bw_prng:      .skip 32

.text

/* Helper: compare (a, alen) == (b, blen) -> 0 on match, 1 on mismatch. */
L_t_eq:
    cmp     x1, x3
    b.ne    1f
    mov     x4, #0
0:
    cmp     x4, x1
    b.hs    2f
    ldrb    w5, [x0, x4]
    ldrb    w6, [x2, x4]
    cmp     w5, w6
    b.ne    1f
    add     x4, x4, #1
    b       0b
2:
    mov     x0, #0
    ret
1:
    mov     x0, #1
    ret

/* Test 1: All 7 Ethereum JSON-RPC 2.0 request encoders + bounds checks. */
FN_BEGIN mako_test_bwire_encoders
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    T_LOAD_ADDR x19, T_bw_buf

    /* 1. eth_blockNumber */
    mov     x0, #7
    mov     x1, x19
    mov     x2, #512
    bl      SYM(mako_bwire_enc_block_number)
    mov     x1, x0
    mov     x0, x19
    T_LOAD_ADDR x2, T_exp_blknum
    mov     x3, #T_exp_blknum_len
    bl      L_t_eq
    cbnz    x0, .Lte_fail1

    /* Short buffer bounds error */
    mov     x0, #7
    mov     x1, x19
    mov     x2, #20
    bl      SYM(mako_bwire_enc_block_number)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Lte_fail2

    /* 2. eth_blobBaseFee */
    mov     x0, #9
    mov     x1, x19
    mov     x2, #512
    bl      SYM(mako_bwire_enc_blob_base_fee)
    mov     x1, x0
    mov     x0, x19
    T_LOAD_ADDR x2, T_exp_blobfee
    mov     x3, #T_exp_blobfee_len
    bl      L_t_eq
    cbnz    x0, .Lte_fail3

    /* 3. eth_getBlockByNumber (false and true) */
    mov     x0, #11
    mov     x1, #42
    mov     x2, #0
    mov     x3, x19
    mov     x4, #512
    bl      SYM(mako_bwire_enc_get_block_by_number)
    mov     x1, x0
    mov     x0, x19
    T_LOAD_ADDR x2, T_exp_getblk_f
    mov     x3, #T_exp_getblk_f_len
    bl      L_t_eq
    cbnz    x0, .Lte_fail4

    mov     x0, #12
    mov     x1, #0
    mov     x2, #1
    mov     x3, x19
    mov     x4, #512
    bl      SYM(mako_bwire_enc_get_block_by_number)
    mov     x1, x0
    mov     x0, x19
    T_LOAD_ADDR x2, T_exp_getblk_t
    mov     x3, #T_exp_getblk_t_len
    bl      L_t_eq
    cbnz    x0, .Lte_fail5

    /* 4. eth_getTransactionCount (pending) */
    mov     x0, #3
    T_LOAD_ADDR x1, T_addr20
    mov     x2, #BWIRE_TAG_PENDING
    mov     x3, x19
    mov     x4, #512
    bl      SYM(mako_bwire_enc_get_tx_count)
    mov     x1, x0
    mov     x0, x19
    T_LOAD_ADDR x2, T_exp_txcnt_pend
    mov     x3, #T_exp_txcnt_pend_len
    bl      L_t_eq
    cbnz    x0, .Lte_fail6

    /* 5. eth_getTransactionReceipt */
    T_LOAD_ADDR x20, T_bw_hash32
    mov     x0, x20
    mov     x1, #4
    bl      SYM(mako_bwire_zero_qwords)
    mov     w1, #0xaa
    strb    w1, [x20, #0]
    mov     w1, #0xbb
    strb    w1, [x20, #31]
    mov     x0, #5
    mov     x1, x20
    mov     x2, x19
    mov     x3, #512
    bl      SYM(mako_bwire_enc_get_tx_receipt)
    mov     x1, x0
    mov     x0, x19
    T_LOAD_ADDR x2, T_exp_rcpt_req
    mov     x3, #T_exp_rcpt_req_len
    bl      L_t_eq
    cbnz    x0, .Lte_fail7

    /* 6. eth_sendRawTransaction */
    mov     x0, #6
    T_LOAD_ADDR x1, T_raw_tx
    mov     x2, #5
    mov     x3, x19
    mov     x4, #512
    bl      SYM(mako_bwire_enc_send_raw_tx)
    mov     x1, x0
    mov     x0, x19
    T_LOAD_ADDR x2, T_exp_send_req
    mov     x3, #T_exp_send_req_len
    bl      L_t_eq
    cbnz    x0, .Lte_fail8

    /* 7. eth_call SystemConfig.batcherHash() (0xe81b2c6d) */
    mov     x0, #8
    T_LOAD_ADDR x1, T_addr20
    mov     x2, x19
    mov     x3, #512
    bl      SYM(mako_bwire_enc_eth_call_batcher_hash)
    mov     x1, x0
    mov     x0, x19
    T_LOAD_ADDR x2, T_exp_syscfg_req
    mov     x3, #T_exp_syscfg_req_len
    bl      L_t_eq
    cbnz    x0, .Lte_fail9

    mov     x0, #0
    b       .Lte_ret
.Lte_fail1: mov x0, #1; b .Lte_ret
.Lte_fail2: mov x0, #2; b .Lte_ret
.Lte_fail3: mov x0, #3; b .Lte_ret
.Lte_fail4: mov x0, #4; b .Lte_ret
.Lte_fail5: mov x0, #5; b .Lte_ret
.Lte_fail6: mov x0, #6; b .Lte_ret
.Lte_fail7: mov x0, #7; b .Lte_ret
.Lte_fail8: mov x0, #8; b .Lte_ret
.Lte_fail9: mov x0, #9
.Lte_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_bwire_encoders

/* Test 2: u64, b256, SystemConfig.batcherHash, null, and JSON-RPC error decoding. */
FN_BEGIN mako_test_bwire_dec_basic
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    /* [sp,#16]=val_u64, [sp,#24]=rpc_err */

    /* u64 hex quantity */
    T_LOAD_ADDR x0, T_resp_u64_hex
    mov     x1, #T_resp_u64_hex_len
    add     x2, sp, #16
    add     x3, sp, #24
    bl      SYM(mako_bwire_dec_u64_result)
    cbnz    x0, .Ltdb_f1
    ldr     x1, [sp, #16]
    movz    x2, #0xabcd
    movk    x2, #0x1234, lsl #16
    cmp     x1, x2
    b.ne    .Ltdb_f2

    /* null -> MAKO_ERR_NOT_FOUND */
    T_LOAD_ADDR x0, T_resp_null
    mov     x1, #T_resp_null_len
    add     x2, sp, #16
    add     x3, sp, #24
    bl      SYM(mako_bwire_dec_u64_result)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltdb_f3

    /* RPC error -32000 */
    T_LOAD_ADDR x0, T_resp_rpc_err
    mov     x1, #T_resp_rpc_err_len
    add     x2, sp, #16
    add     x3, sp, #24
    bl      SYM(mako_bwire_dec_u64_result)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltdb_f4
    ldr     x1, [sp, #24]
    movn    x2, #31999                          /* -32000 */
    cmp     x1, x2
    b.ne    .Ltdb_f5

    /* batcherHash canonical ABI decode */
    T_LOAD_ADDR x0, T_resp_bhash_ok
    mov     x1, #T_resp_bhash_ok_len
    T_LOAD_ADDR x2, T_bw_addr_out
    add     x3, sp, #24
    bl      SYM(mako_bwire_dec_batcher_hash)
    cbnz    x0, .Ltdb_f6
    T_LOAD_ADDR x0, T_bw_addr_out
    mov     x1, #20
    T_LOAD_ADDR x2, T_addr20
    mov     x3, #20
    bl      L_t_eq
    cbnz    x0, .Ltdb_f7

    /* batcherHash non-zero prefix rejected */
    T_LOAD_ADDR x0, T_resp_bhash_bad
    mov     x1, #T_resp_bhash_bad_len
    T_LOAD_ADDR x2, T_bw_addr_out
    add     x3, sp, #24
    bl      SYM(mako_bwire_dec_batcher_hash)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltdb_f8

    mov     x0, #0
    b       .Ltdb_ret
.Ltdb_f1: mov x0, #1; b .Ltdb_ret
.Ltdb_f2: mov x0, #2; b .Ltdb_ret
.Ltdb_f3: mov x0, #3; b .Ltdb_ret
.Ltdb_f4: mov x0, #4; b .Ltdb_ret
.Ltdb_f5: mov x0, #5; b .Ltdb_ret
.Ltdb_f6: mov x0, #6; b .Ltdb_ret
.Ltdb_f7: mov x0, #7; b .Ltdb_ret
.Ltdb_f8: mov x0, #8
.Ltdb_ret:
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_bwire_dec_basic

/* Test 3: eth_getBlockByNumber decoder (hash list, full tx objects, null, bad optional). */
FN_BEGIN mako_test_bwire_dec_block
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32]=rpc_err */
    T_LOAD_ADDR x19, T_bw_blk
    T_LOAD_ADDR x20, T_bw_txhashes

    /* 1. Block with hash-only transactions */
    T_LOAD_ADDR x0, T_resp_blk_hashes
    mov     x1, #T_resp_blk_hashes_len
    mov     x2, x19
    mov     x3, x20
    mov     x4, #4
    add     x5, sp, #32
    bl      SYM(mako_bwire_dec_block_by_number)
    cbnz    x0, .Ltblk_f1
    ldr     x1, [x19, #BWIRE_BLK_NUMBER]
    cmp     x1, #0x64
    b.ne    .Ltblk_f2
    ldr     x1, [x19, #BWIRE_BLK_GAS_USED]
    movz    x2, #0x5208
    cmp     x1, x2
    b.ne    .Ltblk_f3
    ldr     x1, [x19, #BWIRE_BLK_TX_COUNT]
    cmp     x1, #2
    b.ne    .Ltblk_f4
    ldr     x1, [x19, #BWIRE_BLK_TX_HASH_CNT]
    cmp     x1, #2
    b.ne    .Ltblk_f5
    ldrb    w1, [x19, #BWIRE_BLK_HASH]
    cmp     w1, #0x11
    b.ne    .Ltblk_f6
    ldrb    w1, [x19, #BWIRE_BLK_PARENT_HASH]
    cmp     w1, #0x22
    b.ne    .Ltblk_f7
    ldrb    w1, [x19, #BWIRE_BLK_STATE_ROOT]
    cmp     w1, #0x33
    b.ne    .Ltblk_f8
    ldrb    w1, [x20, #0]
    cmp     w1, #0xaa
    b.ne    .Ltblk_f9
    ldrb    w1, [x20, #32]
    cmp     w1, #0xbb
    b.ne    .Ltblk_f10

    /* 2. Block with full tx objects and max_hashes=1 (capped storage, full count) */
    T_LOAD_ADDR x0, T_resp_blk_objs
    mov     x1, #T_resp_blk_objs_len
    mov     x2, x19
    mov     x3, x20
    mov     x4, #1
    add     x5, sp, #32
    bl      SYM(mako_bwire_dec_block_by_number)
    cbnz    x0, .Ltblk_f11
    ldr     x1, [x19, #BWIRE_BLK_TX_COUNT]
    cmp     x1, #2
    b.ne    .Ltblk_f12
    ldr     x1, [x19, #BWIRE_BLK_TX_HASH_CNT]
    cmp     x1, #1
    b.ne    .Ltblk_f13
    ldrb    w1, [x20, #0]
    cmp     w1, #0xcc
    b.ne    .Ltblk_f14

    /* 3. null block -> MAKO_ERR_NOT_FOUND */
    T_LOAD_ADDR x0, T_resp_null
    mov     x1, #T_resp_null_len
    mov     x2, x19
    mov     x3, #0
    mov     x4, #0
    add     x5, sp, #32
    bl      SYM(mako_bwire_dec_block_by_number)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltblk_f15

    /* 4. Bad optional field -> MAKO_ERR_INVALID */
    T_LOAD_ADDR x0, T_resp_blk_badopt
    mov     x1, #T_resp_blk_badopt_len
    mov     x2, x19
    mov     x3, #0
    mov     x4, #0
    add     x5, sp, #32
    bl      SYM(mako_bwire_dec_block_by_number)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltblk_f16

    mov     x0, #0
    b       .Ltblk_ret
.Ltblk_f1:  mov x0, #1;  b .Ltblk_ret
.Ltblk_f2:  mov x0, #2;  b .Ltblk_ret
.Ltblk_f3:  mov x0, #3;  b .Ltblk_ret
.Ltblk_f4:  mov x0, #4;  b .Ltblk_ret
.Ltblk_f5:  mov x0, #5;  b .Ltblk_ret
.Ltblk_f6:  mov x0, #6;  b .Ltblk_ret
.Ltblk_f7:  mov x0, #7;  b .Ltblk_ret
.Ltblk_f8:  mov x0, #8;  b .Ltblk_ret
.Ltblk_f9:  mov x0, #9;  b .Ltblk_ret
.Ltblk_f10: mov x0, #10; b .Ltblk_ret
.Ltblk_f11: mov x0, #11; b .Ltblk_ret
.Ltblk_f12: mov x0, #12; b .Ltblk_ret
.Ltblk_f13: mov x0, #13; b .Ltblk_ret
.Ltblk_f14: mov x0, #14; b .Ltblk_ret
.Ltblk_f15: mov x0, #15; b .Ltblk_ret
.Ltblk_f16: mov x0, #16
.Ltblk_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_bwire_dec_block

/* Test 4: eth_getTransactionReceipt decoder (EIP-4844 blob, reverted EIP-1559, pending null). */
FN_BEGIN mako_test_bwire_dec_receipt
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    str     x19, [sp, #16]
    /* [sp,#32]=rpc_err */
    T_LOAD_ADDR x19, T_bw_rcpt

    /* 1. EIP-4844 blob receipt */
    T_LOAD_ADDR x0, T_resp_rcpt_blob
    mov     x1, #T_resp_rcpt_blob_len
    mov     x2, x19
    add     x3, sp, #32
    bl      SYM(mako_bwire_dec_tx_receipt)
    cbnz    x0, .Ltrc_f1
    ldr     x1, [x19, #BWIRE_RCPT_FOUND]
    cmp     x1, #1
    b.ne    .Ltrc_f2
    ldr     x1, [x19, #BWIRE_RCPT_STATUS]
    cmp     x1, #1
    b.ne    .Ltrc_f3
    ldr     x1, [x19, #BWIRE_RCPT_BLOCK_NUM]
    cmp     x1, #0x100
    b.ne    .Ltrc_f4
    ldr     x1, [x19, #BWIRE_RCPT_TX_INDEX]
    cmp     x1, #3
    b.ne    .Ltrc_f5
    ldr     x1, [x19, #BWIRE_RCPT_BLOB_GAS_U]
    movz    x2, #0x2, lsl #16                   /* 0x20000 = 131072 */
    cmp     x1, x2
    b.ne    .Ltrc_f6
    ldr     x1, [x19, #BWIRE_RCPT_BLOB_GAS_P]
    cmp     x1, #0x3e8
    b.ne    .Ltrc_f7
    ldrb    w1, [x19, #BWIRE_RCPT_TX_HASH]
    cmp     w1, #0xaa
    b.ne    .Ltrc_f8
    ldrb    w1, [x19, #BWIRE_RCPT_BLOCK_HASH]
    cmp     w1, #0xee
    b.ne    .Ltrc_f9

    /* 2. Reverted Type-2 receipt (no blob fields) */
    T_LOAD_ADDR x0, T_resp_rcpt_rev
    mov     x1, #T_resp_rcpt_rev_len
    mov     x2, x19
    add     x3, sp, #32
    bl      SYM(mako_bwire_dec_tx_receipt)
    cbnz    x0, .Ltrc_f10
    ldr     x1, [x19, #BWIRE_RCPT_FOUND]
    cmp     x1, #1
    b.ne    .Ltrc_f11
    ldr     x1, [x19, #BWIRE_RCPT_STATUS]
    cbnz    x1, .Ltrc_f12
    ldr     x1, [x19, #BWIRE_RCPT_BLOB_GAS_U]
    cbnz    x1, .Ltrc_f13

    /* 3. Pending receipt ("result":null) -> NOT_FOUND + FOUND=0 */
    T_LOAD_ADDR x0, T_resp_null
    mov     x1, #T_resp_null_len
    mov     x2, x19
    add     x3, sp, #32
    bl      SYM(mako_bwire_dec_tx_receipt)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Ltrc_f14
    ldr     x1, [x19, #BWIRE_RCPT_FOUND]
    cbnz    x1, .Ltrc_f15

    mov     x0, #0
    b       .Ltrc_ret
.Ltrc_f1:  mov x0, #1;  b .Ltrc_ret
.Ltrc_f2:  mov x0, #2;  b .Ltrc_ret
.Ltrc_f3:  mov x0, #3;  b .Ltrc_ret
.Ltrc_f4:  mov x0, #4;  b .Ltrc_ret
.Ltrc_f5:  mov x0, #5;  b .Ltrc_ret
.Ltrc_f6:  mov x0, #6;  b .Ltrc_ret
.Ltrc_f7:  mov x0, #7;  b .Ltrc_ret
.Ltrc_f8:  mov x0, #8;  b .Ltrc_ret
.Ltrc_f9:  mov x0, #9;  b .Ltrc_ret
.Ltrc_f10: mov x0, #10; b .Ltrc_ret
.Ltrc_f11: mov x0, #11; b .Ltrc_ret
.Ltrc_f12: mov x0, #12; b .Ltrc_ret
.Ltrc_f13: mov x0, #13; b .Ltrc_ret
.Ltrc_f14: mov x0, #14; b .Ltrc_ret
.Ltrc_f15: mov x0, #15
.Ltrc_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_bwire_dec_receipt

/* Test 5: 64-round seeded PRNG fuzz of all encoders -> valid JSON + bounds safety. */
FN_BEGIN mako_test_bwire_fuzz
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=vo, [sp,#72]=vl */
    T_LOAD_ADDR x19, T_bw_prng
    movz    x0, #0xbeef
    movk    x0, #0xcafe, lsl #16
    str     x0, [x19, #0]
    movz    x0, #0x1234
    movk    x0, #0x5678, lsl #16
    str     x0, [x19, #8]
    movz    x0, #0x9abc
    movk    x0, #0xdef0, lsl #16
    str     x0, [x19, #16]
    movz    x0, #0x4242
    str     x0, [x19, #24]

    T_LOAD_ADDR x20, T_bw_buf
    T_LOAD_ADDR x21, T_bw_fuzz_in
    mov     x22, #0                             /* round 0..63 */
.Ltfz_lp:
    cmp     x22, #64
    b.hs    .Ltfz_ok
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x23, x0                             /* r0: req_id / payload */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x24, x0                             /* r1: block / payload */
    stp     x23, x24, [x21, #0]
    stp     x24, x23, [x21, #16]

    /* Encode eth_sendRawTransaction with length (r0 & 31) + 1 */
    and     x2, x23, #31
    add     x2, x2, #1
    mov     x0, x23
    mov     x1, x21
    mov     x3, x20
    mov     x4, #512
    bl      SYM(mako_bwire_enc_send_raw_tx)
    cmp     x0, #0
    b.le    .Ltfz_fail1
    mov     x24, x0                             /* encoded_len */

    /* Verify entire output parses as a single valid JSON object */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x24
    bl      SYM(mako_json_skip_value)
    cmp     x0, x24
    b.ne    .Ltfz_fail2

    /* Verify "method" key exists inside output */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x24
    T_LOAD_ADDR x3, T_k_method
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Ltfz_fail3

    /* Verify tight cap = encoded_len - 1 fails with MAKO_ERR_BOUNDS */
    and     x2, x23, #31
    add     x2, x2, #1
    mov     x0, x23
    mov     x1, x21
    mov     x3, x20
    sub     x4, x24, #1
    bl      SYM(mako_bwire_enc_send_raw_tx)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltfz_fail4

    /* Also verify eth_getTransactionCount across all 4 tags */
    mov     x0, x23
    mov     x1, x21
    and     x2, x22, #3
    mov     x3, x20
    mov     x4, #512
    bl      SYM(mako_bwire_enc_get_tx_count)
    cmp     x0, #0
    b.le    .Ltfz_fail5
    mov     x24, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x24
    bl      SYM(mako_json_skip_value)
    cmp     x0, x24
    b.ne    .Ltfz_fail6

    add     x22, x22, #1
    b       .Ltfz_lp
.Ltfz_ok:
    mov     x0, #0
    b       .Ltfz_ret
.Ltfz_fail1: mov x0, #1; b .Ltfz_ret
.Ltfz_fail2: mov x0, #2; b .Ltfz_ret
.Ltfz_fail3: mov x0, #3; b .Ltfz_ret
.Ltfz_fail4: mov x0, #4; b .Ltfz_ret
.Ltfz_fail5: mov x0, #5; b .Ltfz_ret
.Ltfz_fail6: mov x0, #6
.Ltfz_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_bwire_fuzz
