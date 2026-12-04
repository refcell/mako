/* Ethereum JSON-RPC 2.0 HTTP server in pure AArch64 assembly.
 * Zero .rodata (literals in rpc_strings.S), zero heap allocation, static caller-owned arenas.
 * Implements all 16 standard Base/Ethereum RPC methods over verified StateDB, EVM, and TxPool:
 *   eth_chainId, eth_blockNumber, eth_getBlockByNumber, eth_getBlockByHash,
 *   eth_getBalance, eth_getTransactionCount, eth_getCode, eth_getStorageAt,
 *   eth_call, eth_estimateGas, eth_sendRawTransaction, eth_getTransactionReceipt,
 *   eth_gasPrice, eth_maxPriorityFeePerGas, web3_clientVersion, net_version.
 * Native 200 ms Base L2 canonical blocks only. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc.inc"

.text

/* ============================================================================
 * Group A — Server Initialization, Arena Binding, & Canonical Block/Receipt Storage
 * ============================================================================ */

/* 1. void mako_ethrpc_server_init(MakoEthRpcServer *srv, MakoStateDb *db,
 *                                 MakoTxPool *pool, u64 chain_id).
 * Zeroes 320B server struct, binds db/pool, and sets Base mainnet defaults. */
FN_BEGIN mako_ethrpc_server_init
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* db */
    mov     x21, x2                         /* pool */
    mov     x22, x3                         /* chain_id */
    mov     x1, #ETHS_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x0, #ETH_RPC_BASE_MAINNET_ID
    cmp     x22, #0
    csel    x22, x0, x22, eq                /* default Base mainnet 8453 */
    movz    x1, #0x4240                     /* ETH_RPC_DEFAULT_PRIO_FEE = 1000000 */
    movk    x1, #0x000f, lsl #16
    mov     x2, #EVM_SPEC_JOVIAN
    movz    x3, #0xc380                     /* ETH_RPC_DEFAULT_GAS_CAP = 30000000 */
    movk    x3, #0x01c9, lsl #16
    movz    x4, #0x0000                     /* ETH_RPC_DEFAULT_EVM_STEPS = 65536 */
    movk    x4, #0x0001, lsl #16
    mov     x5, x19
    mov     x6, x20
    mov     x7, x21
    mov     x8, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    stp     x6, x7, [x5, #ETHS_DB]
    stp     x8, x1, [x5, #ETHS_CHAIN_ID]
    stp     x2, x3, [x5, #ETHS_SPEC_ID]
    str     x4, [x5, #ETHS_EVM_MAX_STEPS]
    ret
FN_END mako_ethrpc_server_init

/* 2. void mako_ethrpc_bind_store(MakoEthRpcServer *srv, MakoEthBlockRec *blocks, u64 block_cap,
 *                                MakoEthReceiptRec *rcpts, u64 rcpt_cap,
 *                                u8 *tx_hashes, u64 tx_hash_cap). */
FN_BEGIN mako_ethrpc_bind_store
    stp     x1, x2, [x0, #ETHS_BLOCKS]
    str     xzr, [x0, #ETHS_BLOCK_LEN]
    stp     xzr, xzr, [x0, #ETHS_HEAD_IDX]
    str     xzr, [x0, #ETHS_FIN_IDX]
    stp     x3, x4, [x0, #ETHS_RECEIPTS]
    str     xzr, [x0, #ETHS_RCPT_LEN]
    stp     x5, x6, [x0, #ETHS_TX_HASHES]
    str     xzr, [x0, #ETHS_TX_HASH_LEN]
    ret
FN_END mako_ethrpc_bind_store

/* 3. void mako_ethrpc_bind_evm_arena(MakoEthRpcServer *srv, u8 *evm_stack, u8 *evm_mem,
 *                                    u64 evm_mem_cap, u8 *evm_jd, u8 *evm_rd, u64 evm_rd_cap). */
FN_BEGIN mako_ethrpc_bind_evm_arena
    stp     x1, x2, [x0, #ETHS_EVM_STACK]
    stp     x3, x4, [x0, #ETHS_EVM_MEM_CAP]
    stp     x5, x6, [x0, #ETHS_EVM_RD]
    ret
FN_END mako_ethrpc_bind_evm_arena

/* 4. void mako_ethrpc_bind_work(MakoEthRpcServer *srv, u8 *scratch, u64 scratch_cap,
 *                               MakoTx *work_tx, EvmFrame *work_frame, EvmEnv *work_env,
 *                               EvmHostVtable *work_hvt, MakoDbHostCtx *work_hctx). */
FN_BEGIN mako_ethrpc_bind_work
    stp     x1, x2, [x0, #ETHS_SCRATCH]
    stp     x3, x4, [x0, #ETHS_WORK_TX]
    stp     x5, x6, [x0, #ETHS_WORK_ENV]
    str     x7, [x0, #ETHS_WORK_HCTX]
    ret
FN_END mako_ethrpc_bind_work

/* 5. void mako_ethrpc_bind_extra(MakoEthRpcServer *srv, MakoEthCallReq *work_call,
 *                                u8 *tx_arena, u64 tx_arena_cap, const u8 *bhashes). */
FN_BEGIN mako_ethrpc_bind_extra
    str     x1, [x0, #ETHS_WORK_CALL]
    stp     x2, x3, [x0, #ETHS_TX_ARENA]
    str     xzr, [x0, #ETHS_TX_ARENA_USED]
    str     x4, [x0, #ETHS_BHASHES]
    ret
FN_END mako_ethrpc_bind_extra

/* 5b. void mako_ethrpc_bind_block_evm(MakoEthRpcServer *srv, const MakoBlockEvmArena *arena).
 * Opt-in full multi-frame EVM execution bridge for eth_call and eth_estimateGas. */
FN_BEGIN mako_ethrpc_bind_block_evm
    str     x1, [x0, #ETHS_BLOCK_EVM_ARENA]
    str     xzr, [x0, #ETHS_LAST_OUT_LEN]
    ret
FN_END mako_ethrpc_bind_block_evm

/* 6. void mako_ethrpc_set_tags(MakoEthRpcServer *srv, u64 head_idx, u64 safe_idx, u64 fin_idx). */
FN_BEGIN mako_ethrpc_set_tags
    stp     x1, x2, [x0, #ETHS_HEAD_IDX]
    str     x3, [x0, #ETHS_FIN_IDX]
    ret
FN_END mako_ethrpc_set_tags

/* 7. i64 mako_ethrpc_store_block(MakoEthRpcServer *srv, const MakoHeader *hdr, const u8 hash[32],
 *                                const u8 *tx_hashes, u64 tx_count, u64 block_size)
 *      -> block index or MAKO_ERR_FULL. */
FN_BEGIN mako_ethrpc_store_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* hdr */
    mov     x21, x2                         /* hash */
    mov     x22, x3                         /* tx_hashes */
    mov     x23, x4                         /* tx_count */
    mov     x24, x5                         /* block_size */
    ldr     x25, [x19, #ETHS_BLOCK_LEN]
    ldr     x6, [x19, #ETHS_BLOCK_CAP]
    cmp     x25, x6
    b.hs    .Lsb_full
    /* Compute slot pointer blocks + idx * ETH_BLK_SIZE (832). */
    ldr     x7, [x19, #ETHS_BLOCKS]
    mov     x8, #ETH_BLK_SIZE
    mul     x9, x25, x8
    add     x26, x7, x9                     /* slot */
    add     x0, x26, #ETH_BLK_HDR
    add     x1, x26, #ETH_BLK_EXTRA
    mov     x2, x20
    bl      SYM(mako_exec_eng_copy_hdr_owned)
    add     x0, x26, #ETH_BLK_HASH
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    add     x0, x26, #(ETH_BLK_HDR + HDR_HASH)
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    /* Copy tx hashes into srv->tx_hashes if provided and space allows. */
    ldr     x6, [x19, #ETHS_TX_HASH_LEN]
    ldr     x7, [x19, #ETHS_TX_HASH_CAP]
    mov     x8, #0                          /* stored_txs = 0 */
    cbz     x23, .Lsb_meta
    cbz     x22, .Lsb_meta
    cmp     x6, x7
    b.hi    .Lsb_meta
    sub     x9, x7, x6                      /* avail */
    cmp     x23, x9
    b.hi    .Lsb_meta
    ldr     x0, [x19, #ETHS_TX_HASHES]
    add     x0, x0, x6, lsl #5              /* dst + tx_hash_len * 32 */
    mov     x1, x22
    lsl     x2, x23, #5
    bl      SYM(mako_http_copy_bytes)
    ldr     x6, [x19, #ETHS_TX_HASH_LEN]
    add     x9, x6, x23
    str     x9, [x19, #ETHS_TX_HASH_LEN]
    mov     x8, x23
.Lsb_meta:
    mov     x1, #1
    str     x1, [x26, #ETH_BLK_VALID]
    str     x6, [x26, #ETH_BLK_TX_OFF]
    str     x8, [x26, #ETH_BLK_TX_COUNT]
    str     x24, [x26, #ETH_BLK_SIZE_BYTES]
    ldr     x2, [x26, #(ETH_BLK_HDR + HDR_EXTRA_DATA + 8)]
    str     x2, [x26, #ETH_BLK_EXTRA_LEN]
    add     x3, x25, #1
    str     x3, [x19, #ETHS_BLOCK_LEN]
    str     x25, [x19, #ETHS_HEAD_IDX]
    mov     x0, x25
    b       .Lsb_ret
.Lsb_full:
    mov     x0, #MAKO_ERR_FULL
.Lsb_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_store_block

/* 8. i64 mako_ethrpc_store_receipt(MakoEthRpcServer *srv, const MakoEthReceiptRec *rcpt)
 *      -> receipt index or MAKO_ERR_FULL. */
FN_BEGIN mako_ethrpc_store_receipt
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* rcpt */
    ldr     x21, [x19, #ETHS_RCPT_LEN]
    ldr     x2, [x19, #ETHS_RCPT_CAP]
    cmp     x21, x2
    b.hs    .Lsr_full
    ldr     x3, [x19, #ETHS_RECEIPTS]
    mov     x4, #ETH_RCPT_SIZE
    mul     x5, x21, x4
    add     x22, x3, x5                     /* dst slot */
    mov     x0, x22
    mov     x1, x20
    mov     x2, #ETH_RCPT_SIZE
    bl      SYM(mako_http_copy_bytes)
    ldr     x1, [x22, #ETH_RCPT_FLAGS]
    orr     x1, x1, #ETH_RCPT_F_VALID
    str     x1, [x22, #ETH_RCPT_FLAGS]
    add     x2, x21, #1
    str     x2, [x19, #ETHS_RCPT_LEN]
    mov     x0, x21
    b       .Lsr_ret
.Lsr_full:
    mov     x0, #MAKO_ERR_FULL
.Lsr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_store_receipt

/* ============================================================================
 * Group B — Block & Receipt Lookup Helpers
 * ============================================================================ */

/* 9. const MakoEthBlockRec *mako_ethrpc_get_head_blk(const MakoEthRpcServer *srv) -> ptr or 0. */
FN_BEGIN mako_ethrpc_get_head_blk
    ldp     x1, x2, [x0, #ETHS_BLOCKS]      /* x1=blocks, x2=block_cap */
    ldp     x3, x4, [x0, #ETHS_BLOCK_LEN]   /* x3=block_len, x4=head_idx */
    cbz     x1, .Lghb_none
    cmp     x3, x2
    csel    x3, x3, x2, lo                  /* n = min(block_len, block_cap) */
    cmp     x4, x3
    b.hs    .Lghb_none
    mov     x5, #ETH_BLK_SIZE
    mul     x6, x4, x5
    add     x0, x1, x6
    ldr     x7, [x0, #ETH_BLK_VALID]
    cbz     x7, .Lghb_none
    ret
.Lghb_none:
    mov     x0, #0
    ret
FN_END mako_ethrpc_get_head_blk

/* 10. i64 mako_ethrpc_find_block_by_num(const MakoEthRpcServer *srv, u64 num) -> idx or NF. */
FN_BEGIN mako_ethrpc_find_block_by_num
    ldp     x2, x3, [x0, #ETHS_BLOCKS]      /* x2=blocks, x3=cap */
    ldr     x4, [x0, #ETHS_BLOCK_LEN]       /* x4=len */
    cbz     x2, .Lfbn_nf
    cmp     x4, x3
    csel    x4, x4, x3, lo
    mov     x5, #256
    cmp     x4, x5
    csel    x4, x4, x5, lo                  /* clamp scan to 256 blocks */
    mov     x6, #0
    mov     x7, #ETH_BLK_SIZE
.Lfbn_loop:
    cmp     x6, x4
    b.hs    .Lfbn_nf
    mul     x8, x6, x7
    add     x8, x2, x8
    ldr     x9, [x8, #ETH_BLK_VALID]
    cbz     x9, .Lfbn_next
    ldr     x10, [x8, #(ETH_BLK_HDR + HDR_NUMBER)]
    cmp     x10, x1
    b.eq    .Lfbn_found
.Lfbn_next:
    add     x6, x6, #1
    b       .Lfbn_loop
.Lfbn_found:
    mov     x0, x6
    ret
.Lfbn_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_ethrpc_find_block_by_num

/* 11. i64 mako_ethrpc_find_block_by_hash(const MakoEthRpcServer *srv, const u8 hash[32])
 *       -> idx or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_ethrpc_find_block_by_hash
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    ldp     x19, x2, [x0, #ETHS_BLOCKS]     /* x19=blocks, x2=cap */
    ldr     x20, [x0, #ETHS_BLOCK_LEN]
    cbz     x19, .Lfbh_nf
    cmp     x20, x2
    csel    x20, x20, x2, lo
    mov     x3, #256
    cmp     x20, x3
    csel    x20, x20, x3, lo
    mov     x21, x1                         /* hash */
    mov     x22, #0
    mov     x23, #ETH_BLK_SIZE
.Lfbh_loop:
    cmp     x22, x20
    b.hs    .Lfbh_nf
    mul     x3, x22, x23
    add     x3, x19, x3
    ldr     x4, [x3, #ETH_BLK_VALID]
    cbz     x4, .Lfbh_next
    add     x0, x3, #ETH_BLK_HASH
    mov     x1, x21
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lfbh_found
.Lfbh_next:
    add     x22, x22, #1
    b       .Lfbh_loop
.Lfbh_found:
    mov     x0, x22
    b       .Lfbh_ret
.Lfbh_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfbh_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_find_block_by_hash

/* 12. i64 mako_ethrpc_resolve_block_tag(const MakoEthRpcServer *srv, const MakoEthBlockTag *tag)
 *       -> block idx or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_ethrpc_resolve_block_tag
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* srv */
    ldp     x2, x3, [x1, #ETH_BTAG_KIND]    /* x2=kind, x3=number */
    cbz     x2, .Lrbt_num
    cmp     x2, #ETH_BTAG_EARLIEST
    b.eq    .Lrbt_earliest
    cmp     x2, #ETH_BTAG_SAFE
    b.eq    .Lrbt_safe
    cmp     x2, #ETH_BTAG_FINALIZED
    b.eq    .Lrbt_fin
    /* LATEST or PENDING -> head_idx */
    ldr     x20, [x19, #ETHS_HEAD_IDX]
    b       .Lrbt_check_idx
.Lrbt_safe:
    ldr     x20, [x19, #ETHS_SAFE_IDX]
    b       .Lrbt_check_idx
.Lrbt_fin:
    ldr     x20, [x19, #ETHS_FIN_IDX]
.Lrbt_check_idx:
    ldp     x4, x5, [x19, #ETHS_BLOCKS]
    ldr     x6, [x19, #ETHS_BLOCK_LEN]
    cbz     x4, .Lrbt_nf
    cmp     x6, x5
    csel    x6, x6, x5, lo
    cmp     x20, x6
    b.hs    .Lrbt_nf
    mov     x7, #ETH_BLK_SIZE
    mul     x8, x20, x7
    add     x8, x4, x8
    ldr     x9, [x8, #ETH_BLK_VALID]
    cbz     x9, .Lrbt_nf
    mov     x0, x20
    b       .Lrbt_ret
.Lrbt_earliest:
    mov     x1, #0
    bl      SYM(mako_ethrpc_find_block_by_num)
    b       .Lrbt_ret
.Lrbt_num:
    mov     x1, x3
    bl      SYM(mako_ethrpc_find_block_by_num)
    b       .Lrbt_ret
.Lrbt_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lrbt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_resolve_block_tag

/* 13. i64 mako_ethrpc_find_receipt(const MakoEthRpcServer *srv, const u8 tx_hash[32])
 *       -> receipt idx or MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_ethrpc_find_receipt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    ldp     x19, x2, [x0, #ETHS_RECEIPTS]   /* x19=receipts, x2=cap */
    ldr     x20, [x0, #ETHS_RCPT_LEN]
    cbz     x19, .Lfr_nf
    cmp     x20, x2
    csel    x20, x20, x2, lo
    mov     x3, #1024
    cmp     x20, x3
    csel    x20, x20, x3, lo
    mov     x21, x1                         /* tx_hash */
    mov     x22, #0
    mov     x23, #ETH_RCPT_SIZE
.Lfr_loop:
    cmp     x22, x20
    b.hs    .Lfr_nf
    mul     x3, x22, x23
    add     x3, x19, x3
    ldr     x4, [x3, #ETH_RCPT_FLAGS]
    tbz     x4, #0, .Lfr_next               /* ETH_RCPT_F_VALID */
    add     x0, x3, #ETH_RCPT_TX_HASH
    mov     x1, x21
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lfr_found
.Lfr_next:
    add     x22, x22, #1
    b       .Lfr_loop
.Lfr_found:
    mov     x0, x22
    b       .Lfr_ret
.Lfr_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lfr_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_find_receipt

/* ============================================================================
 * Group C — Factored StateDB & Intrinsic Gas & Params Helpers
 * ============================================================================ */

/* 14. u64 mako_ethrpc_read_acct(const MakoStateDb *db, const u8 addr[20],
 *                               u64 *nonce_out, U256 *bal_out, u8 chash_out[32])
 *       -> 1 if account exists, 0 if absent (zeros outputs when absent). */
FN_BEGIN mako_ethrpc_read_acct
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* db */
    mov     x20, x2                         /* nonce_out */
    mov     x21, x3                         /* bal_out */
    mov     x22, x4                         /* chash_out */
    bl      SYM(mako_db_find_account)
    tbnz    x0, #63, .Lra_absent
    ldr     x2, [x19, #DB_ACC_PTR]
    add     x23, x2, x0, lsl #DB_ACC_SHIFT
    ldr     x3, [x23, #DB_ACC_NONCE]
    str     x3, [x20]
    mov     x0, x21
    add     x1, x23, #DB_ACC_BALANCE
    bl      SYM(mako_db_copy32)
    mov     x0, x22
    add     x1, x23, #DB_ACC_CHASH
    bl      SYM(mako_db_copy32)
    mov     x0, #1
    b       .Lra_ret
.Lra_absent:
    str     xzr, [x20]
    stp     xzr, xzr, [x21, #0]
    stp     xzr, xzr, [x21, #16]
    mov     x0, x22
    bl      SYM(mako_db_empty_code_hash)
    mov     x0, #0
.Lra_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_read_acct

/* 15. void mako_ethrpc_read_slot_be(const MakoStateDb *db, const u8 addr[20],
 *                                   const U256 *slot_key, u8 out_be[32]).
 * Read-only storage lookup (never mutates warm flags); writes 32B big-endian value. */
FN_BEGIN mako_ethrpc_read_slot_be
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x3                         /* out_be */
    ldr     x20, [x0, #DB_SLOT_PTR]
    ldr     x4, [x0, #DB_SLOT_LEN]
    cbz     x20, .Lrs_zero
    mov     x3, x2                          /* slot_key */
    mov     x2, x1                          /* addr */
    mov     x1, x4                          /* len */
    mov     x0, x20                         /* base */
    bl      SYM(mako_db_find_slot_entry)
    tbnz    x0, #63, .Lrs_zero
    add     x1, x20, x0, lsl #DB_SLOT_SHIFT
    add     x1, x1, #DB_SLOT_VAL
    mov     x0, x19
    bl      SYM(mako_u256_to_be)
    b       .Lrs_ret
.Lrs_zero:
    stp     xzr, xzr, [x19, #0]
    stp     xzr, xzr, [x19, #16]
.Lrs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_read_slot_be

/* 16. u64 mako_ethrpc_calc_intrinsic(const u8 *data, u64 len, u64 is_create, u64 spec_id)
 *       -> intrinsic gas (Yellow Paper + EIP-2028 + EIP-3860 + EIP-7623 Prague/Isthmus floor). */
FN_BEGIN mako_ethrpc_calc_intrinsic
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x1                         /* len */
    mov     x20, x2                         /* is_create */
    mov     x21, x3                         /* spec_id */
    bl      SYM(mako_txpool_count_calldata_tokens)
    mov     x4, #TX_GAS_BASE
    add     x4, x4, x0, lsl #2              /* 21000 + tokens * 4 */
    cbz     x20, .Lci_prague
    mov     x5, #TX_GAS_CREATE
    add     x4, x4, x5
    add     x5, x19, #31
    lsr     x5, x5, #5                      /* ceil(len / 32) */
    add     x4, x4, x5, lsl #1              /* + 2 * words */
.Lci_prague:
    cmp     x21, #EVM_SPEC_ISTHMUS
    b.lo    .Lci_done
    mov     x5, #TX_GAS_BASE
    add     x5, x5, x0, lsl #3              /* + tokens * 8 */
    add     x5, x5, x0, lsl #1              /* + tokens * 2 = tokens * 10 */
    cmp     x4, x5
    csel    x4, x5, x4, lo
.Lci_done:
    mov     x0, x4
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_calc_intrinsic

/* 17. i64 mako_ethrpc_param_open(const u8 *params, u64 plen, u64 *cursor_out)
 *       -> MAKO_OK or RPC_ERR_INVALID_PARAMS. */
FN_BEGIN mako_ethrpc_param_open
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x3, x2
    mov     x2, x1
    mov     x1, #0
    bl      SYM(mako_json_arr_init)
    cbz     x0, .Lpo_ret
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lpo_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_param_open

/* 18. i64 mako_ethrpc_param_req(const u8 *params, u64 plen, u64 *cursor_io,
 *                               u64 *off_out, u64 *len_out) -> MAKO_OK or INVALID_PARAMS. */
FN_BEGIN mako_ethrpc_param_req
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_json_arr_next)
    cmp     x0, #1
    b.ne    .Lpr_inv
    mov     x0, #MAKO_OK
    b       .Lpr_ret
.Lpr_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lpr_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_param_req

/* ============================================================================
 * Group D — Scalar & Metadata RPC Handlers (6 methods)
 * ============================================================================ */

/* 19. i64 mako_ethrpc_handle_chain_meta(const MakoEthRpcServer *srv, u64 mid,
 *                                       MakoJsonWriter *out) -> MAKO_OK or err.
 * Handles: eth_chainId (1), eth_blockNumber (2), eth_gasPrice (13),
 *          eth_maxPriorityFeePerGas (14), web3_clientVersion (15), net_version (16). */
FN_BEGIN mako_ethrpc_handle_chain_meta
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* mid */
    mov     x21, x2                         /* out */
    cmp     x20, #ETH_MID_CHAIN_ID
    b.eq    .Lhcm_chain_id
    cmp     x20, #ETH_MID_BLOCK_NUMBER
    b.eq    .Lhcm_blk_num
    cmp     x20, #ETH_MID_GAS_PRICE
    b.eq    .Lhcm_gas_price
    cmp     x20, #ETH_MID_MAX_PRIO_FEE
    b.eq    .Lhcm_prio
    cmp     x20, #ETH_MID_WEB3_CLIENT_VER
    b.eq    .Lhcm_client_ver
    /* ETH_MID_NET_VERSION */
    mov     x0, x21
    ldr     x1, [x19, #ETHS_CHAIN_ID]
    bl      SYM(mako_ethrpc_write_dec_str)
    b       .Lhcm_ret
.Lhcm_chain_id:
    mov     x0, x21
    ldr     x1, [x19, #ETHS_CHAIN_ID]
    bl      SYM(mako_json_w_hex_u64)
    b       .Lhcm_ret
.Lhcm_blk_num:
    mov     x0, x19
    bl      SYM(mako_ethrpc_get_head_blk)
    mov     x1, #0
    cbz     x0, .Lhcm_bn_w
    ldr     x1, [x0, #(ETH_BLK_HDR + HDR_NUMBER)]
.Lhcm_bn_w:
    mov     x0, x21
    bl      SYM(mako_json_w_hex_u64)
    b       .Lhcm_ret
.Lhcm_gas_price:
    mov     x0, x19
    bl      SYM(mako_ethrpc_get_head_blk)
    mov     x1, #0
    cbz     x0, .Lhcm_gp_w
    ldr     x1, [x0, #(ETH_BLK_HDR + HDR_BASE_FEE)]
.Lhcm_gp_w:
    ldr     x2, [x19, #ETHS_PRIO_FEE]
    adds    x1, x1, x2
    mov     x3, #-1
    csel    x1, x3, x1, cs                  /* saturate u64 */
    mov     x0, x21
    bl      SYM(mako_json_w_hex_u64)
    b       .Lhcm_ret
.Lhcm_prio:
    mov     x0, x21
    ldr     x1, [x19, #ETHS_PRIO_FEE]
    bl      SYM(mako_json_w_hex_u64)
    b       .Lhcm_ret
.Lhcm_client_ver:
    mov     x0, x21
    ADR_PAGE(x1, SYM(mako_ethrpc_s_client_str))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_client_str))
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
.Lhcm_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_handle_chain_meta

/* ============================================================================
 * Group E — State Read RPC Handlers (4 methods)
 * ============================================================================ */

/* 20. i64 mako_ethrpc_handle_get_balance(const MakoEthRpcServer *srv, const u8 *params,
 *                                        u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_get_balance
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#0..7]=cur, +8=off, +16=len, +24=nonce, +32..51=addr, +64..95=bal, +96..127=chash */
    sub     sp, sp, #128
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* params */
    mov     x21, x2                         /* plen */
    mov     x22, x3                         /* out */
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhgb_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhgb_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lhgb_inv
    ldr     x0, [x19, #ETHS_DB]
    add     x1, sp, #32
    add     x2, sp, #24
    add     x3, sp, #64
    add     x4, sp, #96
    bl      SYM(mako_ethrpc_read_acct)
    mov     x0, x22
    add     x1, sp, #64
    bl      SYM(mako_ethrpc_write_hex_u256)
    b       .Lhgb_ret
.Lhgb_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS */
.Lhgb_ret:
    add     sp, sp, #128
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_balance

/* 21. i64 mako_ethrpc_handle_get_tx_count(const MakoEthRpcServer *srv, const u8 *params,
 *                                         u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_get_tx_count
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #128
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhgt_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhgt_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lhgt_inv
    ldr     x0, [x19, #ETHS_DB]
    add     x1, sp, #32
    add     x2, sp, #24
    add     x3, sp, #64
    add     x4, sp, #96
    bl      SYM(mako_ethrpc_read_acct)
    mov     x0, x22
    ldr     x1, [sp, #24]
    bl      SYM(mako_json_w_hex_u64)
    b       .Lhgt_ret
.Lhgt_inv:
    movn    x0, #0x7f59
.Lhgt_ret:
    add     sp, sp, #128
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_tx_count

/* 22. i64 mako_ethrpc_handle_get_code(const MakoEthRpcServer *srv, const u8 *params,
 *                                     u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_get_code
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +0=cur, +8=off, +16=len, +24=nonce/code_ptr, +32=addr, +64=bal, +96=chash */
    sub     sp, sp, #128
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhgc_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhgc_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lhgc_inv
    ldr     x0, [x19, #ETHS_DB]
    add     x1, sp, #32
    add     x2, sp, #24
    add     x3, sp, #64
    add     x4, sp, #96
    bl      SYM(mako_ethrpc_read_acct)
    cbz     x0, .Lhgc_empty
    ldr     x0, [x19, #ETHS_DB]
    add     x1, sp, #96
    add     x2, sp, #24                     /* &code_ptr */
    bl      SYM(mako_db_get_code)
    tbnz    x0, #63, .Lhgc_empty
    cbz     x0, .Lhgc_empty
    mov     x2, x0
    mov     x0, x22
    ldr     x1, [sp, #24]
    bl      SYM(mako_ethrpc_write_hex_bytes)
    b       .Lhgc_ret
.Lhgc_empty:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_empty_hex))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_empty_hex))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lhgc_ret
.Lhgc_inv:
    movn    x0, #0x7f59
.Lhgc_ret:
    add     sp, sp, #128
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_code

/* 23. i64 mako_ethrpc_handle_get_storage_at(const MakoEthRpcServer *srv, const u8 *params,
 *                                           u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_get_storage_at
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +0=cur, +8=off, +16=len, +32=addr[20], +64=slot_u256[32], +96=val_be[32] */
    sub     sp, sp, #128
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhgs_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhgs_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lhgs_inv
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhgs_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #64
    bl      SYM(mako_ethrpc_parse_u256_q)
    cbnz    x0, .Lhgs_inv
    ldr     x0, [x19, #ETHS_DB]
    add     x1, sp, #32
    add     x2, sp, #64
    add     x3, sp, #96
    bl      SYM(mako_ethrpc_read_slot_be)
    mov     x0, x22
    add     x1, sp, #96
    mov     x2, #32
    bl      SYM(mako_ethrpc_write_hex_bytes)
    b       .Lhgs_ret
.Lhgs_inv:
    movn    x0, #0x7f59
.Lhgs_ret:
    add     sp, sp, #128
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_storage_at

/* ============================================================================
 * Group F — Block & Receipt Query Handlers (3 methods)
 * ============================================================================ */

/* 24. i64 mako_ethrpc_handle_get_block_by_num(const MakoEthRpcServer *srv, const u8 *params,
 *                                             u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_get_block_by_num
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
    cbnz    x0, .Lhbn_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhbn_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Lhbn_inv
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_resolve_block_tag)
    tbnz    x0, #63, .Lhbn_null
    ldr     x4, [x19, #ETHS_BLOCKS]
    mov     x5, #ETH_BLK_SIZE
    mul     x6, x0, x5
    add     x1, x4, x6                      /* blk ptr */
    mov     x0, x22
    ldp     x2, x3, [x19, #ETHS_TX_HASHES]  /* tx_hashes, tx_hash_cap */
    bl      SYM(mako_ethrpc_write_block)
    b       .Lhbn_ret
.Lhbn_null:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_null))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lhbn_ret
.Lhbn_inv:
    movn    x0, #0x7f59
.Lhbn_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_block_by_num

/* 25. i64 mako_ethrpc_handle_get_block_by_hash(const MakoEthRpcServer *srv, const u8 *params,
 *                                              u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_get_block_by_hash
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
    cbnz    x0, .Lhbh_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhbh_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_ethrpc_parse_b256_q)
    cbnz    x0, .Lhbh_inv
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_find_block_by_hash)
    tbnz    x0, #63, .Lhbh_null
    ldr     x4, [x19, #ETHS_BLOCKS]
    mov     x5, #ETH_BLK_SIZE
    mul     x6, x0, x5
    add     x1, x4, x6
    mov     x0, x22
    ldp     x2, x3, [x19, #ETHS_TX_HASHES]
    bl      SYM(mako_ethrpc_write_block)
    b       .Lhbh_ret
.Lhbh_null:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_null))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lhbh_ret
.Lhbh_inv:
    movn    x0, #0x7f59
.Lhbh_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_block_by_hash

/* 26. i64 mako_ethrpc_handle_get_receipt(const MakoEthRpcServer *srv, const u8 *params,
 *                                        u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_get_receipt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #64
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhgr_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhgr_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    add     x2, sp, #32
    bl      SYM(mako_ethrpc_parse_b256_q)
    cbnz    x0, .Lhgr_inv
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_find_receipt)
    tbnz    x0, #63, .Lhgr_null
    ldr     x4, [x19, #ETHS_RECEIPTS]
    mov     x5, #ETH_RCPT_SIZE
    mul     x6, x0, x5
    add     x1, x4, x6
    mov     x0, x22
    bl      SYM(mako_ethrpc_write_receipt)
    b       .Lhgr_ret
.Lhgr_null:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_null))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lhgr_ret
.Lhgr_inv:
    movn    x0, #0x7f59
.Lhgr_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_get_receipt

/* ============================================================================
 * Group G — EVM Simulation (eth_call & eth_estimateGas) & Raw Tx Submission
 * ============================================================================ */

/* 27. void mako_ethrpc_build_evm_env(const MakoEthRpcServer *srv, const MakoEthCallReq *call,
 *                                    EvmEnv *env). */
FN_BEGIN mako_ethrpc_build_evm_env
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* call */
    mov     x21, x2                         /* env */
    mov     x0, x21
    mov     x1, #EVM_ENV_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, x21, #EVM_ENV_ORIGIN
    add     x1, x20, #ETH_CALL_FROM
    bl      SYM(mako_db_copy20)
    ldr     x1, [x20, #ETH_CALL_GAS_PRICE]
    str     x1, [x21, #EVM_ENV_GASPRICE]
    ldr     x2, [x19, #ETHS_CHAIN_ID]
    str     x2, [x21, #EVM_ENV_CHAINID]
    ldr     x3, [x19, #ETHS_CALL_GAS_CAP]
    str     x3, [x21, #EVM_ENV_GASLIMIT]
    mov     x0, x19
    bl      SYM(mako_ethrpc_get_head_blk)
    cbz     x0, .Lbee_ret
    mov     x22, x0                         /* head blk */
    add     x0, x21, #EVM_ENV_COINBASE
    add     x1, x22, #(ETH_BLK_HDR + HDR_BENEFICIARY)
    bl      SYM(mako_db_copy20)
    add     x0, x21, #EVM_ENV_PREVRANDAO
    add     x1, x22, #(ETH_BLK_HDR + HDR_MIX_HASH)
    bl      SYM(mako_u256_from_be)
    ldr     x1, [x22, #(ETH_BLK_HDR + HDR_BASE_FEE)]
    str     x1, [x21, #EVM_ENV_BASEFEE]
    ldr     x2, [x22, #(ETH_BLK_HDR + HDR_TIMESTAMP)]
    ldr     x3, [x22, #(ETH_BLK_HDR + HDR_NUMBER)]
    stp     x2, x3, [x21, #EVM_ENV_TIMESTAMP]
    ldr     x4, [x22, #(ETH_BLK_HDR + HDR_GAS_LIMIT)]
    cbz     x4, .Lbee_ret
    str     x4, [x21, #EVM_ENV_GASLIMIT]
.Lbee_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_build_evm_env

/* 28. i64 mako_ethrpc_setup_evm_frame(MakoEthRpcServer *srv, const MakoEthCallReq *call,
 *                                     const u8 *code_ptr, u64 code_len, u64 exec_gas)
 *       -> MAKO_OK or err. Configures JUMPDEST bitmap, HostVtable, Env, and EvmFrame. */
FN_BEGIN mako_ethrpc_setup_evm_frame
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* call */
    mov     x21, x2                         /* code_ptr */
    mov     x22, x3                         /* code_len */
    mov     x23, x4                         /* exec_gas */
    /* Analyze JUMPDEST bitmap into srv->evm_jd (cap = EVM_MAX_CODE_SIZE). */
    mov     x0, x21
    mov     x1, x22
    ldr     x2, [x19, #ETHS_EVM_JUMPDEST]
    movz    x3, #EVM_MAX_CODE_SIZE
    bl      SYM(mako_evm_analyze_jumpdests)
    cbnz    x0, .Lsef_ret
    /* Build EvmEnv and initialize StateDB HostCtx + HostVtable. */
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [x19, #ETHS_WORK_ENV]
    bl      SYM(mako_ethrpc_build_evm_env)
    ldr     x0, [x19, #ETHS_WORK_HCTX]
    ldr     x1, [x19, #ETHS_DB]
    ldr     x2, [x19, #ETHS_BHASHES]
    ldr     x4, [x19, #ETHS_WORK_ENV]
    ldr     x3, [x4, #EVM_ENV_NUMBER]
    bl      SYM(mako_db_host_init)
    ldr     x0, [x19, #ETHS_WORK_HVT]
    bl      SYM(mako_db_host_fill_vtable)
    /* Initialize EvmFrame with caller-owned stack & memory arenas. */
    ldr     x24, [x19, #ETHS_WORK_FRAME]
    mov     x0, x24
    ldr     x1, [x19, #ETHS_EVM_STACK]
    ldp     x2, x3, [x19, #ETHS_EVM_MEM]    /* mem_ptr, mem_cap */
    mov     x4, x23                         /* exec_gas */
    ldr     x5, [x19, #ETHS_SPEC_ID]
    bl      SYM(mako_evm_frame_init)
    cbnz    x0, .Lsef_ret
    /* Bind code, jumpdest, calldata, returndata, host, env, addresses, callvalue. */
    stp     x21, x22, [x24, #EVM_F_CODE_PTR]
    ldr     x1, [x19, #ETHS_EVM_JUMPDEST]
    str     x1, [x24, #EVM_F_JUMPDEST]
    ldr     x2, [x20, #ETH_CALL_DATA_PTR]
    ldr     x3, [x20, #ETH_CALL_DATA_LEN]
    stp     x2, x3, [x24, #EVM_F_CD_PTR]
    ldp     x4, x5, [x19, #ETHS_EVM_RD]     /* rd_ptr, rd_cap */
    str     x4, [x24, #EVM_F_RD_PTR]
    str     x5, [x24, #EVM_F_RD_CAP]
    ldp     x6, x7, [x19, #ETHS_WORK_HVT]   /* hvt, hctx */
    stp     x6, x7, [x24, #EVM_F_HOST_VT]
    ldr     x8, [x19, #ETHS_WORK_ENV]
    str     x8, [x24, #EVM_F_ENV_PTR]
    add     x0, x24, #EVM_F_ADDRESS
    add     x1, x20, #ETH_CALL_TO
    bl      SYM(mako_db_copy20)
    add     x0, x24, #EVM_F_CALLER
    add     x1, x20, #ETH_CALL_FROM
    bl      SYM(mako_db_copy20)
    add     x0, x24, #EVM_F_CALLVALUE
    add     x1, x20, #ETH_CALL_VALUE
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
.Lsef_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_setup_evm_frame

/* 29a. u64 mako_ethrpc_resolve_call_code(const MakoStateDb *db, const MakoEthCallReq *call,
 *                                        const u8 **code_ptr_out) -> code_len (0 if EOA/no-to). */
FN_BEGIN mako_ethrpc_resolve_call_code
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* +0=nonce, +16..47=bal, +48..79=chash */
    sub     sp, sp, #80
    mov     x19, x0                         /* db */
    mov     x20, x1                         /* call */
    mov     x21, x2                         /* code_ptr_out */
    str     xzr, [x21]
    ldr     x3, [x20, #ETH_CALL_FLAGS]
    tbz     x3, #1, .Lrcc_zero              /* ETH_CALL_F_TO */
    mov     x0, x19
    add     x1, x20, #ETH_CALL_TO
    mov     x2, sp
    add     x3, sp, #16
    add     x4, sp, #48
    bl      SYM(mako_ethrpc_read_acct)
    cbz     x0, .Lrcc_zero
    mov     x0, x19
    add     x1, sp, #48
    mov     x2, x21
    bl      SYM(mako_db_get_code)
    tbnz    x0, #63, .Lrcc_zero
    b       .Lrcc_ret
.Lrcc_zero:
    mov     x0, #0
.Lrcc_ret:
    add     sp, sp, #80
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_resolve_call_code

/* 29a1. void mako_ethrpc_env_clamp_gas(EvmEnv *env, u64 min_gas).
 * Ensures env->gas_limit >= min_gas so eth_call gas caps are never rejected. */
FN_BEGIN mako_ethrpc_env_clamp_gas
    ldr     x2, [x0, #EVM_ENV_GASLIMIT]
    cmp     x2, x1
    csel    x2, x1, x2, lo
    str     x2, [x0, #EVM_ENV_GASLIMIT]
    ret
FN_END mako_ethrpc_env_clamp_gas

/* 29a2. void mako_ethrpc_bridge_out_buf(const MakoEthRpcServer *srv, const MakoBlockEvmArena *ar,
 *                                       u8 **ptr_out, u64 *cap_out).
 * Selects srv->evm_rd if bound, otherwise falls back to ar->log_rlp scratch buffer. */
FN_BEGIN mako_ethrpc_bridge_out_buf
    ldp     x4, x5, [x0, #ETHS_EVM_RD]
    cbnz    x4, .Lbob_store
    ldp     x4, x5, [x1, #BEVM_LOG_RLP]
.Lbob_store:
    str     x4, [x2]
    str     x5, [x3]
    ret
FN_END mako_ethrpc_bridge_out_buf

/* 29a3. void mako_ethrpc_bridge_out_slice(const MakoEthRpcServer *srv,
 *                                         const MakoBlockEvmArena *ar,
 *                                         const u8 **ptr_out, u64 *len_out).
 * Safely extracts bounded return data slice from last full-EVM eth_call execution. */
FN_BEGIN mako_ethrpc_bridge_out_slice
    ldp     x4, x5, [x0, #ETHS_EVM_RD]
    cbnz    x4, .Lbos_have_buf
    ldp     x4, x5, [x1, #BEVM_LOG_RLP]
.Lbos_have_buf:
    ldr     x6, [x0, #ETHS_LAST_OUT_LEN]
    cbz     x4, .Lbos_empty
    cbz     x6, .Lbos_empty
    cmp     x6, x5
    csel    x6, x5, x6, hi
    str     x4, [x2]
    str     x6, [x3]
    ret
.Lbos_empty:
    str     xzr, [x2]
    str     xzr, [x3]
    ret
FN_END mako_ethrpc_bridge_out_slice

/* 29a4. void mako_ethrpc_ae_code_slice(const EvmAcctEntry *accts, u64 idx,
 *                                      const u8 **ptr_out, u64 *len_out). */
FN_BEGIN mako_ethrpc_ae_code_slice
    add     x4, x0, x1, lsl #7
    ldp     x5, x6, [x4, #EVM_AE_CODE_PTR]
    str     x5, [x2]
    str     x6, [x3]
    ret
FN_END mako_ethrpc_ae_code_slice

/* 29a5. u64 mako_ethrpc_copy_created_code(EvmState *st, const u8 created_addr[20],
 *                                         u8 *out_ptr, u64 out_cap) -> copied len.
 * Copies deployed runtime bytecode of a CREATE eth_call into caller's output buffer. */
FN_BEGIN mako_ethrpc_copy_created_code
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=idx, [sp,#56]=cptr, [sp,#64]=clen */
    mov     x19, x0                         /* st */
    mov     x20, x2                         /* out_ptr */
    mov     x21, x3                         /* out_cap */
    cbz     x20, .Lccc_zero
    cbz     x21, .Lccc_zero
    add     x2, sp, #48
    bl      SYM(mako_evm_state_get_acct)
    cbnz    x0, .Lccc_zero
    ldr     x0, [x19, #EVM_ST_ACCTS_PTR]
    ldr     x1, [sp, #48]
    add     x2, sp, #56
    add     x3, sp, #64
    bl      SYM(mako_ethrpc_ae_code_slice)
    ldp     x1, x2, [sp, #56]               /* cptr, clen */
    cbz     x1, .Lccc_zero
    cbz     x2, .Lccc_zero
    cmp     x2, x21
    csel    x22, x21, x2, hi                /* n = min(clen, out_cap) */
    mov     x0, x20
    mov     x2, x22
    bl      SYM(mako_bytes_copy)
    mov     x0, x22
    b       .Lccc_ret
.Lccc_zero:
    mov     x0, #0
.Lccc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_copy_created_code

/* 29a6. void mako_ethrpc_build_call_txr(const MakoEthRpcServer *srv, const MakoEthCallReq *call,
 *                                       u64 gas_limit, u8 *out_ptr, u64 out_cap, EvmTxExecReq *r).
 * Populates EvmTxExecReq as a zero-fee simulation request for eth_call / eth_estimateGas. */
FN_BEGIN mako_ethrpc_build_call_txr
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* call */
    mov     x21, x2                         /* gas_limit */
    mov     x22, x3                         /* out_ptr */
    mov     x23, x4                         /* out_cap */
    mov     x24, x5                         /* req */
    mov     x0, x24
    mov     x1, #EVM_TXR_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, x24, #EVM_TXR_CALLER
    add     x1, x20, #ETH_CALL_FROM
    bl      SYM(mako_db_copy20)
    add     x0, x24, #EVM_TXR_TO
    add     x1, x20, #ETH_CALL_TO
    bl      SYM(mako_db_copy20)
    add     x0, x24, #EVM_TXR_VALUE
    add     x1, x20, #ETH_CALL_VALUE
    bl      SYM(mako_db_copy32)
    mov     x0, #EVM_TX_TYPE_DEPOSIT
    ldr     x1, [x19, #ETHS_SPEC_ID]
    ldr     x2, [x20, #ETH_CALL_FLAGS]
    ubfx    x2, x2, #1, #1                  /* has_to */
    eor     x2, x2, #1                      /* is_create = !has_to */
    ldr     x3, [x20, #ETH_CALL_GAS_PRICE]
    ldr     x4, [x20, #ETH_CALL_DATA_PTR]
    ldr     x5, [x20, #ETH_CALL_DATA_LEN]
    mov     x6, x21                         /* gas_limit */
    mov     x7, x22                         /* out_ptr */
    mov     x8, x23                         /* out_cap */
    mov     x9, x24                         /* req */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    stp     x0, x1, [x9, #EVM_TXR_TX_TYPE]
    str     x2, [x9, #EVM_TXR_IS_CREATE]
    str     x6, [x9, #EVM_TXR_GAS_LIMIT]
    stp     x3, x3, [x9, #EVM_TXR_MAX_FEE]
    stp     x4, x5, [x9, #EVM_TXR_DATA_PTR]
    stp     x7, x8, [x9, #EVM_TXR_OUT_PTR]
    ret
FN_END mako_ethrpc_build_call_txr

/* 29a7. void mako_ethrpc_bridge_init_host(const MakoEthRpcServer *srv, const MakoEthCallReq *call,
 *                                         const MakoBlockEvmArena *ar, u64 gas_limit).
 * Initializes ephemeral EvmState, EvmEnv, and EvmHost inside ar for read-only simulation. */
FN_BEGIN mako_ethrpc_bridge_init_host
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* call */
    mov     x21, x2                         /* ar */
    mov     x22, x3                         /* gas_limit */
    ldr     x0, [x21, #BEVM_STATE]
    ldp     x1, x2, [x21, #BEVM_ACCTS]
    ldp     x3, x4, [x21, #BEVM_SLOTS]
    ldp     x5, x6, [x21, #BEVM_TRANS]
    bl      SYM(mako_evm_state_init)
    ldr     x0, [x21, #BEVM_STATE]
    ldp     x1, x2, [x21, #BEVM_JRN]
    ldp     x3, x4, [x21, #BEVM_LOGS]
    bl      SYM(mako_evm_state_bind_journal)
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [x21, #BEVM_ENV]
    bl      SYM(mako_ethrpc_build_evm_env)
    ldr     x0, [x21, #BEVM_ENV]
    mov     x1, x22
    bl      SYM(mako_ethrpc_env_clamp_gas)
    ldr     x0, [x21, #BEVM_HOST]
    ldr     x1, [x21, #BEVM_VT]
    ldr     x2, [x21, #BEVM_STATE]
    ldr     x3, [x21, #BEVM_ENV]
    ldp     x4, x5, [x21, #BEVM_FRAME_ARENA]
    bl      SYM(mako_evm_host_init)
    ldr     x0, [x21, #BEVM_HOST]
    ldp     x1, x2, [x21, #BEVM_CODE_ARENA]
    bl      SYM(mako_evm_host_bind_code_arena)
    ldr     x0, [x21, #BEVM_HOST]
    ldr     x1, [x21, #BEVM_VT]
    ldp     x2, x3, [x21, #BEVM_LOG_DATA_BUF]
    bl      SYM(mako_evm_bridge_bind_log_hook)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_bridge_init_host

/* 29a8. i64 mako_ethrpc_exec_call_evm(MakoEthRpcServer *srv, const MakoBlockEvmArena *ar,
 *                                     const MakoEthCallReq *call, u64 gas_limit,
 *                                     u64 *gas_used_out, u64 *status_out) -> MAKO_OK or err.
 * Runs full verified EVM (nested CALL/CREATE, precompiles, EIP-7702) without mutating StateDB. */
FN_BEGIN mako_ethrpc_exec_call_evm
    sub     sp, sp, #736
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..79]=out_ptr/cap, [sp,#80..335]=EvmTxExecReq, [sp,#336..719]=EvmTxExecRes */
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* ar */
    mov     x21, x2                         /* call */
    mov     x22, x3                         /* gas_limit */
    mov     x23, x4                         /* gas_used_out */
    mov     x24, x5                         /* status_out */
    str     xzr, [x19, #ETHS_LAST_OUT_LEN]
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_ethrpc_bridge_init_host)
    ldr     x0, [x20, #BEVM_STATE]
    ldr     x1, [x19, #ETHS_DB]
    bl      SYM(mako_evm_bridge_import_accts)
    cbnz    x0, .Lece_ret
    ldr     x0, [x20, #BEVM_STATE]
    ldr     x1, [x19, #ETHS_DB]
    bl      SYM(mako_evm_bridge_import_slots)
    cbnz    x0, .Lece_ret
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_ethrpc_bridge_out_buf)
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    ldp     x3, x4, [sp, #64]
    add     x5, sp, #80
    bl      SYM(mako_ethrpc_build_call_txr)
    ldr     x0, [x20, #BEVM_HOST]
    add     x1, sp, #80
    add     x2, sp, #336
    bl      SYM(mako_evm_exec_tx)
    cmn     x0, #7                          /* MAKO_ERR_OUT_OF_GAS */
    b.eq    .Lece_oog
    cbnz    x0, .Lece_ret
    ldr     x8, [sp, #(80 + EVM_TXR_IS_CREATE)]
    ldr     x9, [sp, #(336 + EVM_TXO_STATUS)]
    ldr     x10, [sp, #(336 + EVM_TXO_OUT_LEN)]
    cbz     x8, .Lece_ok
    cmp     x9, #EVM_STATUS_RETURN
    b.ne    .Lece_ok
    cbz     x10, .Lece_ok
    ldr     x0, [x20, #BEVM_STATE]
    add     x1, sp, #(336 + EVM_TXO_CREATED_ADDR)
    ldp     x2, x3, [sp, #64]
    bl      SYM(mako_ethrpc_copy_created_code)
    mov     x10, x0
.Lece_ok:
    ldr     x8, [sp, #(336 + EVM_TXO_GAS_USED)]
    ldr     x9, [sp, #(336 + EVM_TXO_STATUS)]
    str     x10, [x19, #ETHS_LAST_OUT_LEN]
    str     x8, [x23]
    str     x9, [x24]
    mov     x0, #MAKO_OK
    b       .Lece_ret
.Lece_oog:
    str     x22, [x23]
    mov     x9, #EVM_STATUS_OUT_OF_GAS
    str     x9, [x24]
    mov     x0, #MAKO_OK
.Lece_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #736
    ret
FN_END mako_ethrpc_exec_call_evm

/* 29b. i64 mako_ethrpc_exec_call_once(MakoEthRpcServer *srv, const MakoEthCallReq *call,
 *                                     u64 gas_limit, u64 *gas_used_out, u64 *status_out)
 *        -> MAKO_OK or err. Always snapshots and reverts StateDB (zero state mutation). */
FN_BEGIN mako_ethrpc_exec_call_once
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* call */
    mov     x21, x2                         /* gas_limit */
    mov     x22, x3                         /* gas_used_out */
    mov     x23, x4                         /* status_out */
    ldr     x1, [x19, #ETHS_BLOCK_EVM_ARENA]
    cbz     x1, .Leco_legacy
    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    bl      SYM(mako_ethrpc_exec_call_evm)
    b       .Leco_ret
.Leco_legacy:
    ldp     x1, x0, [x20, #ETH_CALL_DATA_LEN]
    ldr     x5, [x20, #ETH_CALL_FLAGS]
    ubfx    x2, x5, #1, #1                  /* has_to */
    eor     x2, x2, #1                      /* is_create = !has_to */
    ldr     x3, [x19, #ETHS_SPEC_ID]
    bl      SYM(mako_ethrpc_calc_intrinsic)
    mov     x24, x0                         /* intrinsic */
    cmp     x21, x24
    b.lo    .Leco_oog
    ldr     x0, [x19, #ETHS_DB]
    bl      SYM(mako_db_snapshot)
    mov     x25, x0                         /* snap_id */
    ldr     x0, [x19, #ETHS_DB]
    mov     x1, x20
    add     x2, sp, #80
    bl      SYM(mako_ethrpc_resolve_call_code)
    cbz     x0, .Leco_eoa_ok
    mov     x26, x0                         /* code_len */
    mov     x0, x19
    mov     x1, x20
    ldr     x2, [sp, #80]                   /* code_ptr */
    mov     x3, x26                         /* code_len */
    sub     x4, x21, x24                    /* exec_gas */
    bl      SYM(mako_ethrpc_setup_evm_frame)
    cbnz    x0, .Leco_rev_err
    ldr     x0, [x19, #ETHS_WORK_FRAME]
    ldr     x1, [x19, #ETHS_EVM_MAX_STEPS]
    bl      SYM(mako_evm_run)
    ldr     x1, [x19, #ETHS_WORK_FRAME]
    ldr     x2, [x1, #EVM_F_GAS_REM]
    ldr     x3, [x1, #EVM_F_STATUS]
    cmp     x2, x21
    csel    x2, x21, x2, hi
    sub     x4, x21, x2
    str     x4, [x22]
    str     x3, [x23]
    b       .Leco_rev_ok
.Leco_eoa_ok:
    ldr     x1, [x19, #ETHS_WORK_FRAME]
    stp     xzr, xzr, [x1, #EVM_F_OUT_OFF]
    str     x24, [x22]
    mov     x2, #EVM_STATUS_STOP
    str     x2, [x23]
.Leco_rev_ok:
    ldr     x0, [x19, #ETHS_DB]
    mov     x1, x25
    bl      SYM(mako_db_revert)
    mov     x0, #MAKO_OK
    b       .Leco_ret
.Leco_rev_err:
    mov     x26, x0
    ldr     x0, [x19, #ETHS_DB]
    mov     x1, x25
    bl      SYM(mako_db_revert)
    mov     x0, x26
    b       .Leco_ret
.Leco_oog:
    str     x21, [x22]
    mov     x2, #EVM_STATUS_OUT_OF_GAS
    str     x2, [x23]
    mov     x0, #MAKO_OK
.Leco_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_ethrpc_exec_call_once

/* 30. void mako_ethrpc_frame_out_slice(const EvmFrame *frame, const u8 **ptr_out, u64 *len_out).
 * Safely extracts bounded RETURN output slice from frame->mem_ptr + out_off. */
FN_BEGIN mako_ethrpc_frame_out_slice
    ldr     x3, [x0, #EVM_F_MEM_PTR]
    ldr     x4, [x0, #EVM_F_MEM_CAP]
    ldp     x5, x6, [x0, #EVM_F_OUT_OFF]    /* x5=out_off, x6=out_len */
    cbz     x3, .Lfos_empty
    cbz     x6, .Lfos_empty
    cmp     x5, x4
    b.hi    .Lfos_empty
    sub     x7, x4, x5
    cmp     x6, x7
    b.hi    .Lfos_empty
    add     x8, x3, x5
    str     x8, [x1]
    str     x6, [x2]
    ret
.Lfos_empty:
    str     xzr, [x1]
    str     xzr, [x2]
    ret
FN_END mako_ethrpc_frame_out_slice

/* 31. i64 mako_ethrpc_handle_call(MakoEthRpcServer *srv, const u8 *params, u64 plen,
 *                                 MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_call
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +0=cur, +8=off, +16=len, +24=gas_used, +32=status, +40=out_ptr, +48=out_len */
    sub     sp, sp, #64
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lhc_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lhc_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    ldp     x2, x3, [x19, #ETHS_SCRATCH]    /* scratch, scratch_cap */
    ldr     x4, [x19, #ETHS_WORK_CALL]
    bl      SYM(mako_ethrpc_parse_call_obj)
    cbnz    x0, .Lhc_inv
    /* Cap gas limit: (flags & GAS && gas != 0) ? min(gas, cap) : cap. */
    ldr     x1, [x19, #ETHS_WORK_CALL]
    ldr     x2, [x19, #ETHS_CALL_GAS_CAP]
    ldr     x3, [x1, #ETH_CALL_FLAGS]
    tbz     x3, #2, .Lhc_run
    ldr     x4, [x1, #ETH_CALL_GAS]
    cbz     x4, .Lhc_run
    cmp     x4, x2
    csel    x2, x4, x2, lo
.Lhc_run:
    mov     x0, x19
    add     x3, sp, #24
    add     x4, sp, #32
    bl      SYM(mako_ethrpc_exec_call_once)
    cbnz    x0, .Lhc_internal
    ldr     x5, [sp, #32]                   /* status */
    cmp     x5, #EVM_STATUS_STOP
    b.eq    .Lhc_empty
    cmp     x5, #EVM_STATUS_SELFDESTRUCT
    b.eq    .Lhc_empty
    cmp     x5, #EVM_STATUS_RETURN
    b.ne    .Lhc_revert
    ldr     x1, [x19, #ETHS_BLOCK_EVM_ARENA]
    cbz     x1, .Lhc_legacy_out
    mov     x0, x19
    add     x2, sp, #40
    add     x3, sp, #48
    bl      SYM(mako_ethrpc_bridge_out_slice)
    b       .Lhc_write_out
.Lhc_legacy_out:
    ldr     x0, [x19, #ETHS_WORK_FRAME]
    add     x1, sp, #40
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_frame_out_slice)
.Lhc_write_out:
    ldr     x2, [sp, #48]
    cbz     x2, .Lhc_empty
    mov     x0, x22
    ldr     x1, [sp, #40]
    bl      SYM(mako_ethrpc_write_hex_bytes)
    b       .Lhc_ret
.Lhc_empty:
    mov     x0, x22
    ADR_PAGE(x1, SYM(mako_ethrpc_s_empty_hex))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_empty_hex))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lhc_ret
.Lhc_revert:
    movn    x0, #0x7cff                     /* ETH_ERR_EXEC_REVERT (-32000) */
    b       .Lhc_ret
.Lhc_internal:
    movn    x0, #0x7f5a                     /* RPC_ERR_INTERNAL (-32603) */
    b       .Lhc_ret
.Lhc_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lhc_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_call

/* 32a. i64 mako_ethrpc_bsearch_gas(MakoEthRpcServer *srv, const MakoEthCallReq *call,
 *                                  u64 lo, u64 hi, u64 *gas_out) -> MAKO_OK or err.
 * Bounded 16-iteration binary search over [lo, hi] after checking hi succeeds. */
FN_BEGIN mako_ethrpc_bsearch_gas
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#0]=gas_used, [sp,#8]=status */
    sub     sp, sp, #16
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* call */
    mov     x21, x2                         /* lo */
    mov     x22, x3                         /* hi */
    mov     x23, x4                         /* gas_out */
    cmp     x22, x21
    b.lo    .Lbsg_revert
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    mov     x3, sp
    add     x4, sp, #8
    bl      SYM(mako_ethrpc_exec_call_once)
    cbnz    x0, .Lbsg_internal
    ldr     x5, [sp, #8]
    sub     x5, x5, #1
    cmp     x5, #2                          /* STOP(1) | RETURN(2) | SELFDESTRUCT(3) */
    b.hi    .Lbsg_revert
.Lbsg_init:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, sp
    add     x4, sp, #8
    bl      SYM(mako_ethrpc_exec_call_once)
    cbnz    x0, .Lbsg_internal
    ldr     x5, [sp, #8]
    sub     x5, x5, #1
    cmp     x5, #2
    b.hi    .Lbsg_init_loop
.Lbsg_lo_ok:
    mov     x22, x21
    b       .Lbsg_done
.Lbsg_init_loop:
    mov     x24, #0                         /* iter */
.Lbsg_loop:
    cmp     x24, #ETH_RPC_ESTIMATE_ITERS
    b.hs    .Lbsg_done
    cmp     x21, x22
    b.hs    .Lbsg_done
    sub     x6, x22, x21
    lsr     x6, x6, #1
    add     x25, x21, x6                    /* mid */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x25
    mov     x3, sp
    add     x4, sp, #8
    bl      SYM(mako_ethrpc_exec_call_once)
    cbnz    x0, .Lbsg_internal
    ldr     x5, [sp, #8]
    sub     x5, x5, #1
    cmp     x5, #2
    b.ls    .Lbsg_ok
    add     x21, x25, #1
    b       .Lbsg_next
.Lbsg_ok:
    mov     x22, x25
.Lbsg_next:
    add     x24, x24, #1
    b       .Lbsg_loop
.Lbsg_done:
    str     x22, [x23]
    mov     x0, #MAKO_OK
    b       .Lbsg_ret
.Lbsg_revert:
    movn    x0, #0x7cff                     /* ETH_ERR_EXEC_REVERT (-32000) */
    b       .Lbsg_ret
.Lbsg_internal:
    movn    x0, #0x7f5a                     /* RPC_ERR_INTERNAL (-32603) */
.Lbsg_ret:
    add     sp, sp, #16
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_bsearch_gas

/* 32b. i64 mako_ethrpc_handle_estimate_gas(MakoEthRpcServer *srv, const u8 *params,
 *                                          u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_estimate_gas
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* +0=cur, +8=off, +16=len, +24=est_gas */
    sub     sp, sp, #32
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* params */
    mov     x21, x2                         /* plen */
    mov     x22, x3                         /* out */
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lheg_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lheg_ret
    ldp     x3, x1, [sp, #8]
    add     x0, x20, x3
    ldp     x2, x3, [x19, #ETHS_SCRATCH]
    ldr     x4, [x19, #ETHS_WORK_CALL]
    bl      SYM(mako_ethrpc_parse_call_obj)
    cbnz    x0, .Lheg_inv
    ldr     x20, [x19, #ETHS_WORK_CALL]
    ldr     x0, [x20, #ETH_CALL_DATA_PTR]
    ldr     x1, [x20, #ETH_CALL_DATA_LEN]
    ldr     x5, [x20, #ETH_CALL_FLAGS]
    ubfx    x2, x5, #1, #1
    eor     x2, x2, #1
    ldr     x3, [x19, #ETHS_SPEC_ID]
    bl      SYM(mako_ethrpc_calc_intrinsic)
    mov     x23, x0                         /* lo */
    ldr     x24, [x19, #ETHS_CALL_GAS_CAP]  /* hi */
    ldr     x3, [x20, #ETH_CALL_FLAGS]
    tbz     x3, #2, .Lheg_bs
    ldr     x4, [x20, #ETH_CALL_GAS]
    cbz     x4, .Lheg_bs
    cmp     x4, x24
    csel    x24, x4, x24, lo
.Lheg_bs:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    mov     x3, x24
    add     x4, sp, #24
    bl      SYM(mako_ethrpc_bsearch_gas)
    cbnz    x0, .Lheg_ret
    mov     x0, x22
    ldr     x1, [sp, #24]
    bl      SYM(mako_json_w_hex_u64)
    b       .Lheg_ret
.Lheg_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lheg_ret:
    add     sp, sp, #32
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_estimate_gas

/* 33. i64 mako_ethrpc_recover_tx_sender(const MakoTx *tx, u64 chain_id, u8 *tmp_buf,
 *                                       u64 tmp_cap, u8 sender_out[20]) -> MAKO_OK or err.
 * Recovers EIP-2 low-s normalized secp256k1 sender using caller scratch tmp_buf (>= 256B). */
FN_BEGIN mako_ethrpc_recover_tx_sender
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* +64..95=digest[32], +96..127=r_be[32], +128..159=s_be[32] */
    mov     x19, x0                         /* tx */
    mov     x20, x2                         /* tmp_buf */
    mov     x21, x3                         /* tmp_cap */
    mov     x22, x4                         /* sender_out */
    cmp     x21, #256
    b.lo    .Lrts_bounds
    ldr     x0, [x19, #TX_TYPE]
    ldr     x1, [x19, #TX_V]
    bl      SYM(mako_block_extract_recid)
    tbnz    x0, #63, .Lrts_ret
    mov     x23, x0                         /* recid */
    lsr     x3, x21, #1                     /* half */
    add     x4, x20, x3                     /* rbuf */
    mov     x5, x3
    mov     x2, x20                         /* fbuf */
    add     x0, sp, #64                     /* digest */
    mov     x1, x19
    bl      SYM(mako_tx_signing_hash)
    cbnz    x0, .Lrts_ret
    add     x0, sp, #96
    add     x1, x19, #TX_SIG_R
    bl      SYM(mako_u256_to_be)
    add     x0, sp, #128
    add     x1, x19, #TX_SIG_S
    bl      SYM(mako_u256_to_be)
    mov     x0, x22
    add     x1, sp, #64
    add     x2, sp, #96
    add     x3, sp, #128
    mov     x4, x23
    mov     x5, #1                          /* enforce EIP-2 low-s */
    bl      SYM(mako_secp_ecrecover_raw)
    cbz     x0, .Lrts_crypto
    mov     x0, #MAKO_OK
    b       .Lrts_ret
.Lrts_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lrts_ret
.Lrts_crypto:
    mov     x0, #MAKO_ERR_CRYPTO
.Lrts_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_ethrpc_recover_tx_sender

/* 34a. u64 mako_ethrpc_persist_raw_tx(MakoEthRpcServer *srv, const u8 *raw_ptr, u64 raw_len)
 *        -> offset tx_id (0 when arena unbound or full). */
FN_BEGIN mako_ethrpc_persist_raw_tx
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* srv */
    mov     x20, x2                         /* raw_len */
    ldp     x3, x4, [x19, #ETHS_TX_ARENA]   /* arena, cap */
    ldr     x21, [x19, #ETHS_TX_ARENA_USED]
    cbz     x3, .Lprt_zero
    cmp     x21, x4
    b.hi    .Lprt_zero
    sub     x5, x4, x21
    cmp     x20, x5
    b.hi    .Lprt_zero
    add     x0, x3, x21
    bl      SYM(mako_http_copy_bytes)
    add     x5, x21, x20
    str     x5, [x19, #ETHS_TX_ARENA_USED]
    mov     x0, x21
    b       .Lprt_ret
.Lprt_zero:
    mov     x0, #0
.Lprt_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_persist_raw_tx

/* 34b. i64 mako_ethrpc_admit_raw_tx(MakoEthRpcServer *srv, const u8 *raw_ptr, u64 raw_len,
 *                                   u8 *rlp_tmp, u64 rlp_tmp_cap, u8 tx_hash_out[32])
 *        -> MAKO_OK or err. Decodes, validates, recovers sender, and inserts into txpool. */
FN_BEGIN mako_ethrpc_admit_raw_tx
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* +0..31=sender[20], +32..95=MakoPoolTx(64B) */
    sub     sp, sp, #96
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* raw_ptr */
    mov     x21, x2                         /* raw_len */
    mov     x22, x3                         /* rlp_tmp */
    mov     x23, x4                         /* rlp_tmp_cap */
    mov     x24, x5                         /* tx_hash_out */
    ldr     x25, [x19, #ETHS_WORK_TX]
    mov     x0, x25
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lart_ret
    ldr     x1, [x25, #TX_TYPE]
    cmp     x1, #MAKO_TX_DEPOSIT
    b.eq    .Lart_inv
    ldr     x2, [x25, #TX_FLAGS]
    tbz     x2, #1, .Lart_gas               /* TX_FLAGS_HAS_CHAIN_ID */
    ldr     x3, [x25, #TX_CHAIN_ID]
    ldr     x4, [x19, #ETHS_CHAIN_ID]
    cmp     x3, x4
    b.ne    .Lart_inv
.Lart_gas:
    ldp     x0, x1, [x25, #TX_INPUT]
    ldr     x2, [x25, #TX_GAS_LIMIT]
    ldr     x5, [x25, #TX_FLAGS]
    ubfx    x3, x5, #0, #1                  /* has_to */
    eor     x3, x3, #1                      /* is_create */
    ldr     x6, [x19, #ETHS_SPEC_ID]
    cmp     x6, #EVM_SPEC_ISTHMUS
    cset    x4, hs                          /* is_prague */
    bl      SYM(mako_txpool_validate_intrinsic_gas)
    cbnz    x0, .Lart_ret
    mov     x0, x25
    ldr     x1, [x19, #ETHS_CHAIN_ID]
    mov     x2, x22
    mov     x3, x23
    mov     x4, sp
    bl      SYM(mako_ethrpc_recover_tx_sender)
    cbnz    x0, .Lart_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ethrpc_persist_raw_tx)
    mov     x26, x0                         /* tx_id */
    ldr     x6, [x19, #ETHS_TXPOOL]
    cbz     x6, .Lart_hash
    add     x0, sp, #32
    mov     x1, x25
    mov     x2, sp
    mov     x3, x26
    bl      SYM(mako_block_build_ptx)
    ldr     x0, [x19, #ETHS_TXPOOL]
    add     x1, sp, #32
    bl      SYM(mako_txpool_insert)
    cbnz    x0, .Lart_ret
.Lart_hash:
    mov     x0, x24
    add     x1, x25, #TX_HASH
    bl      SYM(mako_db_copy32)
    mov     x0, #MAKO_OK
    b       .Lart_ret
.Lart_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lart_ret:
    add     sp, sp, #96
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_admit_raw_tx

/* 35. i64 mako_ethrpc_handle_send_raw_tx(MakoEthRpcServer *srv, const u8 *params,
 *                                        u64 plen, MakoJsonWriter *out) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_handle_send_raw_tx
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* +0=cur, +8=off, +16=len, +32..63=tx_hash[32] */
    sub     sp, sp, #64
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* params */
    mov     x21, x2                         /* plen */
    mov     x22, x3                         /* out */
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    bl      SYM(mako_ethrpc_param_open)
    cbnz    x0, .Lsrt_ret
    mov     x0, x20
    mov     x1, x21
    mov     x2, sp
    add     x3, sp, #8
    add     x4, sp, #16
    bl      SYM(mako_ethrpc_param_req)
    cbnz    x0, .Lsrt_ret
    /* Split srv->scratch in half: lower half = raw tx bytes, upper half = RLP signing scratch. */
    ldp     x2, x3, [x19, #ETHS_SCRATCH]
    lsr     x3, x3, #1                      /* half_cap */
    ldp     x4, x1, [sp, #8]
    add     x0, x20, x4
    bl      SYM(mako_exec_eng_parse_hex_bytes_q)
    tbnz    x0, #63, .Lsrt_inv
    cbz     x0, .Lsrt_inv
    mov     x2, x0                          /* raw_len */
    ldp     x1, x4, [x19, #ETHS_SCRATCH]
    lsr     x5, x4, #1
    add     x3, x1, x5                      /* rlp_tmp = scratch + half */
    sub     x4, x4, x5                      /* rlp_tmp_cap */
    mov     x0, x19
    add     x5, sp, #32                     /* tx_hash_out */
    bl      SYM(mako_ethrpc_admit_raw_tx)
    cbnz    x0, .Lsrt_tx_err
    mov     x0, x22
    add     x1, sp, #32
    mov     x2, #32
    bl      SYM(mako_ethrpc_write_hex_bytes)
    b       .Lsrt_ret
.Lsrt_tx_err:
    movn    x0, #0x7cff                     /* ETH_ERR_EXEC_REVERT (-32000) */
    b       .Lsrt_ret
.Lsrt_inv:
    movn    x0, #0x7f59                     /* RPC_ERR_INVALID_PARAMS (-32602) */
.Lsrt_ret:
    add     sp, sp, #64
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_handle_send_raw_tx

/* ============================================================================
 * Group H — Top-Level JSON-RPC 2.0 Dispatcher & HTTP/1.1 POST Server
 * ============================================================================ */

/* 36. i64 mako_ethrpc_dispatch_lo(MakoEthRpcServer *srv, u64 mid, const u8 *params, u64 plen,
 *                                 MakoJsonWriter *out) -> MAKO_OK or err. Handles MID 1..8. */
FN_BEGIN mako_ethrpc_dispatch_lo
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #ETH_MID_BLOCK_NUMBER
    b.ls    .Ldl_meta                       /* 1, 2 */
    cmp     x1, #ETH_MID_GET_BLK_BY_NUM
    b.eq    .Ldl_blk_num
    cmp     x1, #ETH_MID_GET_BLK_BY_HASH
    b.eq    .Ldl_blk_hash
    cmp     x1, #ETH_MID_GET_BALANCE
    b.eq    .Ldl_bal
    cmp     x1, #ETH_MID_GET_TX_COUNT
    b.eq    .Ldl_txc
    cmp     x1, #ETH_MID_GET_CODE
    b.eq    .Ldl_code
    /* ETH_MID_GET_STORAGE_AT (8) */
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_storage_at)
    b       .Ldl_ret
.Ldl_meta:
    mov     x2, x4
    bl      SYM(mako_ethrpc_handle_chain_meta)
    b       .Ldl_ret
.Ldl_blk_num:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_block_by_num)
    b       .Ldl_ret
.Ldl_blk_hash:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_block_by_hash)
    b       .Ldl_ret
.Ldl_bal:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_balance)
    b       .Ldl_ret
.Ldl_txc:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_tx_count)
    b       .Ldl_ret
.Ldl_code:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_code)
.Ldl_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_dispatch_lo

/* 37. i64 mako_ethrpc_dispatch_hi(MakoEthRpcServer *srv, u64 mid, const u8 *params, u64 plen,
 *                                 MakoJsonWriter *out) -> MAKO_OK or err. Handles MID 9..16. */
FN_BEGIN mako_ethrpc_dispatch_hi
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cmp     x1, #ETH_MID_GAS_PRICE
    b.hs    .Ldh_meta                       /* 13..16 */
    cmp     x1, #ETH_MID_CALL
    b.eq    .Ldh_call
    cmp     x1, #ETH_MID_ESTIMATE_GAS
    b.eq    .Ldh_est
    cmp     x1, #ETH_MID_SEND_RAW_TX
    b.eq    .Ldh_send
    /* ETH_MID_GET_TX_RECEIPT (12) */
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_get_receipt)
    b       .Ldh_ret
.Ldh_meta:
    mov     x2, x4
    bl      SYM(mako_ethrpc_handle_chain_meta)
    b       .Ldh_ret
.Ldh_call:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_call)
    b       .Ldh_ret
.Ldh_est:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_estimate_gas)
    b       .Ldh_ret
.Ldh_send:
    mov     x1, x2
    mov     x2, x3
    mov     x3, x4
    bl      SYM(mako_ethrpc_handle_send_raw_tx)
.Ldh_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_dispatch_hi

/* 38. i64 mako_ethrpc_dispatch(MakoEthRpcServer *srv, u64 mid, const u8 *req_buf, u64 req_len,
 *                              const MakoRpcReq *req, MakoJsonWriter *res_w) -> MAKO_OK or err. */
FN_BEGIN mako_ethrpc_dispatch
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    cbz     x1, .Ldsp_nf
    cmp     x1, #ETH_MID_NET_VERSION
    b.hi    .Ldsp_nf
    ldr     x6, [x4, #RPC_REQ_FLAGS]
    ldp     x7, x8, [x4, #RPC_REQ_PARAMS_OFF]
    tst     x6, #RPC_FLAG_HAS_PARAMS
    csel    x8, x8, xzr, ne                 /* plen = has_params ? params_len : 0 */
    add     x7, x2, x7                      /* params_ptr */
    mov     x2, x7
    mov     x3, x8
    mov     x4, x5
    cmp     x1, #ETH_MID_GET_STORAGE_AT
    b.hi    .Ldsp_hi
    bl      SYM(mako_ethrpc_dispatch_lo)
    b       .Ldsp_ret
.Ldsp_hi:
    bl      SYM(mako_ethrpc_dispatch_hi)
    b       .Ldsp_ret
.Ldsp_nf:
    movn    x0, #0x7f58                     /* RPC_ERR_METHOD_NOT_FOUND (-32601) */
.Ldsp_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_dispatch

/* 39. i64 mako_ethrpc_handle_rpc(MakoEthRpcServer *srv, const u8 *req_buf, u64 req_len,
 *                                u8 *resp_buf, u64 resp_cap, u8 *res_tmp, u64 res_tmp_cap)
 *       -> resp_len (>= 0) or negative MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ethrpc_handle_rpc
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#0..63]=MakoRpcReq, [sp,#64..87]=resp_w, [sp,#88..111]=res_w */
    sub     sp, sp, #112
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* req_buf */
    mov     x21, x2                         /* req_len */
    mov     x22, x5                         /* res_tmp */
    mov     x23, x6                         /* res_tmp_cap */
    add     x0, sp, #64
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_json_w_init)
    add     x0, sp, #88
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    mov     x3, sp
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Lhrpc_err_noid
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
    cbz     x0, .Lhrpc_m_nf
    mov     x1, x0                          /* mid */
    mov     x0, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, sp
    add     x5, sp, #88
    bl      SYM(mako_ethrpc_dispatch)
    cbnz    x0, .Lhrpc_err_id
    add     x0, sp, #64
    mov     x1, x24
    mov     x2, x25
    mov     x3, x22
    ldr     x4, [sp, #(88 + JSON_W_LEN)]
    bl      SYM(mako_rpc_write_result)
    b       .Lhrpc_fin
.Lhrpc_m_nf:
    movn    x0, #0x7f58                     /* RPC_ERR_METHOD_NOT_FOUND */
.Lhrpc_err_id:
    mov     x3, x0
    add     x0, sp, #64
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_rpc_write_error)
    b       .Lhrpc_fin
.Lhrpc_err_noid:
    mov     x3, x0
    add     x0, sp, #64
    mov     x1, #0
    mov     x2, #0
    bl      SYM(mako_rpc_write_error)
.Lhrpc_fin:
    cbnz    x0, .Lhrpc_ret
    ldr     x0, [sp, #(64 + JSON_W_LEN)]
.Lhrpc_ret:
    add     sp, sp, #112
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_handle_rpc

/* 40. i64 mako_ethrpc_handle_http(MakoEthRpcServer *srv, const u8 *raw_req, u64 raw_len,
 *                                 u8 *http_out, u64 http_cap, u8 *tmp_buf, u64 tmp_cap)
 *       -> http_len (>= 0) or negative error (MAKO_ERR_NOT_FOUND = incomplete request). */
FN_BEGIN mako_ethrpc_handle_http
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#0..79]=MakoHttpReq */
    sub     sp, sp, #80
    mov     x19, x0                         /* srv */
    mov     x20, x1                         /* raw_req */
    mov     x21, x3                         /* http_out */
    mov     x22, x4                         /* http_cap */
    mov     x23, x5                         /* tmp_buf */
    mov     x24, x6                         /* tmp_cap */
    mov     x0, x20
    mov     x1, x2
    mov     x2, sp
    bl      SYM(mako_http_parse_request)
    cmn     x0, #13                         /* MAKO_ERR_NOT_FOUND */
    b.eq    .Lhhttp_ret
    cbnz    x0, .Lhhttp_400
    ldr     x1, [sp, #HTTP_REQ_METHOD]
    cmp     x1, #HTTP_METHOD_POST
    b.ne    .Lhhttp_405
    lsr     x25, x24, #1                    /* split tmp_buf into resp_json | res_tmp */
    mov     x0, x19
    ldp     x1, x2, [sp, #HTTP_REQ_BODY_OFF]
    add     x1, x20, x1
    mov     x3, x23
    mov     x4, x25
    add     x5, x23, x25
    sub     x6, x24, x25
    bl      SYM(mako_ethrpc_handle_rpc)
    tbnz    x0, #63, .Lhhttp_ret
    mov     x4, x0                          /* json_len */
    mov     x0, x21
    mov     x1, x22
    mov     x2, #200
    mov     x3, x23
    bl      SYM(mako_http_write_response)
    b       .Lhhttp_ret
.Lhhttp_400:
    mov     x0, x21
    mov     x1, x22
    mov     x2, #400
    ADR_PAGE(x3, SYM(mako_ethrpc_s_http_bad))
    ADD_PAGEOFF(x3, SYM(mako_ethrpc_s_http_bad))
    mov     x4, #23
    bl      SYM(mako_http_write_response)
    b       .Lhhttp_ret
.Lhhttp_405:
    mov     x0, x21
    mov     x1, x22
    mov     x2, #405
    ADR_PAGE(x3, SYM(mako_ethrpc_s_http_mna))
    ADD_PAGEOFF(x3, SYM(mako_ethrpc_s_http_mna))
    mov     x4, #30
    bl      SYM(mako_http_write_response)
.Lhhttp_ret:
    add     sp, sp, #80
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_handle_http
