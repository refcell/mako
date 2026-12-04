/* Live Engine-to-EthRpc Phase-2 Extension Wiring & Block/Tx/Receipt/Log Sync
 * (pure AArch64 assembly, zero heap allocation, TigerStyle bounded loops).
 *
 * Bridges executed Engine API blocks (`newPayloadV3/V4`) into the live JSON-RPC server:
 *   - Binds `MakoEthRpcExt` (logs, log data, EIP-1186 MPT proof buffers, peer count),
 *   - Computes canonical Keccak-256 transaction hashes & block size for committed payloads,
 *   - Decodes EIP-2718 receipts & transactions (including OP Stack deposits and CREATE addrs),
 *   - Mirrors receipts (`eth_getTransactionReceipt`) and EVM logs (`eth_getLogs`) live. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../engine/engine.inc"
#include "../rpc/rpc.inc"
#include "runtime.inc"

.text

/* 1. void mako_node_bind_rpc_ext(u8 *arena).
 * Initializes MakoEthRpcExt logs + EIP-1186 proof scratch and binds it onto CAR_RPC_SRV. */
FN_BEGIN mako_node_bind_rpc_ext
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0                         /* arena */
    CAR_PTR x0, x19, CAR_RPC_EXT
    CAR_PTR x1, x19, CAR_RPC_LOGS
    mov     x2, #CAR_RPC_LOGS_CAP
    CAR_PTR x3, x19, CAR_RPC_LOG_DATA
    mov     x4, #CAR_RPC_LOG_DATA_CAP
    bl      SYM(mako_ethrpc_ext_init)
    CAR_PTR x0, x19, CAR_RPC_EXT
    CAR_PTR x1, x19, CAR_ENG_SR
    CAR_PTR x2, x19, CAR_RPC_PROOF_NODES
    mov     x3, #CAR_RPC_PROOF_NODES_CAP
    CAR_PTR x4, x19, CAR_RPC_PROOF_ARENA
    mov     x5, #CAR_RPC_PROOF_ARENA_CAP
    bl      SYM(mako_ethrpc_ext_bind_proof)
    add     x0, x19, #CAR_RPC_SRV
    CAR_PTR x1, x19, CAR_RPC_EXT
    bl      SYM(mako_ethrpc_bind_ext)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_node_bind_rpc_ext

/* 2. u64 mako_node_eng_last_tx_cnt(const MakoEngineServer *eng) -> tx_cnt (<= ENG_MAX_TXS). */
FN_BEGIN mako_node_eng_last_tx_cnt
    ldp     x1, x2, [x0, #ENGS_WORK_TX_SLICES]  /* x1=work_txs, x2=work_tx_cap */
    ldr     x3, [x0, #ENGS_RCPT_SLICES]
    ldr     x4, [x0, #ENGS_LAST_TX_CNT]
    cbz     x1, .Lnltc_zero
    cbz     x3, .Lnltc_zero
    cmp     x4, x2
    b.hi    .Lnltc_zero
    cmp     x4, #NODE_SYNC_MAX_TXS
    b.hi    .Lnltc_zero
    mov     x0, x4
    ret
.Lnltc_zero:
    mov     x0, #0
    ret
FN_END mako_node_eng_last_tx_cnt

/* 3. i64 mako_node_eng_work_tx_at(const MakoEngineServer *eng, u64 idx, Slice *out)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_node_eng_work_tx_at
    ldp     x3, x4, [x0, #ENGS_WORK_TX_SLICES]  /* x3=ptr, x4=cap */
    cbz     x3, .Lnwta_oob
    cmp     x1, x4
    b.hs    .Lnwta_oob
    cmp     x1, #NODE_SYNC_MAX_TXS
    b.hs    .Lnwta_oob
    add     x3, x3, x1, lsl #4
    ldp     x5, x6, [x3]
    stp     x5, x6, [x2]
    mov     x0, #MAKO_OK
    ret
.Lnwta_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_node_eng_work_tx_at

/* 4. i64 mako_node_eng_rcpt_at(const MakoEngineServer *eng, u64 idx, Slice *out)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_node_eng_rcpt_at
    ldr     x3, [x0, #ENGS_RCPT_SLICES]
    ldr     x4, [x0, #ENGS_WORK_TX_CAP]
    cbz     x3, .Lnra_oob
    cmp     x1, x4
    b.hs    .Lnra_oob
    cmp     x1, #NODE_SYNC_MAX_TXS
    b.hs    .Lnra_oob
    add     x3, x3, x1, lsl #4
    ldp     x5, x6, [x3]
    stp     x5, x6, [x2]
    mov     x0, #MAKO_OK
    ret
.Lnra_oob:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_node_eng_rcpt_at

/* 5. u64 mako_node_hash_eng_txs(const MakoEngineServer *eng, u64 tx_cnt, u8 *out_hashes)
 *      -> approximate block size (512 + sum(tx_len)). Computes keccak256 for each tx. */
FN_BEGIN mako_node_hash_eng_txs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..79] = Slice s */
    mov     x19, x0                         /* eng */
    mov     x20, x2                         /* out_hashes */
    mov     x9, #NODE_SYNC_MAX_TXS
    cmp     x1, x9
    csel    x21, x1, x9, lo                 /* n = min(tx_cnt, NODE_SYNC_MAX_TXS) */
    mov     x22, #0                         /* i */
    mov     x23, #512                       /* block_size */
.Lnhet_loop:
    cmp     x22, x21
    b.hs    .Lnhet_done
    mov     x0, x19
    mov     x1, x22
    add     x2, sp, #64
    bl      SYM(mako_node_eng_work_tx_at)
    cbnz    x0, .Lnhet_done
    add     x0, x20, x22, lsl #5
    ldp     x1, x2, [sp, #64]
    cmp     x1, #0
    csel    x2, x2, xzr, ne
    add     x23, x23, x2
    bl      SYM(mako_keccak256)
    add     x22, x22, #1
    b       .Lnhet_loop
.Lnhet_done:
    mov     x0, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_node_hash_eng_txs

/* 6. i64 mako_node_eng_recover_sender(u8 out_from[20], const MakoTx *tx,
 *                                     const MakoEngineServer *eng) -> MAKO_OK or err. */
FN_BEGIN mako_node_eng_recover_sender
    ldr     x3, [x2, #ENGS_PSCR]
    cbz     x3, .Lners_inv
    ldr     x2, [x2, #ENGS_CHAIN_ID]
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_block_recover_sender)
    ldp     x29, x30, [sp], #16
    ret
.Lners_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_node_eng_recover_sender

/* 7. u64 mako_node_sync_rcpt_logs(MakoEthRpcServer *rpc, const MakoReceipt *rcpt,
 *                                 const MakoEngineBlock *eblk, const u8 tx_hash[32],
 *                                 u64 tx_idx, u64 *log_idx_io) -> synced count (<= 32). */
FN_BEGIN mako_node_sync_rcpt_logs
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#0..15]=cur(Slice), [sp,#16..287]=rec(272B), [sp,#288]=tx_idx, [sp,#296]=log_idx_io */
    sub     sp, sp, #304
    mov     x19, x0                         /* rpc */
    mov     x20, x2                         /* eblk */
    mov     x21, x3                         /* tx_hash */
    mov     x22, #0                         /* synced */
    mov     x23, x4                         /* tx_idx */
    mov     x24, x5                         /* log_idx_io */
    ldp     x8, x9, [x1, #RECEIPT_LOGS]
    stp     x8, x9, [sp]
.Lnsrl_loop:
    cmp     x22, #CAR_RPC_LOGS_CAP
    b.hs    .Lnsrl_done
    ldr     x9, [sp, #8]
    cbz     x9, .Lnsrl_done
    add     x0, sp, #16
    mov     x1, #ETH_LOG_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #16                     /* &rec.log (offset 0) */
    mov     x1, sp                          /* &cur */
    bl      SYM(mako_log_decode)
    cbnz    x0, .Lnsrl_done
    add     x0, sp, #(16 + ETH_LOG_BLK_HASH)
    add     x1, x20, #ENGBLK_HASH
    bl      SYM(mako_db_copy32)
    add     x0, sp, #(16 + ETH_LOG_TX_HASH)
    mov     x1, x21
    bl      SYM(mako_db_copy32)
    ldr     x8, [x20, #HDR_NUMBER]
    str     x8, [sp, #(16 + ETH_LOG_BLK_NUM)]
    str     x23, [sp, #(16 + ETH_LOG_TX_INDEX)]
    ldr     x9, [x24]
    str     x9, [sp, #(16 + ETH_LOG_LOG_INDEX)]
    mov     x8, #ETH_LOG_F_VALID
    str     x8, [sp, #(16 + ETH_LOG_FLAGS)]
    mov     x0, x19
    add     x1, sp, #16
    bl      SYM(mako_ethrpc_store_log)
    tbnz    x0, #63, .Lnsrl_done
    ldr     x9, [x24]
    add     x9, x9, #1
    str     x9, [x24]
    add     x22, x22, #1
    b       .Lnsrl_loop
.Lnsrl_done:
    mov     x0, x22
    add     sp, sp, #304
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_node_sync_rcpt_logs

/* 8. void mako_node_fill_rcpt_addrs(MakoEthReceiptRec *out, const MakoReceipt *rcpt,
 *                                   const MakoTx *tx, const MakoEngineServer *eng).
 * Sets ETH_RCPT_FROM, ETH_RCPT_TO (CALL) or ETH_RCPT_CONTRACT (CREATE), and ETH_RCPT_FLAGS. */
FN_BEGIN mako_node_fill_rcpt_addrs
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* rcpt */
    mov     x21, x2                         /* tx */
    mov     x22, x3                         /* eng */
    ldr     x8, [x21, #TX_TYPE]
    cmp     x8, #MAKO_TX_DEPOSIT
    b.ne    .Lnfra_sig
    add     x0, x19, #ETH_RCPT_FROM
    add     x1, x21, #TX_FROM
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    b       .Lnfra_to
.Lnfra_sig:
    add     x0, x19, #ETH_RCPT_FROM
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_node_eng_recover_sender)
.Lnfra_to:
    ldr     x8, [x21, #TX_FLAGS]
    tbz     x8, #0, .Lnfra_create           /* TX_FLAGS_HAS_TO (bit 0) */
    add     x0, x19, #ETH_RCPT_TO
    add     x1, x21, #TX_TO
    mov     x2, #20
    bl      SYM(mako_bytes_copy)
    mov     x8, #(ETH_RCPT_F_VALID | ETH_RCPT_F_HAS_TO)
    b       .Lnfra_done
.Lnfra_create:
    ldr     x9, [x21, #TX_NONCE]
    ldr     x10, [x21, #TX_TYPE]
    cmp     x10, #MAKO_TX_DEPOSIT
    b.ne    .Lnfra_addr
    ldr     x10, [x20, #RECEIPT_FLAGS]
    tbz     x10, #1, .Lnfra_addr            /* RECEIPT_FLAG_DEP_NONCE (bit 1) */
    ldr     x9, [x20, #RECEIPT_DEP_NONCE]
.Lnfra_addr:
    add     x0, x19, #ETH_RCPT_FROM
    mov     x1, x9
    add     x2, x19, #ETH_RCPT_CONTRACT
    bl      SYM(mako_evm_create_addr)
    mov     x8, #(ETH_RCPT_F_VALID | ETH_RCPT_F_HAS_CONTRACT)
.Lnfra_done:
    str     x8, [x19, #ETH_RCPT_FLAGS]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_node_fill_rcpt_addrs

/* 9. void mako_node_fill_eth_rcpt_rec(MakoEthReceiptRec *out, const MakoReceipt *rcpt,
 *      const MakoTx *tx, const MakoEngineBlock *eblk, const u8 tx_hash[32],
 *      u64 tx_idx, u64 prev_cum_gas, const MakoEngineServer *eng). */
FN_BEGIN mako_node_fill_eth_rcpt_rec
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80]=eng, [sp,#88]=eff_price */
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* rcpt */
    mov     x21, x2                         /* tx */
    mov     x22, x3                         /* eblk */
    mov     x23, x4                         /* tx_hash */
    mov     x24, x5                         /* tx_idx */
    mov     x25, x6                         /* prev_cum_gas */
    str     x7, [sp, #80]                   /* eng */
    mov     x1, #ETH_RCPT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x19                         /* ETH_RCPT_TX_HASH = 0 */
    mov     x1, x23
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ETH_RCPT_BLK_HASH
    add     x1, x22, #ENGBLK_HASH
    bl      SYM(mako_db_copy32)
    ldr     x8, [x22, #HDR_NUMBER]
    stp     x8, x24, [x19, #ETH_RCPT_BLK_NUM]
    ldr     x9, [x20, #RECEIPT_CUM_GAS]
    cmp     x9, x25
    sub     x10, x9, x25
    csel    x10, x10, xzr, hs               /* gas_used */
    stp     x10, x9, [x19, #ETH_RCPT_GAS_USED]
    str     xzr, [sp, #88]
    add     x0, sp, #88
    ldr     x1, [x21, #TX_TYPE]
    ldr     x2, [x21, #TX_MAX_FEE]
    ldr     x3, [x21, #TX_MAX_PRIO_FEE]
    ldr     x4, [x22, #HDR_BASE_FEE]
    bl      SYM(mako_renv_effective_gas_price)
    ldr     x8, [sp, #88]
    cmp     x0, #0
    csel    x8, x8, xzr, eq
    str     x8, [x19, #ETH_RCPT_EFF_GAS_PRICE]
    ldr     x8, [x20, #RECEIPT_STATUS]
    ldr     x9, [x20, #RECEIPT_TX_TYPE]
    stp     x8, x9, [x19, #ETH_RCPT_STATUS]
    add     x0, x19, #ETH_RCPT_BLOOM
    add     x1, x20, #RECEIPT_BLOOM
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldr     x3, [sp, #80]
    bl      SYM(mako_node_fill_rcpt_addrs)
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_node_fill_eth_rcpt_rec

/* 10. i64 mako_node_sync_one_tx_rcpt(MakoEthRpcServer *rpc, const MakoEngineServer *eng,
 *       const MakoEngineBlock *eblk, const u8 tx_hash[32], u64 tx_idx,
 *       u64 *cum_gas_io, u64 *log_idx_io) -> MAKO_OK or negative error. */
FN_BEGIN mako_node_sync_one_tx_rcpt
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#0..15]=tx_sl, [sp,#16..31]=rcpt_sl, [sp,#32..351]=rcpt(320B),
     * [sp,#352..735]=tx(384B), [sp,#736..1215]=erec(480B) */
    sub     sp, sp, #1216
    mov     x19, x0                         /* rpc */
    mov     x20, x1                         /* eng */
    mov     x21, x2                         /* eblk */
    mov     x22, x3                         /* tx_hash */
    mov     x23, x4                         /* tx_idx */
    mov     x24, x5                         /* cum_gas_io */
    mov     x25, x6                         /* log_idx_io */
    mov     x0, x20
    mov     x1, x23
    mov     x2, sp
    bl      SYM(mako_node_eng_work_tx_at)
    cbnz    x0, .Lnsotr_ret
    mov     x0, x20
    mov     x1, x23
    add     x2, sp, #16
    bl      SYM(mako_node_eng_rcpt_at)
    cbnz    x0, .Lnsotr_ret
    ldp     x1, x2, [sp, #16]
    cbz     x1, .Lnsotr_inv
    add     x0, sp, #32
    bl      SYM(mako_receipt_decode)
    cbnz    x0, .Lnsotr_ret
    ldp     x1, x2, [sp]
    cbz     x1, .Lnsotr_inv
    add     x0, sp, #352
    bl      SYM(mako_tx_decode)
    cbnz    x0, .Lnsotr_ret
    ldr     x6, [x24]                       /* prev_cum_gas */
    ldr     x9, [sp, #(32 + RECEIPT_CUM_GAS)]
    str     x9, [x24]
    add     x0, sp, #736
    add     x1, sp, #32
    add     x2, sp, #352
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x7, x20
    bl      SYM(mako_node_fill_eth_rcpt_rec)
    mov     x0, x19
    add     x1, sp, #736
    bl      SYM(mako_ethrpc_store_receipt)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x25
    bl      SYM(mako_node_sync_rcpt_logs)
    mov     x0, #MAKO_OK
    b       .Lnsotr_ret
.Lnsotr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lnsotr_ret:
    add     sp, sp, #1216
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_node_sync_one_tx_rcpt

/* 11. i64 mako_node_sync_block_with_txs(const MakoEngineServer *eng, MakoEthRpcServer *rpc,
 *       const MakoEngineBlock *eblk, u64 tx_cnt) -> MAKO_OK or negative error. */
FN_BEGIN mako_node_sync_block_with_txs
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#0..511]=tx_hashes[16][32], [sp,#512]=cum_gas, [sp,#520]=log_idx */
    sub     sp, sp, #528
    mov     x19, x0                         /* eng */
    mov     x20, x1                         /* rpc */
    mov     x21, x2                         /* eblk */
    mov     x9, #NODE_SYNC_MAX_TXS
    cmp     x3, x9
    csel    x22, x3, x9, lo                 /* n = min(tx_cnt, NODE_SYNC_MAX_TXS) */
    mov     x0, x19
    mov     x1, x22
    mov     x2, sp
    bl      SYM(mako_node_hash_eng_txs)
    mov     x5, x0                          /* block_size */
    mov     x0, x20
    mov     x1, x21                         /* eblk + ENGBLK_HDR (0) */
    add     x2, x21, #ENGBLK_HASH
    mov     x3, sp
    mov     x4, x22
    bl      SYM(mako_ethrpc_store_block)
    cmp     x0, #0
    b.lt    .Lnsbwt_ret
    str     xzr, [sp, #512]
    str     xzr, [sp, #520]
    mov     x23, #0                         /* i */
.Lnsbwt_loop:
    cmp     x23, x22
    b.hs    .Lnsbwt_ok
    mov     x0, x20
    mov     x1, x19
    mov     x2, x21
    mov     x9, sp
    add     x3, x9, x23, lsl #5
    mov     x4, x23
    add     x5, sp, #512
    add     x6, sp, #520
    bl      SYM(mako_node_sync_one_tx_rcpt)
    add     x23, x23, #1
    b       .Lnsbwt_loop
.Lnsbwt_ok:
    mov     x0, #MAKO_OK
.Lnsbwt_ret:
    add     sp, sp, #528
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_node_sync_block_with_txs

/* 12. i64 mako_node_sync_eng_block_ex(const MakoEngineServer *eng, MakoEthRpcServer *rpc,
 *       const MakoEngineBlock *eblk, u64 is_latest) -> MAKO_OK or negative error. */
FN_BEGIN mako_node_sync_eng_block_ex
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* eng */
    mov     x20, x1                         /* rpc */
    mov     x21, x2                         /* eblk */
    mov     x22, x3                         /* is_latest */
    mov     x0, x20
    add     x1, x21, #ENGBLK_HASH
    bl      SYM(mako_ethrpc_find_block_by_hash)
    cmp     x0, #0
    b.ge    .Lnsebe_ok
    cbz     x22, .Lnsebe_plain
    mov     x0, x19
    bl      SYM(mako_node_eng_last_tx_cnt)
    cbz     x0, .Lnsebe_plain
    mov     x3, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_node_sync_block_with_txs)
    b       .Lnsebe_ret
.Lnsebe_plain:
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_node_sync_one_eng_block)
    b       .Lnsebe_ret
.Lnsebe_ok:
    mov     x0, #MAKO_OK
.Lnsebe_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_node_sync_eng_block_ex
