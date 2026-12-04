/* Pure AArch64 L1/L2 JSON-RPC 2.0 wire client layouts for the Base batcher.
 * Matches base/base crates/batcher/service/src/{source.rs,l1_source.rs,system_config.rs}.
 */
#ifndef MAKO_BATCHER_RPC_WIRE_INC
#define MAKO_BATCHER_RPC_WIRE_INC

/* Block tag enum for eth_getTransactionCount / eth_call. */
#define BWIRE_TAG_LATEST        0
#define BWIRE_TAG_PENDING       1
#define BWIRE_TAG_FINALIZED     2
#define BWIRE_TAG_SAFE          3

/* BWireBlockHeader (144 bytes, 8-byte aligned, 18 u64 words). */
#define BWIRE_BLK_NUMBER        0
#define BWIRE_BLK_TIMESTAMP     8
#define BWIRE_BLK_GAS_USED      16
#define BWIRE_BLK_BASE_FEE      24
#define BWIRE_BLK_TX_COUNT      32
#define BWIRE_BLK_TX_HASH_CNT   40
#define BWIRE_BLK_HASH          48
#define BWIRE_BLK_PARENT_HASH   80
#define BWIRE_BLK_STATE_ROOT    112
#define BWIRE_BLK_SIZE          144
#define BWIRE_BLK_QWORDS        18

/* BWireReceipt (128 bytes, 8-byte aligned, 16 u64 words). */
#define BWIRE_RCPT_STATUS       0
#define BWIRE_RCPT_BLOCK_NUM    8
#define BWIRE_RCPT_TX_INDEX     16
#define BWIRE_RCPT_GAS_USED     24
#define BWIRE_RCPT_EFF_GAS_P    32
#define BWIRE_RCPT_BLOB_GAS_U   40
#define BWIRE_RCPT_BLOB_GAS_P   48
#define BWIRE_RCPT_FOUND        56
#define BWIRE_RCPT_TX_HASH      64
#define BWIRE_RCPT_BLOCK_HASH   96
#define BWIRE_RCPT_SIZE         128
#define BWIRE_RCPT_QWORDS       16

/* Maximum raw tx byte length accepted by mako_bwire_w_hex_bytes (prevent overflow). */
#define BWIRE_MAX_HEX_BYTES     1048576

#endif
