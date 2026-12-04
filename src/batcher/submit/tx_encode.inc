/* ============================================================================
 * src/batcher/submit/tx_encode.inc — Pure-ASM EIP-1559 (0x02) & EIP-4844 (0x03)
 * Transaction RLP, Signing-Hash, KZG Versioned-Hash & Network-Wrapper Layout
 *
 * Canonical Ethereum specifications:
 *   - EIP-2718 Typed Transaction Envelope
 *   - EIP-1559 Type-2 (0x02) Fee Market Calldata Transaction
 *   - EIP-4844 Type-3 (0x03) Shard Blob Transaction (Consensus + Network Wrapper)
 *   - EIP-4844 KZG Versioned Hash: 0x01 || sha256(commitment[48])[1..32]
 *   - EIP-2 low-s normalized secp256k1 ECDSA signing via mako_secp_ecdsa_sign
 * ============================================================================ */

#ifndef MAKO_BATCHER_SUBMIT_TX_ENCODE_INC
#define MAKO_BATCHER_SUBMIT_TX_ENCODE_INC

#define BTX_TYPE_EIP1559        0x02
#define BTX_TYPE_EIP4844        0x03
#define BTX_KZG_VERSION         0x01

#define BTX_MIN_GAS_LIMIT       21000
#define BTX_MAX_BLOBS           6
#define BTX_MAX_DATA_LEN        1048576     /* 1 MiB cap for overflow-free RLP sizing */
#define BTX_BLOB_BYTES          131072      /* 4096 * 32 */
#define BTX_KZG_BYTES           48
#define BTX_BLOB_RLP_BYTES      131076      /* 4B RLP header + 131072B blob */
#define BTX_KZG_RLP_BYTES       49          /* 1B RLP header (0xb0) + 48B KZG */
#define BTX_HASH_RLP_BYTES      33          /* 1B RLP header (0xa0) + 32B hash */
#define BTX_ADDR_RLP_BYTES      21          /* 1B RLP header (0x94) + 20B addr */
#define BTX_FIXED_BASE_OVERHEAD 23          /* 21 (to) + 1 (value=0) + 1 (accessList=[]) */

/* BatcherTxParams layout (176 bytes, 8-byte aligned).
 * value is fixed at 0 and accessList is fixed at [] for L1 batch inbox txs. */
#define BTX_CHAIN_ID            0           /* u64 */
#define BTX_NONCE               8           /* u64 */
#define BTX_MAX_PRIO_FEE        16          /* u64 (maxPriorityFeePerGas) */
#define BTX_MAX_FEE             24          /* u64 (maxFeePerGas) */
#define BTX_GAS_LIMIT           32          /* u64 */
#define BTX_MAX_BLOB_FEE        40          /* u64 (maxFeePerBlobGas, Type-3 only) */
#define BTX_DATA_PTR            48          /* const u8 * (calldata; empty for blob txs) */
#define BTX_DATA_LEN            56          /* u64 */
#define BTX_BLOB_HASHES_PTR     64          /* const u8 * (blob_count * 32B) */
#define BTX_BLOB_COUNT          72          /* u64 (0 for Type-2, 1..6 for Type-3) */
#define BTX_TO_ADDR             80          /* u8[20] BatchInbox address */
#define BTX_SIG_Y_PARITY        104         /* u64 (0 or 1) */
#define BTX_SIG_R               112         /* u8[32] big-endian signature r */
#define BTX_SIG_S               144         /* u8[32] big-endian signature s */
#define BTXE_SIZE               176

#endif /* MAKO_BATCHER_SUBMIT_TX_ENCODE_INC */
