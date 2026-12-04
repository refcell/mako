/* Canonical struct layouts and constants for the Base L2 block executor & validator. */
#ifndef MAKO_EXEC_NODE_INC
#define MAKO_EXEC_NODE_INC

/* Maximum Yellow Paper / OP Stack header extraData length (bytes). */
#define BLK_MAX_EXTRA_DATA       32

/* Granular block validation & execution status codes (MakoBlockOut.err_code). */
#define BLK_VALID                0
#define BLK_ERR_PARENT_HASH      1
#define BLK_ERR_NUMBER           2
#define BLK_ERR_TIMESTAMP        3
#define BLK_ERR_OMMERS           4
#define BLK_ERR_DIFFICULTY       5
#define BLK_ERR_NONCE            6
#define BLK_ERR_GAS_LIMIT        7
#define BLK_ERR_GAS_USED         8
#define BLK_ERR_EXTRA_LEN        9
#define BLK_ERR_BASE_FEE         10
#define BLK_ERR_DEPOSIT_ORDER    11
#define BLK_ERR_TX_EXEC          12
#define BLK_ERR_GAS_MISMATCH     13
#define BLK_ERR_BLOOM_MISMATCH   14
#define BLK_ERR_TXS_ROOT         15
#define BLK_ERR_RCPTS_ROOT       16
#define BLK_ERR_STATE_ROOT       17
#define BLK_ERR_BLOCK_HASH       18
#define BLK_ERR_DA_FOOTPRINT     19

/* MakoBlockCfg feature flags (bitfield). */
#define BLK_F_EIP4788            1   /* Write hdr->beacon_root into EIP-4788 ring buffer */
#define BLK_F_EIP2935            2   /* Write parent->hash into EIP-2935 history buffer */
#define BLK_F_JOVIAN_DA          4   /* Validate Jovian DA footprint in hdr->blob_gas_used */
#define BLK_F_CHECK_HASH         8   /* Validate keccak256(rlp(hdr)) == hdr->hash */
#define BLK_F_RECOVER_SENDER     16  /* Force secp256k1 ECDSA sender recovery on non-deposits */
#define BLK_F_SKIP_BASEFEE       32  /* Skip parent-derived EIP-1559 base fee equality check */

/* MakoBlockCfg: 64 bytes, 16-byte aligned — Block execution & validation configuration.
 *   +0:  u64 upg_id (MAKO_UPG_BEDROCK..MAKO_UPG_DENIM)
 *   +8:  u64 chain_id (8453 Base Mainnet, 84532 Base Sepolia, etc.)
 *   +16: u64 bf_mode (MAKO_BF_MODE_*)
 *   +24: u64 flags (BLK_F_*)
 *   +32: const MakoL1FeeParams *l1_fee_params (0 = zero L1/operator fees)
 *   +40: const u8 *senders (optional 32B-stride pre-recovered sender table, 0 = ECDSA)
 *   +48: u64 max_block_bytes (0 = unlimited)
 *   +56: const MakoBlockEvmArena *evm_arena (0 = EOA fast path, non-null = full EVM)
 */
#define BCFG_UPG_ID              0
#define BCFG_CHAIN_ID            8
#define BCFG_BF_MODE             16
#define BCFG_FLAGS               24
#define BCFG_L1_FEE_PARAMS       32
#define BCFG_SENDERS             40
#define BCFG_MAX_BLOCK_BYTES     48
#define BCFG_RESERVED            56
#define BCFG_EVM_ARENA           56
#define BCFG_SIZE                64

/* MakoBlockOut: 528 bytes, 16-byte aligned — Block execution results & computed roots.
 *   +0:   u64 err_code (BLK_VALID or BLK_ERR_*)   +8:   u64 failed_tx_idx
 *   +16:  u64 tx_count                            +24:  u64 dep_count
 *   +32:  u64 user_tx_count                       +40:  u64 cum_gas
 *   +48:  u64 cum_bytes                           +56:  u64 cum_da_footprint
 *   +64:  u64 hdr_rlp_len                         +72:  u64 rcpt_arena_used
 *   +80:  Slice *rcpt_slices (caller-owned)       +88:  u8 *rcpt_arena (caller-owned)
 *   +96:  u64 rcpt_arena_cap                      +104: u64 tx_cap
 *   +112: B256 txs_root (32B)                     +144: B256 receipts_root (32B)
 *   +176: B256 state_root (32B)                   +208: B256 block_hash (32B)
 *   +240: u64 total_priority_fees                 +248: u64 total_base_fees
 *   +256: u64 total_l1_fees                       +264: u64 total_op_fees
 *   +272: u8  bloom[256]
 */
#define BOUT_ERR_CODE            0
#define BOUT_FAILED_TX_IDX       8
#define BOUT_TX_COUNT            16
#define BOUT_DEP_COUNT           24
#define BOUT_USER_TX_COUNT       32
#define BOUT_CUM_GAS             40
#define BOUT_CUM_BYTES           48
#define BOUT_CUM_DA_FOOTPRINT    56
#define BOUT_HDR_RLP_LEN         64
#define BOUT_RCPT_ARENA_USED     72
#define BOUT_RCPT_SLICES         80
#define BOUT_RCPT_ARENA          88
#define BOUT_RCPT_ARENA_CAP      96
#define BOUT_TX_CAP              104
#define BOUT_TXS_ROOT            112
#define BOUT_RCPTS_ROOT          144
#define BOUT_STATE_ROOT          176
#define BOUT_BLOCK_HASH          208
#define BOUT_TOTAL_PRIO_FEES     240
#define BOUT_TOTAL_BASE_FEES     248
#define BOUT_TOTAL_L1_FEES       256
#define BOUT_TOTAL_OP_FEES       264
#define BOUT_BLOOM               272
#define BOUT_SIZE                528

#endif /* MAKO_EXEC_NODE_INC */
