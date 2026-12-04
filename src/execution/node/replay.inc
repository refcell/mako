/* Canonical struct layouts and constants for offline Base mainnet block replay. */
#ifndef MAKO_EXEC_REPLAY_INC
#define MAKO_EXEC_REPLAY_INC

/* Granular offline replay status codes (MakoReplayResult.err_code). */
#define REPLAY_OK                    0
#define REPLAY_ERR_CHAIN_ID          1
#define REPLAY_ERR_PRE_STATE_ROOT    2
#define REPLAY_ERR_WITNESS_HYDRATE   3
#define REPLAY_ERR_WITNESS_ACCOUNT   4
#define REPLAY_ERR_EXEC              5
#define REPLAY_ERR_SEED_ACC          6
#define REPLAY_ERR_SEED_SLOT         7
#define REPLAY_ERR_SEED_CODE         8
#define REPLAY_ERR_CHAIN_LINK        9

/* MakoReplayBundle feature flags (RBND_FLAGS). */
#define REPLAY_F_VERIFY_PRE_ROOT     1   /* Check parent->state_root & hydrated DB pre-root */
#define REPLAY_F_VERIFY_WITNESS      2   /* Hydrate sparse MPT witness & check all accounts */
#define REPLAY_F_SKIP_SEED           4   /* Reuse live StateDB from previous chained block */

/* Max bounded counts for verification safety. */
#define REPLAY_MAX_ACCOUNTS          4096
#define REPLAY_MAX_SLOTS             16384
#define REPLAY_MAX_BLOCKS            1024

/* MakoReplayAccount: 96 bytes, 16-byte aligned — Pre-state account record.
 *   +0:  u8  addr[20] (+4B pad)
 *   +24: u64 nonce
 *   +32: U256 balance (32B LE limbs)
 *   +64: const u8 *code_ptr (0 if EOA)
 *   +72: u64 code_len (0 if EOA)
 *   +80: u64 flags
 *   +88: u64 reserved
 */
#define RACC_ADDR                    0
#define RACC_NONCE                   24
#define RACC_BALANCE                 32
#define RACC_CODE_PTR                64
#define RACC_CODE_LEN                72
#define RACC_FLAGS                   80
#define RACC_RESERVED                88
#define RACC_SIZE                    96

/* MakoReplaySlot: 96 bytes, 16-byte aligned — Pre-state storage slot record.
 *   +0:  u8   addr[20] (+12B pad)
 *   +32: U256 key (32B LE limbs)
 *   +64: U256 val (32B LE limbs)
 */
#define RSLOT_ADDR                   0
#define RSLOT_KEY                    32
#define RSLOT_VAL                    64
#define RSLOT_SIZE                   96

/* MakoReplayBundle: 144 bytes, 16-byte aligned — Offline single-block replay bundle.
 *   +0:   const MakoHeader *parent
 *   +8:   const MakoHeader *header
 *   +16:  const Slice *tx_slices
 *   +24:  u64 tx_count
 *   +32:  const MakoReplayAccount *pre_accs
 *   +40:  u64 pre_acc_count
 *   +48:  const MakoReplaySlot *pre_slots
 *   +56:  u64 pre_slot_count
 *   +64:  const Slice *witness_nodes
 *   +72:  u64 witness_count
 *   +80:  const MakoBlockCfg *cfg
 *   +88:  u64 flags (REPLAY_F_*)
 *   +96:  B256 expected_pre_root (32B)
 *   +128: u64 expected_chain_id (0 = skip check)
 *   +136: u64 reserved
 */
#define RBND_PARENT                  0
#define RBND_HEADER                  8
#define RBND_TX_SLICES               16
#define RBND_TX_COUNT                24
#define RBND_PRE_ACCS                32
#define RBND_PRE_ACC_COUNT           40
#define RBND_PRE_SLOTS               48
#define RBND_PRE_SLOT_COUNT          56
#define RBND_WITNESS_NODES           64
#define RBND_WITNESS_COUNT           72
#define RBND_CFG                     80
#define RBND_FLAGS                   88
#define RBND_PRE_ROOT                96
#define RBND_CHAIN_ID                128
#define RBND_RESERVED                136
#define RBND_SIZE                    144

/* MakoReplayCtx: 48 bytes, 16-byte aligned — Caller-owned zero-heap replay workspace.
 *   +0:  MakoBlockOut *bout
 *   +8:  const MakoPayloadScratch *scr
 *   +16: MakoMpt *mpt (pre-bound node pool for sparse witness hydration)
 *   +24: u8 *rlp_tmp (temp buffer >= 128B for account RLP encoding)
 *   +32: u64 rlp_cap
 *   +40: const IoVtable *io_vt (optional, 0 = elapsed_ns stays 0)
 */
#define RCTX_BOUT                    0
#define RCTX_SCR                     8
#define RCTX_MPT                     16
#define RCTX_RLP_TMP                 24
#define RCTX_RLP_CAP                 32
#define RCTX_IO_VT                   40
#define RCTX_SIZE                    48

/* MakoReplayResult: 192 bytes, 16-byte aligned — Single-block replay outcome & commitments.
 *   +0:   u64 err_code (REPLAY_OK or REPLAY_ERR_*)
 *   +8:   u64 blk_err (MakoBlockOut.err_code)
 *   +16:  u64 failed_idx
 *   +24:  u64 block_num
 *   +32:  u64 tx_count
 *   +40:  u64 gas_used
 *   +48:  u64 da_footprint
 *   +56:  u64 elapsed_ns
 *   +64:  B256 computed_pre_root (32B)
 *   +96:  B256 computed_state_root (32B)
 *   +128: B256 computed_receipts_root (32B)
 *   +160: B256 computed_block_hash (32B)
 */
#define RRES_ERR_CODE                0
#define RRES_BLK_ERR                 8
#define RRES_FAILED_IDX              16
#define RRES_BLOCK_NUM               24
#define RRES_TX_COUNT                32
#define RRES_GAS_USED                40
#define RRES_DA_FOOTPRINT            48
#define RRES_ELAPSED_NS              56
#define RRES_PRE_ROOT                64
#define RRES_STATE_ROOT              96
#define RRES_RCPTS_ROOT              128
#define RRES_BLOCK_HASH              160
#define RRES_SIZE                    192

/* MakoReplayChainOut: 64 bytes, 16-byte aligned — Multi-block chain replay summary.
 *   +0:  u64 blocks_replayed
 *   +8:  u64 total_txs
 *   +16: u64 total_gas
 *   +24: u64 failed_idx
 *   +32: B256 final_state_root (32B)
 */
#define RCHN_BLOCKS                  0
#define RCHN_TOTAL_TXS               8
#define RCHN_TOTAL_GAS               16
#define RCHN_FAILED_IDX              24
#define RCHN_FINAL_ROOT              32
#define RCHN_SIZE                    64

#endif /* MAKO_EXEC_REPLAY_INC */
