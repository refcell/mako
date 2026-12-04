/* Canonical struct layouts and constants for Base L2 native 200 ms payload builder.
 *
 * Full regular block builder targeting Base's native 200 ms slot / 150 ms seal
 * cadence (MAKO_L2_BLOCK_MS = 200, MAKO_L2_SEAL_MS = 150).
 */
#ifndef MAKO_EXEC_PAYLOAD_INC
#define MAKO_EXEC_PAYLOAD_INC

/* EIP-4788 & EIP-2935 history ring buffer window length (8191 slots). */
#define PAYLOAD_HIST_WINDOW      8191

/* Minimum intrinsic gas for a standard transaction (EIP-2 / Yellow Paper). */
#define PAYLOAD_MIN_TX_GAS       21000

/* Payload packing stop reasons (recorded in MakoPayloadOut.stop_reason). */
#define PAYLOAD_STOP_POOL_EMPTY  0
#define PAYLOAD_STOP_DEADLINE    1
#define PAYLOAD_STOP_GAS_FULL    2
#define PAYLOAD_STOP_MAX_TXS     3
#define PAYLOAD_STOP_NO_POOL     4

/* Per-pool-tx execution outcomes (>= 0: included or cleanly skipped; < 0: fatal error). */
#define PAYLOAD_TX_OK            0
#define PAYLOAD_TX_SKIP_GAS      1
#define PAYLOAD_TX_SKIP_DA       2
#define PAYLOAD_TX_SKIP_NONCE    3
#define PAYLOAD_TX_SKIP_BAL      4
#define PAYLOAD_TX_SKIP_FEE      5
#define PAYLOAD_TX_SKIP_DECODE   6

/* MakoPayloadAttrs feature flags. */
#define PATTR_F_EIP4788          1   /* Write parent_beacon_root to EIP-4788 contract */
#define PATTR_F_EIP2935          2   /* Write parent_hash to EIP-2935 history contract */
#define PATTR_F_JOVIAN_DA        4   /* Track Jovian DA footprint in hdr->blob_gas_used */
#define PATTR_F_CUSTOM_WROOT     8   /* Use attrs->withdrawals_root verbatim (Isthmus+) */

/* MakoPayloadAttrs: 256 bytes, 16-byte aligned — Engine PayloadAttributesV3 + builder config.
 *   +0:   u64 timestamp              +8:   u64 gas_limit
 *   +16:  u64 slot_start_ns          +24:  u64 upg_id (MAKO_UPG_BEDROCK..MAKO_UPG_DENIM)
 *   +32:  u64 no_tx_pool             +40:  u64 max_block_bytes (0 = unlimited)
 *   +48:  u64 base_fee (0=compute)   +56:  u64 dep_count
 *   +64:  const Slice *dep_txs       +72:  const u8 *extra_data_ptr
 *   +80:  u64 extra_data_len         +88:  u64 flags (PATTR_F_*)
 *   +96:  u8  fee_recipient[20] (+12B pad)
 *   +128: B256 prev_randao (32B)
 *   +160: B256 parent_beacon_root (32B)
 *   +192: B256 withdrawals_root (32B)
 *   +224: const MakoL1FeeParams *l1_fee_params
 *   +232: u64 chain_id               +240: u64 base_fee_mode (MAKO_BF_MODE_*)
 *   +248: const MakoBlockEvmArena *evm_arena (0 = EOA fast path, non-null = full EVM)
 */
#define PATTR_TIMESTAMP          0
#define PATTR_GAS_LIMIT          8
#define PATTR_SLOT_START_NS      16
#define PATTR_UPG_ID             24
#define PATTR_NO_TX_POOL         32
#define PATTR_MAX_BLOCK_BYTES    40
#define PATTR_BASE_FEE           48
#define PATTR_DEP_COUNT          56
#define PATTR_DEP_TXS            64
#define PATTR_EXTRA_PTR          72
#define PATTR_EXTRA_LEN          80
#define PATTR_FLAGS              88
#define PATTR_FEE_RECIPIENT      96
#define PATTR_PREV_RANDAO        128
#define PATTR_BEACON_ROOT        160
#define PATTR_WITHDRAWALS_ROOT   192
#define PATTR_L1_FEE_PARAMS      224
#define PATTR_CHAIN_ID           232
#define PATTR_BF_MODE            240
#define PATTR_RESERVED           248
#define PATTR_EVM_ARENA          248
#define PATTR_SIZE               256

/* MakoPayloadOut: 160 bytes, 16-byte aligned — Built block payload outputs & metrics.
 *   +0:   MakoHeader *header         +8:   Slice *tx_slices
 *   +16:  u64 tx_cap                 +24:  u64 tx_count
 *   +32:  Slice *rcpt_slices         +40:  u8 *rcpt_arena
 *   +48:  u64 rcpt_arena_cap         +56:  u64 rcpt_arena_used
 *   +64:  u64 dep_included           +72:  u64 pool_included
 *   +80:  u64 cum_gas                +88:  u64 cum_bytes
 *   +96:  u64 cum_da_footprint       +104: u64 stop_reason
 *   +112: u64 skipped_count          +120: u64 total_priority_fees
 *   +128: u64 total_base_fees        +136: u64 total_l1_fees
 *   +144: u64 total_op_fees          +152: u64 hdr_rlp_len
 */
#define POUT_HEADER              0
#define POUT_TX_SLICES           8
#define POUT_TX_CAP              16
#define POUT_TX_COUNT            24
#define POUT_RCPT_SLICES         32
#define POUT_RCPT_ARENA          40
#define POUT_RCPT_ARENA_CAP      48
#define POUT_RCPT_ARENA_USED     56
#define POUT_DEP_INCLUDED        64
#define POUT_POOL_INCLUDED       72
#define POUT_CUM_GAS             80
#define POUT_CUM_BYTES           88
#define POUT_CUM_DA_FOOTPRINT    96
#define POUT_STOP_REASON         104
#define POUT_SKIPPED_COUNT       112
#define POUT_TOTAL_PRIO_FEES     120
#define POUT_TOTAL_BASE_FEES     128
#define POUT_TOTAL_L1_FEES       136
#define POUT_TOTAL_OP_FEES       144
#define POUT_HDR_RLP_LEN         152
#define POUT_SIZE                160

/* MakoPayloadScratch: 64 bytes, 16-byte aligned — Zero-heap caller scratch workspace.
 *   +0:  MakoTrieBuilder *trie_bld     +8:  const MakoStateRootScratch *sr_scr
 *   +16: u8 *hdr_rlp_buf               +24: u64 hdr_rlp_cap
 *   +32: u8 *rlp_tmp_buf               +40: u64 rlp_tmp_cap
 *   +48: const IoVtable *io_vt         +56: u32 *flz_htab (8192 u32s, or 0)
 *   +64: const Slice *pool_txs         +72: u64 pool_tx_cap
 */
#define PSCR_TRIE_BLD            0
#define PSCR_SR_SCR              8
#define PSCR_HDR_RLP_BUF         16
#define PSCR_HDR_RLP_CAP         24
#define PSCR_RLP_TMP_BUF         32
#define PSCR_RLP_TMP_CAP         40
#define PSCR_IO_VT               48
#define PSCR_FLZ_HTAB            56
#define PSCR_POOL_TXS            64
#define PSCR_POOL_TX_CAP         72
#define PSCR_SIZE                80

/* Internal fee tuple returned by mako_payload_calc_fees (32 bytes):
 *   +0: u64 l1_fee   +8: u64 op_fee_limit   +16: u64 op_fee_used   +24: u64 da_footprint
 */
#define PFEE_L1                  0
#define PFEE_OP_LIMIT            8
#define PFEE_OP_USED             16
#define PFEE_DA_FOOTPRINT        24
#define PFEE_SIZE                32

#endif /* MAKO_EXEC_PAYLOAD_INC */
