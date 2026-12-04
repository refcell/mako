/* OP Stack / Base fault-proof client struct layouts and chain constants. */
#ifndef MAKO_PROOF_CLIENT_DEFS_INC
#define MAKO_PROOF_CLIENT_DEFS_INC

/* Base chain IDs (public specs.base.org). */
#define BASE_MAINNET_CHAIN_ID 8453
#define BASE_SEPOLIA_CHAIN_ID 84532
#define BASE_DEVNET_CHAIN_ID  901

/* MakoBootInfo (128 bytes). */
#define BOOT_SIZE             128
#define BOOT_L1_HEAD          0
#define BOOT_AGREED_OUT_ROOT  32
#define BOOT_CLAIMED_OUT_ROOT 64
#define BOOT_CLAIMED_BLOCK    96
#define BOOT_CHAIN_ID         104
#define BOOT_L1_HEAD_NUM      112
#define BOOT_INTERM_INTERVAL  120

/* OP Stack OutputV0 preimage (128 bytes): version(32 zero bytes) || state || withdraw || hash. */
#define OUTV0_SIZE            128
#define OUTV0_VERSION         0
#define OUTV0_STATE_ROOT      32
#define OUTV0_WITHDRAW_ROOT   64
#define OUTV0_BLOCK_HASH      96

/* MakoL2Transition (128 bytes): derived & executed L2 block commitment. */
#define L2TR_SIZE             128
#define L2TR_STATE_ROOT       0
#define L2TR_WITHDRAW_ROOT    32
#define L2TR_BLOCK_HASH       64
#define L2TR_BLOCK_NUM        96
#define L2TR_TIMESTAMP        104
#define L2TR_L1_ORIGIN_NUM    112
#define L2TR_GAS_USED         120

/* MakoClientCallbacks (24 bytes): injected derivation & execution hooks. */
#define CLICB_SIZE            24
#define CLICB_CTX             0
#define CLICB_DERIVE          8
#define CLICB_EXEC            16

/* MakoRootSampler (40 bytes): intermediate output-root checkpoint sampler. */
#define SAMP_SIZE      40
#define SAMP_INTERVAL  0
#define SAMP_BLOCKS    8
#define SAMP_ROOTS_PTR 16
#define SAMP_ROOTS_CAP 24
#define SAMP_ROOTS_LEN 32

/* MakoTransitionRun (128 bytes): end-to-end multi-block fault-proof bridge descriptor. */
#define TRRUN_SIZE            128
#define TRRUN_ORACLE_VT       0
#define TRRUN_CB              8
#define TRRUN_BOOT            16
#define TRRUN_SCHEDULE_ID     24
#define TRRUN_PROPOSER        32
#define TRRUN_INTERM_ROOTS    40
#define TRRUN_INTERM_CAP      48
#define TRRUN_INTERM_INTERVAL 56
#define TRRUN_SAFE_BLOCK      64
#define TRRUN_SAFE_TIMESTAMP  72
#define TRRUN_SAFE_L1_ORIGIN  80
#define TRRUN_MAX_BLOCKS      88
#define TRRUN_BLOCK_TIME_S    96
#define TRRUN_GAS_LIMIT       104

/* MakoTipEntry (64 bytes, stride << 6): one L1-origin -> L2-tip cursor entry.
 *  [0]  l1_origin_num (u64)
 *  [8]  l2_block_num  (u64)
 *  [16] l2_timestamp  (u64)
 *  [24] reserved      (u64)
 *  [32..63] output_root[32] */
#define TIP_SIZE              64
#define TIP_L1_ORIGIN         0
#define TIP_L2_BLOCK          8
#define TIP_L2_TIMESTAMP      16
#define TIP_OUTPUT_ROOT       32

/* MakoPipelineCursor (48 bytes): capacity-bounded ring of L1 origin -> L2 tip entries.
 *  [0]  slots (MakoTipEntry *)
 *  [8]  cap   (u64: 1..16)
 *  [16] len   (u64: 0..cap)
 *  [24] head  (u64: oldest slot index 0..cap-1)
 *  [32] tail  (u64: newest slot index 0..cap-1, valid iff len > 0)
 *  [40] evictions (u64) */
#define PCUR_SIZE             48
#define PCUR_SLOTS            0
#define PCUR_CAP              8
#define PCUR_LEN              16
#define PCUR_HEAD             24
#define PCUR_TAIL             32
#define PCUR_EVICTIONS        40
#define PCUR_MAX_CAP          16
#define SCHED_MAX_UPGRADES    32
#define IR_MAX_BATCH          64

/* MakoL1BlockRef (128 bytes, stride << 7): L1 head / ancestor block commitment.
 *  [0..31]  hash[32]
 *  [32..63] parent_hash[32]
 *  [64]     number (u64)
 *  [72]     timestamp (u64)
 *  [80]     blob_count (u64)
 *  [88]     max_blobs (u64)
 *  [96..127] beacon_root[32] (EIP-4788 parent beacon block root) */
#define L1REF_SIZE            128
#define L1REF_HASH            0
#define L1REF_PARENT_HASH     32
#define L1REF_NUMBER          64
#define L1REF_TIMESTAMP       72
#define L1REF_BLOB_COUNT      80
#define L1REF_MAX_BLOBS       88
#define L1REF_BEACON_ROOT     96
#define L1_MAX_WALK           64

/* Prologue claim triage verdicts (base-proof-client prologue.rs). */
#define PROL_PROCEED          0     /* claimed > safe_head: run derivation */
#define PROL_TRACE_EXT        1     /* claimed == safe_head && roots match: trace ext */

/* MakoTrieStorageRoot (64 bytes, stride << 6): cached account storage root in TrieDB.
 *  [0..19]  addr[20]
 *  [24]     valid (u64: 1 if live)
 *  [32..63] storage_root[32] */
#define TDB_SR_SIZE           64
#define TDB_SR_ADDR           0
#define TDB_SR_VALID          24
#define TDB_SR_ROOT           32

/* MakoTrieDb (128 bytes): stateless fault-proof TrieDB overlay over MakoWitnessStore.
 *  [0..31]  state_root[32]
 *  [32..63] parent_hash[32]
 *  [64]     parent_num (u64)
 *  [72]     parent_ts  (u64)
 *  [80]     store      (MakoWitnessStore *)
 *  [88]     sroots     (MakoTrieStorageRoot *)
 *  [96]     sroots_cap (u64: 1..64)
 *  [104]    sroots_len (u64: 0..sroots_cap)
 *  [112]    flags      (u64) */
#define TDB_SIZE              128
#define TDB_STATE_ROOT        0
#define TDB_PARENT_HASH       32
#define TDB_PARENT_NUM        64
#define TDB_PARENT_TS         72
#define TDB_STORE             80
#define TDB_SROOTS            88
#define TDB_SROOTS_CAP        96
#define TDB_SROOTS_LEN        104
#define TDB_FLAGS             112
#define TDB_MAX_SROOTS        64

/* Holocene / Jovian EIP-1559 header extra_data versions & sizes. */
#define EXEC_HOLOCENE_VER     0
#define EXEC_HOLOCENE_LEN     9
#define EXEC_JOVIAN_VER       1
#define EXEC_JOVIAN_LEN       17
#define EXEC_HDR_MIN_RLP      64
#define EXEC_HDR_MAX_RLP      4096

/* MakoL2Provider (64 bytes): stateless oracle-backed L2 chain provider (base-proof parity).
 *  [0..31]  l2_head[32]   (initial agreed L2 safe head block hash)
 *  [32]     store         (const MakoWitnessStore *)
 *  [40]     cursor        (const MakoPipelineCursor *, nullable)
 *  [48]     isthmus_ts    (u64: EIP-2935 HistoryStorage activation timestamp)
 *  [56]     max_walk      (u64: 1..L2P_MAX_WALK linear ancestor bound) */
#define L2P_SIZE              64
#define L2P_L2_HEAD           0
#define L2P_STORE             32
#define L2P_CURSOR            40
#define L2P_ISTHMUS_TS        48
#define L2P_MAX_WALK_OFF      56
#define L2P_MAX_WALK          64

/* MakoL2SysCfg (64 bytes): decoded L1BlockInfo system-config fields from L2 block tx 0.
 *  [0..19]  batcher_addr[20]
 *  [20..23] pad[4]
 *  [24]     l1_origin_num (u64)
 *  [32]     l1_origin_ts  (u64)
 *  [40]     gas_limit     (u64)
 *  [48]     base_fee_scalar (u64)
 *  [56]     blob_base_fee_scalar (u64) */
#define L2SC_SIZE             64
#define L2SC_BATCHER_ADDR     0
#define L2SC_L1_NUM           24
#define L2SC_L1_TS            32
#define L2SC_GAS_LIMIT        40
#define L2SC_BASE_SCALAR      48
#define L2SC_BLOB_SCALAR      56

/* L1BlockInfo deposit calldata sizes (Bedrock / Ecotone / Isthmus / Jovian). */
#define L2P_L1INFO_BED_LEN    260
#define L2P_L1INFO_ECO_LEN    164
#define L2P_L1INFO_IST_LEN    176
#define L2P_L1INFO_JOV_LEN    178

/* --- Phase 11: SP1 Range & Aggregation Proof Codec & Witness Collector --- */
#define ZKAGG_MAX_RANGES          32
#define ZKAGG_MAX_L1_HDRS         64
#define ZKAGG_MAX_TOTAL_ROOTS     256
#define ZKAGG_PACKED_FIXED        228       /* 20+32+32+8+32+8+32+32+32 */

/* MakoRangeBootInfo (256 bytes = 1 << 8): one SP1 range proof BootInfoStruct.
 *  [0..31]    l1_head[32]            [32..63]   l2_pre_root[32]
 *  [64..95]   l2_post_root[32]       [96..127]  rollup_config_hash[32]
 *  [128..159] schedule_id[32]        [160]      l2_pre_block (u64)
 *  [168]      l2_post_block (u64)    [176]      interval (u64, > 0)
 *  [184]      roots_ptr (const u8*)  [192]      roots_count (u64)
 *  [200]      l1_found (u64)         [208..255] reserved */
#define ZKRB_SIZE                 256
#define ZKRB_L1_HEAD              0
#define ZKRB_L2_PRE_ROOT          32
#define ZKRB_L2_POST_ROOT         64
#define ZKRB_ROLLUP_CFG_HASH      96
#define ZKRB_SCHEDULE_ID          128
#define ZKRB_L2_PRE_BLOCK         160
#define ZKRB_L2_POST_BLOCK        168
#define ZKRB_INTERVAL             176
#define ZKRB_ROOTS_PTR            184
#define ZKRB_ROOTS_COUNT          192
#define ZKRB_L1_FOUND             200

/* MakoAggL1Hdr (64 bytes = 1 << 6): minimal L1 header hash link.
 *  [0..31]  block_hash[32]   [32..63] parent_hash[32] */
#define ZKAH_SIZE                 64
#define ZKAH_BLOCK_HASH           0
#define ZKAH_PARENT_HASH          32

/* MakoAggOutputs (256 bytes = 1 << 8): Solidity AggregationOutputs struct.
 *  [0..19]    prover_addr[20]        [24]       start_l2_seq (u64)
 *  [32..63]   l1_head[32]            [64..95]   l2_pre_root[32]
 *  [96..127]  l2_post_root[32]       [128..159] rollup_config_hash[32]
 *  [160..191] image_hash[32]         [192..223] schedule_id[32]
 *  [224]      end_l2_seq (u64)       [232]      roots_ptr (const u8*)
 *  [240]      roots_count (u64)      [248]      flags (u64) */
#define ZKAO_SIZE                 256
#define ZKAO_PROVER_ADDR          0
#define ZKAO_START_L2_SEQ         24
#define ZKAO_L1_HEAD              32
#define ZKAO_L2_PRE_ROOT          64
#define ZKAO_L2_POST_ROOT         96
#define ZKAO_ROLLUP_CFG_HASH      128
#define ZKAO_IMAGE_HASH           160
#define ZKAO_SCHEDULE_ID          192
#define ZKAO_END_L2_SEQ           224
#define ZKAO_ROOTS_PTR            232
#define ZKAO_ROOTS_COUNT          240
#define ZKAO_FLAGS                248

#endif /* MAKO_PROOF_CLIENT_DEFS_INC */
