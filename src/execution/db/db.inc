/* Canonical static-arena layouts for mako StateDB, Journal, and persistent KV store.
 * All table entries are power-of-two sized (64B or 128B) for single-instruction shift indexing.
 */
#ifndef MAKO_DB_INC
#define MAKO_DB_INC

/* Account entry (128 bytes = 1 << 7):
 *   +0:  u8   addr[20]          +20: u8  flags
 *   +24: u64  nonce             +32: U256 balance (32B LE)
 *   +64: B256 storage_root      +96: B256 code_hash
 */
#define DB_ACC_ADDR            0
#define DB_ACC_FLAGS           20
#define DB_ACC_NONCE           24
#define DB_ACC_BALANCE         32
#define DB_ACC_SROOT           64
#define DB_ACC_CHASH           96
#define DB_ACC_SIZE            128
#define DB_ACC_SHIFT           7

#define DB_ACC_F_LIVE          1
#define DB_ACC_F_TOUCHED       2
#define DB_ACC_F_WARM          4
#define DB_ACC_F_DESTROYED     8
#define DB_ACC_F_CREATED       16

/* Storage slot entry (128 bytes = 1 << 7):
 *   +0:  u8   addr[20]          +20: u8  flags
 *   +32: U256 slot (32B)        +64: U256 value (32B)
 *   +96: U256 orig_value (32B)
 */
#define DB_SLOT_ADDR           0
#define DB_SLOT_FLAGS          20
#define DB_SLOT_KEY            32
#define DB_SLOT_VAL            64
#define DB_SLOT_ORIG           96
#define DB_SLOT_SIZE           128
#define DB_SLOT_SHIFT          7

#define DB_SLOT_F_LIVE         1
#define DB_SLOT_F_WARM         2
#define DB_SLOT_F_DIRTY        4

/* Transient storage entry (EIP-1153, 128 bytes = 1 << 7):
 *   +0:  u8   addr[20]          +20: u8  live
 *   +32: U256 slot (32B)        +64: U256 value (32B)
 */
#define DB_TS_ADDR             0
#define DB_TS_LIVE             20
#define DB_TS_KEY              32
#define DB_TS_VAL              64
#define DB_TS_SIZE             128
#define DB_TS_SHIFT            7

/* Contract bytecode index entry (64 bytes = 1 << 6):
 *   +0:  B256 code_hash (32B)   +32: u64 code_off   +40: u64 code_len
 */
#define DB_CODE_HASH           0
#define DB_CODE_OFF            32
#define DB_CODE_LEN            40
#define DB_CODE_SIZE           64
#define DB_CODE_SHIFT          6
#define DB_MAX_CODE_SIZE       24576    /* EIP-170 Spurious Dragon bytecode size cap */

/* Journal undo entry (128 bytes = 1 << 7):
 *   +0:  u64  kind              +8:  u64 target_idx
 *   +16: u64  prev_u64          +24: u64 prev_u64_2
 *   +32: U256 prev_word         +64: U256 prev_word2
 */
#define DB_JRN_KIND            0
#define DB_JRN_IDX             8
#define DB_JRN_PREV_U64        16
#define DB_JRN_PREV_U64_2      24
#define DB_JRN_PREV_W0         32
#define DB_JRN_PREV_W1         64
#define DB_JRN_SIZE            128
#define DB_JRN_SHIFT           7

#define DB_JRN_ACC_CREATE      1
#define DB_JRN_ACC_NONCE       2
#define DB_JRN_ACC_BALANCE     3
#define DB_JRN_ACC_CODE        4
#define DB_JRN_ACC_FLAGS       5
#define DB_JRN_SLOT_CREATE     6
#define DB_JRN_SLOT_VAL        7
#define DB_JRN_SLOT_FLAGS      8
#define DB_JRN_TSTORE_CREATE   9
#define DB_JRN_TSTORE_VAL      10

/* MakoStateDb header (160 bytes, 16-byte aligned): */
#define DB_ACC_PTR             0
#define DB_ACC_CAP             8
#define DB_ACC_LEN             16
#define DB_SLOT_PTR            24
#define DB_SLOT_CAP            32
#define DB_SLOT_LEN            40
#define DB_TS_PTR              48
#define DB_TS_CAP              56
#define DB_TS_LEN              64
#define DB_CODE_PTR            72
#define DB_CODE_CAP            80
#define DB_CODE_LEN_F          88
#define DB_CODE_BUF            96
#define DB_CODE_BUF_CAP        104
#define DB_CODE_BUF_LEN        112
#define DB_JRN_PTR             120
#define DB_JRN_CAP             128
#define DB_JRN_LEN             136
#define DB_SNAP_DEPTH          144
#define DB_FLAGS               152
#define DB_STATE_SIZE          160

/* State-root computation scratch descriptor (48 bytes):
 *   +0:  MakoMpt *acct_mpt      +8:  MakoMptNode *acct_nodes   +16: u64 acct_max_nodes
 *   +24: MakoMpt *stor_mpt      +32: MakoMptNode *stor_nodes   +40: u64 stor_max_nodes
 */
#define DB_SR_ACCT_MPT         0
#define DB_SR_ACCT_NODES       8
#define DB_SR_ACCT_MAX         16
#define DB_SR_STOR_MPT         24
#define DB_SR_STOR_NODES       32
#define DB_SR_STOR_MAX         40
#define DB_SR_SIZE             48

/* Persistent checksummed WAL flat KV store (all disk I/O via IoVtable):
 * On-disk WAL record (32B header + key[klen] + val[vlen]):
 *   +0:  u64 checksum  (low 64b of keccak256(record[8 .. 32+klen+vlen)))
 *   +8:  u32 magic     (0x4D4B5631 = "MKV1")
 *   +12: u32 op        (1 = PUT, 2 = DEL)
 *   +16: u32 klen      (1..64)
 *   +20: u32 vlen      (0..4096)
 *   +24: u64 seq       (monotonic 1, 2, ...)
 *   +32: u8  key[klen] || u8 val[vlen]
 */
#define KV_REC_CSUM            0
#define KV_REC_MAGIC           8
#define KV_REC_OP              12
#define KV_REC_KLEN            16
#define KV_REC_VLEN            20
#define KV_REC_SEQ             24
#define KV_REC_HDR_SIZE        32
#define KV_MAGIC_LO            0x5631
#define KV_MAGIC_HI            0x4d4b
#define KV_OP_PUT              1
#define KV_OP_DEL              2
#define KV_MAX_KEY             64
#define KV_MAX_VAL             4096
#define KV_IO_BUF_CAP          4352

/* In-memory KV index entry (128 bytes = 1 << 7):
 *   +0:  u64 klen      +8:  u64 val_off    +16: u64 val_len    +24: u64 flags (1=LIVE)
 *   +32: u64 rec_off   +40: u64 seq        +64: u8  key[64]
 */
#define KV_IDX_KLEN            0
#define KV_IDX_VAL_OFF         8
#define KV_IDX_VAL_LEN         16
#define KV_IDX_FLAGS           24
#define KV_IDX_REC_OFF         32
#define KV_IDX_SEQ             40
#define KV_IDX_KEY             64
#define KV_IDX_SIZE            128
#define KV_IDX_SHIFT           7
#define KV_IDX_F_LIVE          1

/* MakoKvStore header + inline 4352B WAL staging buffer (4416 bytes, 16-byte aligned):
 *   +0:  const IoVtable *vt    +8:  MakoKvIdxEntry *idx_ptr   +16: u64 idx_cap
 *   +24: u64 idx_len           +32: u64 wal_off               +40: u64 seq
 *   +48: u64 pad0              +56: u64 pad1                  +64: u8  io_buf[4352]
 */
#define KV_VT                  0
#define KV_IDX_PTR             8
#define KV_IDX_CAP             16
#define KV_IDX_LEN             24
#define KV_WAL_OFF             32
#define KV_SEQ                 40
#define KV_IO_BUF              64
#define KV_STORE_SIZE          4416

/* Base Proof History versioned store (matches base/base execution/trie/src/db/schema.md):
 * MakoHistEntry (256 bytes = 1 << 8, 16-byte aligned):
 *   +0:  u64 block_number    +8:  u64 key_len (1..64)
 *   +16: u64 val_len (0=MaybeDeleted::None tombstone, 1..128=Some)
 *   +24: u64 flags           +32: u8  key[64]     +96: u8 val[128]
 */
#define HIST_ENT_BLOCK         0
#define HIST_ENT_KLEN          8
#define HIST_ENT_VLEN          16
#define HIST_ENT_FLAGS         24
#define HIST_ENT_KEY           32
#define HIST_ENT_VAL           96
#define HIST_ENT_MAX_KEY       64
#define HIST_ENT_MAX_VAL       128
#define HIST_ENT_SIZE          256
#define HIST_ENT_SHIFT         8

/* MakoProofHistory header (64 bytes, 16-byte aligned):
 *   +0:  MakoHistEntry *entries   +8:  u64 cap            +16: u64 len
 *   +24: u64 earliest_block       +32: u64 latest_block   +40: u64 has_window
 *   +48: u64 total_pruned         +56: u64 pad
 */
#define HIST_ENTRIES           0
#define HIST_CAP               8
#define HIST_LEN               16
#define HIST_EARLIEST          24
#define HIST_LATEST            32
#define HIST_HAS_WIN           40
#define HIST_PRUNED            48
#define HIST_STORE_SIZE        64

/* MakoDbHostCtx: bridges journaled StateDB to EVM EvmHostVtable (64 bytes, 16B aligned). */
#define DB_HOST_DB             0
#define DB_HOST_LOGS           8
#define DB_HOST_BHASHES        16
#define DB_HOST_CUR_BLK        24
#define DB_HOST_CALL_FN        32
#define DB_HOST_CREATE_FN      40
#define DB_HOST_SIZE           64

/* StateDB <-> MakoKvStore checkpoint persistence record schema:
 *   Account: 'A' || addr[20] (klen=21) -> nonce(8) || balance(32) || sroot(32) || chash(32) (104B)
 *   Slot:    'S' || addr[20] || key[32] (klen=53) -> val(32B)
 *   Code:    'C' || code_hash[32] (klen=33) -> bytecode[0..4096] (verified keccak256 on load)
 *   Meta:    "META" (klen=4) -> block_number(8) || state_root(32) (40B)
 */
#define DB_P_TAG_ACC           0x41
#define DB_P_TAG_SLOT          0x53
#define DB_P_TAG_CODE          0x43
#define DB_P_TAG_META          0x4d
#define DB_P_ACC_KLEN          21
#define DB_P_ACC_VLEN          104
#define DB_P_SLOT_KLEN         53
#define DB_P_SLOT_VLEN         32
#define DB_P_CODE_KLEN         33
#define DB_P_META_KLEN         4
#define DB_P_META_VLEN         40

/* EIP-170 chunked bytecode WAL persistence (up to 24576B = 6 x 4096B chunks):
 *   Header (written LAST as atomic commit marker): 'H' || code_hash[32] (33B) -> len(8)||cnt(8)
 *   Chunk idx (0..5): 'K' || code_hash[32] || idx(u16 LE) (35B) -> chunk[1..4096B]
 */
#define DB_CC_TAG_HDR          0x48
#define DB_CC_TAG_DATA         0x4b
#define DB_CC_HDR_KLEN         33
#define DB_CC_HDR_VLEN         16
#define DB_CC_DATA_KLEN        35
#define DB_CC_CHUNK_SHIFT      12
#define DB_CC_MAX_CHUNKS       6

/* Incremental dirty-delta StateDB state-root engine (src/execution/db/incr_root.S):
 * MakoIncrStor (128 bytes = 1 << 7, 16-byte aligned):
 *   +0:  u8  addr[20]          +20: u8  flags (1=LIVE, 2=DIRTY)
 *   +24: u64 pad0              +32: u8  mpt_hdr[96] (MakoMpt[0..95]; +96=cached_root[32])
 */
#define DB_INCR_S_ADDR         0
#define DB_INCR_S_FLAGS        20
#define DB_INCR_S_MPT          32
#define DB_INCR_S_ROOT         96
#define DB_INCR_S_SIZE         128
#define DB_INCR_S_SHIFT        7
#define DB_INCR_SF_LIVE        1
#define DB_INCR_SF_DIRTY       2

/* MakoIncrStateTrie header (64 bytes, 16-byte aligned):
 *   +0:  MakoMpt *acct_mpt     +8:  MakoMpt *stor_scratch    +16: MakoIncrStor *stors
 *   +24: u64 stor_cap          +32: u64 stor_len             +40: MakoMptNode *stor_nodes
 *   +48: u64 stor_nodes_per    +56: u64 dirty_updates
 */
#define DB_INCR_ACCT_MPT       0
#define DB_INCR_STOR_SCR       8
#define DB_INCR_STORS          16
#define DB_INCR_STOR_CAP       24
#define DB_INCR_STOR_LEN       32
#define DB_INCR_STOR_NODES     40
#define DB_INCR_STOR_NPER      48
#define DB_INCR_UPDATES        56
#define DB_INCR_SIZE           64

/* Persistent MakoProofHistory <-> MakoKvStore WAL schema (src/execution/db/hist_persist.S):
 *   Entry:  'V' || block_num(u64 BE) || keccak256(key)[32] (klen=41)
 *           -> klen(u64 LE) || vlen(u64 LE) || key[klen] || val[vlen] (16..208B)
 *   Window: "HWIN" (klen=4)
 *           -> earliest_block(8) || latest_block(8) || has_window(8) || total_pruned(8) (32B)
 */
#define DB_HP_TAG_ENT          0x56     /* 'V' */
#define DB_HP_ENT_KLEN         41
#define DB_HP_ENT_HDR          16
#define DB_HP_ENT_MAX_VLEN     208      /* 16 + 64 + 128 */
#define DB_HP_WIN_KLEN         4        /* "HWIN" */
#define DB_HP_WIN_VLEN         32

/* Base L2 block-start system-contract transitions & fee-vault credits (db/sys_state.S): */
#define DB_SYS_RING_WINDOW     8191     /* EIP-2935 & EIP-4788 ring buffer modulus */

/* MakoBlockSysInput (96 bytes, 16-byte aligned):
 *   +0:  u64 flags (DB_SYS_F_*)     +8:  u64 block_number
 *   +16: u64 timestamp              +24: u64 reserved
 *   +32: u8  parent_hash[32] (BE)   +64: u8  beacon_root[32] (BE)
 */
#define DB_SYS_IN_FLAGS        0
#define DB_SYS_IN_BLKNUM       8
#define DB_SYS_IN_TS           16
#define DB_SYS_IN_PARENT       32
#define DB_SYS_IN_BEACON       64
#define DB_SYS_IN_SIZE         96

#define DB_SYS_F_EIP4788       1        /* Apply EIP-4788 beacon root ring update */
#define DB_SYS_F_EIP2935       2        /* Apply EIP-2935 parent block hash ring update */
#define DB_SYS_F_END_SYS_TX    4        /* Sync DB_SLOT_ORIG & clear warm bits after sys calls */

/* MakoFeeCredits (128 bytes = 4 x U256 LE, 16-byte aligned):
 *   +0:  U256 sequencer_fee  (0x4200...0011)   +32: U256 base_fee     (0x4200...0019)
 *   +64: U256 l1_fee         (0x4200...001a)   +96: U256 operator_fee (0x4200...001b)
 */
#define DB_FEE_SEQ             0
#define DB_FEE_BASE            32
#define DB_FEE_L1              64
#define DB_FEE_OP              96
#define DB_FEE_SIZE            128

/* Canonical system contract & Base L2 fee-vault IDs for mako_db_sys_addr: */
#define DB_SYS_ADDR_EIP2935    0        /* 0x0000F90827F1C53a10cb7A02335B175320002935 */
#define DB_SYS_ADDR_EIP4788    1        /* 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02 */
#define DB_SYS_ADDR_SEQ_VAULT  2        /* 0x4200000000000000000000000000000000000011 */
#define DB_SYS_ADDR_BASE_VAULT 3        /* 0x4200000000000000000000000000000000000019 */
#define DB_SYS_ADDR_L1_VAULT   4        /* 0x420000000000000000000000000000000000001a */
#define DB_SYS_ADDR_OP_VAULT   5        /* 0x420000000000000000000000000000000000001b */
#define DB_SYS_ADDR_COUNT      6

/* LiveTrieCollector block-stream driver (src/execution/db/live_collector.S):
 * MakoLiveCollector (128 bytes = 1 << 7, 16-byte aligned):
 *   +0:  MakoStateDb *db           +8:  MakoIncrStateTrie *incr
 *   +16: MakoProofHistory *hist    +24: MakoKvStore *kv (nullable)
 *   +32: u64 retention_blocks      +40: u64 compact_threshold
 *   +48: u64 has_head              +56: u64 head_block
 *   +64: u8  head_hash[32]         +96: u8  head_root[32]
 */
#define DB_LIVE_DB             0
#define DB_LIVE_INCR           8
#define DB_LIVE_HIST           16
#define DB_LIVE_KV             24
#define DB_LIVE_RETENTION      32
#define DB_LIVE_COMPACT_THR    40
#define DB_LIVE_HAS_HEAD       48
#define DB_LIVE_HEAD_BLK       56
#define DB_LIVE_HEAD_HASH      64
#define DB_LIVE_HEAD_ROOT      96
#define DB_LIVE_SIZE           128

/* MakoLiveBlockMeta (128 bytes = 1 << 7, 16-byte aligned):
 *   +0:  u64 block_number          +8:  u64 flags (DB_LIVE_F_*)
 *   +16: u64 reserved0             +24: u64 reserved1
 *   +32: u8  block_hash[32]        +64: u8  parent_hash[32]
 *   +96: u8  expected_root[32]
 */
#define DB_LMETA_BLKNUM        0
#define DB_LMETA_FLAGS         8
#define DB_LMETA_HASH          32
#define DB_LMETA_PARENT        64
#define DB_LMETA_ROOT          96
#define DB_LMETA_SIZE          128

#define DB_LIVE_F_VERIFY_ROOT  1        /* Fail closed with MAKO_ERR_CRYPTO if root != expected */
#define DB_LIVE_F_FULL_ARCHIVE 2        /* Archive full snapshot instead of dirty-only diff */
#define DB_LIVE_F_SKIP_FINAL   4        /* Skip mako_db_finalize_block after commit */

/* Persistent LiveTrieCollector head record in MakoKvStore (written LAST as commit marker):
 *   "LHED" (klen=4) -> head_block(8) || head_hash(32) || head_root(32) (72B)
 */
#define DB_LIVE_HEAD_KLEN      4
#define DB_LIVE_HEAD_VLEN      72

/* Resumable InitialStateAnchor snapshot importer (src/execution/db/init_anchor.S):
 * Matches base/base crates/execution/trie/src/{api.rs,initialize.rs}.
 *
 * MakoInitAnchor (256 bytes = 1 << 8, 16-byte aligned):
 *   +0:   u64 status             (0=NotStarted, 1=InProgress, 2=Completed)
 *   +8:   u64 block_number       (anchor block number)
 *   +16:  u64 flags              (DB_INIT_F_*)
 *   +24:  u64 stage_mask         (completed stages bitmask: DB_INIT_STAGE_*)
 *   +32:  u8  block_hash[32]     (anchor block hash)
 *   +64:  u8  expected_root[32]  (expected state_root at anchor block)
 *   +96:  u64 acct_cursor        (next account index to ingest)
 *   +104: u64 acct_total         (total source accounts)
 *   +112: u64 slot_cursor        (next storage slot index to ingest)
 *   +120: u64 slot_total         (total source slots)
 *   +128: u64 code_cursor        (next bytecode index to ingest)
 *   +136: u64 code_total         (total source codes)
 *   +144: u64 branch_cursor      (next branch/trie-history entry index to ingest)
 *   +152: u64 branch_total       (total source branch entries)
 *   +160: u8  last_acct_hash[32] (keccak256 of last committed account addr)
 *   +192: u8  last_slot_hash[32] (keccak256 of last committed slot addr||key)
 *   +224: u64 chunks_committed   (monotonic committed chunk count)
 *   +232: u64 entries_written    (total state/history entries persisted)
 *   +240: u64 reserved0          +248: u64 reserved1
 */
#define DB_INIT_ST_NOT_STARTED 0
#define DB_INIT_ST_IN_PROGRESS 1
#define DB_INIT_ST_COMPLETED   2

#define DB_INIT_F_VERIFY_ROOT  1        /* Fail closed with CRYPTO if calc_root != expected_root */

#define DB_INIT_STAGE_ACCTS    1
#define DB_INIT_STAGE_SLOTS    2
#define DB_INIT_STAGE_CODES    4
#define DB_INIT_STAGE_BRANCHES 8
#define DB_INIT_STAGE_ALL      15

#define DB_INIT_STATUS         0
#define DB_INIT_BLKNUM         8
#define DB_INIT_FLAGS          16
#define DB_INIT_STAGE_MASK     24
#define DB_INIT_BLKHASH        32
#define DB_INIT_EXPROOT        64
#define DB_INIT_ACCT_CUR       96
#define DB_INIT_ACCT_TOT       104
#define DB_INIT_SLOT_CUR       112
#define DB_INIT_SLOT_TOT       120
#define DB_INIT_CODE_CUR       128
#define DB_INIT_CODE_TOT       136
#define DB_INIT_BRANCH_CUR     144
#define DB_INIT_BRANCH_TOT     152
#define DB_INIT_LAST_ACCT      160
#define DB_INIT_LAST_SLOT      192
#define DB_INIT_CHUNKS         224
#define DB_INIT_WRITTEN        232
#define DB_INIT_SIZE           256

/* Persistent "INIT" anchor record in MakoKvStore (Keccak-256 WAL checksummed):
 *   "INIT" (klen=4) -> MakoInitAnchor[256]
 */
#define DB_INIT_KV_KLEN        4
#define DB_INIT_KV_VLEN        256

/* Ordered key-range, prefix, and versioned cursor over MakoKvStore (src/execution/db/kv_cursor.S):
 * Matches base/base crates/execution/trie/src/db/cursor.rs (BlockNumberVersionedCursor,
 * tombstone-skipping ordered reads, zero-alloc caller-owned sorted slot view).
 *
 * MakoKvCursor (160 bytes, 16-byte aligned):
 *   +0:  const MakoKvStore *kv      +8:  u64 *order_ptr
 *   +16: u64 order_cap              +24: u64 order_len
 *   +32: u64 pos                    +40: u64 positioned (0 or 1)
 *   +48: u64 prefix_len (0..64)     +56: u64 snap_seq
 *   +64: u64 tombstones_skipped     +72: u64 seeks
 *   +80: u64 nexts                  +88: u64 reserved0
 *   +96: u8  prefix[64]
 */
#define KVC_KV                 0
#define KVC_ORDER_PTR          8
#define KVC_ORDER_CAP          16
#define KVC_ORDER_LEN          24
#define KVC_POS                32
#define KVC_POSITIONED         40
#define KVC_PREFIX_LEN         48
#define KVC_SNAP_SEQ           56
#define KVC_TOMB_SKIPPED       64
#define KVC_SEEKS              72
#define KVC_NEXTS              80
#define KVC_PREFIX             96
#define KVC_SIZE               160
#define KVC_MAX_BASE_KEY       56       /* 64 - 8B BE block_number suffix */

/* Atomic staged WriteBatch & read-your-writes snapshot session (src/execution/db/batch_session.S):
 * Matches base/base crates/execution/trie/src/batch_provider.rs (BaseProofsBatchSession):
 * append-only staged write log, O(1) savepoints/rollback, read-your-writes overlay & versioned
 * lookups, snapshot-isolation conflict checks, zero-side-effect abort, and deduplicated commit.
 *
 * MakoBatchEntry (128 bytes, stride = 1 << 7):
 *   +0:  u64 op (0=EMPTY, 1=PUT, 2=DEL)   +8:  u64 klen (1..64)
 *   +16: u64 val_off (offset in val_buf)  +24: u64 val_len (0..4096)
 *   +32: u64 stage_seq                    +40: u64 flags
 *   +48: u64 reserved0                    +56: u64 reserved1
 *   +64: u8  key[64]
 */
#define KVB_OP_EMPTY           0
#define KVB_OP_PUT             1
#define KVB_OP_DEL             2

#define KVB_ENT_OP             0
#define KVB_ENT_KLEN           8
#define KVB_ENT_VAL_OFF        16
#define KVB_ENT_VAL_LEN        24
#define KVB_ENT_SEQ            32
#define KVB_ENT_FLAGS          40
#define KVB_ENT_KEY            64
#define KVB_ENT_SIZE           128
#define KVB_ENT_SHIFT          7

/* MakoBatchSavepoint (32 bytes): O(1) nested rollback point inside an open MakoBatchSession. */
#define KVB_SP_ENT_LEN         0
#define KVB_SP_VAL_USED        8
#define KVB_SP_STAGE_SEQ       16
#define KVB_SP_BLOCK_NUM       24
#define KVB_SP_SIZE            32

/* MakoBatchSession (128 bytes, 16-byte aligned):
 *   +0:   MakoKvStore *kv           +8:   MakoBatchEntry *ent_ptr
 *   +16:  u64 ent_cap               +24:  u64 ent_len
 *   +32:  u8 *val_buf               +40:  u64 val_cap
 *   +48:  u64 val_used              +56:  u64 state (0=OPEN, 1=COMMITTED, 2=ABORTED)
 *   +64:  u64 stage_seq             +72:  u64 puts_staged
 *   +80:  u64 dels_staged           +88:  u64 commits
 *   +96:  u64 read_hits_stage       +104: u64 read_hits_base
 *   +112: u64 block_num             +120: u64 base_seq
 */
#define KVB_STATE_OPEN         0
#define KVB_STATE_COMMITTED    1
#define KVB_STATE_ABORTED      2

#define KVB_KV                 0
#define KVB_ENT_PTR            8
#define KVB_ENT_CAP            16
#define KVB_ENT_LEN            24
#define KVB_VAL_BUF            32
#define KVB_VAL_CAP            40
#define KVB_VAL_USED           48
#define KVB_STATE              56
#define KVB_STAGE_SEQ          64
#define KVB_PUTS_STAGED        72
#define KVB_DELS_STAGED        80
#define KVB_COMMITS            88
#define KVB_READ_HITS_STAGE    96
#define KVB_READ_HITS_BASE     104
#define KVB_BLOCK_NUM          112
#define KVB_BASE_SEQ           120
#define KVB_SIZE               128


/* Bounded incremental history pruner & watermark scheduler (src/execution/db/pruner.S):
 * Matches base/base crates/execution/trie/src/prune/{pruner.rs,error.rs,task.rs}:
 * batched retention pruning across MakoProofHistory, MakoTrieHistory, and optional MakoKvStore
 * WAL, respecting min_block_interval, min_time_interval_ns, max_blocks_per_run, and ProofWindow
 * floor-pin safety with structured MakoPruneRunStats telemetry.
 */
#define PRUNE_DEFAULT_BATCH    2000

#define PRUNE_CFG_F_FLOOR_PIN  1        /* Clamp target <= floor_pin_block */
#define PRUNE_CFG_F_STRICT_SYNC 2       /* Reject diverged hist/trie latest_block */
#define PRUNE_CFG_F_VALID_MASK 3

/* MakoPruneConfig (64 bytes, 16-byte aligned):
 *   +0:  u64 retention_blocks       +8:  u64 prune_batch_size (> 0)
 *   +16: u64 min_block_interval     +24: u64 max_blocks_per_run (0 = unlimited)
 *   +32: u64 min_time_interval_ns   +40: u64 compact_dead_thresh (0 = disabled)
 *   +48: u64 floor_pin_block        +56: u64 flags (PRUNE_CFG_F_*)
 */
#define PRUNE_CFG_RETENTION    0
#define PRUNE_CFG_BATCH_SIZE   8
#define PRUNE_CFG_MIN_BLOCKS   16
#define PRUNE_CFG_MAX_PER_RUN  24
#define PRUNE_CFG_MIN_TIME_NS  32
#define PRUNE_CFG_COMPACT_THR  40
#define PRUNE_CFG_FLOOR_PIN    48
#define PRUNE_CFG_FLAGS        56
#define PRUNE_CFG_SIZE         64

/* MakoPruneRunStats / PrunerOutput (96 bytes, 16-byte aligned):
 *   +0:  u64 start_block            +8:  u64 end_block
 *   +16: u64 target_block           +24: u64 blocks_pruned
 *   +32: u64 batches_executed       +40: u64 hist_entries_pruned
 *   +48: u64 trie_entries_pruned    +56: u64 total_entries_pruned
 *   +64: u64 duration_ns            +72: u64 dead_wal_bytes
 *   +80: u64 flags (PRUNE_OUT_F_*)  +88: u64 remaining_blocks
 */
#define PRUNE_OUT_F_RAN        1        /* At least one batch committed */
#define PRUNE_OUT_F_CAPPED     2        /* Stopped at max_blocks_per_run; backlog remains */
#define PRUNE_OUT_F_COMPACT_DUE 4       /* kv dead_wal_bytes >= compact_dead_thresh */
#define PRUNE_OUT_F_PIN_CLAMPED 8       /* Target clamped by floor_pin_block */
#define PRUNE_OUT_F_SKIPPED    16       /* Run/tick skipped (paused, cadence, or up-to-date) */

#define PRUNE_ST_START_BLK     0
#define PRUNE_ST_END_BLK       8
#define PRUNE_ST_TARGET_BLK    16
#define PRUNE_ST_BLOCKS_PRUNED 24
#define PRUNE_ST_BATCHES       32
#define PRUNE_ST_HIST_PRUNED   40
#define PRUNE_ST_TRIE_PRUNED   48
#define PRUNE_ST_TOTAL_ENTRIES 56
#define PRUNE_ST_DURATION_NS   64
#define PRUNE_ST_DEAD_WAL      72
#define PRUNE_ST_FLAGS         80
#define PRUNE_ST_REMAINING     88
#define PRUNE_ST_SIZE          96

/* MakoPruneWindow (32 bytes, 16-byte aligned): */
#define PRUNE_WIN_F_HIST       1
#define PRUNE_WIN_F_TRIE       2
#define PRUNE_WIN_F_MISMATCH   4

#define PRUNE_WIN_EARLIEST     0
#define PRUNE_WIN_LATEST       8
#define PRUNE_WIN_HAS          16
#define PRUNE_WIN_FLAGS        24
#define PRUNE_WIN_SIZE         32

/* MakoPrunePlan (48 bytes, 16-byte aligned): */
#define PRUNE_PLAN_F_NEEDED    1        /* run_end_block > start_block */
#define PRUNE_PLAN_START       0
#define PRUNE_PLAN_RUN_END     8
#define PRUNE_PLAN_FULL_TARGET 16
#define PRUNE_PLAN_LATEST      24
#define PRUNE_PLAN_REMAINING   32
#define PRUNE_PLAN_FLAGS       40
#define PRUNE_PLAN_SIZE        48

/* MakoHistoryPruner (192 bytes, 16-byte aligned):
 *   +0:   MakoProofHistory *hist      +8:   MakoTrieHistory *trie_hist
 *   +16:  MakoKvStore *kv             +24:  const IoVtable *io
 *   +32:  MakoPruneConfig cfg (64B)   +96:  u64 has_run
 *   +104: u64 last_run_head           +112: u64 last_run_ns
 *   +120: u64 last_watermark          +128: u64 total_runs
 *   +136: u64 total_batches           +144: u64 total_blocks_pruned
 *   +152: u64 total_hist_pruned       +160: u64 total_trie_pruned
 *   +168: u64 total_skips             +176: u64 paused
 *   +184: u64 reserved
 */
#define PRUNE_HIST             0
#define PRUNE_TRIE_HIST        8
#define PRUNE_KV               16
#define PRUNE_IO               24
#define PRUNE_CFG              32
#define PRUNE_HAS_RUN          96
#define PRUNE_LAST_HEAD        104
#define PRUNE_LAST_NS          112
#define PRUNE_WATERMARK        120
#define PRUNE_TOTAL_RUNS       128
#define PRUNE_TOTAL_BATCHES    136
#define PRUNE_TOTAL_BLOCKS     144
#define PRUNE_TOTAL_HIST       152
#define PRUNE_TOTAL_TRIE       160
#define PRUNE_TOTAL_SKIPS      168
#define PRUNE_PAUSED           176
#define PRUNE_RESERVED         184
#define PRUNE_SIZE             192

#endif /* MAKO_DB_INC */
