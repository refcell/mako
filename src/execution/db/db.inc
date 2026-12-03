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

#endif /* MAKO_DB_INC */
