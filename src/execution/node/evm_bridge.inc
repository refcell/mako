/* Canonical layouts for bridging MakoStateDb with the verified EvmHost/EvmState engine. */
#ifndef MAKO_EXEC_EVM_BRIDGE_INC
#define MAKO_EXEC_EVM_BRIDGE_INC

/* MakoEvmBridgeHost: 160 bytes, 16-byte aligned.
 * Embeds EvmHost (128B) at offset 0 so all mako_evm_host_* callbacks accept it directly,
 * followed by a per-tx bump pool for copying child-frame LOG data safely out of frame memory.
 *   +0:   EvmHost host (128B)
 *   +128: u8 *log_data_buf   +136: u64 log_data_cap
 *   +144: u64 log_data_off   +152: u64 reserved
 */
#define BEVH_HOST                0
#define BEVH_LOG_BUF             128
#define BEVH_LOG_CAP             136
#define BEVH_LOG_OFF             144
#define BEVH_RESERVED            152
#define BEVH_SIZE                160

/* MakoBlockEvmArena: 192 bytes, 16-byte aligned.
 * Caller-allocated static workspace binding EvmState, MakoEvmBridgeHost, EvmHostVtable,
 * EvmEnv, state/journal/log tables, child-frame arena, deployed-code bump pool,
 * persistent log-data pool, and RLP receipt-logs scratch buffer.
 */
#define BEVM_STATE               0     /* EvmState *            (128B) */
#define BEVM_HOST                8     /* MakoEvmBridgeHost *   (160B) */
#define BEVM_VT                  16    /* EvmHostVtable *       (128B) */
#define BEVM_ENV                 24    /* EvmEnv *              (224B) */
#define BEVM_ACCTS               32    /* EvmAcctEntry *        (cap * 128B) */
#define BEVM_ACCTS_CAP           40    /* u64 */
#define BEVM_SLOTS               48    /* EvmSlotEntry *        (cap * 128B) */
#define BEVM_SLOTS_CAP           56    /* u64 */
#define BEVM_TRANS               64    /* EvmTransEntry *       (cap * 128B) */
#define BEVM_TRANS_CAP           72    /* u64 */
#define BEVM_JRN                 80    /* EvmJournalEntry *     (cap * 64B) */
#define BEVM_JRN_CAP             88    /* u64 */
#define BEVM_LOGS                96    /* EvmLogEntry *         (cap * 256B) */
#define BEVM_LOGS_CAP            104   /* u64 */
#define BEVM_FRAME_ARENA         112   /* u8 * (>= 2 * EVM_CHILD_ARENA_STRIDE) */
#define BEVM_FRAME_CAP           120   /* u64 */
#define BEVM_CODE_ARENA          128   /* u8 * (deployed contract bytecode pool) */
#define BEVM_CODE_CAP            136   /* u64 */
#define BEVM_LOG_RLP             144   /* u8 * (RLP logs output + per-log scratch) */
#define BEVM_LOG_RLP_CAP         152   /* u64 */
#define BEVM_LOG_DATA_BUF        160   /* u8 * (persistent log data copy pool) */
#define BEVM_LOG_DATA_CAP        168   /* u64 */
#define BEVM_RESERVED0           176   /* u64 */
#define BEVM_RESERVED1           184   /* u64 */
#define BEVM_SIZE                192

/* MakoEvmBridgeCtx: 80 bytes, 16-byte aligned — Per-tx execution context. */
#define EBC_HDR                  0     /* const MakoHeader * */
#define EBC_RAW_PTR              8     /* const u8 * */
#define EBC_RAW_LEN              16    /* u64 */
#define EBC_L1_PARAMS            24    /* const MakoL1FeeParams * (nullable) */
#define EBC_FLZ_HTAB             32    /* u32 * (8192 u32s, nullable) */
#define EBC_CHAIN_ID             40    /* u64 */
#define EBC_UPG_ID               48    /* u64 (MAKO_UPG_*) */
#define EBC_FLAGS                56    /* u64 (bit 0 = Jovian DA footprint enabled) */
#define EBC_ARENA                64    /* const MakoBlockEvmArena * */
#define EBC_RESERVED             72    /* u64 */
#define EBC_SIZE                 80

#define EBC_F_JOVIAN_DA          1

/* MakoEvmBridgeOut: 320 bytes, 16-byte aligned — Per-tx settled EVM execution result. */
#define EBO_STATUS               0     /* u64 (0 = revert/fail, 1 = success) */
#define EBO_GAS_USED             8     /* u64 */
#define EBO_EFF_TIP              16    /* u64 (eff_gas_price - base_fee, 0 for deposit) */
#define EBO_L1_FEE               24    /* u64 (low 64-bit limb of L1 data fee wei) */
#define EBO_OP_FEE               32    /* u64 (settled operator fee wei) */
#define EBO_DA_FOOTPRINT         40    /* u64 (Jovian DA footprint, 0 if disabled) */
#define EBO_LOGS_PTR             48    /* const u8 * (concatenated RLP logs) */
#define EBO_LOGS_LEN             56    /* u64 */
#define EBO_BLOOM                64    /* u8[256] (transaction LogsBloom) */
#define EBO_SIZE                 320

#endif /* MAKO_EXEC_EVM_BRIDGE_INC */
