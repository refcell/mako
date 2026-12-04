/* BatcherCli argument struct layout and constants (AArch64 LE).
 * Matches base/base crates/batcher/cli/src/cli.rs. */
#ifndef MAKO_BATCHER_CLI_INC
#define MAKO_BATCHER_CLI_INC

#include "../metrics/metrics.inc"

/* =========================================================================
 * BatcherCliArgs (512 bytes, 16-byte aligned).
 * Embeds BatcherConfig (256B) at offset 0 so cli* is directly a BatcherConfig*.
 * ========================================================================= */
#define BCLI_CFG                    0    /* BatcherConfig (256B: 0..255) */
#define BCLI_L1_RPC_PTR             256  /* const u8* */
#define BCLI_L1_RPC_LEN             264  /* u64 */
#define BCLI_L1_WS_PTR              272  /* const u8* */
#define BCLI_L1_WS_LEN              280  /* u64 */
#define BCLI_SEQ_URLS_PTR           288  /* const u8* (CSV) */
#define BCLI_SEQ_URLS_LEN           296  /* u64 */
#define BCLI_ADMIN_ADDR_PTR         304  /* const u8* */
#define BCLI_ADMIN_ADDR_LEN         312  /* u64 */
#define BCLI_ADMIN_PORT             320  /* u64 (0=disabled, 1..65535=enabled) */
#define BCLI_METRICS_PORT           328  /* u64 (default 9001, 0..65535) */
#define BCLI_MAX_CALLDATA           336  /* u64 (--max-calldata-size-bytes) */
#define BCLI_WAIT_SYNC_TIMEOUT_MS   344  /* u64 (default 600000 ms) */
#define BCLI_PUBLISH_RETRIES        352  /* u64 (default 10) */
#define BCLI_MIN_TIP_CAP            360  /* u64 wei (default 0) */
#define BCLI_MIN_BASEFEE            368  /* u64 wei (default 0) */
#define BCLI_SHADOW_ROLLUP_PTR      376  /* const u8* */
#define BCLI_SHADOW_ROLLUP_LEN      384  /* u64 */
#define BCLI_SHADOW_L2_PTR          392  /* const u8* */
#define BCLI_SHADOW_L2_LEN          400  /* u64 */
#define BCLI_SEEN_FLAGS             408  /* u64 bitmask of required/override flags */
#define BCLI_SIZE                   512

/* BCLI_SEEN_FLAGS bits. */
#define BCLI_SEEN_L1_RPC            1
#define BCLI_SEEN_SEQ_URLS          2
#define BCLI_SEEN_MAX_CALLDATA      4
#define BCLI_SEEN_REQUIRED_MASK     3    /* L1_RPC | SEQ_URLS */

/* Explicit parser bounds. */
#define BCLI_MAX_ARGC               64
#define BCLI_MAX_ARG_LEN            256
#define BCLI_DEFAULT_METRICS_PORT   9001
#define BCLI_DEFAULT_WAIT_SYNC_MS   600000
#define BCLI_DEFAULT_PUB_RETRIES    10
#define BCLI_GWEI_SCALE             1000000000

/* Table entry dispatch kinds (4 x u16 per 8-byte entry). */
#define BCLI_K_BOOL_SET             0
#define BCLI_K_BOOL_CLR             1
#define BCLI_K_STR                  2
#define BCLI_K_ENUM                 3
#define BCLI_K_U64                  4
#define BCLI_K_SECS                 5
#define BCLI_K_GWEI                 6
#define BCLI_K_SPECIAL_U64          7

/* BCLI_K_ENUM sub-codes. */
#define BCLI_ENUM_DA_TYPE           0
#define BCLI_ENUM_THROTTLE_STRAT    1
#define BCLI_ENUM_SHADOW_INBOX      2

/* BCLI_K_SPECIAL_U64 sub-codes. */
#define BCLI_SPEC_COMP_TARGET       0
#define BCLI_SPEC_MAX_CALLDATA      1
#define BCLI_SPEC_ADMIN_PORT        2
#define BCLI_SPEC_METRICS_PORT      3

/* Number of entries in L_bcli_tbl (must match cli.S). */
#define BCLI_FLAG_COUNT             44
#define BCLI_T_START                (BCFG_THROTTLE_CFG + THR_START_BYTES)
#define BCLI_T_FULL                 (BCFG_THROTTLE_CFG + THR_FULL_BYTES)
#define BCLI_T_BLK_LO               (BCFG_THROTTLE_CFG + THR_BLOCK_LOWER)
#define BCLI_T_BLK_HI               (BCFG_THROTTLE_CFG + THR_BLOCK_UPPER)
#define BCLI_T_TX_LO                (BCFG_THROTTLE_CFG + THR_TX_LOWER)
#define BCLI_T_TX_HI                (BCFG_THROTTLE_CFG + THR_TX_UPPER)

#endif /* MAKO_BATCHER_CLI_INC */
