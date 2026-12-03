/* Base Reth CLI presets, engine tuning, and endpoint validation layouts.
 * Mirrors base/base/crates/utilities/reth-cli/src/{engine.rs,version.rs}. */
#ifndef MAKO_RETH_CLI_DEFS_INC
#define MAKO_RETH_CLI_DEFS_INC

/* Network preset IDs */
#define RCLI_NET_MAINNET        1
#define RCLI_NET_SEPOLIA        2
#define RCLI_NET_DEV            3

/* Canonical Base chain IDs */
#define RCLI_CHAIN_MAINNET      8453
#define RCLI_CHAIN_SEPOLIA      84532
#define RCLI_CHAIN_DEV          901
#define RCLI_L1_MAINNET         1
#define RCLI_L1_SEPOLIA         11155111
#define RCLI_L1_DEV             900

/* Canonical Base gas limits */
#define RCLI_GAS_MAINNET        120000000
#define RCLI_GAS_SEPOLIA        60000000
#define RCLI_GAS_DEV            60000000

/* MakoRethPreset (48 bytes) */
#define RCLI_PRE_NET_ID         0
#define RCLI_PRE_CHAIN_ID       8
#define RCLI_PRE_L1_CHAIN       16
#define RCLI_PRE_HTTP_PORT      24
#define RCLI_PRE_AUTH_PORT      32
#define RCLI_PRE_GAS_LIMIT      40
#define RCLI_PRE_SIZE           48

/* BaseEngineArgs flags bitmask */
#define RCLI_FLAG_DISABLE_CACHE      1
#define RCLI_FLAG_DISABLE_PREWARM    2
#define RCLI_FLAG_LEGACY_STATEROOT   4
#define RCLI_FLAG_ALWAYS_PROC_V1     8
#define RCLI_FLAGS_VALID_MASK        15

/* Engine tuning defaults & bounds */
#define RCLI_DEF_PERSIST_THRESH      2
#define RCLI_DEF_MEM_BUF_TARGET      0
#define RCLI_DEF_CACHE_MB            4096
#define RCLI_MAX_CACHE_MB            262144
#define RCLI_DEF_RESERVED_CORES      1
#define RCLI_DEF_CONCURRENCY         16
#define RCLI_MAX_CONCURRENCY         1024
#define RCLI_MAX_PATH_LEN            4096

/* MakoEngineTuning (64 bytes) */
#define RCLI_ENG_FLAGS               0
#define RCLI_ENG_PERSIST_THRESH      8
#define RCLI_ENG_MEM_BUF_TARGET      16
#define RCLI_ENG_CACHE_MB            24
#define RCLI_ENG_RESERVED_CORES      32
#define RCLI_ENG_STATE_METRICS       40
#define RCLI_ENG_MAX_CONCURRENCY     48
#define RCLI_ENG_RESERVED            56
#define RCLI_ENG_SIZE                64

/* MakoEndpointCfg (48 bytes) */
#define RCLI_EP_HTTP_PORT            0
#define RCLI_EP_WS_PORT              8
#define RCLI_EP_AUTH_PORT            16
#define RCLI_EP_METRICS_PORT         24
#define RCLI_EP_JWT_LEN              32
#define RCLI_EP_P2P_PORT             40
#define RCLI_EP_SIZE                 48

#endif /* MAKO_RETH_CLI_DEFS_INC */
