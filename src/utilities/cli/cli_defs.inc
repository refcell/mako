/* Canonical struct offsets and constants for src/utilities/cli (CLI + logfmt logger). */
#ifndef MAKO_CLI_DEFS_INC
#define MAKO_CLI_DEFS_INC

#include "../json/json_defs.inc"

/* Subcommands. */
#define CLI_CMD_NONE          0
#define CLI_CMD_NODE          1
#define CLI_CMD_CONSENSUS     2
#define CLI_CMD_BATCHER       3
#define CLI_CMD_PROOF         4
#define CLI_CMD_REPLAY        5
#define CLI_CMD_VERSION       6
#define CLI_CMD_HELP          7

/* Structured log levels. */
#define LOG_LEVEL_ERROR       0
#define LOG_LEVEL_WARN        1
#define LOG_LEVEL_INFO        2
#define LOG_LEVEL_DEBUG       3
#define LOG_LEVEL_TRACE       4

/* Boolean CLI flags bitmask. */
#define CLI_FLAG_SEQUENCER    1
#define CLI_FLAG_DEV          2

/* Defaults & explicit bounds. */
#define CLI_DEFAULT_CHAIN_ID  8453
#define CLI_DEFAULT_HTTP_PORT 8545
#define CLI_DEFAULT_AUTH_PORT 8551
#define CLI_DEFAULT_MET_PORT  9001
#define CLI_MAX_ARGC          64
#define CLI_MAX_ARG_LEN       256

/* MakoCliConfig: 96 bytes. */
#define CLI_CFG_CMD           0
#define CLI_CFG_CHAIN_ID      8
#define CLI_CFG_HTTP_PORT     16
#define CLI_CFG_AUTH_PORT     24
#define CLI_CFG_METRICS_PORT  32
#define CLI_CFG_LOG_LEVEL     40
#define CLI_CFG_DATADIR_PTR   48
#define CLI_CFG_DATADIR_LEN   56
#define CLI_CFG_JWT_PTR       64
#define CLI_CFG_JWT_LEN       72
#define CLI_CFG_FLAGS         80
#define CLI_CFG_SIZE          96

/* Zero-alloc KEY=VALUE env/config file parser bounds & MakoEnvEntry (32 bytes). */
#define ENV_MAX_KEY_LEN       64
#define ENV_MAX_VAL_LEN       256
#define ENV_MAX_LINES         256

#define ENV_KEY_OFF           0
#define ENV_KEY_LEN           8
#define ENV_VAL_OFF           16
#define ENV_VAL_LEN           24
#define ENV_ENTRY_SIZE        32

/* Zero-alloc TOML config parser bounds, value kinds, sections, and MakoTomlEntry (48B). */
#define TOML_MAX_KEY_LEN      64
#define TOML_MAX_VAL_LEN      256
#define TOML_MAX_LINES        256
#define TOML_MAX_SECT_LEN     64

#define TOML_KIND_NONE        0
#define TOML_KIND_SECTION     1
#define TOML_KIND_STRING      2
#define TOML_KIND_INT         3
#define TOML_KIND_BOOL        4

#define TOML_SECT_ROOT        0
#define TOML_SECT_RPC         1
#define TOML_SECT_METRICS     2
#define TOML_SECT_LOG         3
#define TOML_SECT_OTHER       4

#define TOML_E_KIND           0
#define TOML_E_KEY_OFF        8
#define TOML_E_KEY_LEN        16
#define TOML_E_VAL_OFF        24
#define TOML_E_VAL_LEN        32
#define TOML_E_NUM            40
#define TOML_E_SIZE           48

#endif /* MAKO_CLI_DEFS_INC */
