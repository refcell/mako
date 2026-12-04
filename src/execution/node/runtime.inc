/* Canonical struct layouts and constants for mako CLI dispatch & live node runtime.
 * Pure AArch64, static zero-heap arenas, native 200ms Base L2 blocks (150ms seal). */
#ifndef MAKO_EXEC_NODE_RUNTIME_INC
#define MAKO_EXEC_NODE_RUNTIME_INC

#include "mako/layout.inc"
#include "../../utilities/cli/cli_defs.inc"
#include "../../utilities/io/io_defs.inc"
#include "evm_bridge.inc"

/* Extended node CLI flags (stored outside MakoCliConfig so utilities/cli stays untouched). */
#define NODE_EXT_DEV_L1          1

/* Canonical Base / Devnet L1 & L2 defaults. */
#define NODE_DEV_L1_CHAIN_ID     900
#define NODE_DEV_L1_HTTP_PORT    18545
#define NODE_DEV_L2_CHAIN_ID     901
#define NODE_MAINNET_CHAIN_ID    8453
#define NODE_SEPOLIA_CHAIN_ID    84532
#define NODE_DEVNET_ALT_CHAIN_ID 84538453
#define NODE_GENESIS_BASE_FEE    1000000000
#define NODE_LOOPBACK_IP_BE      0x0100007f

/* Kqueue listener udata tags & bounded server limits. */
#define NODE_UDATA_HTTP          1
#define NODE_UDATA_AUTH          2
#define NODE_LISTEN_BACKLOG      16
#define NODE_MAX_TICKS           0x0000ffff

/* Exact ASCII string lengths matching src/execution/node/cli_strings.S. */
#define CLI_LEN_VERSION          71
#define CLI_LEN_HELP             480
#define CLI_LEN_DEV_L1           8
#define CLI_LEN_ERR_USAGE        49
#define CLI_LEN_ERR_CFG          34
#define CLI_LEN_PROBE_HTTP       103

/* MakoNodeRunCtx: 128 bytes (16-byte aligned; live TCP/kqueue HTTP & Engine API runner). */
#define NRUN_RPC_SRV             0       /* MakoEthRpcServer * */
#define NRUN_ENG_SRV             8       /* MakoEngineServer * */
#define NRUN_IO_VT               16      /* const IoVtable * */
#define NRUN_HTTP_FD             24      /* i64 (-1 if disabled) */
#define NRUN_AUTH_FD             32      /* i64 (-1 if disabled) */
#define NRUN_KQ_FD               40      /* i64 (-1 if closed) */
#define NRUN_RX_BUF              48      /* u8 * */
#define NRUN_RX_CAP              56      /* u64 */
#define NRUN_TX_BUF              64      /* u8 * */
#define NRUN_TX_CAP              72      /* u64 */
#define NRUN_TMP_BUF             80      /* u8 * */
#define NRUN_TMP_CAP             88      /* u64 */
#define NRUN_HTTP_REQS           96      /* u64 */
#define NRUN_AUTH_REQS           104     /* u64 */
#define NRUN_HTTP_PORT           112     /* u64 (bound port) */
#define NRUN_AUTH_PORT           120     /* u64 (bound port) */
#define NRUN_SIZE                128

/* MakoCliArena: 339968 bytes (16-byte aligned; static zero-heap CLI + full EVM node arena). */
#define CAR_LOG_BUF              0       /* 1024B */
#define CAR_LOG_CAP              1024
#define CAR_GEN_HDR              1024    /* 720B (MakoHeader) */
#define CAR_RPC_SRV              1744    /* 320B (MakoEthRpcServer) */
#define CAR_DB                   2064    /* 160B (MakoStateDb) */
#define CAR_POOL                 2224    /* 32B  (MakoTxPool) */
#define CAR_POOL_SLOTS           2256    /* 256B (4 * 64B) */
#define CAR_BLOCKS               2512    /* 1664B (2 * 832B) */
#define CAR_RCPTS                4176    /* 960B (2 * 480B) */
#define CAR_TX_HASHES            5136    /* 256B (8 * 32B) */
#define CAR_HTTP_OUT             5392    /* 4096B */
#define CAR_HTTP_TMP             9488    /* 4096B */
#define CAR_DB_ACCTS             13584   /* 1024B (8 * 128B) */
#define CAR_DB_SLOTS             14608   /* 1024B (8 * 128B) */
#define CAR_DB_TSLOTS            15632   /* 512B  (4 * 128B) */
#define CAR_DB_CODES             16144   /* 512B  (8 * 64B) */
#define CAR_DB_JRN               16656   /* 1024B (8 * 128B) */
#define CAR_DB_CODE_DATA         17680   /* 1024B */
#define CAR_WORK_TX              18704   /* 384B */
#define CAR_WORK_FRAME           19088   /* 304B */
#define CAR_WORK_ENV             19392   /* 224B */
#define CAR_WORK_HVT             19616   /* 128B */
#define CAR_WORK_HCTX            19744   /* 64B */
#define CAR_WORK_CALL            19808   /* 128B */
#define CAR_SCRATCH              19936   /* 4096B */
#define CAR_RCFG                 24032   /* 320B (RollupConfig) */
#define CAR_BINFO                24352   /* 80B  (BlockInfo) */
#define CAR_THR_CFG              24432   /* 64B  (ThrottleConfig) */
#define CAR_CNODE                24576   /* 38576B (ConsensusNode) */
#define CAR_TX_ARENA             65536   /* 4096B (raw tx storage for eth_sendRawTransaction) */
#define CAR_TX_ARENA_CAP         4096
#define CAR_EVM_ARENA            69632   /* 192B  (MakoBlockEvmArena) */
#define CAR_EVM_STATE            69824   /* 128B  (EvmState) */
#define CAR_EVM_HOST             69952   /* 160B  (MakoEvmBridgeHost) */
#define CAR_EVM_VT               70112   /* 128B  (EvmHostVtable) */
#define CAR_EVM_ENV              70240   /* 224B  (EvmEnv) */
#define CAR_EVM_ACCTS            70464   /* 8192B (64 * 128B) */
#define CAR_EVM_ACCTS_CAP        64
#define CAR_EVM_SLOTS            78656   /* 8192B (64 * 128B) */
#define CAR_EVM_SLOTS_CAP        64
#define CAR_EVM_TRANS            86848   /* 2048B (16 * 128B) */
#define CAR_EVM_TRANS_CAP        16
#define CAR_EVM_JRN              88896   /* 8192B (128 * 64B) */
#define CAR_EVM_JRN_CAP          128
#define CAR_EVM_LOGS             97088   /* 8192B (32 * 256B) */
#define CAR_EVM_LOGS_CAP         32
#define CAR_EVM_FRAME_ARENA      105280  /* 198656B (4 * 49664B nested frames) */
#define CAR_EVM_FRAME_CAP        198656
#define CAR_EVM_CODE_ARENA       303936  /* 16384B (deployed code arena) */
#define CAR_EVM_CODE_CAP         16384
#define CAR_EVM_LOG_RLP          320320  /* 8192B (log RLP & eth_call return data buf) */
#define CAR_EVM_LOG_RLP_CAP      8192
#define CAR_EVM_LOG_DATA         328512  /* 8192B (persistent child log data pool) */
#define CAR_EVM_LOG_DATA_CAP     8192
#define CAR_SIZE                 339968

#endif /* MAKO_EXEC_NODE_RUNTIME_INC */
