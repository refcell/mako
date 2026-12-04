/* Canonical constants and struct layouts for src/execution/rpc/ (Ethereum JSON-RPC server).
 * Pure AArch64, static-arena, zero heap allocation; implements the standard Base/Ethereum
 * eth_*, web3_clientVersion, and net_version JSON-RPC surface. */
#ifndef MAKO_EXEC_RPC_INC
#define MAKO_EXEC_RPC_INC

#include "mako/layout.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../../utilities/http/http_defs.inc"
#include "../db/db.inc"
#include "../evm/evm_layout.inc"
#include "../txpool/txpool.inc"
#include "../node/evm_bridge.inc"
#include "../trie/trie.inc"

/* Ethereum JSON-RPC application error codes (EIP-1474). */
#define ETH_ERR_EXEC_REVERT            -32000
#define ETH_ERR_RESOURCE_NOT_FOUND     -32001
#define ETH_ERR_LIMIT_EXCEEDED         -32005

/* Ethereum JSON-RPC method IDs returned by mako_ethrpc_route_method. */
#define ETH_MID_CHAIN_ID               1
#define ETH_MID_BLOCK_NUMBER           2
#define ETH_MID_GET_BLK_BY_NUM         3
#define ETH_MID_GET_BLK_BY_HASH        4
#define ETH_MID_GET_BALANCE            5
#define ETH_MID_GET_TX_COUNT           6
#define ETH_MID_GET_CODE               7
#define ETH_MID_GET_STORAGE_AT         8
#define ETH_MID_CALL                   9
#define ETH_MID_ESTIMATE_GAS           10
#define ETH_MID_SEND_RAW_TX            11
#define ETH_MID_GET_TX_RECEIPT         12
#define ETH_MID_GAS_PRICE              13
#define ETH_MID_MAX_PRIO_FEE           14
#define ETH_MID_WEB3_CLIENT_VER        15
#define ETH_MID_NET_VERSION            16
#define ETH_MID_SYNCING                17
#define ETH_MID_BLOB_BASE_FEE          18
#define ETH_MID_PROTO_VER              19
#define ETH_MID_NET_LISTENING          20
#define ETH_MID_GET_BLK_TXC_NUM        21
#define ETH_MID_GET_BLK_TXC_HASH       22
#define ETH_MID_GET_BLK_RECEIPTS       23
#define ETH_MID_FEE_HISTORY            24
#define ETH_MID_WEB3_SHA3              25
#define ETH_MID_NET_PEER_COUNT         26
#define ETH_MID_GET_LOGS               27
#define ETH_MID_GET_PROOF              28
#define ETH_MID_MAX                    28

/* Block tag kinds (MakoEthBlockTag.kind). */
#define ETH_BTAG_NUM                   0
#define ETH_BTAG_LATEST                1
#define ETH_BTAG_EARLIEST              2
#define ETH_BTAG_PENDING               3
#define ETH_BTAG_SAFE                  4
#define ETH_BTAG_FINALIZED             5

/* MakoEthBlockTag: 16 bytes. */
#define ETH_BTAG_KIND                  0
#define ETH_BTAG_NUMBER                8
#define ETH_BTAG_SIZE                  16

/* MakoEthCallReq flags (ETH_CALL_FLAGS). */
#define ETH_CALL_F_FROM                1
#define ETH_CALL_F_TO                  2
#define ETH_CALL_F_GAS                 4
#define ETH_CALL_F_GAS_PRICE           8
#define ETH_CALL_F_VALUE               16
#define ETH_CALL_F_DATA                32

/* MakoEthCallReq: 128 bytes (16-byte aligned; decoded eth_call / eth_estimateGas object). */
#define ETH_CALL_FLAGS                 0       /* u64 bitmask of ETH_CALL_F_* */
#define ETH_CALL_GAS                   8       /* u64 gas limit */
#define ETH_CALL_GAS_PRICE             16      /* u64 gasPrice / maxFeePerGas */
#define ETH_CALL_DATA_LEN              24      /* u64 calldata length */
#define ETH_CALL_DATA_PTR              32      /* u8 *calldata buffer */
#define ETH_CALL_FROM                  40      /* u8[20] caller address (+40..59) */
#define ETH_CALL_TO                    64      /* u8[20] target address (+64..83) */
#define ETH_CALL_VALUE                 96      /* U256 (32B LE, +96..127) */
#define ETH_CALL_SIZE                  128

/* MakoEthReceiptRec flags (ETH_RCPT_FLAGS). */
#define ETH_RCPT_F_VALID               1
#define ETH_RCPT_F_HAS_TO              2
#define ETH_RCPT_F_HAS_CONTRACT        4

/* MakoEthReceiptRec: 480 bytes (16-byte aligned; stored receipt indexed by tx hash). */
#define ETH_RCPT_TX_HASH               0       /* B256 (32B) */
#define ETH_RCPT_BLK_HASH              32      /* B256 (32B) */
#define ETH_RCPT_BLK_NUM               64      /* u64 */
#define ETH_RCPT_TX_INDEX              72      /* u64 */
#define ETH_RCPT_GAS_USED              80      /* u64 */
#define ETH_RCPT_CUM_GAS               88      /* u64 */
#define ETH_RCPT_EFF_GAS_PRICE         96      /* u64 */
#define ETH_RCPT_STATUS                104     /* u64 (0 or 1) */
#define ETH_RCPT_TX_TYPE               112     /* u64 (0..4 or 0x7e) */
#define ETH_RCPT_FLAGS                 120     /* u64 (ETH_RCPT_F_*) */
#define ETH_RCPT_FROM                  128     /* u8[20] (+128..147) */
#define ETH_RCPT_TO                    160     /* u8[20] (+160..179) */
#define ETH_RCPT_CONTRACT              192     /* u8[20] (+192..211) */
#define ETH_RCPT_BLOOM                 224     /* u8[256] (+224..479) */
#define ETH_RCPT_SIZE                  480

/* MakoEthBlockRec: 832 bytes (16-byte aligned; stored canonical block header + tx slice). */
#define ETH_BLK_HDR                    0       /* MakoHeader (720B) */
#define ETH_BLK_HASH                   720     /* B256 (32B) */
#define ETH_BLK_VALID                  752     /* u64 (1 if populated) */
#define ETH_BLK_TX_OFF                 760     /* u64 start idx in server tx_hashes */
#define ETH_BLK_EXTRA                  768     /* u8[32] owned copy of extraData */
#define ETH_BLK_TX_COUNT               800     /* u64 number of txs in block */
#define ETH_BLK_SIZE_BYTES             808     /* u64 encoded block byte size */
#define ETH_BLK_EXTRA_LEN              816     /* u64 extraData byte len (<= 32) */
#define ETH_BLK_PAD                    824     /* u64 */
#define ETH_BLK_SIZE                   832

/* Bounded TigerStyle limits. */
#define ETH_RPC_MAX_HEX_BYTES          1048576 /* 1 MiB cap for hex byte writes */
#define ETH_RPC_MAX_BLOCK_TXS          1024
#define ETH_RPC_DEFAULT_PRIO_FEE       1000000 /* 0.001 gwei suggested Base priority fee */
#define ETH_RPC_DEFAULT_GAS_CAP        30000000
#define ETH_RPC_DEFAULT_EVM_STEPS      65536
#define ETH_RPC_ESTIMATE_ITERS         16      /* binary-search refinement iterations */
#define ETH_RPC_BASE_MAINNET_ID        8453
#define ETH_RPC_MAX_BATCH              64
#define ETH_RPC_MAX_FEE_HISTORY        256
#define ETH_RPC_MAX_REWARD_PCT         16
#define ETH_RPC_MAX_LOG_RANGE          10000
#define ETH_RPC_MAX_LOGS               256
#define ETH_RPC_MAX_PROOF_KEYS         16
#define ETH_RPC_MAX_PROOF_NODES        64

/* MakoEthLogRec flags (ETH_LOG_FLAGS). */
#define ETH_LOG_F_VALID                1
#define ETH_LOG_F_REMOVED              2

/* MakoEthLogRec: 272 bytes (16-byte aligned; embeds MakoLog at +0..175). */
#define ETH_LOG_LOG                    0       /* MakoLog (176B) */
#define ETH_LOG_BLK_HASH               176     /* B256 (32B) */
#define ETH_LOG_TX_HASH                208     /* B256 (32B) */
#define ETH_LOG_BLK_NUM                240     /* u64 */
#define ETH_LOG_TX_INDEX               248     /* u64 */
#define ETH_LOG_LOG_INDEX              256     /* u64 */
#define ETH_LOG_FLAGS                  264     /* u64 (ETH_LOG_F_*) */
#define ETH_LOG_SIZE                   272

/* MakoEthRpcExt: 96 bytes (16-byte aligned; optional log/proof/peer state at ETHS_EXT). */
#define ETHEXT_LOGS                    0       /* MakoEthLogRec * */
#define ETHEXT_LOG_CAP                 8       /* u64 */
#define ETHEXT_LOG_LEN                 16      /* u64 */
#define ETHEXT_PEER_COUNT              24      /* u64 */
#define ETHEXT_PROOF_SR                32      /* const MakoStateRootScratch * */
#define ETHEXT_PROOF_NODES             40      /* Slice * */
#define ETHEXT_PROOF_MAX_NODES         48      /* u64 */
#define ETHEXT_PROOF_ARENA             56      /* u8 * */
#define ETHEXT_PROOF_ARENA_CAP         64      /* u64 */
#define ETHEXT_LOG_DATA                72      /* u8 * (optional log data arena) */
#define ETHEXT_LOG_DATA_CAP            80      /* u64 */
#define ETHEXT_LOG_DATA_USED           88      /* u64 */
#define ETHEXT_SIZE                    96

/* MakoEthRpcServer: 320 bytes (16-byte aligned; static-arena Ethereum JSON-RPC state). */
#define ETHS_DB                        0       /* MakoStateDb * */
#define ETHS_TXPOOL                    8       /* MakoTxPool * (optional) */
#define ETHS_BLOCKS                    16      /* MakoEthBlockRec * */
#define ETHS_BLOCK_CAP                 24      /* u64 */
#define ETHS_BLOCK_LEN                 32      /* u64 */
#define ETHS_HEAD_IDX                  40      /* u64 */
#define ETHS_SAFE_IDX                  48      /* u64 */
#define ETHS_FIN_IDX                   56      /* u64 */
#define ETHS_RECEIPTS                  64      /* MakoEthReceiptRec * */
#define ETHS_RCPT_CAP                  72      /* u64 */
#define ETHS_RCPT_LEN                  80      /* u64 */
#define ETHS_TX_HASHES                 88      /* u8 * (array of 32B B256 hashes) */
#define ETHS_TX_HASH_CAP               96      /* u64 */
#define ETHS_TX_HASH_LEN               104     /* u64 */
#define ETHS_CHAIN_ID                  112     /* u64 (default 8453) */
#define ETHS_PRIO_FEE                  120     /* u64 (default 1000000 wei) */
#define ETHS_SPEC_ID                   128     /* u64 (default EVM_SPEC_JOVIAN) */
#define ETHS_CALL_GAS_CAP              136     /* u64 (default 30000000) */
#define ETHS_EVM_STACK                 144     /* u8 * (EVM_STACK_BYTES = 32768) */
#define ETHS_EVM_MEM                   152     /* u8 * */
#define ETHS_EVM_MEM_CAP               160     /* u64 */
#define ETHS_EVM_JUMPDEST              168     /* u8 * (>= EVM_MAX_CODE_SIZE) */
#define ETHS_EVM_RD                    176     /* u8 * */
#define ETHS_EVM_RD_CAP                184     /* u64 */
#define ETHS_SCRATCH                   192     /* u8 * (calldata / raw tx scratch) */
#define ETHS_SCRATCH_CAP               200     /* u64 */
#define ETHS_BHASHES                   208     /* const u8 * (optional 256x32B) */
#define ETHS_EVM_MAX_STEPS             216     /* u64 */
#define ETHS_TX_ARENA                  224     /* u8 * (persistent raw tx storage) */
#define ETHS_TX_ARENA_CAP              232     /* u64 */
#define ETHS_TX_ARENA_USED             240     /* u64 */
#define ETHS_FLAGS                     248     /* u64 */
#define ETHS_EXT                       248     /* MakoEthRpcExt * (optional logs/proof/peers) */
#define ETHS_WORK_TX                   256     /* MakoTx * (384B scratch) */
#define ETHS_WORK_FRAME                264     /* EvmFrame * (304B scratch) */
#define ETHS_WORK_ENV                  272     /* EvmEnv * (224B scratch) */
#define ETHS_WORK_HVT                  280     /* EvmHostVtable * (128B scratch) */
#define ETHS_WORK_HCTX                 288     /* MakoDbHostCtx * (64B scratch) */
#define ETHS_WORK_CALL                 296     /* MakoEthCallReq * (128B scratch) */
#define ETHS_BLOCK_EVM_ARENA           304     /* const MakoBlockEvmArena * (optional full EVM) */
#define ETHS_LAST_OUT_LEN              312     /* u64 last bridge eth_call return data len */
#define ETHS_SIZE                      320

#endif /* MAKO_EXEC_RPC_INC */
