/* Canonical constants and struct layouts for src/execution/engine/ (Engine API V3/V4).
 * Pure AArch64, static-arena, zero heap allocation; 100% interoperable with
 * Ethereum Execution APIs (Cancun/Prague), OP Stack (Ecotone/Holocene/Isthmus/Jovian),
 * and src/consensus/engine/wire.S (native 200 ms blocks). */
#ifndef MAKO_EXEC_ENGINE_INC
#define MAKO_EXEC_ENGINE_INC

#include "mako/layout.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../../utilities/http/http_defs.inc"
#include "../../consensus/consensus.inc"
#undef PATTR_TIMESTAMP
#undef PATTR_NO_TX_POOL
#undef PATTR_SIZE
#include "../payload/payload.inc"
#include "../node/node.inc"
#include "../db/db.inc"

/* Standard Ethereum Engine API JSON-RPC error codes. */
#define ENG_ERR_UNKNOWN_PAYLOAD        -38001
#define ENG_ERR_INVALID_FCU_STATE      -38002
#define ENG_ERR_INVALID_PAYLOAD_ATTRS  -38003
#define ENG_ERR_TOO_LARGE_REQUEST      -38004
#define ENG_ERR_UNSUPPORTED_FORK       -38005

/* Engine API V3/V4 method IDs returned by mako_exec_eng_route_method. */
#define ENG_MID_EXCHANGE_CAPS          1
#define ENG_MID_FCU_V3                 2
#define ENG_MID_NEW_PAYLOAD_V3         3
#define ENG_MID_NEW_PAYLOAD_V4         4
#define ENG_MID_GET_PAYLOAD_V3         5
#define ENG_MID_GET_PAYLOAD_V4         6

/* MakoEngineServer feature flags (ENGS_FLAGS). */
#define ENG_F_REQUIRE_JWT              1
#define ENG_F_EIP4788                  2
#define ENG_F_EIP2935                  4
#define ENG_F_JOVIAN_DA                8
#define ENG_F_ISTHMUS_V4               16

/* Bounded static limits (TigerStyle: explicit upper bounds on every loop). */
#define ENG_MAX_BLOCKS                 64
#define ENG_MAX_JOBS                   16
#define ENG_MAX_TXS                    256
#define ENG_MAX_EXTRA_DATA             32
#define ENG_MAX_RAW_TX_BYTES           131072
#define ENG_PID_V3_VERSION             3

/* MakoEngineBlock: 768 bytes (16-byte aligned; one stored block header + hash). */
/* MakoEngineBlock: 800 bytes (16-byte aligned; one stored block header + hash + extraData). */
#define ENGBLK_HDR                     0       /* Header (720 bytes) */
#define ENGBLK_HASH                    720     /* B256 (32 bytes) */
#define ENGBLK_VALID                   752     /* u64: 1 if populated */
#define ENGBLK_PAD                     760     /* u64 */
#define ENGBLK_EXTRA                   768     /* u8[32]: owned copy of header extraData */
#define ENGBLK_SIZE                    800

/* MakoEngineJob: 832 bytes (16-byte aligned; one cached built payload). */
#define ENGJOB_HDR                     0       /* Header (720 bytes) */
#define ENGJOB_BLOCK_HASH              720     /* B256 (32 bytes) */
#define ENGJOB_PAYLOAD_ID              752     /* u64 (big-endian 8-byte ID, != 0) */
#define ENGJOB_BLOCK_VALUE             760     /* u64 (total priority fees wei) */
#define ENGJOB_TX_OFF                  768     /* u64 (start idx in ENGS_JOB_TX_SLICES) */
#define ENGJOB_TX_COUNT                776     /* u64 */
#define ENGJOB_VALID                   784     /* u64: 1 if populated */
#define ENGJOB_PAD                     792     /* u64 */
#define ENGJOB_EXTRA                   800     /* u8[32]: owned copy of header extraData */
#define ENGJOB_SIZE                    832

/* MakoEngineServer: 384 bytes (16-byte aligned; Engine API V3/V4 server state). */
#define ENGS_DB                        0       /* MakoStateDb * (live canonical state) */
#define ENGS_WORK_DB                   8       /* MakoStateDb * (staging scratch DB) */
#define ENGS_TXPOOL                    16      /* MakoTxPool * (optional, may be 0) */
#define ENGS_PSCR                      24      /* MakoPayloadScratch * */
#define ENGS_SR                        32      /* MakoDbStateRootScratch * */
#define ENGS_IO_VT                     40      /* const MakoIoVtable * (clock for 150ms seal) */
#define ENGS_L1_FEE_PARAMS             48      /* const MakoL1FeeParams * (optional) */
#define ENGS_JWT_SECRET                56      /* const u8 * (32-byte HS256 secret) */
#define ENGS_BLOCKS                    64      /* MakoEngineBlock * */
#define ENGS_BLOCK_CAP                 72      /* u64 (<= ENG_MAX_BLOCKS) */
#define ENGS_BLOCK_LEN                 80      /* u64 */
#define ENGS_HEAD_IDX                  88      /* u64 */
#define ENGS_JOBS                      96      /* MakoEngineJob * */
#define ENGS_JOB_CAP                   104     /* u64 (<= ENG_MAX_JOBS) */
#define ENGS_JOB_NEXT                  112     /* u64 (ring write cursor) */
#define ENGS_JOB_TX_SLICES             120     /* Slice * (cached job tx slices) */
#define ENGS_JOB_TX_CAP                128     /* u64 */
#define ENGS_JOB_TX_USED               136     /* u64 */
#define ENGS_JOB_TX_ARENA              144     /* u8 * (cached job raw tx bytes) */
#define ENGS_JOB_TX_ARENA_CAP          152     /* u64 */
#define ENGS_JOB_TX_ARENA_USED         160     /* u64 */
#define ENGS_WORK_TX_SLICES            168     /* Slice * (scratch decoded tx slices) */
#define ENGS_WORK_TX_CAP               176     /* u64 */
#define ENGS_WORK_TX_ARENA             184     /* u8 * (scratch decoded tx bytes) */
#define ENGS_WORK_TX_ARENA_CAP         192     /* u64 */
#define ENGS_CHAIN_ID                  200     /* u64 (default 8453 Base mainnet) */
#define ENGS_FLAGS                     208     /* u64 (ENG_F_* bitmask) */
#define ENGS_HEAD_HASH                 216     /* B256 (32 bytes) */
#define ENGS_SAFE_HASH                 248     /* B256 (32 bytes) */
#define ENGS_FIN_HASH                  280     /* B256 (32 bytes) */
#define ENGS_NOW_NS                    312     /* u64 (monotonic time ns for build) */
#define ENGS_RCPT_SLICES               320     /* Slice * (scratch receipt slices) */
#define ENGS_RCPT_ARENA                328     /* u8 * (scratch encoded receipt arena) */
#define ENGS_RCPT_ARENA_CAP            336     /* u64 */
#define ENGS_UPG_ID                    344     /* u64 (MAKO_UPG_* active upgrade) */
#define ENGS_WORK_EXTRA                352     /* u8[32]: scratch extraData buffer */
#define ENGS_EVM_ARENA                 384     /* const MakoBlockEvmArena * (optional; 0 = EOA) */
#define ENGS_LAST_TX_CNT               392     /* u64: tx count of last VALID newPayload */
#define ENGS_RESERVED                  392     /* u64 alias */
#define ENGS_SIZE                      400

#endif /* MAKO_EXEC_ENGINE_INC */
