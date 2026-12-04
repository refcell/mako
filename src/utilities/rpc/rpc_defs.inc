/* Canonical struct offsets and constants for src/utilities/rpc (JSON-RPC 2.0). */
#ifndef MAKO_RPC_DEFS_INC
#define MAKO_RPC_DEFS_INC

#include "../json/json_defs.inc"

/* Standard JSON-RPC 2.0 error codes. */
#define RPC_ERR_PARSE            -32700
#define RPC_ERR_INVALID_REQ      -32600
#define RPC_ERR_METHOD_NOT_FOUND -32601
#define RPC_ERR_INVALID_PARAMS   -32602
#define RPC_ERR_INTERNAL         -32603

/* MakoRpcReq flags. */
#define RPC_FLAG_HAS_ID          1
#define RPC_FLAG_HAS_PARAMS      2

/* MakoRpcReq: 64 bytes (zero-copy offsets into caller JSON request buffer). */
#define RPC_REQ_METHOD_OFF       0
#define RPC_REQ_METHOD_LEN       8
#define RPC_REQ_PARAMS_OFF       16
#define RPC_REQ_PARAMS_LEN       24
#define RPC_REQ_ID_OFF           32
#define RPC_REQ_ID_LEN           40
#define RPC_REQ_FLAGS            48
#define RPC_REQ_SIZE             64

/* MakoRpcRoute: 24 bytes per method table entry. */
#define RPC_ROUTE_NAME_PTR       0
#define RPC_ROUTE_NAME_LEN       8
#define RPC_ROUTE_HANDLER        16
#define RPC_ROUTE_SIZE           24

#define RPC_MAX_BATCH            64

/* MakoRpcResp flags (mutually exclusive per JSON-RPC 2.0 §5). */
#define RPC_RESP_FLAG_OK         1
#define RPC_RESP_FLAG_ERR        2

/* MakoRpcResp: 64 bytes (zero-copy JSON-RPC 2.0 response envelope). */
#define RPC_RESP_ID_OFF          0
#define RPC_RESP_ID_LEN          8
#define RPC_RESP_RESULT_OFF      16
#define RPC_RESP_RESULT_LEN      24
#define RPC_RESP_ERR_CODE        32
#define RPC_RESP_ERR_MSG_OFF     40
#define RPC_RESP_ERR_MSG_LEN     48
#define RPC_RESP_FLAGS           56
#define RPC_RESP_SIZE            64

/* Standard Ethereum JSON-RPC WebSocket PubSub (eth_subscribe / eth_unsubscribe). */
#define WSSUB_KIND_NONE          0
#define WSSUB_KIND_NEW_HEADS     1
#define WSSUB_KIND_LOGS          2
#define WSSUB_KIND_PENDING_TXS   3
#define WSSUB_KIND_SYNCING       4
#define WSSUB_MAX_SUBS           32

/* MakoWsSubEntry: 32 bytes per subscription slot. */
#define WSSUB_ENT_ACTIVE         0
#define WSSUB_ENT_ID             8
#define WSSUB_ENT_KIND           16
#define WSSUB_ENT_CONN_ID        24
#define WSSUB_ENT_SIZE           32

/* MakoWsSubReg: 1040 bytes (header 16B + 32 x 32B slots). */
#define WSSUB_REG_NEXT_ID        0
#define WSSUB_REG_ACTIVE_CNT     8
#define WSSUB_REG_ENTRIES        16
#define WSSUB_REG_SIZE           1040

/* Ethereum JSON-RPC eth_getLogs / eth_newFilter definitions. */
#define FLT_TAG_LATEST           0
#define FLT_TAG_EARLIEST         1
#define FLT_TAG_SAFE             2
#define FLT_TAG_FINALIZED        3
#define FLT_TAG_PENDING          4
#define FLT_TAG_EXACT            5

#define FLT_FLAG_HAS_FROM        1
#define FLT_FLAG_HAS_TO          2
#define FLT_FLAG_HAS_BLOCK_HASH  4

#define FLT_MAX_ADDRS            16
#define FLT_MAX_TOPIC_POS        4
#define FLT_MAX_TOPIC_OR         8
#define FLT_ADDR_STRIDE          24      /* 20B address + 4B zero pad (8B aligned) */
#define FLT_MAX_JSON             16384

/* MakoLogFilter: 1520 bytes (all fields 8B aligned).
 *   0..7:     flags (u64)
 *   8..15:    from_tag (u64)
 *   16..23:   from_block (u64)
 *   24..31:   to_tag (u64)
 *   32..39:   to_block (u64)
 *   40..71:   block_hash (u8[32])
 *   72..79:   num_addrs (u64, 0..16)
 *   80..111:  topic_cnt[4] (4 x u64, each 0..8)
 *   112..495: addrs[16] (16 x 24B = 384B)
 *   496..1519: topics[4][8] (32 x 32B = 1024B) */
#define FLT_FLAGS                0
#define FLT_FROM_TAG             8
#define FLT_FROM_BLOCK           16
#define FLT_TO_TAG               24
#define FLT_TO_BLOCK             32
#define FLT_BLOCK_HASH           40
#define FLT_NUM_ADDRS            72
#define FLT_TOPIC_CNT            80
#define FLT_ADDRS                112
#define FLT_TOPICS               496
#define FLT_SIZE                 1520

/* Installed filter registry (eth_newFilter / eth_newBlockFilter / eth_uninstallFilter). */
#define FLT_KIND_LOGS            1
#define FLT_KIND_BLOCKS          2
#define FLT_KIND_PENDING_TXS     3
#define FLT_REG_MAX_SLOTS        16

/* MakoFilterSlot: 48 bytes per installed filter slot. */
#define FLT_SLOT_ACTIVE          0
#define FLT_SLOT_ID              8
#define FLT_SLOT_KIND            16
#define FLT_SLOT_CURSOR_BLK      24
#define FLT_SLOT_LAST_POLL_NS    32
#define FLT_SLOT_SIZE            48

/* MakoFilterReg: 784 bytes (16B header + 16 x 48B slots). */
#define FLT_REG_NEXT_ID          0
#define FLT_REG_ACTIVE_CNT       8
#define FLT_REG_SLOTS            16
#define FLT_REG_SIZE             784

/* RPC/Engine circuit breaker (MakoRpcBreaker) & 32-slot deadline tracker (MakoRpcSched). */
#define RCB_STATE_CLOSED         0
#define RCB_STATE_OPEN           1
#define RCB_STATE_HALF_OPEN      2
#define RCB_MAX_COOLDOWN_NS      86400000000000 /* 24 hours */

/* MakoRpcBreaker: 80 bytes. */
#define RCB_STATE                0
#define RCB_FAIL_THRESH          8
#define RCB_SUCCESS_THRESH       16
#define RCB_COOLDOWN_NS          24
#define RCB_HALF_OPEN_MAX        32
#define RCB_FAIL_CNT             40
#define RCB_SUCCESS_CNT          48
#define RCB_HALF_INFLIGHT        56
#define RCB_OPENED_AT_NS         64
#define RCB_TRIP_COUNT           72
#define RCB_SIZE                 80

/* MakoRpcInflight: 40 bytes per slot; MakoRpcSched: 1344 bytes (64B hdr + 32 x 40B). */
#define RSCH_MAX_SLOTS           32
#define RSCH_PRIO_LOW            0
#define RSCH_PRIO_NORMAL         1
#define RSCH_PRIO_HIGH           2

#define RSCH_ENT_ACTIVE          0
#define RSCH_ENT_REQ_ID          8
#define RSCH_ENT_DEADLINE        16
#define RSCH_ENT_STARTED         24
#define RSCH_ENT_PRIO            32
#define RSCH_ENT_SIZE            40

#define RSCH_NEXT_ID             0
#define RSCH_ACTIVE_CNT          8
#define RSCH_DEFAULT_TO_NS       16
#define RSCH_COMPLETED           24
#define RSCH_TIMED_OUT           32
#define RSCH_REJECTED            40
#define RSCH_LAST_RTT_NS         48
#define RSCH_RESERVED            56
#define RSCH_SLOTS               64
#define RSCH_SIZE                1344

#endif /* MAKO_RPC_DEFS_INC */
