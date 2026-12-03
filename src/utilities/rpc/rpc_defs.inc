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

#endif /* MAKO_RPC_DEFS_INC */
