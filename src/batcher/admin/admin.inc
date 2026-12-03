/* Batcher Admin JSON-RPC method IDs & error codes.
 * Matches base/base crates/batcher/admin/src/api.rs. */
#ifndef MAKO_BATCHER_ADMIN_INC
#define MAKO_BATCHER_ADMIN_INC

/* Admin JSON-RPC method IDs returned by mako_badmin_match_method. */
#define BADMIN_METH_UNKNOWN        0
#define BADMIN_METH_START          1
#define BADMIN_METH_STOP           2
#define BADMIN_METH_FLUSH          3
#define BADMIN_METH_GET_STATUS     4
#define BADMIN_METH_GET_THROTTLE   5
#define BADMIN_METH_SET_THROTTLE   6
#define BADMIN_METH_SET_DA_TYPE    7
#define BADMIN_METH_SET_LOG_LEVEL  8

/* Batcher-specific AdminError JSON-RPC codes (base/base api.rs). */
#define BADMIN_ERR_CHANNEL_CLOSED  -32001
#define BADMIN_ERR_STOPPED         -32002

/* Stack scratch size for JSON result serialization inside mako_badmin_handle_rpc. */
#define BADMIN_RES_SCRATCH         256

#endif /* MAKO_BATCHER_ADMIN_INC */
