/* Canonical layouts and constants for the pure-AArch64 BatcherService TCP/HTTP daemon.
 * Wires BatcherCli, BatcherService, BatchPipeline, rpc_wire, rpc_clients, tx_encode,
 * IoVtable sockets, and kqueue non-blocking HTTP serving with zero heap allocation. */
#ifndef MAKO_BATCHER_SERVICE_DAEMON_INC
#define MAKO_BATCHER_SERVICE_DAEMON_INC

/* BatcherDaemonInit (144 bytes, 18 qwords — exact prefix of BatcherDaemonCtx). */
#define BDAE_IO_VT              0       /* const IoVtable* (required) */
#define BDAE_SRV_PTR            8       /* BatcherServiceState* (required) */
#define BDAE_PIPE_PTR           16      /* BatchPipelineState* (optional/nullable) */
#define BDAE_CLI_PTR            24      /* BatcherCliArgs* (optional/nullable) */
#define BDAE_RX_BUF             32      /* u8* HTTP RX buffer (required) */
#define BDAE_RX_CAP             40      /* u64 RX capacity (>= 1024) */
#define BDAE_TX_BUF             48      /* u8* HTTP TX buffer (required) */
#define BDAE_TX_CAP             56      /* u64 TX capacity (>= 1024) */
#define BDAE_SCRATCH_BUF        64      /* u8* JSON-RPC / Prom scratch (required) */
#define BDAE_SCRATCH_CAP        72      /* u64 scratch capacity (>= 1024) */
#define BDAE_L1_HANDLE          80      /* u64 IoVtable handle for L1 JSON-RPC */
#define BDAE_L2_HANDLE          88      /* u64 IoVtable handle for L2 Sequencer RPC */
#define BDAE_ROLLUP_HANDLE      96      /* u64 IoVtable handle for Rollup Node RPC */
#define BDAE_HOST_PTR           104     /* const u8* HTTP Host header value (required) */
#define BDAE_HOST_LEN           112     /* u64 HTTP Host header length (1..256) */
#define BDAE_SIGNER_PRIV        120     /* const u8[32]* secp256k1 privkey (nullable) */
#define BDAE_INBOX_ADDR         128     /* const u8[20]* BatchInbox addr (nullable) */
#define BDAE_L1_CHAIN_ID        136     /* u64 L1 chain ID */
#define BDI_SIZE                144

/* BatcherDaemonCtx runtime state & counters (offsets 144..255; total 256 bytes). */
#define BDAE_KQ_FD              144     /* i64 kqueue fd (-1 when closed/DST mode) */
#define BDAE_LISTEN_FD          152     /* i64 TCP listen fd (-1 when closed) */
#define BDAE_LISTEN_PORT        160     /* u64 bound TCP port (0 when unbound) */
#define BDAE_RPC_ID             168     /* u64 monotonic JSON-RPC request ID (>= 1) */
#define BDAE_HTTP_SERVED        176     /* u64 total HTTP connections served */
#define BDAE_HTTP_BYTES_TX      184     /* u64 total HTTP response bytes written */
#define BDAE_RPC_CALLS_OK       192     /* u64 outbound JSON-RPC round-trips ok */
#define BDAE_RPC_CALLS_ERR      200     /* u64 outbound JSON-RPC round-trips failed */
#define BDAE_TICKS_RUN          208     /* u64 total daemon ticks executed */
#define BDAE_TXS_ENCODED        216     /* u64 total signed txs encoded & sent */
#define BDAE_LAST_L1_HEAD       224     /* u64 last fetched L1 block number */
#define BDAE_LAST_BLOB_FEE      232     /* u64 last fetched L1 blob base fee (wei) */
#define BDAE_LAST_NONCE         240     /* u64 last fetched L1 signer nonce */
#define BDAE_STOPPED            248     /* u64 daemon stop latch (0=run, 1=stop) */
#define BDAE_SIZE               256

/* Explicit safety & protocol bounds. */
#define BDAE_MIN_BUF_CAP        1024
#define BDAE_MAX_HOST_LEN       256
#define BDAE_LISTEN_BACKLOG     16
#define BDAE_MAX_READ_ITERS     16
#define BDAE_MAX_WRITE_ITERS    64
#define BDAE_READ_WAIT_MS       200
#define BDAE_UDATA_HTTP         0x42415448  /* "BATH": kqueue tag for admin/metrics listener */
#define BDAE_AF_INET            2

#endif /* MAKO_BATCHER_SERVICE_DAEMON_INC */
