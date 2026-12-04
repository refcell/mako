/* Canonical struct offsets and constants for src/utilities/http. */
#ifndef MAKO_HTTP_DEFS_INC
#define MAKO_HTTP_DEFS_INC

/* HTTP methods. */
#define HTTP_METHOD_GET       1
#define HTTP_METHOD_POST      2
#define HTTP_METHOD_OPTIONS   3
#define HTTP_METHOD_HEAD      4

/* Strict anti-DoS size limits. */
#define HTTP_MAX_HDR_BYTES    8192
#define HTTP_MAX_BODY_BYTES   16777216  /* 16 MiB */

/* MakoHttpReq flags bitmask. */
#define HTTP_FLAG_HAS_CLEN    1
#define HTTP_FLAG_HAS_BEARER  2
#define HTTP_FLAG_KEEP_ALIVE  4

/* MakoHttpReq: 80 bytes (zero-copy offsets into caller request buffer). */
#define HTTP_REQ_METHOD       0
#define HTTP_REQ_PATH_OFF     8
#define HTTP_REQ_PATH_LEN     16
#define HTTP_REQ_AUTH_OFF     24
#define HTTP_REQ_AUTH_LEN     32
#define HTTP_REQ_CONTENT_LEN  40
#define HTTP_REQ_BODY_OFF     48
#define HTTP_REQ_BODY_LEN     56
#define HTTP_REQ_TOTAL_LEN    64
#define HTTP_REQ_FLAGS        72
#define HTTP_REQ_SIZE         80

/* MakoHttpClientReq: 72 bytes (zero-copy HTTP/1.1 client request descriptor). */
#define HTTP_CREQ_METHOD      0
#define HTTP_CREQ_PATH_PTR    8
#define HTTP_CREQ_PATH_LEN    16
#define HTTP_CREQ_HOST_PTR    24
#define HTTP_CREQ_HOST_LEN    32
#define HTTP_CREQ_BEARER_PTR  40
#define HTTP_CREQ_BEARER_LEN  48
#define HTTP_CREQ_BODY_PTR    56
#define HTTP_CREQ_BODY_LEN    64
#define HTTP_CREQ_SIZE        72

#define HTTP_MAX_PATH_LEN     2048
#define HTTP_MAX_HOST_LEN     256
#define HTTP_MAX_BEARER_LEN   512

/* RFC 6455 WebSocket opcodes, limits, and MakoWsFrameHdr (48 bytes). */
#define WS_OP_CONT            0
#define WS_OP_TEXT            1
#define WS_OP_BINARY          2
#define WS_OP_CLOSE           8
#define WS_OP_PING            9
#define WS_OP_PONG            10
#define WS_MAX_PAYLOAD        16777216  /* 16 MiB */
#define WS_MAX_CTRL_PAYLOAD   125
#define WS_MAX_HDR_BYTES      14

#define WS_HDR_FIN            0   /* u64: 0 or 1 */
#define WS_HDR_OPCODE         8   /* u64: 0,1,2,8,9,10 */
#define WS_HDR_MASKED         16  /* u64: 0 or 1 */
#define WS_HDR_MASK_KEY       24  /* u64: low 32 bits = wire mask key bytes */
#define WS_HDR_PAYLOAD_LEN    32  /* u64: 0..=WS_MAX_PAYLOAD */
#define WS_HDR_LEN            40  /* u64: wire header length 2..=14 */
#define WS_HDR_SIZE           48

/* RFC 9112 §7.1 Transfer-Encoding: chunked limits. */
#define HTTP_CHUNK_MAX_EXT    256
#define HTTP_MAX_CHUNKS       4096

/* RFC 6455 §4 WebSocket HTTP Upgrade handshake constants. */
#define WS_KEY_LEN            24
#define WS_ACCEPT_LEN         28
#define WS_GUID_LEN           36
#define WS_SHA1_MSG_LEN       60        /* 24-byte key + 36-byte RFC 6455 GUID */
#define WS_SHA1_DIGEST_LEN    20
#define WS_RESP_101_LEN       129       /* 97B prefix + 28B accept + 4B "\r\n\r\n" */
#define WS_UPGRADE_FIXED_LEN  138       /* 4 + 17 + 62 + 24 + 31 */

/* Fetch CORS allowlist & preflight constants + MakoCorsDecision (32 bytes). */
#define CORS_MAX_ORIGIN_LEN   256
#define CORS_MAX_LIST_LEN     4096
#define CORS_FLAG_CRED        1
#define CORS_DEC_ALLOWED      0
#define CORS_DEC_ECHO_PTR     8
#define CORS_DEC_ECHO_LEN     16
#define CORS_DEC_VARY_ORIGIN  24
#define CORS_DEC_SIZE         32

/* WHATWG HTML §9.2 Server-Sent Events (text/event-stream) constants & MakoSseField (32B). */
#define SSE_MAX_LINE_LEN      4096
#define SSE_RESP_HDR_LEN      101
#define SSE_FLD_DISPATCH      0
#define SSE_FLD_COMMENT       1
#define SSE_FLD_EVENT         2
#define SSE_FLD_DATA          3
#define SSE_FLD_ID            4
#define SSE_FLD_RETRY         5
#define SSE_FLD_UNKNOWN       6
#define SSE_F_KIND            0
#define SSE_F_VAL_PTR         8
#define SSE_F_VAL_LEN         16
#define SSE_F_RETRY_MS        24
#define SSE_F_SIZE            32

/* RFC 7617 Basic & RFC 6750 Bearer / API-Key constant-time HTTP authorization. */
#define AUTH_SCHEME_NONE      0
#define AUTH_SCHEME_BEARER    1
#define AUTH_SCHEME_BASIC     2
#define AUTH_SCHEME_APIKEY    3

#define AUTH_MAX_HDR_LEN      1024
#define AUTH_MAX_TOKEN_LEN    512
#define AUTH_MAX_CRED_LEN     512
#define AUTH_MAX_REALM_LEN    128
#define AUTH_MAX_KEYS         16

/* MakoAuthHdr: 32 bytes (zero-copy parsed Authorization header). */
#define AUTH_HDR_SCHEME       0
#define AUTH_HDR_PARAM_PTR    8
#define AUTH_HDR_PARAM_LEN    16
#define AUTH_HDR_FLAGS        24
#define AUTH_HDR_SIZE         32

/* MakoAuthKeyring: 656 bytes (16B header + 16 x 40B SHA-256 key slots). */
#define AUTH_KR_COUNT         0
#define AUTH_KR_SLOTS         16
#define AUTH_SLOT_ACTIVE      0
#define AUTH_SLOT_DIGEST      8
#define AUTH_SLOT_SIZE        40
#define AUTH_KR_SIZE          656

/* HTTP/1.1 keep-alive connection pool constants & structs (MakoHttpPool). */
#define HTTP_POOL_SLOTS       16
#define HTTP_POOL_MAX_TTL_NS  86400000000000 /* 24 hours */
#define HTTP_SLOT_EMPTY       0
#define HTTP_SLOT_IDLE        1
#define HTTP_SLOT_IN_USE      2

#define HTTP_CONN_UNSPEC      0
#define HTTP_CONN_CLOSE       1
#define HTTP_CONN_KEEP_ALIVE  2

#define HTTP_KA_CLOSE         0
#define HTTP_KA_KEEP_ALIVE    1

/* MakoHttpPoolSlot: 48 bytes. */
#define HTTP_PS_STATE         0
#define HTTP_PS_HOST_KEY      8
#define HTTP_PS_FD            16
#define HTTP_PS_LAST_USED_NS  24
#define HTTP_PS_REQ_COUNT     32
#define HTTP_PS_GEN           40
#define HTTP_PS_SIZE          48

/* MakoHttpPool: 832 bytes (64B header + 16 x 48B slots). */
#define HTTP_POOL_IDLE_TTL_NS 0
#define HTTP_POOL_MAX_REQS    8
#define HTTP_POOL_NEXT_GEN    16
#define HTTP_POOL_IDLE_CNT    24
#define HTTP_POOL_INUSE_CNT   32
#define HTTP_POOL_HITS        40
#define HTTP_POOL_MISSES      48
#define HTTP_POOL_EVICTIONS   56
#define HTTP_POOL_TABLE       64
#define HTTP_POOL_SIZE        832

/* RFC 1952 GZIP, RFC 1950 ZLIB envelope, & RFC 9110 Content-Encoding (http/gzip.S). */
#define GZIP_ID1              0x1F
#define GZIP_ID2              0x8B
#define GZIP_CM_DEFLATE       8
#define GZIP_OS_UNKNOWN       255
#define GZIP_BASE_HDR_LEN     10
#define GZIP_TRAILER_LEN      8
#define GZIP_MIN_FRAME_LEN    18        /* 10B base header + 8B trailer */
#define GZIP_MAX_LEN          16777216  /* 16 MiB (matches HTTP_MAX_BODY_BYTES) */
#define GZIP_FLG_FTEXT        0x01
#define GZIP_FLG_FHCRC        0x02
#define GZIP_FLG_FEXTRA       0x04
#define GZIP_FLG_FNAME        0x08
#define GZIP_FLG_FCOMMENT     0x10
#define GZIP_FLG_RESERVED     0xE0

#define ZLIB_MIN_FRAME_LEN    6         /* 2B header + 4B BE Adler-32 trailer */

/* HTTP Content-Encoding classifications. */
#define HTTP_ENC_IDENTITY     0
#define HTTP_ENC_GZIP         1
#define HTTP_ENC_DEFLATE      2
#define HTTP_ENC_UNKNOWN      3
#define HTTP_ENC_MAX_HDR      1024

/* MakoGzipHdr: 48 bytes (parsed RFC 1952 header + DEFLATE payload range). */
#define GZIP_H_FLAGS          0
#define GZIP_H_MTIME          8
#define GZIP_H_XFL            16
#define GZIP_H_OS             24
#define GZIP_H_HDR_LEN        32
#define GZIP_H_PAYLOAD_LEN    40
#define GZIP_H_SIZE           48

/* MakoZlibInfo: 48 bytes (parsed RFC 1950 ZLIB envelope metadata). */
#define ZLIB_I_WIN_BITS       0         /* u64: 8..=15 */
#define ZLIB_I_FLEVEL         8         /* u64: 0..=3 */
#define ZLIB_I_PAYLOAD_OFF    16        /* u64: 2 */
#define ZLIB_I_PAYLOAD_LEN    24        /* u64: slen - 6 */
#define ZLIB_I_ADLER32        32        /* u64: big-endian trailer Adler-32 */
#define ZLIB_I_RESERVED       40
#define ZLIB_I_SIZE           48

/* HTTP/1.1 zero-alloc route table & middleware dispatcher (http/router.S). */
#define ROUTER_MAX_ROUTES     32
#define ROUTER_MAX_PATH       2048
#define ROUTER_MAX_PARAMS     4

#define ROUTER_M_GET          1
#define ROUTER_M_POST         2
#define ROUTER_M_OPTIONS      4
#define ROUTER_M_HEAD         8
#define ROUTER_M_ALL          15

#define ROUTER_MODE_EXACT     0
#define ROUTER_MODE_PREFIX    1
#define ROUTER_MODE_PARAM     2

#define ROUTER_MW_NONE        0
#define ROUTER_MW_CORS        1
#define ROUTER_MW_AUTH_JWT    2
#define ROUTER_MW_AUTH_KEY    4
#define ROUTER_MW_GZIP        8

#define ROUTER_RES_MATCH      0
#define ROUTER_RES_404        404
#define ROUTER_RES_405        405

/* MakoRouteEntry: 48 bytes. */
#define ROUTE_PAT_PTR         0
#define ROUTE_PAT_LEN         8
#define ROUTE_METHODS         16
#define ROUTE_MODE            24
#define ROUTE_MW_FLAGS        32
#define ROUTE_HANDLER_ID      40
#define ROUTE_ENTRY_SIZE      48

/* MakoHttpRouter: 1552 bytes (16B header + 32 x 48B entries). */
#define ROUTER_COUNT          0
#define ROUTER_RESERVED       8
#define ROUTER_ENTRIES        16
#define ROUTER_SIZE           1552

/* MakoRouteMatch: 112 bytes. */
#define RMATCH_STATUS         0
#define RMATCH_ROUTE_IDX      8
#define RMATCH_HANDLER_ID     16
#define RMATCH_MW_FLAGS       24
#define RMATCH_ALLOW_MASK     32
#define RMATCH_NUM_PARAMS     40
#define RMATCH_PARAMS         48        /* 4 x 16B { ptr, len } */
#define RMATCH_SIZE           112

#endif /* MAKO_HTTP_DEFS_INC */
