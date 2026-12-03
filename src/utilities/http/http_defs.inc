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

#endif /* MAKO_HTTP_DEFS_INC */
