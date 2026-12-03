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

#endif /* MAKO_HTTP_DEFS_INC */
