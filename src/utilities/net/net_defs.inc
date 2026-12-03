/* Canonical struct offsets and constants for src/utilities/net. */
#ifndef MAKO_NET_DEFS_INC
#define MAKO_NET_DEFS_INC

#include "../io/io_defs.inc"

/* TCP connection states. */
#define TCP_STATE_CLOSED      0
#define TCP_STATE_LISTENING   1
#define TCP_STATE_CONNECTING  2
#define TCP_STATE_ESTABLISHED 3
#define TCP_STATE_CLOSING     4
#define TCP_STATE_MAX         4

/* 5x5 allowed state transition bitmask: bit (cur * 5 + next).
 * 0->{1,2,3}, 1->{0,4}, 2->{0,3,4}, 3->{0,4}, 4->{0} => 0x0018E62E. */
#define TCP_TRANS_MASK_LO     0xe62e
#define TCP_TRANS_MASK_HI     0x0018

/* MakoTcpConn layout: 96 bytes. */
#define TCP_STATE             0
#define TCP_HANDLE            8
#define TCP_VT                16
#define TCP_RX_RING           24
#define TCP_TX_RING           56
#define TCP_ERR               88
#define TCP_SIZE              96

/* IPv4 sockaddr & UDP datagram framing constants. */
#define MAKO_AF_INET          2
#define MAKO_SOCKADDR_SIZE    16
#define MAKO_UDP_HDR_SIZE     8
#define MAKO_UDP_MAX_PAYLOAD  1280
#define MAKO_UDP_MAX_FRAME    1288

/* RFC 3986 HTTP/HTTPS/WS/WSS URL schemes & MakoUrl layout (64 bytes). */
#define URL_SCHEME_HTTP       1
#define URL_SCHEME_HTTPS      2
#define URL_SCHEME_WS         3
#define URL_SCHEME_WSS        4
#define URL_MAX_LEN           2048

#define URL_SCHEME            0   /* u64: 1..4 */
#define URL_PORT              8   /* u64: 1..65535 */
#define URL_HOST_OFF          16  /* u64 */
#define URL_HOST_LEN          24  /* u64 (>= 1) */
#define URL_PATH_OFF          32  /* u64 */
#define URL_PATH_LEN          40  /* u64 */
#define URL_QUERY_OFF         48  /* u64 */
#define URL_QUERY_LEN         56  /* u64 */
#define URL_SIZE              64

#endif /* MAKO_NET_DEFS_INC */
