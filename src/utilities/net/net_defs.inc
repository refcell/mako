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

/* Deterministic token-bucket rate limiter & LRU peer quota table. */
#define RL_MAX_CAP_LO         0x0000
#define RL_MAX_CAP_HI         0x0100    /* RL_MAX_CAP = 1 << 40 via lsl #40 */
#define RL_MAX_PEERS          64

/* MakoTokenBucket: 48 bytes. */
#define RL_CAP                0
#define RL_REFILL_AMT         8
#define RL_INTERVAL_MS        16
#define RL_TOKENS             24
#define RL_LAST_MS            32
#define RL_DENIED             40
#define RL_BUCKET_SIZE        48

/* MakoPeerQuotaEntry: 64 bytes (16B header + 48B embedded MakoTokenBucket). */
#define RL_PEER_KEY           0
#define RL_PEER_IN_USE        8
#define RL_PEER_BUCKET        16
#define RL_PEER_SIZE          64

/* RFC 1035 zero-alloc DNS wire query/response constants & MakoDnsResp (32 bytes). */
#define DNS_HDR_SIZE          12
#define DNS_MAX_NAME_LEN      253
#define DNS_MAX_LABEL         63
#define DNS_MAX_PKT           512
#define DNS_MAX_JUMPS         16
#define DNS_MAX_ANSWERS       32
#define DNS_TYPE_A            1
#define DNS_TYPE_AAAA         28
#define DNS_CLASS_IN          1
#define DNS_FLAGS_RD          0x0100

#define DNS_RESP_ID           0
#define DNS_RESP_RCODE        8
#define DNS_RESP_IPV4         16
#define DNS_RESP_TTL          24
#define DNS_RESP_SIZE         32

/* RFC 4291 / 5952 IPv6 address & CIDR constants + MakoIpv6Cidr (24 bytes). */
#define IPV6_ADDR_SIZE        16
#define IPV6_MAX_STR          39
#define IPV6_CIDR_ADDR        0
#define IPV6_CIDR_PREFIX      16
#define IPV6_CIDR_SIZE        24

/* EIP-778 Ethereum Node Record (enr:) constants & MakoEnrRecord (176 bytes). */
#define ENR_MAX_RLP_LEN       300
#define ENR_MAX_TEXT_LEN      404
#define ENR_SIG_LEN           64
#define ENR_PUBKEY_LEN        33
#define ENR_MAX_PAIRS         32

#define ENR_KEY_OTHER         0
#define ENR_KEY_ID            1
#define ENR_KEY_IP            2
#define ENR_KEY_IP6           3
#define ENR_KEY_TCP           4
#define ENR_KEY_UDP           5
#define ENR_KEY_TCP6          6
#define ENR_KEY_UDP6          7
#define ENR_KEY_SECP256K1     8

#define ENR_FLAG_ID_V4        1
#define ENR_FLAG_IP4          2
#define ENR_FLAG_IP6          4
#define ENR_FLAG_TCP          8
#define ENR_FLAG_UDP          16
#define ENR_FLAG_SECP256K1    32
#define ENR_FLAG_TCP6         64
#define ENR_FLAG_UDP6         128

#define ENR_R_FLAGS           0
#define ENR_R_SEQ             8
#define ENR_R_IPV4            16
#define ENR_R_TCP             24
#define ENR_R_UDP             32
#define ENR_R_TCP6            40
#define ENR_R_UDP6            48
#define ENR_R_IP6             56
#define ENR_R_PUBKEY          72
#define ENR_R_SIG             112
#define ENR_R_SIZE            176

/* libp2p Multiaddr protocol codes & zero-alloc MakoMultiaddr (384 bytes). */
#define MA_PROTO_IP4          4
#define MA_PROTO_TCP          6
#define MA_PROTO_IP6          41
#define MA_PROTO_DNS4         54
#define MA_PROTO_DNS6         55
#define MA_PROTO_UDP          273
#define MA_PROTO_P2P          421
#define MA_PROTO_QUIC_V1      461

#define MA_FLAG_IP4           1
#define MA_FLAG_IP6           2
#define MA_FLAG_DNS4          4
#define MA_FLAG_DNS6          8
#define MA_FLAG_TCP           16
#define MA_FLAG_UDP           32
#define MA_FLAG_QUIC_V1       64
#define MA_FLAG_P2P           128

#define MA_MAX_COMPONENTS     8
#define MA_MAX_HOST_LEN       253
#define MA_MAX_PEER_LEN       64
#define MA_MAX_B58_LEN        96
#define MA_MAX_BIN_LEN        512
#define MA_MAX_TEXT_LEN       512

#define MA_FLAGS              0
#define MA_IPV4               8
#define MA_PORT               16
#define MA_HOST_LEN           24
#define MA_PEER_LEN           32
#define MA_IP6                40
#define MA_PEER               56
#define MA_HOST               120
#define MA_SIZE               384

/* Ethereum Discovery v5.1 (discv5) UDP packet framing & masking constants. */
#define DISCV5_IV_LEN           16
#define DISCV5_STATIC_HDR_LEN   23
#define DISCV5_NONCE_LEN        12
#define DISCV5_TAG_LEN          16
#define DISCV5_NODE_ID_LEN      32
#define DISCV5_ID_NONCE_LEN     16
#define DISCV5_ORD_AUTH_LEN     32
#define DISCV5_WAY_AUTH_LEN     24
#define DISCV5_HS_AUTH_MIN      34
#define DISCV5_MIN_PKT_LEN      63      /* 16 + 23 + 24 (WHOAREYOU) */
#define DISCV5_MAX_PKT_LEN      1280
#define DISCV5_MAX_AUTHDATA     1241    /* 1280 - 16 - 23 */
#define DISCV5_ORD_AAD_LEN      71      /* 16 + 23 + 32 */
#define DISCV5_ORD_OVERHEAD     87      /* 16 + 23 + 32 + 16 */
#define DISCV5_VERSION          1
#define DISCV5_FLAG_ORDINARY    0
#define DISCV5_FLAG_WHOAREYOU   1
#define DISCV5_FLAG_HANDSHAKE   2

/* MakoDiscv5Hdr layout: 128 bytes (decoded unmasked header metadata). */
#define D5_FLAG                 0       /* u64: 0=ORDINARY, 1=WHOAREYOU, 2=HANDSHAKE */
#define D5_AUTHDATA_LEN         8       /* u64: byte length of authdata */
#define D5_MSG_OFF              16      /* u64: offset of message in packet (39+auth) */
#define D5_MSG_LEN              24      /* u64: byte length of message (incl. 16B tag) */
#define D5_ENR_SEQ              32      /* u64: WHOAREYOU enr-seq (or 0) */
#define D5_SIG_SIZE             40      /* u64: HANDSHAKE sig-size (or 0) */
#define D5_EPH_SIZE             48      /* u64: HANDSHAKE eph-key-size (or 0) */
#define D5_NONCE                56      /* u8[12]: 12-byte GCM nonce (+ 4B pad) */
#define D5_ID_NONCE             72      /* u8[16]: WHOAREYOU 16B id-nonce */
#define D5_SRC_ID               88      /* u8[32]: ORDINARY/HANDSHAKE 32B src-id */
#define D5_HDR_SIZE             128

/* libp2p Noise_XX_25519_ChaChaPoly_SHA256 constants & structs. */
#define NOISE_KEY_LEN           32
#define NOISE_HASH_LEN          32
#define NOISE_TAG_LEN           16
#define NOISE_NONCE_LEN         12
#define NOISE_FRAME_HDR_LEN     2
#define NOISE_MAX_MSG_LEN       65535
#define NOISE_MAX_PT_LEN        65519   /* 65535 - 16 */
#define NOISE_MAX_FRAME_LEN     65537   /* 2 + 65535 */

/* MakoNoiseCipher layout: 48 bytes. */
#define NOISE_CS_KEY            0       /* u8[32] */
#define NOISE_CS_NONCE          32      /* u64: 0 .. UINT64_MAX-1 */
#define NOISE_CS_HAS_KEY        40      /* u64: 0 or 1 */
#define NOISE_CS_SIZE           48

/* MakoNoiseSym layout: 112 bytes (embedded MakoNoiseCipher + ck + h). */
#define NOISE_SS_CS             0       /* MakoNoiseCipher (48B) */
#define NOISE_SS_CK             48      /* u8[32]: chaining key */
#define NOISE_SS_H              80      /* u8[32]: handshake hash */
#define NOISE_SS_SIZE           112

/* libp2p Yamux v1 (/yamux/1.0.0) stream multiplexer constants & layouts. */
#define YMX_VERSION             0
#define YMX_HDR_LEN             12
#define YMX_INIT_WINDOW         262144  /* 256 KiB */
#define YMX_MAX_FRAME_DATA      262144  /* 256 KiB per DATA frame */
#define YMX_MAX_WINDOW          16777216 /* 16 MiB flow-control cap */
#define YMX_MAX_STREAMS         16

#define YMX_TYPE_DATA           0
#define YMX_TYPE_WINDOW_UPDATE  1
#define YMX_TYPE_PING           2
#define YMX_TYPE_GO_AWAY        3

#define YMX_FLAG_SYN            1
#define YMX_FLAG_ACK            2
#define YMX_FLAG_FIN            4
#define YMX_FLAG_RST            8

#define YMX_GOAWAY_NORMAL       0
#define YMX_GOAWAY_PROTO_ERR    1
#define YMX_GOAWAY_INTERNAL_ERR 2

#define YMX_ROLE_CLIENT         0       /* odd stream IDs (1,3,5,...) */
#define YMX_ROLE_SERVER         1       /* even stream IDs (2,4,6,...) */

#define YMX_ST_FREE             0
#define YMX_ST_SYN_SENT         1
#define YMX_ST_SYN_RECV         2
#define YMX_ST_ESTABLISHED      3
#define YMX_ST_LOCAL_CLOSE      4
#define YMX_ST_REMOTE_CLOSE     5
#define YMX_ST_CLOSED           6

/* MakoYamuxHdr: 32 bytes. */
#define YMX_H_TYPE              0
#define YMX_H_FLAGS             8
#define YMX_H_STREAM_ID         16
#define YMX_H_LENGTH            24
#define YMX_H_SIZE              32

/* MakoYamuxStream: 40 bytes. */
#define YMX_S_STATE             0
#define YMX_S_ID                8
#define YMX_S_SEND_WIN          16
#define YMX_S_RECV_WIN          24
#define YMX_S_FLAGS             32
#define YMX_S_SIZE              40

/* MakoYamuxSession: 704 bytes (64B header + 16 x 40B stream slots). */
#define YMX_ROLE                0
#define YMX_NEXT_ID             8
#define YMX_ACTIVE_CNT          16
#define YMX_GOAWAY              24
#define YMX_GOAWAY_CODE         32
#define YMX_PING_SEQ            40
#define YMX_LAST_PONG           48
#define YMX_RESERVED            56
#define YMX_STREAMS             64
#define YMX_SESS_SIZE           704

/* libp2p multistream-select v1.0.0 (/multistream/1.0.0) protocol negotiator. */
#define MSEL_MAX_MSG            1024    /* max protocol string length (excl. '\n') */
#define MSEL_MAX_PROTOS         16      /* max entries in supported protocol table */
#define MSEL_MAX_STEPS          32      /* max negotiation messages (anti-loop DoS) */
#define MSEL_HDR_STR_LEN        18      /* len("/multistream/1.0.0") */
#define MSEL_HDR_WIRE_LEN       20      /* 1B varint(19) + 18B + '\n' */
#define MSEL_NA_WIRE_LEN        4       /* 1B varint(3) + "na\n" */

#define MSEL_ROLE_INITIATOR     0
#define MSEL_ROLE_RESPONDER     1

#define MSEL_ST_WAIT_HDR        0
#define MSEL_ST_NEGOTIATE       1
#define MSEL_ST_SELECTED        2
#define MSEL_ST_FAILED          3

/* MakoMselEntry: 16 bytes { const u8 *ptr; u64 len; }. */
#define MSEL_ENT_PTR            0
#define MSEL_ENT_LEN            8
#define MSEL_ENT_SIZE           16

/* MakoMselState: 64 bytes. */
#define MSEL_ROLE               0
#define MSEL_STAGE              8
#define MSEL_PROPOSED           16
#define MSEL_SELECTED           24
#define MSEL_STEPS              32
#define MSEL_NUM_PROTOS         40
#define MSEL_HDR_SENT           48
#define MSEL_RESERVED           56
#define MSEL_SIZE               64

/* libp2p GossipSub v1.1 protobuf RPC codec & OP Stack block gossip utilities. */
#define PB_WT_VARINT            0
#define PB_WT_FIXED64           1
#define PB_WT_BYTES             2
#define PB_WT_FIXED32           5

#define GSUB_MAX_TOPIC          256
#define GSUB_MAX_DATA           1048576 /* 1 MiB max gossip payload */
#define GSUB_MAX_MSG_ID         64
#define GSUB_OP_MSG_ID_LEN      20      /* OP Stack SHA-256[0..20] msg id */
#define GSUB_MAX_RPC_LEN        1048576
#define GSUB_OP_MAX_VER         3       /* OP Stack blocks v0..v3 */
#define GSUB_DOMAIN_INVALID_SNP 0       /* MESSAGE_DOMAIN_INVALID_SNAPPY */
#define GSUB_DOMAIN_VALID_SNP   1       /* MESSAGE_DOMAIN_VALID_SNAPPY */

#define GSUB_RPC_UNKNOWN        0
#define GSUB_RPC_SUBOPT         1       /* RPC field 1: SubOpts */
#define GSUB_RPC_PUBLISH        2       /* RPC field 2: Message */
#define GSUB_RPC_CONTROL        3       /* RPC field 3: ControlMessage */

#define GSUB_CTRL_NONE          0
#define GSUB_CTRL_IHAVE         1       /* ControlMessage field 1 */
#define GSUB_CTRL_IWANT         2       /* ControlMessage field 2 */
#define GSUB_CTRL_GRAFT         3       /* ControlMessage field 3 */
#define GSUB_CTRL_PRUNE         4       /* ControlMessage field 4 */

/* MakoPbField: 32 bytes decoded protobuf wire field. */
#define PBF_FIELD_NUM           0       /* u64 field number (>= 1) */
#define PBF_WIRE_TYPE           8       /* u64 wire type (0,1,2,5) */
#define PBF_VAL_OR_PTR          16      /* u64 scalar or const u8* slice ptr */
#define PBF_BLEN                24      /* u64 byte length (for PB_WT_BYTES) */
#define PBF_SIZE                32

/* MakoGsubSubOpt: 24 bytes { u64 subscribe; const u8 *topic; u64 topic_len; }. */
#define GSUB_SO_SUBSCRIBE       0
#define GSUB_SO_TOPIC_PTR       8
#define GSUB_SO_TOPIC_LEN       16
#define GSUB_SO_SIZE            24

/* MakoGsubMsg: 80 bytes decoded/encoded GossipSub Message slices. */
#define GSUB_M_FROM_PTR         0
#define GSUB_M_FROM_LEN         8
#define GSUB_M_DATA_PTR         16
#define GSUB_M_DATA_LEN         24
#define GSUB_M_SEQNO_PTR        32
#define GSUB_M_SEQNO_LEN        40
#define GSUB_M_TOPIC_PTR        48
#define GSUB_M_TOPIC_LEN        56
#define GSUB_M_SIG_PTR          64
#define GSUB_M_SIG_LEN          72
#define GSUB_M_SIZE             80

/* MakoGsubCtrl: 48 bytes decoded ControlMessage summary. */
#define GSUB_C_KIND             0       /* GSUB_CTRL_* */
#define GSUB_C_TOPIC_PTR        8       /* const u8* topicID (IHAVE/GRAFT/PRUNE) */
#define GSUB_C_TOPIC_LEN        16      /* u64 topicID length */
#define GSUB_C_MSGID_PTR        24      /* const u8* first msgID (IHAVE/IWANT) */
#define GSUB_C_MSGID_LEN        32      /* u64 first msgID length */
#define GSUB_C_BACKOFF          40      /* u64 backoff seconds (PRUNE) or msg count */
#define GSUB_C_SIZE             48

/* MakoGsubRpcItem: 24 bytes streaming top-level RPC field slice. */
#define GSUB_RI_KIND            0       /* GSUB_RPC_* */
#define GSUB_RI_PTR             8       /* const u8* payload slice */
#define GSUB_RI_LEN             16      /* u64 payload length */
#define GSUB_RI_SIZE            24

/* MakoGsubSeen: 2064 bytes (16B header + 64 x 32B seen-message cache slots). */
#define GSUB_SEEN_CAP           64
#define GSUB_SE_ID              0       /* 20 bytes msg_id (+ 4B pad) */
#define GSUB_SE_EXPIRY          24      /* u64 expiry_ns */
#define GSUB_SE_SIZE            32
#define GSUB_SC_HEAD            0       /* u64 circular write index [0..63] */
#define GSUB_SC_COUNT           8       /* u64 active entry count [0..64] */
#define GSUB_SC_ENTRIES         16      /* 64 * 32B entries */
#define GSUB_SC_SIZE            2064

/* libp2p Identify v1.0.0 (/ipfs/id/1.0.0) protobuf codec & capability matcher. */
#define IDENT_KT_RSA            0
#define IDENT_KT_ED25519        1
#define IDENT_KT_SECP256K1      2
#define IDENT_KT_ECDSA          3
#define IDENT_ED25519_KEY_LEN   32
#define IDENT_SECP256K1_KEY_LEN 33
#define IDENT_PEER_ID_INLINE    42      /* max pb_pk len for identity multihash */
#define IDENT_MAX_PK_LEN        512
#define IDENT_MAX_STR_LEN       128     /* max proto/agent/maddr byte len */
#define IDENT_MAX_MSG_LEN       8192    /* max Identify protobuf message bytes */
#define IDENT_MAX_ADDRS         4
#define IDENT_MAX_PROTOS        8

#define IDENT_CAP_IDENTIFY      1       /* /ipfs/id/1.0.0 */
#define IDENT_CAP_GOSSIPSUB_11  2       /* /meshsub/1.1.0 */
#define IDENT_CAP_PING          4       /* /ipfs/ping/1.0.0 */
#define IDENT_CAP_OP_BLOCKS     8       /* /opstack/req/blocks/1/ssz_snappy */

/* MakoIdentify: 288 bytes (18 x 16B slice/header pairs). */
#define IDENT_PK_PTR            0
#define IDENT_PK_LEN            8
#define IDENT_OBS_PTR           16
#define IDENT_OBS_LEN           24
#define IDENT_PVER_PTR          32
#define IDENT_PVER_LEN          40
#define IDENT_AVER_PTR          48
#define IDENT_AVER_LEN          56
#define IDENT_SPR_PTR           64
#define IDENT_SPR_LEN           72
#define IDENT_NUM_ADDRS         80
#define IDENT_NUM_PROTOS        88
#define IDENT_ADDRS_OFF         96      /* 4 x 16B { ptr, len } */
#define IDENT_PROTOS_OFF        160     /* 8 x 16B { ptr, len } */
#define IDENT_SIZE              288

/* ----------------------------------------------------------------------------
 * RLPx v5 transport frame codec (Ethereum DevP2P RLPx v5 / EIP-8)
 *
 * Wire frame: header-ct(16) || header-mac(16) || frame-ct(padded) || mac(16).
 * Header plaintext: 3B BE frame-size || [0xC2, 0x80, 0x80] || 10B zero pad.
 * -------------------------------------------------------------------------- */
#define RLPX_HDR_LEN            16
#define RLPX_MAC_LEN            16
#define RLPX_HDR_WIRE_LEN       32      /* 16B header-ct + 16B header-mac */
#define RLPX_OVERHEAD           48      /* 32B header+mac + 16B frame-mac */
#define RLPX_BLOCK_LEN          16
#define RLPX_MIN_WIRE_LEN       64      /* 48B overhead + min 16B body block */
#define RLPX_MAX_FRAME_SIZE     0x00FFFFFF /* 24-bit max: 16,777,215 bytes */
#define RLPX_HDR_DATA0          0xC2
#define RLPX_HDR_DATA1          0x80
#define RLPX_HDR_DATA2          0x80

#define RLPX_FLAG_INITIATOR     1
#define RLPX_FLAG_SNAPPY        2

#define RLPX_MSG_HELLO          0x00
#define RLPX_MSG_DISCONNECT     0x01
#define RLPX_MSG_PING           0x02
#define RLPX_MSG_PONG           0x03
#define RLPX_MSG_BASE_USER      0x10    /* first capability subprotocol msg id */

/* MakoRlpxState: 944 bytes (zero-alloc, 16B-aligned fields). */
#define RLPX_AES_RK_OFF         0       /* 240B AES-256 CTR round keys */
#define RLPX_MAC_RK_OFF         240     /* 240B AES-256 ECB MAC round keys */
#define RLPX_EGRESS_CTR_OFF     480     /* 16B egress CTR counter */
#define RLPX_INGRESS_CTR_OFF    496     /* 16B ingress CTR counter */
#define RLPX_EGRESS_MAC_OFF     512     /* 208B Keccak256Ctx */
#define RLPX_INGRESS_MAC_OFF    720     /* 208B Keccak256Ctx */
#define RLPX_FLAGS_OFF          928     /* u64 flags */
#define RLPX_RESERVED_OFF       936     /* u64 reserved (0) */
#define RLPX_STATE_SIZE         944

/* MakoRlpxSecrets: 64 bytes (aes-secret || mac-secret). */
#define RLPX_SEC_AES_OFF        0       /* 32B aes-secret */
#define RLPX_SEC_MAC_OFF        32      /* 32B mac-secret */
#define RLPX_SECRETS_SIZE       64

/* MakoRlpxPkt: 24 bytes decoded DevP2P capability packet. */
#define RLPX_PKT_ID_OFF         0       /* u64 message ID */
#define RLPX_PKT_DATA_PTR       8       /* const u8 *payload */
#define RLPX_PKT_DATA_LEN       16      /* u64 payload_len */
#define RLPX_PKT_SIZE           24

#endif /* MAKO_NET_DEFS_INC */
