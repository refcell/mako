/* Canonical constants and struct layouts for the static-capacity nonce-ordered txpool. */
#ifndef MAKO_EXEC_TXPOOL_INC
#define MAKO_EXEC_TXPOOL_INC

/* Maximum static slot capacity (caller-owned arena). */
#define MAKO_TXPOOL_MAX_CAP      4096

/* MakoPoolTx slot states. */
#define TXPOOL_STATE_EMPTY       0
#define TXPOOL_STATE_PENDING     1

/* Intrinsic gas constants (Yellow Paper + EIP-2028 + EIP-3860 + EIP-7623). */
#define TX_GAS_BASE              21000
#define TX_GAS_CREATE            32000
#define TX_GAS_ZERO_BYTE         4
#define TX_GAS_NONZERO_BYTE      16
#define TX_GAS_INITCODE_WORD     2
#define TX_GAS_EIP7623_FLOOR_TOK 10

/* MakoPoolTx: 64 bytes (1 cache line, stride = 1 << 6). */
#define PTX_NONCE                0
#define PTX_MAX_FEE              8
#define PTX_MAX_PRIO             16
#define PTX_GAS_LIMIT            24
#define PTX_TX_ID                32
#define PTX_SENDER_W0            40
#define PTX_SENDER_W1            48
#define PTX_SENDER_W2            56   /* u32: bytes 16..19 of 20-byte address */
#define PTX_STATE                60   /* u32: 0=EMPTY, 1=PENDING */
#define PTX_SIZE                 64
#define PTX_SHIFT                6

/* MakoTxPool header: 32 bytes. */
#define POOL_SLOTS               0
#define POOL_CAP                 8
#define POOL_COUNT               16
#define POOL_BASE_FEE            24
#define POOL_SIZE                32

#endif /* MAKO_EXEC_TXPOOL_INC */
