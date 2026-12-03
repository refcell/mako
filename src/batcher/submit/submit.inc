/* Batcher L1 submission state machine struct layout & constants (AArch64 LE). */
#ifndef MAKO_BATCHER_SUBMIT_INC
#define MAKO_BATCHER_SUBMIT_INC

/* Slot lifecycle states. */
#define SUB_STATE_FREE        0
#define SUB_STATE_QUEUED      1
#define SUB_STATE_PENDING     2
#define SUB_STATE_CONFIRMED   3

/* DA payload types. */
#define SUB_DA_CALLDATA       0
#define SUB_DA_BLOB           1

/* Bounded slot pool (zero heap allocation). */
#define SUB_MAX_SLOTS         16

/* SubTxSlot (96 bytes, 8-byte aligned). */
#define SUB_TX_STATE          0
#define SUB_TX_ID             8
#define SUB_TX_NONCE          16
#define SUB_TX_GAS_PRICE      24
#define SUB_TX_BLOB_FEE       32
#define SUB_TX_SENT_NS        40
#define SUB_TX_INCL_L1        48
#define SUB_TX_L2_END         56
#define SUB_TX_PAYLOAD_PTR    64
#define SUB_TX_PAYLOAD_LEN    72
#define SUB_TX_BUMPS          80
#define SUB_TX_DA_TYPE        88
#define SUB_TX_SIZE           96

/* BatcherSubmitter header (112 bytes) + 16 x 96B slots = 1648 bytes total. */
#define SUB_IO_VT             0
#define SUB_NET_HANDLE        8
#define SUB_MAX_PENDING       16
#define SUB_STALL_NS          24
#define SUB_FEE_CAP           32
#define SUB_NEXT_ID           40
#define SUB_NEXT_NONCE        48
#define SUB_BASE_GAS          56
#define SUB_BASE_BLOB         64
#define SUB_L1_HEAD           72
#define SUB_SAFE_L2_HEAD      80
#define SUB_PENDING_CNT       88
#define SUB_TOTAL_BUMPS       96
#define SUB_TOTAL_REORGS      104
#define SUB_SLOTS_OFF         112
#define SUB_SIZE              1648

#endif /* MAKO_BATCHER_SUBMIT_INC */
