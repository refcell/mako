/* BatchDriver orchestration state machine layout & constants.
 * Matches base/base crates/batcher/core/src/{driver.rs,derivation_status.rs,admin.rs}. */
#ifndef MAKO_BATCHER_DRIVER_INC
#define MAKO_BATCHER_DRIVER_INC

/* BatchDriver struct (256 bytes, 8-byte aligned, zero heap allocation). */
#define DRV_CM_PTR          0
#define DRV_SUB_PTR         8
#define DRV_THR_CFG_PTR     16
#define DRV_BFP_PTR         24
#define DRV_FRAME_BUF_PTR   32
#define DRV_FRAME_BUF_CAP   40
#define DRV_UNSAFE_L2       48
#define DRV_SAFE_L2         56
#define DRV_CURRENT_L1      64
#define DRV_LIVE_L1         72
#define DRV_STOPPED         80
#define DRV_FORCE_BLOBS     88
#define DRV_BLOB_OVERRIDE   96
#define DRV_DA_MODE         104
#define DRV_THROTTLING      112
#define DRV_THR_INTENSITY   120
#define DRV_THR_BLK_LIMIT   128
#define DRV_THR_TX_LIMIT    136
#define DRV_DA_BACKLOG      144
#define DRV_CATCHUP_FROM    152
#define DRV_RESET_COUNT     160
#define DRV_LAST_RESET      168
#define DRV_SUBMITTED_TXS   176
#define DRV_INGESTED_BLOCKS 184
#define DRV_GAS_PRICE       192
#define DRV_BLOB_FEE        200
#define DRV_MAX_BLOBS       208
#define DRV_IN_FLIGHT       216
#define DRV_SIZE            256

/* BatcherStatus snapshot (48 bytes). */
#define BST_STOPPED         0
#define BST_IN_FLIGHT       8
#define BST_DA_BACKLOG      16
#define BST_SAFE_L2         24
#define BST_UNSAFE_L2       32
#define BST_CURRENT_L1      40
#define BST_SIZE            48

/* Init flags bitmask. */
#define DRV_FLAG_STOPPED        1
#define DRV_FLAG_FORCE_BLOBS    2

/* DA mode override values. */
#define DRV_DA_AUTO             0
#define DRV_DA_FORCE_CALLDATA   1
#define DRV_DA_FORCE_BLOB       2

/* Reset reason codes (matches BatcherMetrics reset reasons). */
#define DRV_RST_NONE            0
#define DRV_RST_SOURCE_REORG    1
#define DRV_RST_SAFE_REORG      2
#define DRV_RST_SAFE_MISMATCH   3
#define DRV_RST_STALLED         4
#define DRV_RST_INGEST_REORG    5
#define DRV_RST_ADMIN_STOP      6

/* Bounded submissions per work step (matches SUB_MAX_SLOTS = 16). */
#define DRV_MAX_WORK_SUBMITS    16

#endif /* MAKO_BATCHER_DRIVER_INC */
