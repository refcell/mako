/* Pure-ASM OP Stack BatchPipeline state machine layout (AArch64 LE).
 * Matches base/base crates/batcher/encoder/src/{pipeline.rs,encoder.rs}.
 */
#ifndef MAKO_BATCHER_PIPELINE_INC
#define MAKO_BATCHER_PIPELINE_INC

#include "lease_shadow.inc"
#include "../metrics/metrics.inc"

/* StepResult outcomes */
#define BPIPE_STEP_IDLE             0
#define BPIPE_STEP_BLOCK_ENCODED    1
#define BPIPE_STEP_CHANNEL_CLOSED   2

/* DerivationReconciliation outcomes */
#define BPIPE_RECON_CONSISTENT      0
#define BPIPE_RECON_SAFE_MISMATCH   1
#define BPIPE_RECON_STALLED_CHANNEL 2

/* Effective DA types */
#define BPIPE_DA_AUTO               0
#define BPIPE_DA_CALLDATA           1
#define BPIPE_DA_BLOB               2

/* Channel status & flags */
#define BPIPE_CH_OPEN               0
#define BPIPE_CH_CLOSED             1
#define BPIPC_FLAG_RELEASED         1
#define BPIPC_FLAG_FULLY_CONF       2

/* Close reasons (matches BMET_REASON_* 0..4) */
#define BPIPE_CLOSE_SOFT_TARGET     0
#define BPIPE_CLOSE_PROTOCOL_LIMIT  1
#define BPIPE_CLOSE_TIMEOUT         2
#define BPIPE_CLOSE_FLUSH           3
#define BPIPE_CLOSE_DISCARD         4

/* Fixed zero-heap capacities */
#define BPIPE_MAX_BLOCKS            64
#define BPIPE_BLK_MASK              63
#define BPIPE_MAX_CHANNELS          8
#define BPIPE_MIN_FRAME_SIZE        24
#define BPIPE_MAX_BLOB_PAYLOAD      130044

/* BatchPipelineBlock (96 bytes, 8-byte aligned) */
#define BPIPB_NUMBER                0       /* u64: L2 block number */
#define BPIPB_TIMESTAMP             8       /* u64: L2 block timestamp */
#define BPIPB_RAW_BYTES             16      /* u64: uncompressed batch bytes */
#define BPIPB_EST_DA_BYTES          24      /* u64: BufferedBlock estimated DA bytes */
#define BPIPB_HASH                  32      /* u8[32]: L2 block hash */
#define BPIPB_PARENT_HASH           64      /* u8[32]: L2 parent hash */
#define BPIPB_SIZE                  96

/* BatchPipelineChan (80 bytes, 8-byte aligned) */
#define BPIPC_TAG                   0       /* u64: monotonic channel tag (>0) */
#define BPIPC_BLK_START             8       /* u64: start index in block queue */
#define BPIPC_BLK_END               16      /* u64: exclusive end index in block queue */
#define BPIPC_OPENED_L1             24      /* u64: L1 head when channel opened */
#define BPIPC_STATUS                32      /* u64: BPIPE_CH_OPEN | BPIPE_CH_CLOSED */
#define BPIPC_RAW_BYTES             40      /* u64: accumulated raw bytes */
#define BPIPC_DA_BACKLOG            48      /* u64: accumulated est_da_bytes */
#define BPIPC_FIRST_CONF_L1         56      /* u64: first L1 conf block (-1 = none) */
#define BPIPC_LAST_CONF_L1          64      /* u64: last L1 conf block (-1 = none) */
#define BPIPC_FLAGS                 72      /* u64: RELEASED(1) | FULLY_CONF(2) */
#define BPIPC_SIZE                  80

/* BatchPipelineConfig (80 bytes, 8-byte aligned) */
#define BPIPCFG_DA_TYPE             0       /* u64: 0=auto, 1=calldata, 2=blob */
#define BPIPCFG_MAX_BLOBS           8       /* u64: 1..=6 */
#define BPIPCFG_MAX_CHAN_DUR        16      /* u64: max channel duration in L1 blocks */
#define BPIPCFG_CONF_TIMEOUT        24      /* u64: confirmation timeout (>0) */
#define BPIPCFG_MAX_RLP             32      /* u64: hard RLP byte limit (>0) */
#define BPIPCFG_SOFT_TARGET         40      /* u64: soft target DA bytes (>0) */
#define BPIPCFG_TARGET_FRAME        48      /* u64: target frame bytes [24..130044] */
#define BPIPCFG_LEDGER_PTR          56      /* DaArtifactLedger* (non-null) */
#define BPIPCFG_SHADOW_PTR          64      /* ShadowEstimator* (non-null) */
#define BPIPCFG_METRICS_PTR         72      /* BatcherMetrics* (nullable) */
#define BPIPCFG_SIZE                80

/* BatchPipelineState (7040 bytes, 16-byte aligned) */
#define BPIPE_DA_TYPE               0
#define BPIPE_MAX_BLOBS             8
#define BPIPE_MAX_CHAN_DUR          16
#define BPIPE_CONF_TIMEOUT          24
#define BPIPE_MAX_RLP               32
#define BPIPE_SOFT_TARGET           40
#define BPIPE_TARGET_FRAME          48
#define BPIPE_LEDGER_PTR            56
#define BPIPE_SHADOW_PTR            64
#define BPIPE_METRICS_PTR           72
#define BPIPE_L1_HEAD               80
#define BPIPE_BLK_HEAD              88
#define BPIPE_BLK_LEN               96
#define BPIPE_BLK_CURSOR            104
#define BPIPE_HAS_TIP               112
#define BPIPE_CH_LEN                120
#define BPIPE_NEXT_CHAN_TAG         128
#define BPIPE_BLOB_OVERRIDE         136
#define BPIPE_REPLAY_CNT            144
#define BPIPE_RESET_CNT             152
#define BPIPE_PRUNED_BLKS           160
#define BPIPE_FULLY_CONF_CNT        168
#define BPIPE_TIP_HASH              176     /* u8[32]: offsets 176..207 */
#define BPIPE_HDR_SIZE              256

#define BPIPE_CHANNELS              256     /* 8 * 80 = 640 bytes (256..895) */
#define BPIPE_BLOCKS                896     /* 64 * 96 = 6144 bytes (896..7039) */
#define BPIPE_SIZE                  7040

#endif /* MAKO_BATCHER_PIPELINE_INC */
