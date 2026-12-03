/* BatcherMetrics telemetry registry & BatcherConfig layouts (AArch64 LE).
 * Matches base/base crates/batcher/{encoder/src/metrics.rs,cli/src/metrics.rs,
 * service/src/config.rs,service/src/service.rs,encoder/src/config.rs}. */
#ifndef MAKO_BATCHER_METRICS_INC
#define MAKO_BATCHER_METRICS_INC

#include "../../utilities/metrics/metrics_defs.inc"
#include "../throttle/throttle.inc"

/* =========================================================================
 * BatcherMetrics (1024 bytes, 16-byte aligned).
 * ========================================================================= */
/* Unlabeled monotonic saturating counters (offsets 0..47). */
#define BMET_CH_OPENED          0
#define BMET_CH_FULL_SUB        8
#define BMET_CH_REPLAY          16
#define BMET_BLOB_USED_B        24
#define BMET_INPUT_B            32
#define BMET_OUTPUT_B           40

/* Labeled counter arrays (offsets 48..175). */
#define BMET_CH_CLOSED          48   /* 5 x u64 (soft_target..discard) */
#define BMET_PIPE_RESET         88   /* 6 x u64 (source_reorg..admin_stop) */
#define BMET_SUBMISSION         136  /* 3 x u64 (submitted, confirmed, failed) */
#define BMET_DA_BYTES           160  /* 2 x u64 (blob, calldata) */

/* Gauges & flags (offsets 176..223). */
#define BMET_BALANCE_GWEI       176  /* i64, omitted until BMET_FLAG_BALANCE_SET */
#define BMET_PENDING_FRAMES     184  /* i64 */
#define BMET_PENDING_BLOCKS     192  /* i64 */
#define BMET_IN_FLIGHT          200  /* i64 */
#define BMET_L1_WS_ACTIVE       208  /* i64 (0 or 1) */
#define BMET_FLAGS              216  /* u64 bitmask */
#define BMET_FLAG_BALANCE_SET   1

/* Fixed-bucket histograms (5 x HIST_SIZE(160) = 800B, offsets 224..1023). */
#define BMET_H_COMP_RATIO       224  /* compression ratio in basis points (0..10000) */
#define BMET_H_CH_DUR           384  /* channel duration in L1 blocks */
#define BMET_H_L2_PER_CH        544  /* L2 blocks per closed channel */
#define BMET_H_BLOBS_TX         704  /* blobs per blob tx submission */
#define BMET_H_BLOB_FILL        864  /* blob fill ratio in basis points (0..10000) */
#define BMET_SIZE               1024

/* Channel close reason indices (batcher_channel_closed_total{reason=...}). */
#define BMET_REASON_SOFT_TARGET     0
#define BMET_REASON_PROTOCOL_LIMIT  1
#define BMET_REASON_TIMEOUT         2
#define BMET_REASON_FLUSH           3
#define BMET_REASON_DISCARD         4
#define BMET_REASON_COUNT           5

/* Pipeline reset reason indices (batcher_pipeline_reset_total{reason=...}). */
#define BMET_RESET_SOURCE_REORG     0
#define BMET_RESET_INGEST_REORG     1
#define BMET_RESET_SAFE_HEAD_REORG  2
#define BMET_RESET_SAFE_HEAD_MISM   3
#define BMET_RESET_STALLED_CHANNEL  4
#define BMET_RESET_ADMIN_STOP       5
#define BMET_RESET_COUNT            6

/* Submission outcome indices (batcher_submission_total{outcome=...}). */
#define BMET_OUTCOME_SUBMITTED      0
#define BMET_OUTCOME_CONFIRMED      1
#define BMET_OUTCOME_FAILED         2
#define BMET_OUTCOME_COUNT          3

/* DA type indices (batcher_da_bytes_submitted_total{da_type=...}). */
#define BMET_DA_BLOB                0
#define BMET_DA_CALLDATA            1
#define BMET_DA_COUNT               2

/* =========================================================================
 * BatcherConfig (256 bytes, 16-byte aligned).
 * ========================================================================= */
#define BCFG_SUB_SAFETY_MARGIN  0    /* u64 */
#define BCFG_MAX_CHANNEL_DUR    8    /* u64 */
#define BCFG_MAX_FRAME_SIZE     16   /* u64: [24, 130043] */
#define BCFG_COMP_TARGET_SET    24   /* u64: 0=None, nonzero=Some */
#define BCFG_COMP_TARGET        32   /* u64: >0 when set */
#define BCFG_MAX_BLOBS_PER_TX   40   /* u64: [1, 6] */
#define BCFG_DA_TYPE            48   /* u64: 0=Blob, 1=Calldata */
#define BCFG_BROTLI_LEVEL       56   /* u64: [0, 11] */

#define BCFG_POLL_INTERVAL_MS   64   /* u64: >0 */
#define BCFG_NET_TIMEOUT_MS     72   /* u64: >0 */
#define BCFG_MAX_PENDING_TXS    80   /* u64: >0 */
#define BCFG_NUM_CONFIRMS       88   /* u64: >0 */
#define BCFG_RESUB_TIMEOUT_MS   96   /* u64: >0 */
#define BCFG_BLOB_FEE_LO        104  /* u64: <= BCFG_BLOB_FEE_HI */
#define BCFG_BLOB_FEE_HI        112  /* u64 */
#define BCFG_BLOB_FEE_DECAY     120  /* u64: [0, 100] */
#define BCFG_CHECK_RECENT_DEPTH 128  /* u64: [0, 128]; >0 requires WAIT_SYNC */
#define BCFG_FLAGS              136  /* u64 bitmask */
#define BCFG_SEQUENCER_COUNT    144  /* u64: [1, 8] */
#define BCFG_SHADOW_INBOX       152  /* u8[20] + 4B pad (bytes 152..175) */
#define BCFG_THROTTLE_CFG       176  /* ThrottleConfig (64B, bytes 176..239) */
#define BCFG_SIZE               256

/* BatcherConfig flags bitmask. */
#define BCFG_FLAG_HAS_SIGNER    1
#define BCFG_FLAG_METRICS       2
#define BCFG_FLAG_SHADOW        4
#define BCFG_FLAG_THROTTLE      8
#define BCFG_FLAG_ADMIN_ADDR    16
#define BCFG_FLAG_STOPPED       32
#define BCFG_FLAG_WAIT_SYNC     64
#define BCFG_FLAG_FORCE_BLOBS   128
#define BCFG_FLAG_SHADOW_INBOX  256
#define BCFG_FLAG_SHADOW_ROLLUP 512
#define BCFG_FLAG_SHADOW_L2     1024
#define BCFG_SHADOW_ALL_MASK    1796 /* 4 | 256 | 512 | 1024 */

/* Protocol & service validation limits. */
#define BCFG_MIN_FRAME_SIZE     24      /* Frame::ENCODED_OVERHEAD(23) + 1 */
#define BCFG_MAX_BLOB_FRAME     130043  /* BLOB_MAX_DATA_SIZE(130044) - 1 */
#define BCFG_MAX_BLOBS          6       /* Fusaka hard limit */
#define BCFG_MAX_BROTLI_LEVEL   11
#define BCFG_MAX_RECENT_DEPTH   128     /* MAX_CHECK_RECENT_TXS_DEPTH */
#define BCFG_MAX_SEQUENCERS     8       /* BSEQ_MAX_ENDPOINTS */
#define BCFG_MAX_DECAY_PCT      100

#endif /* MAKO_BATCHER_METRICS_INC */
