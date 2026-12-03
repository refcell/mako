/* Canonical struct offsets and constants for src/utilities/metrics (Prometheus 0.0.4). */
#ifndef MAKO_METRICS_DEFS_INC
#define MAKO_METRICS_DEFS_INC

#include "../json/json_defs.inc"

/* Fixed-bucket histogram (8 upper bounds + +Inf bucket, saturating sum & count).
 * Layout: 160 bytes (16-byte aligned). */
#define HIST_NUM_BOUNDS   8
#define HIST_NUM_BUCKETS  9
#define HIST_BOUNDS       0     /* 8 x u64 (bytes 0..63) */
#define HIST_BUCKETS      64    /* 9 x u64 (bytes 64..135) */
#define HIST_SUM          136   /* u64 */
#define HIST_COUNT        144   /* u64 */
#define HIST_SIZE         160

/* Bounded sliding-window exact latency quantile estimator (64 x u64 ring).
 * Layout: 544 bytes (16-byte aligned). */
#define QUANT_WINDOW_CAP  64
#define QUANT_WINDOW_MASK 63
#define QW_COUNT          0     /* u64: total observations (saturating) */
#define QW_SUM            8     /* u64: total sum of observations (saturating) */
#define QW_HEAD           16    /* u64: next ring write index in [0, 63] */
#define QW_LEN            24    /* u64: active sample count in [0, 64] */
#define QW_SAMPLES        32    /* 64 x u64 (bytes 32..543) */
#define QW_SIZE           544

/* Exact latency quantile snapshot (min, p50, p95, p99, max, active len).
 * Layout: 48 bytes. */
#define QS_MIN            0     /* u64 */
#define QS_P50            8     /* u64 */
#define QS_P95            16    /* u64 */
#define QS_P99            24    /* u64 */
#define QS_MAX            32    /* u64 */
#define QS_LEN            40    /* u64 */
#define QS_SIZE           48

#endif /* MAKO_METRICS_DEFS_INC */
