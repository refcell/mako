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

#endif /* MAKO_METRICS_DEFS_INC */
