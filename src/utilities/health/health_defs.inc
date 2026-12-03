/* Health/readiness/metrics HTTP router & HealthzRpc constants.
 * Mirrors base/base/crates/utilities/health (server.rs, middleware.rs, rpc.rs). */
#ifndef MAKO_HEALTH_DEFS_INC
#define MAKO_HEALTH_DEFS_INC

/* MakoHealthState layout (32 bytes, 8-byte aligned):
 *   +0  u64 ready        (0 = not ready / 503, 1 = ready / 200)
 *   +8  u64 liveness_cnt (saturating count of /healthz + ALB GET / probes)
 *   +16 u64 ready_ok_cnt (saturating count of /readyz 200 responses)
 *   +24 u64 ready_na_cnt (saturating count of /readyz 503 responses)
 */
#define HEALTH_OFF_READY         0
#define HEALTH_OFF_LIVENESS_CNT  8
#define HEALTH_OFF_READY_OK_CNT  16
#define HEALTH_OFF_READY_NA_CNT  24
#define HEALTH_STATE_SIZE        32

/* Route classification returned by mako_health_classify (values 0..5). */
#define HEALTH_ROUTE_PASSTHROUGH 0
#define HEALTH_ROUTE_HEALTHZ     1
#define HEALTH_ROUTE_READYZ      2
#define HEALTH_ROUTE_METRICS     3
#define HEALTH_ROUTE_ALB_ROOT    4
#define HEALTH_ROUTE_METHOD_ERR  5

#endif /* MAKO_HEALTH_DEFS_INC */
