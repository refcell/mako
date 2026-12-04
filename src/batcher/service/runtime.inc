/* Canonical struct layouts and constants for unified BatcherService runtime & HTTP router.
 * Matches base/base crates/batcher/service/src/service.rs & admin/src/server.rs. */
#ifndef MAKO_BATCHER_SERVICE_RUNTIME_INC
#define MAKO_BATCHER_SERVICE_RUNTIME_INC

/* Service lifecycle phases (BSRV_PHASE). */
#define BSRV_PHASE_INIT         0
#define BSRV_PHASE_WAIT_SYNC    1
#define BSRV_PHASE_RUNNING      2
#define BSRV_PHASE_DRAINING     3
#define BSRV_PHASE_STOPPED      4
#define BSRV_PHASE_FAILED       5

/* Fatal failure reason codes (BSRV_FATAL_REASON). */
#define BSRV_FAIL_NONE          0
#define BSRV_FAIL_CONFIG        1
#define BSRV_FAIL_SYSCFG_AUTH   2
#define BSRV_FAIL_SYNC_TIMEOUT  3
#define BSRV_FAIL_THROTTLE      4

/* BatcherServiceWiring (96 bytes, 12 caller-owned sub-component pointers). */
#define BSW_CFG_PTR             0
#define BSW_DRV_PTR             8
#define BSW_MET_PTR             16
#define BSW_L2SRC_PTR           24
#define BSW_L1SRC_PTR           32
#define BSW_DSRC_PTR            40
#define BSW_BTP_PTR             48      /* NULL when throttle disabled / shadow mode */
#define BSW_BRN_PTR             56
#define BSW_SEQ_PTR             64
#define BSW_SYSCFG_PTR          72      /* required in canonical mode, nullable in shadow */
#define BSW_PARITY_PTR          80      /* required in shadow mode, nullable in canonical */
#define BSW_HEALTH_PTR          88
#define BSW_SIZE                96

/* BatcherServiceState (256 bytes, 8-byte aligned, zero heap allocation). */
#define BSRV_CFG_PTR            0
#define BSRV_DRV_PTR            8
#define BSRV_MET_PTR            16
#define BSRV_L2SRC_PTR          24
#define BSRV_L1SRC_PTR          32
#define BSRV_DSRC_PTR           40
#define BSRV_BTP_PTR            48
#define BSRV_BRN_PTR            56
#define BSRV_SEQ_PTR            64
#define BSRV_SYSCFG_PTR         72
#define BSRV_PARITY_PTR         80
#define BSRV_HEALTH_PTR         88
#define BSRV_PHASE              96
#define BSRV_CANCELLED          104
#define BSRV_SHADOW_MODE        112
#define BSRV_WAIT_SYNC_TGT      120
#define BSRV_SYNC_DEADLINE      128
#define BSRV_TICKS              136
#define BSRV_BLOCKS_FED         144
#define BSRV_SUBMISSIONS        152
#define BSRV_HTTP_REQS          160
#define BSRV_ADMIN_REQS         168
#define BSRV_METRICS_REQS       176
#define BSRV_HEALTH_REQS        184
#define BSRV_HTTP_ERRORS        192
#define BSRV_THROTTLE_PUSHES    200
#define BSRV_PARITY_ALERTS      208
#define BSRV_FATAL_REASON       216
#define BSRV_LAST_TICK_MS       224
#define BSRV_ADMIN_ENABLED      232
#define BSRV_METRICS_ENABLED    240
#define BSRV_RESERVED           248
#define BSRV_SIZE               256

/* BatcherTickActions (64 bytes, 8-byte aligned). */
#define BTICK_FLAGS             0
#define BTICK_NEXT_L2_NUM       8
#define BTICK_ROLLUP_TARGET     16
#define BTICK_THR_MAX_TX        24
#define BTICK_THR_MAX_BLK       32
#define BTICK_PARITY_START      40
#define BTICK_PARITY_COUNT      48
#define BTICK_DELAY_MS          56
#define BTICK_SIZE              64

/* BTICK_FLAGS bitmask. */
#define BTICK_F_POLL_L2         1
#define BTICK_F_POLL_L1         2
#define BTICK_F_POLL_DS         4
#define BTICK_F_PUSH_THROTTLE   8
#define BTICK_F_POLL_PARITY     16
#define BTICK_F_WORK_STEP       32
#define BTICK_F_REFRESH_LEADER  64

#endif /* MAKO_BATCHER_SERVICE_RUNTIME_INC */
