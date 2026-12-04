/* Unified pure-AArch64 BatcherService tick loop & HTTP/1.1 router.
 * Composes BatcherConfig, BatchDriver, BatcherAdmin, BatcherMetrics, PollingBlockSource,
 * HybridL1HeadSource, DerivationStatusPoller, ThrottlePusher, RollupNode, SequencerSet,
 * BatcherSysCfg, ParityMonitor, and MakoHealthState with zero heap allocation. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/http/http_defs.inc"
#include "../../utilities/health/health_defs.inc"
#include "../driver/driver.inc"
#include "../metrics/metrics.inc"
#include "../source/source.inc"
#include "service.inc"
#include "runtime.inc"

SECTION_RODATA
/* 89 bytes: HTTP/1.1 200 OK + Prometheus 0.0.4 Content-Type + Content-Length prefix. */
L_bsrv_prom_pfx:
    .ascii "HTTP/1.1 200 OK\r\nContent-Type: text/plain; "
    .ascii "version=0.0.4; charset=utf-8\r\nContent-Length: "
L_bsrv_prom_tail:
    .ascii "\r\nConnection: keep-alive\r\n\r\n"       /* 28 bytes */
L_bsrv_empty:
    .ascii ""

/* 1. Leaf: u64 mako_bsrv_inc_stat(BatcherServiceState *srv, u64 off) -> saturating new value. */
FN_BEGIN mako_bsrv_inc_stat
    ldr     x2, [x0, x1]
    adds    x3, x2, #1
    csinv   x3, x3, xzr, cc
    str     x3, [x0, x1]
    mov     x0, x3
    ret
FN_END mako_bsrv_inc_stat

/* 2. Leaf: void mako_bsrv_copy_wiring(BatcherServiceState *srv, const BatcherServiceWiring *w).
 * Copies 96B wiring pointers into srv[0..95] and zeroes srv[96..255]. */
FN_BEGIN mako_bsrv_copy_wiring
    ldp     x2, x3, [x1, #0]
    stp     x2, x3, [x0, #0]
    ldp     x2, x3, [x1, #16]
    stp     x2, x3, [x0, #16]
    ldp     x2, x3, [x1, #32]
    stp     x2, x3, [x0, #32]
    ldp     x2, x3, [x1, #48]
    stp     x2, x3, [x0, #48]
    ldp     x2, x3, [x1, #64]
    stp     x2, x3, [x0, #64]
    ldp     x2, x3, [x1, #80]
    stp     x2, x3, [x0, #80]
    stp     xzr, xzr, [x0, #96]
    stp     xzr, xzr, [x0, #112]
    stp     xzr, xzr, [x0, #128]
    stp     xzr, xzr, [x0, #144]
    stp     xzr, xzr, [x0, #160]
    stp     xzr, xzr, [x0, #176]
    stp     xzr, xzr, [x0, #192]
    stp     xzr, xzr, [x0, #208]
    stp     xzr, xzr, [x0, #224]
    stp     xzr, xzr, [x0, #240]
    ret
FN_END mako_bsrv_copy_wiring

/* 3. Leaf: void mako_bsrv_zero_actions(BatcherTickActions *a). */
FN_BEGIN mako_bsrv_zero_actions
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    stp     xzr, xzr, [x0, #32]
    stp     xzr, xzr, [x0, #48]
    ret
FN_END mako_bsrv_zero_actions

/* 4. Leaf: u64 mako_bsrv_match_root(const u8 *buf, u64 off, u64 len) -> 1 iff "/". */
FN_BEGIN mako_bsrv_match_root
    cmp     x2, #1
    b.ne    .Lbmr_no
    ldrb    w3, [x0, x1]
    cmp     w3, #'/'
    cset    x0, eq
    ret
.Lbmr_no:
    mov     x0, #0
    ret
FN_END mako_bsrv_match_root

/* 5. Leaf: i64 mako_bsrv_check_wiring(const BatcherServiceWiring *w, u64 shadow)
 *      -> MAKO_OK or MAKO_ERR_INVALID. Checks required non-null pointers and mode rules. */
FN_BEGIN mako_bsrv_check_wiring
    ldp     x2, x3, [x0, #BSW_CFG_PTR]
    cbz     x2, .Lbcwk_inv
    cbz     x3, .Lbcwk_inv
    ldp     x2, x3, [x0, #BSW_MET_PTR]
    cbz     x2, .Lbcwk_inv
    cbz     x3, .Lbcwk_inv
    ldp     x2, x3, [x0, #BSW_L1SRC_PTR]
    cbz     x2, .Lbcwk_inv
    cbz     x3, .Lbcwk_inv
    ldr     x2, [x0, #BSW_BRN_PTR]
    cbz     x2, .Lbcwk_inv
    ldr     x2, [x0, #BSW_SEQ_PTR]
    cbz     x2, .Lbcwk_inv
    ldr     x2, [x0, #BSW_HEALTH_PTR]
    cbz     x2, .Lbcwk_inv
    cbnz    x1, .Lbcwk_shadow
    /* Canonical mode requires non-null SystemConfig pointer. */
    ldr     x2, [x0, #BSW_SYSCFG_PTR]
    cbz     x2, .Lbcwk_inv
    mov     x0, #MAKO_OK
    ret
.Lbcwk_shadow:
    /* Shadow mode requires ParityMonitor and forbids ThrottlePusher (base/base service.rs:357). */
    ldr     x2, [x0, #BSW_PARITY_PTR]
    cbz     x2, .Lbcwk_inv
    ldr     x2, [x0, #BSW_BTP_PTR]
    cbnz    x2, .Lbcwk_inv
    mov     x0, #MAKO_OK
    ret
.Lbcwk_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsrv_check_wiring

/* 6. i64 mako_bsrv_init(BatcherServiceState *srv, const BatcherServiceWiring *w, u64 now_ms)
 *      -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_bsrv_init
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* wiring */
    mov     x21, x2                     /* now_ms */
    bl      SYM(mako_bsrv_copy_wiring)
    mov     x0, x19
    mov     x1, #BSRV_CFG_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbsi_inv
    mov     x22, x0                     /* cfg */
    bl      SYM(mako_bcfg_validate)
    cbnz    x0, .Lbsi_inv
    mov     x0, x22
    mov     x1, #BCFG_FLAGS
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* flags */
    tst     x22, #BCFG_FLAG_SHADOW
    cset    x1, ne
    mov     x0, x20
    bl      SYM(mako_bsrv_check_wiring)
    cbnz    x0, .Lbsi_inv
    tst     x22, #BCFG_FLAG_SHADOW
    cset    x2, ne
    mov     x0, x19
    mov     x1, #BSRV_SHADOW_MODE
    bl      SYM(mako_channel_store_u64)
    tst     x22, #BCFG_FLAG_ADMIN_ADDR
    cset    x2, ne
    mov     x0, x19
    mov     x1, #BSRV_ADMIN_ENABLED
    bl      SYM(mako_channel_store_u64)
    tst     x22, #BCFG_FLAG_METRICS
    cset    x2, ne
    mov     x0, x19
    mov     x1, #BSRV_METRICS_ENABLED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_LAST_TICK_MS
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_HEALTH_PTR
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_health_init)
    mov     x0, #MAKO_OK
    b       .Lbsi_ret
.Lbsi_inv:
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_FAILED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_FATAL_REASON
    mov     x2, #BSRV_FAIL_CONFIG
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_ERR_INVALID
.Lbsi_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bsrv_init

/* 7. i64 mako_bsrv_verify_startup(BatcherServiceState *srv, u64 target_l1,
 *                                 u64 sync_timeout_ms, u64 now_ms) -> MAKO_OK | INVALID. */
FN_BEGIN mako_bsrv_verify_startup
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* target_l1 */
    mov     x21, x2                     /* sync_timeout_ms */
    mov     x22, x3                     /* now_ms */
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BSRV_PHASE_INIT
    b.ne    .Lbsv_inv
    mov     x0, x19
    mov     x1, #BSRV_HEALTH_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* health */
    mov     x0, x19
    mov     x1, #BSRV_SHADOW_MODE
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Lbsv_sync_chk
    /* Canonical mode: signer must match SystemConfig.batcherHash(). */
    mov     x0, x19
    mov     x1, #BSRV_SYSCFG_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BSYC_AUTH_OK
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Lbsv_sync_chk
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_FAILED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_FATAL_REASON
    mov     x2, #BSRV_FAIL_SYSCFG_AUTH
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    mov     x1, #0
    bl      SYM(mako_health_set_ready)
    b       .Lbsv_inv
.Lbsv_sync_chk:
    mov     x0, x19
    mov     x1, #BSRV_CFG_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BCFG_FLAGS
    bl      SYM(mako_channel_load_u64)
    tst     x0, #BCFG_FLAG_WAIT_SYNC
    b.eq    .Lbsv_run
    cbz     x20, .Lbsv_run
    /* Arm WAIT_SYNC until rollup node current_l1 >= target_l1. */
    mov     x0, x19
    mov     x1, #BSRV_WAIT_SYNC_TGT
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    adds    x2, x22, x21
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, #BSRV_SYNC_DEADLINE
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_WAIT_SYNC
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    mov     x1, #0
    bl      SYM(mako_health_set_ready)
    mov     x0, #MAKO_OK
    b       .Lbsv_ret
.Lbsv_run:
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_RUNNING
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    mov     x1, #1
    bl      SYM(mako_health_set_ready)
    mov     x0, #MAKO_OK
    b       .Lbsv_ret
.Lbsv_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbsv_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bsrv_verify_startup

/* 8. Leaf: u64 mako_bsrv_is_ready(const BatcherServiceState *srv) -> 1 iff RUNNING & healthy. */
FN_BEGIN mako_bsrv_is_ready
    ldr     x1, [x0, #BSRV_PHASE]
    cmp     x1, #BSRV_PHASE_RUNNING
    b.ne    .Lbsr_no
    ldr     x2, [x0, #BSRV_CANCELLED]
    cbnz    x2, .Lbsr_no
    ldr     x3, [x0, #BSRV_FATAL_REASON]
    cmp     x3, #0
    cset    x0, eq
    ret
.Lbsr_no:
    mov     x0, #0
    ret
FN_END mako_bsrv_is_ready

/* 9. void mako_bsrv_cancel(BatcherServiceState *srv).
 * Cancels the service, marks /readyz 503, and enters DRAINING (if in_flight > 0) or STOPPED. */
FN_BEGIN mako_bsrv_cancel
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* srv */
    mov     x1, #BSRV_CANCELLED
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_HEALTH_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #0
    bl      SYM(mako_health_set_ready)
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BSRV_PHASE_STOPPED
    b.eq    .Lbsc_ret
    cmp     x0, #BSRV_PHASE_FAILED
    b.eq    .Lbsc_ret
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_load_u64)
    mov     x2, #BSRV_PHASE_DRAINING
    mov     x3, #BSRV_PHASE_STOPPED
    cmp     x0, #0
    csel    x2, x2, x3, ne
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_store_u64)
.Lbsc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bsrv_cancel

/* 10. void mako_bsrv_update_gauges(BatcherServiceState *srv).
 * Synchronizes BatcherMetrics gauges from BatchDriver and HybridL1HeadSource. */
FN_BEGIN mako_bsrv_update_gauges
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* srv */
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0                     /* drv */
    mov     x1, #DRV_UNSAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x20
    mov     x1, #DRV_SAFE_L2
    bl      SYM(mako_channel_load_u64)
    subs    x21, x21, x0
    csel    x21, xzr, x21, lo           /* pending_blocks = sat_sub(unsafe, safe) */
    mov     x0, x20
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* in_flight */
    mov     x0, x20
    mov     x1, #DRV_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* da_backlog */
    mov     x0, x19
    mov     x1, #BSRV_L1SRC_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BSRC_L1_SUB_ACTIVE
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* l1_ws_active */
    mov     x0, x19
    mov     x1, #BSRV_MET_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x23
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    bl      SYM(mako_bmet_set_gauges)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bsrv_update_gauges

/* 11. u64 mako_bsrv_on_l1_head(BatcherServiceState *srv, u64 l1_head, u64 from_poll, u64 now_ms)
 *       -> 1 if head strictly advanced & forwarded to BatchDriver, else 0. */
FN_BEGIN mako_bsrv_on_l1_head
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* l1_head */
    mov     x21, x2                     /* from_poll */
    mov     x22, x3                     /* now_ms */
    mov     x1, #BSRV_L1SRC_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bsrc_l1_on_head)
    mov     x21, x0                     /* emitted */
    cbz     x21, .Lbsl1_done
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    bl      SYM(mako_drv_on_l1_head)
.Lbsl1_done:
    mov     x0, x19
    bl      SYM(mako_bsrv_update_gauges)
    mov     x0, x21
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bsrv_on_l1_head

/* 12. i64 mako_bsrv_check_wait_sync(BatcherServiceState *srv, u64 ds_res, u64 curr_l1, u64 now_ms)
 *       -> 1 (synced -> RUNNING), 0 (still waiting), or MAKO_ERR_INVALID (timed out -> FAILED). */
FN_BEGIN mako_bsrv_check_wait_sync
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* srv */
    mov     x20, x2                     /* curr_l1 */
    mov     x21, x3                     /* now_ms */
    cmp     x1, #BSRC_DS_SKIP_EMPTY
    b.eq    .Lbcws_dl
    mov     x1, #BSRV_WAIT_SYNC_TGT
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    b.lo    .Lbcws_dl
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_RUNNING
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_HEALTH_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #1
    bl      SYM(mako_health_set_ready)
    mov     x0, #1
    b       .Lbcws_ret
.Lbcws_dl:
    mov     x0, x19
    mov     x1, #BSRV_SYNC_DEADLINE
    bl      SYM(mako_channel_load_u64)
    cmp     x21, x0
    b.lo    .Lbcws_wait
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_FAILED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_FATAL_REASON
    mov     x2, #BSRV_FAIL_SYNC_TIMEOUT
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_ERR_INVALID
    b       .Lbcws_ret
.Lbcws_wait:
    mov     x0, #0
.Lbcws_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bsrv_check_wait_sync

/* 13. i64 mako_bsrv_on_derivation_status(BatcherServiceState *srv,
 *                                        const DerivationStatusSnapshot *snap, u64 now_ms)
 *       -> 0 (dup/empty/waiting), 1 (applied/synced), 2 (safe-head reorg reset), or INVALID. */
FN_BEGIN mako_bsrv_on_derivation_status
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* snap */
    mov     x21, x2                     /* now_ms */
    mov     x1, #BSRV_DSRC_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bsrc_ds_on_poll)
    mov     x22, x0                     /* ds_res */
    mov     x0, x20
    mov     x1, #(BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM)
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* safe_l2 */
    mov     x0, x20
    mov     x1, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* curr_l1 */
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BSRV_PHASE_WAIT_SYNC
    b.eq    .Lbsds_wait
    cmp     x0, #BSRV_PHASE_RUNNING
    b.ne    .Lbsds_zero
    cmp     x22, #BSRC_DS_EMIT
    b.ne    .Lbsds_zero
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x23
    mov     x2, x24
    bl      SYM(mako_drv_on_derivation_status)
    cmp     x0, #2
    b.ne    .Lbsds_ok1
    mov     x0, x19
    mov     x1, #BSRV_MET_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BMET_RESET_SAFE_HEAD_REORG
    bl      SYM(mako_bmet_record_reset)
    mov     x0, x19
    mov     x1, #BSRV_L2SRC_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_bsrc_l2_reset_catchup)
    mov     x0, #2
    b       .Lbsds_ret
.Lbsds_wait:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x24
    mov     x3, x21
    bl      SYM(mako_bsrv_check_wait_sync)
    b       .Lbsds_ret
.Lbsds_ok1:
    mov     x0, #1
    b       .Lbsds_ret
.Lbsds_zero:
    mov     x0, #0
.Lbsds_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bsrv_on_derivation_status

/* 14. i64 mako_bsrv_on_l2_block(BatcherServiceState *srv, const PolledBlock *pb,
 *                               u64 batch_type, const u8 *payload, u64 plen, u64 now_ms)
 *       -> 0 (ingested), 1 (skipped/not running), 2 (reorg/discontinuity), 3 (unexp), or <0 err. */
FN_BEGIN mako_bsrv_on_l2_block
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* pb */
    mov     x21, x2                     /* batch_type */
    mov     x22, x3                     /* payload */
    mov     x23, x4                     /* plen */
    mov     x24, x5                     /* now_ms */
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BSRV_PHASE_RUNNING
    b.ne    .Lbsl2_skip
    mov     x0, x19
    mov     x1, #BSRV_L2SRC_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x24
    bl      SYM(mako_bsrc_l2_on_block)
    cmp     x0, #BSRC_EVT_REORG
    b.eq    .Lbsl2_reorg
    cmp     x0, #BSRC_EVT_BLOCK
    b.ne    .Lbsl2_ret
    mov     x0, x20
    mov     x1, #BSRC_PB_NUM
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                     /* pb_num */
    mov     x0, x20
    mov     x1, #BSRC_PB_TS
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0                     /* pb_ts */
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    mov     x2, x22
    mov     x3, x23
    mov     x4, x25
    mov     x5, x26
    bl      SYM(mako_drv_on_block)
    mov     x25, x0
    cbnz    x25, .Lbsl2_chk_disc
    mov     x0, x19
    mov     x1, #BSRV_BLOCKS_FED
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, x19
    bl      SYM(mako_bsrv_update_gauges)
    mov     x0, #0
    b       .Lbsl2_ret
.Lbsl2_chk_disc:
    cmp     x25, #2
    b.ne    .Lbsl2_rc
    mov     x0, x19
    mov     x1, #BSRV_MET_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BMET_RESET_INGEST_REORG
    bl      SYM(mako_bmet_record_reset)
.Lbsl2_rc:
    mov     x0, x25
    b       .Lbsl2_ret
.Lbsl2_reorg:
    mov     x0, x19
    mov     x1, #BSRV_MET_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BMET_RESET_SOURCE_REORG
    bl      SYM(mako_bmet_record_reset)
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #DRV_RST_SOURCE_REORG
    bl      SYM(mako_drv_reset)
    mov     x0, #2
    b       .Lbsl2_ret
.Lbsl2_skip:
    mov     x0, #1
.Lbsl2_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bsrv_on_l2_block

/* 15. i64 mako_bsrv_sync_throttle(BatcherServiceState *srv, u64 now_ms)
 *       -> 1 if ThrottlePusher push is due, 0 otherwise, or MAKO_ERR_UNSUPPORTED if fatal. */
FN_BEGIN mako_bsrv_sync_throttle
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* now_ms */
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* drv */
    bl      SYM(mako_drv_apply_throttle)
    mov     x0, x19
    mov     x1, #BSRV_BTP_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbst_zero
    mov     x22, x0                     /* btp */
    mov     x1, #BTP_FATAL
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Lbst_fatal
    mov     x0, x21
    mov     x1, #DRV_THR_TX_LIMIT
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* tx_limit */
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #DRV_THR_BLK_LIMIT
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0                      /* blk_limit */
    mov     x0, x22
    mov     x1, x21
    bl      SYM(mako_btp_publish)
    mov     x0, x22
    mov     x1, x20
    bl      SYM(mako_btp_needs_push)
    cbz     x0, .Lbst_zero
    mov     x0, x19
    mov     x1, #BSRV_THROTTLE_PUSHES
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, #1
    b       .Lbst_ret
.Lbst_fatal:
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_FAILED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_FATAL_REASON
    mov     x2, #BSRV_FAIL_THROTTLE
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_HEALTH_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #0
    bl      SYM(mako_health_set_ready)
    mov     x0, #MAKO_ERR_UNSUPPORTED
    b       .Lbst_ret
.Lbst_zero:
    mov     x0, #0
.Lbst_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bsrv_sync_throttle

/* 16. i64 mako_bsrv_on_receipt(BatcherServiceState *srv, u64 slot, u64 confirmed, u64 incl_l1,
 *                              u64 da_type, u64 da_bytes, u64 blobs, u64 fill_bps)
 *       -> new safe_l2 (>=0) or <0 err. Completes DRAINING -> STOPPED when in_flight reaches 0. */
FN_BEGIN mako_bsrv_on_receipt
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* srv */
    mov     x20, x2                     /* confirmed */
    mov     x21, x4                     /* da_type */
    mov     x22, x5                     /* da_bytes */
    mov     x23, x6                     /* blobs */
    mov     x24, x7                     /* fill_bps */
    mov     x25, x1                     /* slot */
    mov     x26, x3                     /* incl_l1 */
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x25
    mov     x2, x20
    mov     x3, x26
    bl      SYM(mako_drv_on_receipt)
    cmp     x0, #0
    b.lt    .Lbsor_ret
    mov     x25, x0                     /* safe_l2 */
    mov     x0, x19
    mov     x1, #BSRV_MET_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BMET_OUTCOME_CONFIRMED
    mov     x2, #BMET_OUTCOME_FAILED
    cmp     x20, #0
    csel    x1, x1, x2, ne
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_bmet_record_submission)
    mov     x0, x19
    bl      SYM(mako_bsrv_update_gauges)
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #BSRV_PHASE_DRAINING
    b.ne    .Lbsor_ok
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Lbsor_ok
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_STOPPED
    bl      SYM(mako_channel_store_u64)
.Lbsor_ok:
    mov     x0, x25
.Lbsor_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bsrv_on_receipt

/* 17. i64 mako_bsrv_plan_throttle_parity(BatcherServiceState *srv, u64 now_ms,
 *                                        BatcherTickActions *a, u64 flags_in)
 *       -> updated flags (>=0) or MAKO_ERR_UNSUPPORTED (fatal throttle). */
FN_BEGIN mako_bsrv_plan_throttle_parity
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* now_ms */
    mov     x21, x2                     /* actions */
    mov     x22, x3                     /* flags */
    bl      SYM(mako_bsrv_sync_throttle)
    cmp     x0, #0
    b.lt    .Lbptp_ret
    cbz     x0, .Lbptp_par
    orr     x22, x22, #BTICK_F_PUSH_THROTTLE
    mov     x0, x19
    mov     x1, #BSRV_BTP_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbptp_par
    mov     x23, x0
    mov     x1, #BTP_MAX_TX_SIZE
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x21
    mov     x1, #BTICK_THR_MAX_TX
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    mov     x1, #BTP_MAX_BLK_SIZE
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x21
    mov     x1, #BTICK_THR_MAX_BLK
    bl      SYM(mako_channel_store_u64)
.Lbptp_par:
    mov     x0, x19
    mov     x1, #BSRV_PARITY_PTR
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbptp_ok
    mov     x23, x0
    mov     x1, #PMON_DIVERGENCE
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbptp_bl
    mov     x0, x19
    mov     x1, #BSRV_PARITY_ALERTS
    bl      SYM(mako_bsrv_inc_stat)
.Lbptp_bl:
    mov     x0, x23
    bl      SYM(mako_bpar_backlog)
    cbz     x0, .Lbptp_ok
    orr     x22, x22, #BTICK_F_POLL_PARITY
    mov     x2, x0
    mov     x0, x21
    mov     x1, #BTICK_PARITY_COUNT
    bl      SYM(mako_channel_store_u64)
    mov     x0, x23
    mov     x1, #PMON_NEXT_BLOCK
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x21
    mov     x1, #BTICK_PARITY_START
    bl      SYM(mako_channel_store_u64)
.Lbptp_ok:
    mov     x0, x22
.Lbptp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bsrv_plan_throttle_parity

/* 18. i64 mako_bsrv_plan_sources(BatcherServiceState *srv, u64 now_ms, BatcherTickActions *a)
 *       -> MAKO_OK or MAKO_ERR_UNSUPPORTED (fatal throttle). */
FN_BEGIN mako_bsrv_plan_sources
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* now_ms */
    mov     x21, x2                     /* actions */
    mov     x22, #0                     /* flags */
    mov     x1, #BSRV_L2SRC_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x1, x20
    bl      SYM(mako_bsrc_l2_poll_delay)
    mov     x24, x0                     /* delay_ms */
    cbnz    x0, .Lbsps_l1
    orr     x22, x22, #BTICK_F_POLL_L2
    mov     x0, x23
    bl      SYM(mako_bsrc_l2_expected_num)
    mov     x2, x0
    mov     x0, x21
    mov     x1, #BTICK_NEXT_L2_NUM
    bl      SYM(mako_channel_store_u64)
.Lbsps_l1:
    mov     x0, x19
    mov     x1, #BSRV_L1SRC_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    bl      SYM(mako_bsrc_l1_poll_due)
    cbz     x0, .Lbsps_ds
    orr     x22, x22, #BTICK_F_POLL_L1
    mov     x24, #0
.Lbsps_ds:
    mov     x0, x19
    mov     x1, #BSRV_DSRC_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #BSRC_DS_NEXT_POLL
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    b.lo    .Lbsps_seq
    orr     x22, x22, #BTICK_F_POLL_DS
    mov     x24, #0
.Lbsps_seq:
    mov     x0, x19
    mov     x1, #BSRV_SEQ_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    mov     x1, #BSEQ_COUNT
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #1
    b.ls    .Lbsps_brn
    orr     x22, x22, #BTICK_F_REFRESH_LEADER
.Lbsps_brn:
    mov     x0, x19
    mov     x1, #BSRV_BRN_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x23
    bl      SYM(mako_brn_select_target)
    mov     x2, x0
    mov     x0, x21
    mov     x1, #BTICK_ROLLUP_TARGET
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_bsrv_plan_throttle_parity)
    cmp     x0, #0
    b.lt    .Lbsps_ret
    mov     x22, x0
    tst     x22, #(BTICK_F_PUSH_THROTTLE | BTICK_F_POLL_PARITY)
    csel    x24, xzr, x24, ne
    mov     x0, x21
    mov     x1, #BTICK_FLAGS
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x21
    mov     x1, #BTICK_DELAY_MS
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
.Lbsps_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bsrv_plan_sources

/* 19. i64 mako_bsrv_step_tick(BatcherServiceState *srv, u64 now_ms, u64 max_submits,
 *                             BatcherTickActions *actions) -> dispatched (>=0) or <0 err. */
FN_BEGIN mako_bsrv_step_tick
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* now_ms */
    mov     x21, x2                     /* max_submits */
    mov     x22, x3                     /* actions */
    mov     x0, x22
    bl      SYM(mako_bsrv_zero_actions)
    mov     x0, x19
    mov     x1, #BSRV_LAST_TICK_MS
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BSRV_TICKS
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* phase */
    cmp     x23, #BSRV_PHASE_STOPPED
    b.eq    .Lbsst_zero
    cmp     x23, #BSRV_PHASE_FAILED
    b.eq    .Lbsst_zero
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_bsrv_plan_sources)
    cmp     x0, #0
    b.lt    .Lbsst_ret
    mov     x24, #0                     /* dispatched = 0 */
    cmp     x23, #BSRV_PHASE_RUNNING
    b.ne    .Lbsst_drain
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    bl      SYM(mako_drv_work_step)
    cmp     x0, #0
    b.lt    .Lbsst_ret
    mov     x24, x0
    cbz     x24, .Lbsst_upd
    mov     x0, x19
    mov     x1, #BSRV_SUBMISSIONS
    bl      SYM(mako_channel_load_u64)
    adds    x2, x0, x24
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, #BSRV_SUBMISSIONS
    bl      SYM(mako_channel_store_u64)
    mov     x0, x22
    mov     x1, #BTICK_FLAGS
    bl      SYM(mako_channel_load_u64)
    orr     x2, x0, #BTICK_F_WORK_STEP
    mov     x0, x22
    mov     x1, #BTICK_FLAGS
    bl      SYM(mako_channel_store_u64)
    b       .Lbsst_upd
.Lbsst_drain:
    cmp     x23, #BSRV_PHASE_DRAINING
    b.ne    .Lbsst_upd
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Lbsst_upd
    mov     x0, x19
    mov     x1, #BSRV_PHASE
    mov     x2, #BSRV_PHASE_STOPPED
    bl      SYM(mako_channel_store_u64)
.Lbsst_upd:
    mov     x0, x19
    bl      SYM(mako_bsrv_update_gauges)
    mov     x0, x24
    b       .Lbsst_ret
.Lbsst_zero:
    mov     x0, #0
.Lbsst_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bsrv_step_tick

/* 20. i64 mako_bsrv_write_prom_http(u8 *dst, u64 cap, const u8 *body, u64 body_len)
 *       -> total bytes written, MAKO_ERR_INVALID (body_len > 16 MiB), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_bsrv_write_prom_http
    mov     x4, #HTTP_MAX_BODY_BYTES
    cmp     x3, x4
    b.hi    .Lbwp_inv
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* dec_buf at [sp, #64..87] (24 bytes). */
    mov     x19, x0                     /* dst */
    mov     x20, x1                     /* cap */
    mov     x21, x2                     /* body */
    mov     x22, x3                     /* body_len */
    mov     x0, x22
    add     x1, sp, #64
    bl      SYM(mako_u64_to_dec)
    mov     x23, x0                     /* clen_digits in [1, 20] */
    add     x24, x23, #117              /* 89 + 28 + clen_digits */
    add     x24, x24, x22
    cmp     x24, x20
    b.hi    .Lbwp_bnd
    mov     x0, x19
    ADR_PAGE(x1, L_bsrv_prom_pfx)
    ADD_PAGEOFF(x1, L_bsrv_prom_pfx)
    mov     x2, #89
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #89
    add     x1, sp, #64
    mov     x2, x23
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #89
    add     x0, x0, x23
    ADR_PAGE(x1, L_bsrv_prom_tail)
    ADD_PAGEOFF(x1, L_bsrv_prom_tail)
    mov     x2, #28
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #117
    add     x0, x0, x23
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_http_copy_bytes)
    mov     x0, x24
    b       .Lbwp_ret
.Lbwp_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbwp_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lbwp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bsrv_write_prom_http

/* 21. i64 mako_bsrv_write_err_http(BatcherServiceState *srv, u64 status,
 *                                  u8 *resp_dst, u64 resp_cap) -> HTTP bytes | err. */
FN_BEGIN mako_bsrv_write_err_http
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                     /* status */
    mov     x20, x2                     /* resp_dst */
    mov     x21, x3                     /* resp_cap */
    mov     x1, #BSRV_HTTP_ERRORS
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, x20
    mov     x1, x21
    mov     x2, x19
    ADR_PAGE(x3, L_bsrv_empty)
    ADD_PAGEOFF(x3, L_bsrv_empty)
    mov     x4, #0
    bl      SYM(mako_http_write_response)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bsrv_write_err_http

/* 22. i64 mako_bsrv_handle_metrics_http(BatcherServiceState *srv, u8 *scratch, u64 scratch_cap,
 *                                       u8 *resp_dst, u64 resp_cap) -> HTTP bytes | err. */
FN_BEGIN mako_bsrv_handle_metrics_http
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* prom_len u64 at [sp, #64]. */
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* scratch */
    mov     x21, x2                     /* scratch_cap */
    mov     x22, x3                     /* resp_dst */
    mov     x23, x4                     /* resp_cap */
    mov     x1, #BSRV_METRICS_ENABLED
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbmh_dis
    mov     x0, x19
    mov     x1, #BSRV_MET_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #64
    bl      SYM(mako_bmet_export_prom)
    cmp     x0, #0
    b.lt    .Lbmh_err
    ldr     x3, [sp, #64]
    mov     x0, x22
    mov     x1, x23
    mov     x2, x20
    bl      SYM(mako_bsrv_write_prom_http)
    cmp     x0, #0
    b.lt    .Lbmh_ret
    mov     x24, x0
    mov     x0, x19
    mov     x1, #BSRV_METRICS_REQS
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, x24
    b       .Lbmh_ret
.Lbmh_dis:
    mov     x0, x19
    mov     x1, #404
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_bsrv_write_err_http)
    b       .Lbmh_ret
.Lbmh_err:
    mov     x24, x0
    mov     x0, x19
    mov     x1, #BSRV_HTTP_ERRORS
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, x24
.Lbmh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bsrv_handle_metrics_http

/* 23. i64 mako_bsrv_handle_admin_http(BatcherServiceState *srv, const u8 *body, u64 body_len,
 *                                     u8 *scratch, u64 scratch_cap, u8 *resp_dst, u64 resp_cap)
 *       -> HTTP bytes | err. */
FN_BEGIN mako_bsrv_handle_admin_http
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* body */
    mov     x21, x2                     /* body_len */
    mov     x22, x3                     /* scratch */
    mov     x23, x4                     /* scratch_cap */
    mov     x24, x5                     /* resp_dst */
    mov     x25, x6                     /* resp_cap */
    mov     x1, #BSRV_ADMIN_ENABLED
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Lbah_dis
    mov     x0, x19
    mov     x1, #BSRV_DRV_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #0
    b.lt    .Lbah_err
    mov     x4, x0                      /* json_len */
    mov     x0, x24
    mov     x1, x25
    mov     x2, #200
    mov     x3, x22
    bl      SYM(mako_http_write_response)
    cmp     x0, #0
    b.lt    .Lbah_ret
    mov     x26, x0
    mov     x0, x19
    mov     x1, #BSRV_ADMIN_REQS
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, x26
    b       .Lbah_ret
.Lbah_dis:
    mov     x0, x19
    mov     x1, #404
    mov     x2, x24
    mov     x3, x25
    bl      SYM(mako_bsrv_write_err_http)
    b       .Lbah_ret
.Lbah_err:
    mov     x26, x0
    mov     x0, x19
    mov     x1, #BSRV_HTTP_ERRORS
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, x26
.Lbah_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_bsrv_handle_admin_http

/* 24. i64 mako_bsrv_handle_health_http(BatcherServiceState *srv, const u8 *req_buf,
 *                                      const MakoHttpReq *req, u8 *resp_dst, u64 resp_cap)
 *       -> HTTP bytes | err. Delegates /healthz, /readyz, and empty GET / to MakoHealthState. */
FN_BEGIN mako_bsrv_handle_health_http
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* req_buf */
    mov     x21, x2                     /* req */
    mov     x22, x3                     /* resp_dst */
    mov     x23, x4                     /* resp_cap */
    mov     x1, #BSRV_HEALTH_REQS
    bl      SYM(mako_bsrv_inc_stat)
    mov     x0, x19
    mov     x1, #BSRV_HEALTH_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_bsrv_empty)
    ADD_PAGEOFF(x3, L_bsrv_empty)
    mov     x4, #0
    mov     x5, x22
    mov     x6, x23
    bl      SYM(mako_health_handle_http)
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_bsrv_handle_health_http

/* 25. i64 mako_bsrv_handle_http(BatcherServiceState *srv, const u8 *req_buf, u64 req_len,
 *                               u8 *scratch, u64 scratch_cap, u8 *resp_dst, u64 resp_cap)
 *       -> HTTP response bytes (>0), MAKO_ERR_NOT_FOUND (incomplete), or <0 err.
 * Routes: GET /healthz, GET /readyz, empty GET /, GET /metrics (Prom 0.0.4), POST / (RPC). */
FN_BEGIN mako_bsrv_handle_http
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* MakoHttpReq (80 bytes) at [sp, #80..159]. */
    mov     x19, x0                     /* srv */
    mov     x20, x1                     /* req_buf */
    mov     x21, x2                     /* req_len */
    mov     x22, x3                     /* scratch */
    mov     x23, x4                     /* scratch_cap */
    mov     x24, x5                     /* resp_dst */
    mov     x25, x6                     /* resp_cap */
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #80
    bl      SYM(mako_http_parse_request)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lbhh_ret
    mov     x26, x0
    mov     x0, x19
    mov     x1, #BSRV_HTTP_REQS
    bl      SYM(mako_bsrv_inc_stat)
    cmp     x26, #0
    b.lt    .Lbhh_parse_err
    mov     x0, x20
    add     x1, sp, #80
    bl      SYM(mako_health_classify)
    cmp     x0, #HEALTH_ROUTE_METRICS
    b.eq    .Lbhh_metrics
    cmp     x0, #HEALTH_ROUTE_METHOD_ERR
    b.eq    .Lbhh_405
    cbnz    x0, .Lbhh_health
    /* PASSTHROUGH: accept POST / for Batcher Admin JSON-RPC 2.0. */
    ldr     x1, [sp, #(80 + HTTP_REQ_PATH_OFF)]
    ldr     x2, [sp, #(80 + HTTP_REQ_PATH_LEN)]
    mov     x0, x20
    bl      SYM(mako_bsrv_match_root)
    cbz     x0, .Lbhh_404
    ldr     x1, [sp, #(80 + HTTP_REQ_METHOD)]
    cmp     x1, #HTTP_METHOD_POST
    b.ne    .Lbhh_405
    ldr     x1, [sp, #(80 + HTTP_REQ_BODY_OFF)]
    ldr     x2, [sp, #(80 + HTTP_REQ_BODY_LEN)]
    mov     x0, x19
    add     x1, x20, x1
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    mov     x6, x25
    bl      SYM(mako_bsrv_handle_admin_http)
    b       .Lbhh_ret
.Lbhh_metrics:
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_bsrv_handle_metrics_http)
    b       .Lbhh_ret
.Lbhh_health:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #80
    mov     x3, x24
    mov     x4, x25
    bl      SYM(mako_bsrv_handle_health_http)
    b       .Lbhh_ret
.Lbhh_parse_err:
    mov     x2, #413
    mov     x3, #400
    cmp     x26, #MAKO_ERR_BOUNDS
    csel    x1, x2, x3, eq
    b       .Lbhh_err
.Lbhh_404:
    mov     x1, #404
    b       .Lbhh_err
.Lbhh_405:
    mov     x1, #405
.Lbhh_err:
    mov     x0, x19
    mov     x2, x24
    mov     x3, x25
    bl      SYM(mako_bsrv_write_err_http)
.Lbhh_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_bsrv_handle_http
