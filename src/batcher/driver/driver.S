/* Pure-AArch64 BatchDriver orchestration state machine (zero heap, 100% Z3 verified).
 *
 * Mirrors base/base crates/batcher/core/src/{driver.rs,derivation_status.rs,admin.rs}:
 * coordinates ChannelManager, ThrottleController, BlobFeePolicy, DaEgress, and
 * BatcherSubmitter with derivation reconciliation, L1/L2 reorg reset, DA-throttle
 * blob override, and idempotent admin stop/start/flush/set_throttle controls.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../channel/channel.inc"
#include "../throttle/throttle.inc"
#include "../submit/submit.inc"
#include "driver.inc"

.text

/* i64 mako_drv_init(drv, cm, sub, thr_cfg, bfp, fbuf, fcap, init_l1, init_safe_l2, flags)
 * Note: 10 args -> x0..x7 = drv..init_l1; [sp+0]=init_safe_l2, [sp+8]=flags.
 * To keep the ABI strictly register-only (<=8 args, clean Z3 proof), pack
 * init_l1/init_safe_l2/flags into a caller-provided 24-byte DriverInitParams *p (x7):
 *   p[0]=init_l1, p[8]=init_safe_l2, p[16]=flags. */
FN_BEGIN mako_drv_init
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    cbz     x0, .Ldi_inv
    cbz     x1, .Ldi_inv
    cbz     x2, .Ldi_inv
    cbz     x3, .Ldi_inv
    cbz     x4, .Ldi_inv
    cbz     x5, .Ldi_inv
    cbz     x7, .Ldi_inv
    cmp     x6, #24
    b.lo    .Ldi_inv
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* cm */
    mov     x21, x2                     /* sub */
    mov     x22, x3                     /* thr_cfg */
    mov     x23, x4                     /* bfp */
    mov     x24, x5                     /* fbuf */
    mov     x25, x6                     /* fcap */
    mov     x26, x7                     /* params */
    /* Validate throttle config before mutating drv */
    mov     x0, x22
    bl      SYM(mako_throttle_validate)
    cbnz    x0, .Ldi_inv
    /* Zero drv[0..256) */
    mov     x0, x19
    mov     x1, #DRV_SIZE
    bl      SYM(mako_batcher_memzero)
    /* Store subsystem pointers & frame buffer */
    mov     x0, x19
    mov     x1, #DRV_CM_PTR
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_SUB_PTR
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_THR_CFG_PTR
    mov     x2, x22
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_BFP_PTR
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_FRAME_BUF_PTR
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_FRAME_BUF_CAP
    mov     x2, x25
    bl      SYM(mako_channel_store_u64)
    /* Load params: init_l1, init_safe_l2, flags */
    mov     x0, x26
    mov     x1, #0
    bl      SYM(mako_channel_load_u64)
    mov     x27, x0                     /* init_l1 */
    mov     x0, x26
    mov     x1, #8
    bl      SYM(mako_channel_load_u64)
    mov     x28, x0                     /* init_safe_l2 */
    mov     x0, x26
    mov     x1, #16
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0                     /* flags */
    mov     x0, x19
    mov     x1, x27
    mov     x2, x28
    mov     x3, x20
    bl      SYM(mako_drv_init_state)
    mov     x0, #MAKO_OK
    b       .Ldi_ret
.Ldi_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldi_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_drv_init

/* void mako_drv_init_state(drv, init_l1, init_safe_l2, flags): populates scalar state fields. */
FN_BEGIN mako_drv_init_state
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* init_l1 */
    mov     x21, x2                     /* init_safe_l2 */
    mov     x22, x3                     /* flags */
    mov     x0, x19
    mov     x1, #DRV_LIVE_L1
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CURRENT_L1
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_SAFE_L2
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_UNSAFE_L2
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CATCHUP_FROM
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_STOPPED
    and     x2, x22, #DRV_FLAG_STOPPED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_FORCE_BLOBS
    ubfx    x2, x22, #1, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_GAS_PRICE
    movz    x2, #0xca00
    movk    x2, #0x3b9a, lsl #16        /* default 1 gwei */
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_BLOB_FEE
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_MAX_BLOBS
    mov     x2, #6
    bl      SYM(mako_channel_store_u64)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_drv_init_state

/* u64 mako_drv_reset(drv, reason) -> new_reset_count.
 * Drops volatile ChannelManager channels, re-anchors catchup/unsafe to safe_l2. */
FN_BEGIN mako_drv_reset
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* reason */
    mov     x1, #DRV_CM_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* cm */
    mov     x0, x19
    mov     x1, #DRV_LIVE_L1
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* live_l1 */
    mov     x0, x19
    mov     x1, #DRV_SAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* safe_l2 */
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_cm_reorg_reset)
    mov     x0, x19
    mov     x1, #DRV_UNSAFE_L2
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CATCHUP_FROM
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_DA_BACKLOG
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_LAST_RESET
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_RESET_COUNT
    bl      SYM(mako_channel_load_u64)
    add     x24, x0, #1
    mov     x0, x19
    mov     x1, #DRV_RESET_COUNT
    mov     x2, x24
    bl      SYM(mako_channel_store_u64)
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_drv_reset

/* i64 mako_drv_on_block(drv, batch_type, payload, plen, l2_num, l2_ts)
 * -> 0 (ingested), 1 (skipped: stopped or <= safe_l2), 2 (discontinuity -> reset), or err. */
FN_BEGIN mako_drv_on_block
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* batch_type */
    mov     x21, x2                     /* payload */
    mov     x22, x3                     /* plen */
    mov     x23, x4                     /* l2_num */
    mov     x24, x5                     /* l2_ts */
    mov     x1, #DRV_STOPPED
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Ldob_skip
    mov     x0, x19
    mov     x1, #DRV_SAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x25, x0                     /* safe_l2 */
    cmp     x23, x25
    b.ls    .Ldob_skip
    mov     x0, x19
    mov     x1, #DRV_UNSAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x26, x0                     /* unsafe_l2 */
    cmp     x26, x25
    b.ls    .Ldob_add                   /* first block above safe_l2 */
    add     x1, x26, #1
    cmp     x23, x1
    b.ne    .Ldob_reorg
.Ldob_add:
    mov     x0, x19
    mov     x1, #DRV_CM_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x24
    bl      SYM(mako_cm_add_batch)
    cmp     x0, #0
    b.lt    .Ldob_ret
    mov     x0, x19
    mov     x1, #DRV_UNSAFE_L2
    mov     x2, x23
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    adds    x2, x0, x22
    mov     x3, #-1
    csel    x2, x3, x2, cs
    mov     x0, x19
    mov     x1, #DRV_DA_BACKLOG
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_INGESTED_BLOCKS
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #DRV_INGESTED_BLOCKS
    bl      SYM(mako_channel_store_u64)
    mov     x0, #0
    b       .Ldob_ret
.Ldob_reorg:
    mov     x0, x19
    mov     x1, #DRV_RST_INGEST_REORG
    bl      SYM(mako_drv_reset)
    mov     x0, #2
    b       .Ldob_ret
.Ldob_skip:
    mov     x0, #1
.Ldob_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_drv_on_block

/* u64 mako_drv_on_l1_head(drv, new_l1_head) -> channels timed-out & closed (0|1). */
FN_BEGIN mako_drv_on_l1_head
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #DRV_LIVE_L1
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    csel    x20, x20, x0, hi
    mov     x0, x19
    mov     x1, #DRV_LIVE_L1
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CM_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    bl      SYM(mako_cm_check_timeout)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_drv_on_l1_head

/* u64 mako_drv_on_l1_reorg(drv, new_l1_head, new_safe_l2) -> requeued_tx_count.
 * Updates live/current L1 + safe_l2, requeues orphaned submitter txs, and resets pipeline. */
FN_BEGIN mako_drv_on_l1_reorg
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* new_l1_head */
    mov     x21, x2                     /* new_safe_l2 */
    mov     x1, #DRV_LIVE_L1
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CURRENT_L1
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_SAFE_L2
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_SUB_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    bl      SYM(mako_submit_on_l1_reorg)
    mov     x22, x0                     /* requeued */
    mov     x0, x19
    mov     x1, #DRV_RST_SOURCE_REORG
    bl      SYM(mako_drv_reset)
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_drv_on_l1_reorg

/* i64 mako_drv_on_derivation_status(drv, safe_l2, current_l1)
 * -> 0 (consistent & pruned), 1 (ignored stale lower safe_l2 while behind on L1),
 *    2 (safe_l2 regressed past last_current_l1 -> pipeline reset!). */
FN_BEGIN mako_drv_on_derivation_status
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* safe_l2 */
    mov     x21, x2                     /* current_l1 */
    mov     x1, #DRV_SAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                     /* last_safe */
    mov     x0, x19
    mov     x1, #DRV_CURRENT_L1
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                     /* last_l1 */
    cmp     x20, x22
    b.hs    .Ldds_advance
    /* went_back = (safe_l2 < last_safe): ignore if current_l1 <= last_l1 */
    cmp     x21, x23
    b.ls    .Ldds_stale
    /* Confirmed regression past last_l1 -> store & reset pipeline! */
    mov     x0, x19
    mov     x1, #DRV_SAFE_L2
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CURRENT_L1
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_RST_SAFE_REORG
    bl      SYM(mako_drv_reset)
    mov     x0, #2
    b       .Ldds_ret
.Ldds_advance:
    mov     x0, x19
    mov     x1, #DRV_SAFE_L2
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CURRENT_L1
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CM_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    bl      SYM(mako_cm_prune_safe)
    mov     x0, x19
    mov     x1, #DRV_SUB_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x21
    bl      SYM(mako_submit_gc_finalized)
    mov     x0, #0
    b       .Ldds_ret
.Ldds_stale:
    mov     x0, #1
.Ldds_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_drv_on_derivation_status

/* u64 mako_drv_select_da_type(drv, payload_bytes) -> 0 (calldata) | 1 (blob).
 * Respects da_mode override, force_blobs_when_throttling, and DaEgress fee selector. */
FN_BEGIN mako_drv_select_da_type
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* payload_bytes */
    mov     x1, #DRV_DA_MODE
    bl      SYM(mako_channel_load_u64)
    cmp     x0, #DRV_DA_FORCE_CALLDATA
    b.eq    .Ldsd_cd
    cmp     x0, #DRV_DA_FORCE_BLOB
    b.eq    .Ldsd_blob
    mov     x0, x19
    mov     x1, #DRV_BLOB_OVERRIDE
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Ldsd_blob
    mov     x0, x19
    mov     x1, #DRV_GAS_PRICE
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0
    mov     x0, x19
    mov     x1, #DRV_BLOB_FEE
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    mov     x0, x19
    mov     x1, #DRV_MAX_BLOBS
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0
    /* Conservative calldata gas estimate: 21000 + 16 * payload_bytes */
    movz    x1, #21000
    lsl     x2, x20, #4
    adds    x1, x1, x2
    mov     x3, #-1
    csel    x1, x3, x1, cs
    mov     x0, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_egress_choose_da_type)
    b       .Ldsd_ret
.Ldsd_cd:
    mov     x0, #0
    b       .Ldsd_ret
.Ldsd_blob:
    mov     x0, #1
.Ldsd_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_drv_select_da_type

/* i64 mako_drv_apply_throttle(drv) -> is_throttling (0|1) | err.
 * Evaluates Q15 DA throttle over drv.da_backlog and toggles blob_override if configured. */
FN_BEGIN mako_drv_apply_throttle
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* drv */
    mov     x1, #DRV_THR_CFG_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0                     /* thr_cfg */
    mov     x0, x19
    mov     x1, #DRV_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    mov     x1, x0                      /* backlog */
    mov     x0, x20                     /* cfg */
    add     x2, x19, #DRV_THR_INTENSITY
    add     x3, x19, #DRV_THR_BLK_LIMIT
    add     x4, x19, #DRV_THR_TX_LIMIT
    bl      SYM(mako_throttle_evaluate)
    cmp     x0, #0
    b.lt    .Ldat_ret
    mov     x21, x0                     /* is_throttling in {0, 1} */
    mov     x0, x19
    mov     x1, #DRV_THROTTLING
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_FORCE_BLOBS
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Ldat_done
    mov     x0, x19
    mov     x1, #DRV_BLOB_OVERRIDE
    mov     x2, x21
    bl      SYM(mako_channel_store_u64)
.Ldat_done:
    mov     x0, x21
.Ldat_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_drv_apply_throttle

/* u64 mako_drv_can_submit(drv) -> 1 if sub->pending_cnt < sub->max_pending, else 0. */
FN_BEGIN mako_drv_can_submit
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x1, #DRV_SUB_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x19, x0                     /* sub */
    mov     x1, #SUB_PENDING_CNT
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0                     /* pending */
    mov     x0, x19
    mov     x1, #SUB_MAX_PENDING
    bl      SYM(mako_channel_load_u64)
    cmp     x20, x0
    cset    x0, lo
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_drv_can_submit

/* i64 mako_drv_dispatch_one(drv) -> 1 (dispatched), 0 (nothing ready or full), or err. */
FN_BEGIN mako_drv_dispatch_one
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* drv */
    bl      SYM(mako_drv_can_submit)
    cbz     x0, .Lddo_zero
    mov     x0, x19
    mov     x1, #DRV_CM_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0                     /* cm */
    mov     x0, x19
    mov     x1, #DRV_FRAME_BUF_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x21, x0                     /* fbuf */
    mov     x0, x19
    mov     x1, #DRV_FRAME_BUF_CAP
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0                      /* fcap */
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_cm_next_frame)
    cmp     x0, #0
    b.le    .Lddo_zero
    mov     x22, x0                     /* flen > 0 */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_drv_select_da_type)
    mov     x23, x0                     /* da_type */
    mov     x0, x19
    mov     x1, #DRV_SUB_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                     /* sub */
    mov     x0, x19
    mov     x1, #DRV_UNSAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x4, x0                      /* l2_end */
    mov     x0, x24
    mov     x1, x23
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_submit_enqueue)
    cmp     x0, #0
    b.lt    .Lddo_zero
    mov     x25, x0                     /* slot */
    mov     x0, x24
    mov     x1, x25
    bl      SYM(mako_submit_send_slot)
    cmp     x0, #0
    b.lt    .Lddo_ret
    mov     x0, x19
    mov     x1, #DRV_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    subs    x2, x0, x22
    csel    x2, xzr, x2, lo
    mov     x0, x19
    mov     x1, #DRV_DA_BACKLOG
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_SUBMITTED_TXS
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #DRV_SUBMITTED_TXS
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_load_u64)
    add     x2, x0, #1
    mov     x0, x19
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_store_u64)
    mov     x0, #1
    b       .Lddo_ret
.Lddo_zero:
    mov     x0, #0
.Lddo_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_drv_dispatch_one

/* i64 mako_drv_work_step(drv, max_submits) -> dispatched_count (<= min(max_submits, 16)) | err. */
FN_BEGIN mako_drv_work_step
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* drv */
    mov     x2, #DRV_MAX_WORK_SUBMITS
    cmp     x1, x2
    csel    x20, x2, x1, hi             /* limit <= 16 */
    mov     x0, x19
    bl      SYM(mako_drv_apply_throttle)
    cmp     x0, #0
    b.lt    .Ldws_ret
    mov     x21, #0                     /* dispatched */
.Ldws_loop:
    cmp     x21, x20
    b.hs    .Ldws_done
    mov     x0, x19
    bl      SYM(mako_drv_dispatch_one)
    cmp     x0, #0
    b.lt    .Ldws_ret
    cbz     x0, .Ldws_done
    add     x21, x21, #1
    b       .Ldws_loop
.Ldws_done:
    mov     x0, x21
.Ldws_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_drv_work_step

/* i64 mako_drv_on_receipt(drv, slot, confirmed, incl_l1) -> new_safe_l2 | err. */
FN_BEGIN mako_drv_on_receipt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* slot */
    mov     x21, x2                     /* confirmed */
    mov     x22, x3                     /* incl_l1 */
    mov     x1, #DRV_SUB_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_submit_on_receipt)
    cmp     x0, #0
    b.lt    .Ldor_ret
    mov     x20, x0                     /* safe_l2 */
    mov     x0, x19
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_load_u64)
    subs    x2, x0, #1
    csel    x2, xzr, x2, lo
    mov     x0, x19
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_store_u64)
    mov     x0, x20
.Ldor_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_drv_on_receipt

/* i64 mako_drv_admin_stop(drv) -> 0 (already stopped) | 1 (stopped now). */
FN_BEGIN mako_drv_admin_stop
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x1, #DRV_STOPPED
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Ldas_already
    mov     x0, x19
    mov     x1, #DRV_RST_ADMIN_STOP
    bl      SYM(mako_drv_reset)
    mov     x0, x19
    mov     x1, #DRV_STOPPED
    mov     x2, #1
    bl      SYM(mako_channel_store_u64)
    mov     x0, #1
    b       .Ldas_ret
.Ldas_already:
    mov     x0, #0
.Ldas_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_drv_admin_stop

/* i64 mako_drv_admin_start(drv) -> 0 (already running) | 1 (started now). */
FN_BEGIN mako_drv_admin_start
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x1, #DRV_STOPPED
    bl      SYM(mako_channel_load_u64)
    cbz     x0, .Ldast_already
    mov     x0, x19
    mov     x1, #DRV_SAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x20, x0
    mov     x0, x19
    mov     x1, #DRV_CATCHUP_FROM
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_UNSAFE_L2
    mov     x2, x20
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_STOPPED
    mov     x2, #0
    bl      SYM(mako_channel_store_u64)
    mov     x0, #1
    b       .Ldast_ret
.Ldast_already:
    mov     x0, #0
.Ldast_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_drv_admin_start

/* i64 mako_drv_admin_flush(drv) -> 0|1 (flushed) or MAKO_ERR_INVALID if stopped. */
FN_BEGIN mako_drv_admin_flush
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x1, #DRV_STOPPED
    bl      SYM(mako_channel_load_u64)
    cbnz    x0, .Ldaf_stopped
    mov     x0, x19
    mov     x1, #DRV_CM_PTR
    bl      SYM(mako_channel_load_u64)
    bl      SYM(mako_cm_flush)
    b       .Ldaf_ret
.Ldaf_stopped:
    mov     x0, #MAKO_ERR_INVALID
.Ldaf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_drv_admin_flush

/* i64 mako_drv_admin_set_throttle(drv, new_cfg) -> 0 | MAKO_ERR_INVALID. */
FN_BEGIN mako_drv_admin_set_throttle
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    cbz     x1, .Ldath_inv
    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    bl      SYM(mako_throttle_validate)
    cbnz    x0, .Ldath_inv
    mov     x0, x19
    mov     x1, #DRV_THR_CFG_PTR
    bl      SYM(mako_channel_load_u64)
    mov     x1, x20
    mov     x2, #THR_CFG_SIZE
    bl      SYM(mako_batcher_memcpy)
    mov     x0, x19
    bl      SYM(mako_drv_apply_throttle)
    mov     x0, #MAKO_OK
    b       .Ldath_ret
.Ldath_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ldath_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_drv_admin_set_throttle

/* void mako_drv_get_status(drv, out_status48): copies canonical 48B BatcherStatus snapshot. */
FN_BEGIN mako_drv_get_status
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* drv */
    mov     x20, x1                     /* out */
    mov     x1, #DRV_STOPPED
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, #BST_STOPPED
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_IN_FLIGHT
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, #BST_IN_FLIGHT
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_DA_BACKLOG
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, #BST_DA_BACKLOG
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_SAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, #BST_SAFE_L2
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_UNSAFE_L2
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, #BST_UNSAFE_L2
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #DRV_CURRENT_L1
    bl      SYM(mako_channel_load_u64)
    mov     x2, x0
    mov     x0, x20
    mov     x1, #BST_CURRENT_L1
    bl      SYM(mako_channel_store_u64)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_drv_get_status
