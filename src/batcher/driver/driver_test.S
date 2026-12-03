/* Native AArch64 tests for BatchDriver orchestration state machine + seeded fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../channel/channel.inc"
#include "../encoder/manager.inc"
#include "../throttle/throttle.inc"
#include "../submit/submit.inc"
#include "driver.inc"

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_BSS
.p2align 4
L_drt_drv:      .space DRV_SIZE
L_drt_cm:       .space CM_TOTAL_SIZE
L_drt_cm_cfg:   .space CM_CFG_SIZE
L_drt_cm_raw:   .space 8 * 1024
L_drt_cm_comp:  .space 8 * 1024
L_drt_sub:      .space SUB_SIZE
L_drt_iovt:     .space 64
L_drt_mctx:     .space 32
L_drt_thr:      .space THR_CFG_SIZE
L_drt_thr2:     .space THR_CFG_SIZE
L_drt_bfp:      .space 32
L_drt_fbuf:     .space 512
L_drt_params:   .space 24
L_drt_status:   .space BST_SIZE
L_drt_payload:  .space 256
L_drt_prng:     .space 32

.text
.p2align 2
L_drt_clock:
    ldr     x0, [x0, #0]
    ret

.p2align 2
L_drt_send:
    ldr     x4, [x0, #8]
    add     x4, x4, #1
    str     x4, [x0, #8]
    str     x3, [x0, #16]
    mov     x0, x3
    ret

/* Helper: initialize all subsystems for BatchDriver tests. */
.p2align 2
L_drt_setup_all:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* ChannelManager config: target_frame=200, max_rlp=600, soft=300, max_dur=10, margin=2 */
    LOAD_ADDR x0, L_drt_cm_cfg
    mov     x1, #200
    str     x1, [x0, #CM_CFG_TARGET_FRAME]
    mov     x1, #600
    str     x1, [x0, #CM_CFG_MAX_RLP]
    mov     x1, #300
    str     x1, [x0, #CM_CFG_SOFT_TARGET]
    mov     x1, #10
    str     x1, [x0, #CM_CFG_MAX_DUR]
    mov     x1, #2
    str     x1, [x0, #CM_CFG_MARGIN]
    mov     x1, #CH_FLAG_BROTLI
    str     x1, [x0, #CM_CFG_FLAGS]
    movz    x1, #0x4242
    str     x1, [x0, #CM_CFG_PRNG_SEED]
    mov     x1, #1024
    str     x1, [x0, #CM_CFG_SLOT_RAW_CAP]
    str     x1, [x0, #CM_CFG_SLOT_COMP_CAP]
    LOAD_ADDR x0, L_drt_cm
    LOAD_ADDR x1, L_drt_cm_cfg
    LOAD_ADDR x2, L_drt_cm_raw
    LOAD_ADDR x3, L_drt_cm_comp
    bl      SYM(mako_cm_init)
    cbnz    x0, .Ldsa_fail
    /* Mock IoVtable + BatcherSubmitter */
    LOAD_ADDR x19, L_drt_mctx
    mov     x0, #1000
    str     x0, [x19, #0]
    str     xzr, [x19, #8]
    str     xzr, [x19, #16]
    str     xzr, [x19, #24]
    LOAD_ADDR x20, L_drt_iovt
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_batcher_memzero)
    str     x19, [x20, #IO_VT_CTX]
    LOAD_ADDR x0, L_drt_clock
    str     x0, [x20, #IO_VT_CLOCK_NS]
    LOAD_ADDR x0, L_drt_send
    str     x0, [x20, #IO_VT_NET_SEND]
    LOAD_ADDR x0, L_drt_sub
    mov     x1, x20
    mov     x2, #1
    mov     x3, #8
    mov     x4, #500
    mov     x5, #1000
    mov     x6, #10
    mov     x7, #50000
    bl      SYM(mako_submit_init)
    cbnz    x0, .Ldsa_fail
    /* ThrottleConfig: start=150, full=500, linear */
    LOAD_ADDR x0, L_drt_thr
    mov     x1, #150
    str     x1, [x0, #THR_START_BYTES]
    mov     x1, #500
    str     x1, [x0, #THR_FULL_BYTES]
    movz    x1, #THR_Q15_ONE
    str     x1, [x0, #THR_MAX_INTENSITY]
    mov     x1, #1000
    str     x1, [x0, #THR_BLOCK_LOWER]
    mov     x1, #4000
    str     x1, [x0, #THR_BLOCK_UPPER]
    mov     x1, #100
    str     x1, [x0, #THR_TX_LOWER]
    mov     x1, #400
    str     x1, [x0, #THR_TX_UPPER]
    mov     x1, #THR_STRAT_LINEAR
    str     x1, [x0, #THR_STRATEGY]
    /* BlobFeePolicy */
    LOAD_ADDR x0, L_drt_bfp
    mov     x1, #100
    mov     x2, #10000
    mov     x3, #90
    bl      SYM(mako_bfp_init)
    cbnz    x0, .Ldsa_fail
    /* Fill payload */
    LOAD_ADDR x0, L_drt_payload
    mov     x1, #0
.Ldsa_pf:
    cmp     x1, #200
    b.hs    .Ldsa_ok
    add     x2, x1, #0x30
    strb    w2, [x0, x1]
    add     x1, x1, #1
    b       .Ldsa_pf
.Ldsa_ok:
    mov     x0, #0
    b       .Ldsa_end
.Ldsa_fail:
    mov     x0, #1
.Ldsa_end:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Test full BatchDriver lifecycle: init, stopped/start/flush semantics, block ingestion,
 * discontinuity reset, throttle -> force_blobs override, work_step submit, receipt confirm,
 * derivation reconciliation (stale ignore vs confirmed regression reset), and L1 reorg. */
FN_BEGIN mako_test_batcher_driver_lifecycle
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    bl      L_drt_setup_all
    cbnz    x0, .Ldrt_fail

    /* 1. Init in STOPPED + FORCE_BLOBS mode (init_l1=50, init_safe_l2=10) */
    LOAD_ADDR x4, L_drt_params
    mov     x0, #50
    str     x0, [x4, #0]
    mov     x0, #10
    str     x0, [x4, #8]
    mov     x0, #(DRV_FLAG_STOPPED | DRV_FLAG_FORCE_BLOBS)
    str     x0, [x4, #16]
    LOAD_ADDR x19, L_drt_drv
    mov     x0, x19
    LOAD_ADDR x1, L_drt_cm
    LOAD_ADDR x2, L_drt_sub
    LOAD_ADDR x3, L_drt_thr
    LOAD_ADDR x4, L_drt_bfp
    LOAD_ADDR x5, L_drt_fbuf
    mov     x6, #512
    LOAD_ADDR x7, L_drt_params
    bl      SYM(mako_drv_init)
    cbnz    x0, .Ldrt_fail

    /* 2. Stopped batcher skips blocks (rc==1), rejects admin_flush, stop is idempotent */
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    LOAD_ADDR x2, L_drt_payload
    mov     x3, #120
    mov     x4, #11
    mov     x5, #1000
    bl      SYM(mako_drv_on_block)
    cmp     x0, #1
    b.ne    .Ldrt_fail
    mov     x0, x19
    bl      SYM(mako_drv_admin_flush)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldrt_fail
    mov     x0, x19
    bl      SYM(mako_drv_admin_stop)
    cbnz    x0, .Ldrt_fail              /* already stopped -> 0 */

    /* 3. Start batcher (returns 1, 2nd call returns 0) */
    mov     x0, x19
    bl      SYM(mako_drv_admin_start)
    cmp     x0, #1
    b.ne    .Ldrt_fail
    mov     x0, x19
    bl      SYM(mako_drv_admin_start)
    cbnz    x0, .Ldrt_fail

    /* 4. Block <= safe_l2 (10) skipped; blocks 11, 12, 13 ingested (360B >= 300 soft target!) */
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    LOAD_ADDR x2, L_drt_payload
    mov     x3, #120
    mov     x4, #10
    mov     x5, #1000
    bl      SYM(mako_drv_on_block)
    cmp     x0, #1
    b.ne    .Ldrt_fail

    mov     x20, #11
.Ldrt_ing:
    cmp     x20, #14
    b.hs    .Ldrt_ing_done
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    LOAD_ADDR x2, L_drt_payload
    mov     x3, #120
    mov     x4, x20
    mov     x5, #1002
    bl      SYM(mako_drv_on_block)
    cbnz    x0, .Ldrt_fail
    add     x20, x20, #1
    b       .Ldrt_ing

.Ldrt_ing_done:
    /* 5. Backlog=360 >= start(150) => work_step activates throttle + blob_override & dispatches! */
    mov     x0, x19
    mov     x1, #8
    bl      SYM(mako_drv_work_step)
    cmp     x0, #1
    b.lt    .Ldrt_fail
    ldr     x0, [x19, #DRV_THROTTLING]
    cmp     x0, #1
    b.ne    .Ldrt_fail
    ldr     x0, [x19, #DRV_BLOB_OVERRIDE]
    cmp     x0, #1
    b.ne    .Ldrt_fail
    /* Confirm receipt on slot 0 at L1 block 51 -> safe_l2 == 13 */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #1
    mov     x3, #51
    bl      SYM(mako_drv_on_receipt)
    cmp     x0, #13
    b.ne    .Ldrt_fail

    /* 6. Derivation status reconciliation:
     *    a) Advance safe_l2=13, current_l1=51 -> consistent (0), prunes channel
     *    b) Lower safe_l2=12 at current_l1=51 (<=51) -> IGNORED stale (1)!
     *    c) Lower safe_l2=12 at current_l1=52 (>51)  -> confirmed regression -> RESET (2)! */
    mov     x0, x19
    mov     x1, #13
    mov     x2, #51
    bl      SYM(mako_drv_on_derivation_status)
    cbnz    x0, .Ldrt_fail
    mov     x0, x19
    mov     x1, #12
    mov     x2, #51
    bl      SYM(mako_drv_on_derivation_status)
    cmp     x0, #1
    b.ne    .Ldrt_fail
    ldr     x0, [x19, #DRV_SAFE_L2]
    cmp     x0, #13
    b.ne    .Ldrt_fail
    mov     x0, x19
    mov     x1, #12
    mov     x2, #52
    bl      SYM(mako_drv_on_derivation_status)
    cmp     x0, #2
    b.ne    .Ldrt_fail
    ldr     x0, [x19, #DRV_SAFE_L2]
    cmp     x0, #12
    b.ne    .Ldrt_fail
    ldr     x0, [x19, #DRV_LAST_RESET]
    cmp     x0, #DRV_RST_SAFE_REORG
    b.ne    .Ldrt_fail

    /* 7. L2 discontinuity on ingest (block 13 ok, then jump to block 15 -> reset rc==2) */
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    LOAD_ADDR x2, L_drt_payload
    mov     x3, #50
    mov     x4, #13
    mov     x5, #1010
    bl      SYM(mako_drv_on_block)
    cbnz    x0, .Ldrt_fail
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    LOAD_ADDR x2, L_drt_payload
    mov     x3, #50
    mov     x4, #15                     /* gap! */
    mov     x5, #1012
    bl      SYM(mako_drv_on_block)
    cmp     x0, #2
    b.ne    .Ldrt_fail

    /* 8. Admin set_throttle (valid quadratic succeeds; invalid rejected) + status snapshot */
    LOAD_ADDR x21, L_drt_thr2
    mov     x0, #200
    str     x0, [x21, #THR_START_BYTES]
    mov     x0, #800
    str     x0, [x21, #THR_FULL_BYTES]
    movz    x0, #THR_Q15_ONE
    str     x0, [x21, #THR_MAX_INTENSITY]
    mov     x0, #1000
    str     x0, [x21, #THR_BLOCK_LOWER]
    mov     x0, #4000
    str     x0, [x21, #THR_BLOCK_UPPER]
    mov     x0, #100
    str     x0, [x21, #THR_TX_LOWER]
    mov     x0, #400
    str     x0, [x21, #THR_TX_UPPER]
    mov     x0, #THR_STRAT_QUADRATIC
    str     x0, [x21, #THR_STRATEGY]
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_drv_admin_set_throttle)
    cbnz    x0, .Ldrt_fail
    str     xzr, [x21, #THR_FULL_BYTES] /* invalid: full <= start */
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_drv_admin_set_throttle)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ldrt_fail

    /* 9. Status snapshot + L1 reorg + admin stop */
    mov     x0, x19
    LOAD_ADDR x1, L_drt_status
    bl      SYM(mako_drv_get_status)
    LOAD_ADDR x4, L_drt_status
    ldr     x0, [x4, #BST_STOPPED]
    cbnz    x0, .Ldrt_fail
    ldr     x0, [x4, #BST_SAFE_L2]
    cmp     x0, #12
    b.ne    .Ldrt_fail
    mov     x0, x19
    mov     x1, #50
    mov     x2, #10
    bl      SYM(mako_drv_on_l1_reorg)
    mov     x0, x19
    bl      SYM(mako_drv_admin_stop)
    cmp     x0, #1
    b.ne    .Ldrt_fail

    /* 10. Seeded PRNG 128-step randomized state-machine fuzz */
    LOAD_ADDR x0, L_drt_prng
    movz    x1, #0xd17e
    bl      SYM(mako_prng_seed)
    mov     x0, x19
    bl      SYM(mako_drv_admin_start)
    mov     x20, #0
    mov     x21, #11                    /* next block */
    mov     x22, #51                    /* L1 head */
.Ldrt_fuzz:
    cmp     x20, #128
    b.hs    .Ldrt_ok
    LOAD_ADDR x0, L_drt_prng
    bl      SYM(mako_prng_next)
    and     x1, x0, #3
    cbz     x1, .Ldrt_f_blk
    cmp     x1, #1
    b.eq    .Ldrt_f_work
    cmp     x1, #2
    b.eq    .Ldrt_f_l1
    /* Flush + derivation advance */
    mov     x0, x19
    bl      SYM(mako_drv_admin_flush)
    mov     x0, x19
    ldr     x1, [x19, #DRV_UNSAFE_L2]
    mov     x2, x22
    bl      SYM(mako_drv_on_derivation_status)
    b       .Ldrt_f_next
.Ldrt_f_blk:
    mov     x0, x19
    mov     x1, #CH_BATCH_SINGULAR
    LOAD_ADDR x2, L_drt_payload
    mov     x3, #80
    mov     x4, x21
    mov     x5, #2000
    bl      SYM(mako_drv_on_block)
    add     x21, x21, #1
    b       .Ldrt_f_next
.Ldrt_f_work:
    mov     x0, x19
    mov     x1, #4
    bl      SYM(mako_drv_work_step)
    cmp     x0, #0
    b.lt    .Ldrt_fail
    b       .Ldrt_f_next
.Ldrt_f_l1:
    add     x22, x22, #1
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_drv_on_l1_head)
.Ldrt_f_next:
    add     x20, x20, #1
    b       .Ldrt_fuzz

.Ldrt_ok:
    mov     x0, #0
    b       .Ldrt_end
.Ldrt_fail:
    mov     x0, #1
.Ldrt_end:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_driver_lifecycle
