/* Native AArch64 tests for unified BatcherService tick loop, HTTP/1.1 router & 64-round fuzz. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/http/http_defs.inc"
#include "../../utilities/health/health_defs.inc"
#include "../channel/channel.inc"
#include "../encoder/manager.inc"
#include "../throttle/throttle.inc"
#include "../submit/submit.inc"
#include "../driver/driver.inc"
#include "../metrics/metrics.inc"
#include "../source/source.inc"
#include "service.inc"
#include "runtime.inc"

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_BSS
.p2align 4
L_bst_srv:      .space BSRV_SIZE
L_bst_wiring:   .space BSW_SIZE
L_bst_cfg:      .space BCFG_SIZE
L_bst_drv:      .space DRV_SIZE
L_bst_cm:       .space CM_TOTAL_SIZE
L_bst_cm_cfg:   .space CM_CFG_SIZE
L_bst_cm_raw:   .space 8 * 1024
L_bst_cm_comp:  .space 8 * 1024
L_bst_sub:      .space SUB_SIZE
L_bst_iovt:     .space 64
L_bst_mctx:     .space 32
L_bst_thr:      .space THR_CFG_SIZE
L_bst_bfp:      .space 32
L_bst_fbuf:     .space 512
L_bst_params:   .space 24
L_bst_met:      .space BMET_SIZE
L_bst_l2src:    .space BSRC_L2_SIZE
L_bst_l1src:    .space BSRC_L1_SIZE
L_bst_dsrc:     .space BSRC_DS_SIZE
L_bst_btp:      .space BTP_SIZE
L_bst_brn:      .space BRN_SIZE
L_bst_seq:      .space BSEQ_SIZE
L_bst_syscfg:   .space BSYC_SIZE
L_bst_parity:   .space PMON_SIZE
L_bst_health:   .space HEALTH_STATE_SIZE
L_bst_actions:  .space BTICK_SIZE
L_bst_snap:     .space BSRC_SNAP_SIZE
L_bst_pb:       .space BSRC_PB_SIZE
L_bst_blk:      .space BSRC_BLK_SIZE
L_bst_payload:  .space 256
L_bst_scratch:  .space 8192
L_bst_resp:     .space 8192
L_bst_prng:     .space 32

SECTION_RODATA
L_bst_signer:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa
    .byte 0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02,0x03,0x04,0x05
L_bst_req_healthz:
    .ascii "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bst_req_healthz_len, . - L_bst_req_healthz
L_bst_req_readyz:
    .ascii "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bst_req_readyz_len, . - L_bst_req_readyz
L_bst_req_alb:
    .ascii "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bst_req_alb_len, . - L_bst_req_alb
L_bst_req_metrics:
    .ascii "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bst_req_metrics_len, . - L_bst_req_metrics
L_bst_req_stop:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 47\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"admin_stopBatcher\"}"
.equ L_bst_req_stop_len, . - L_bst_req_stop
L_bst_req_stop_fixed:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 53\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"admin_stopBatcher\"}"
.equ L_bst_req_stop_fixed_len, . - L_bst_req_stop_fixed
L_bst_req_start:
    .ascii "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 54\r\n\r\n"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"admin_startBatcher\"}"
.equ L_bst_req_start_len, . - L_bst_req_start
L_bst_req_404:
    .ascii "GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bst_req_404_len, . - L_bst_req_404
L_bst_req_405:
    .ascii "HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n"
.equ L_bst_req_405_len, . - L_bst_req_405
L_bst_req_bad:
    .ascii "BADREQ\r\n\r\n"
.equ L_bst_req_bad_len, . - L_bst_req_bad
L_bst_req_inc:
    .ascii "GET /healthz HTTP/1.1\r\nHost: local"
.equ L_bst_req_inc_len, . - L_bst_req_inc

L_bst_p200: .ascii "HTTP/1.1 200 OK"
L_bst_p503: .ascii "HTTP/1.1 503 Error"
L_bst_p404: .ascii "HTTP/1.1 404 Not Found"
L_bst_p405: .ascii "HTTP/1.1 405 Method Not Allowed"
L_bst_p400: .ascii "HTTP/1.1 400 Bad Request"
L_bst_prom_ct: .ascii "Content-Type: text/plain; version=0.0.4; charset=utf-8"

.text
.p2align 2
L_bst_clock:
    ldr     x0, [x0, #0]
    ret

.p2align 2
L_bst_send:
    ldr     x4, [x0, #8]
    add     x4, x4, #1
    str     x4, [x0, #8]
    str     x3, [x0, #16]
    mov     x0, x3
    ret

/* Helper: check buf[0..n-1] == pat[0..n-1] -> 1 if equal, 0 otherwise. */
.p2align 2
L_bst_prefix_eq:
    mov     x3, #0
.Lpe_lp:
    cmp     x3, x2
    b.hs    .Lpe_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lpe_no
    add     x3, x3, #1
    b       .Lpe_lp
.Lpe_yes:
    mov     x0, #1
    ret
.Lpe_no:
    mov     x0, #0
    ret

/* Helper: find substring pat[0..plen-1] inside buf[0..blen-1] -> 1 if found, 0 else. */
.p2align 2
L_bst_contains:
    cmp     x3, x1
    b.hi    .Lct_no
    sub     x4, x1, x3
    mov     x5, #0
.Lct_outer:
    cmp     x5, x4
    b.hi    .Lct_no
    mov     x6, #0
.Lct_inner:
    cmp     x6, x3
    b.hs    .Lct_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Lct_next
    add     x6, x6, #1
    b       .Lct_inner
.Lct_next:
    add     x5, x5, #1
    b       .Lct_outer
.Lct_yes:
    mov     x0, #1
    ret
.Lct_no:
    mov     x0, #0
    ret

/* Helper: setup all batcher sub-components (x0 = shadow_mode 0|1, x1 = wait_sync 0|1) -> 0 ok. */
.p2align 2
L_bst_setup:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x21, x0                     /* shadow_mode */
    mov     x22, x1                     /* wait_sync */
    /* BatcherConfig defaults + flags */
    LOAD_ADDR x0, L_bst_cfg
    bl      SYM(mako_bcfg_default)
    LOAD_ADDR x0, L_bst_cfg
    ldr     x1, [x0, #BCFG_FLAGS]
    orr     x1, x1, #BCFG_FLAG_ADMIN_ADDR
    orr     x1, x1, #BCFG_FLAG_METRICS
    cbz     x22, .Lbsu_nws
    orr     x1, x1, #BCFG_FLAG_WAIT_SYNC
.Lbsu_nws:
    cbz     x21, .Lbsu_nsh
    movz    x2, #BCFG_SHADOW_ALL_MASK
    orr     x1, x1, x2
    bic     x1, x1, #BCFG_FLAG_THROTTLE
    /* Shadow mode requires non-zero 20B shadow inbox */
    mov     w2, #0x42
    strb    w2, [x0, #BCFG_SHADOW_INBOX]
.Lbsu_nsh:
    str     x1, [x0, #BCFG_FLAGS]
    /* ChannelManager */
    LOAD_ADDR x0, L_bst_cm_cfg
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
    LOAD_ADDR x0, L_bst_cm
    LOAD_ADDR x1, L_bst_cm_cfg
    LOAD_ADDR x2, L_bst_cm_raw
    LOAD_ADDR x3, L_bst_cm_comp
    bl      SYM(mako_cm_init)
    cbnz    x0, .Lbsu_fail
    /* Mock IoVtable + BatcherSubmitter */
    LOAD_ADDR x19, L_bst_mctx
    mov     x0, #1000
    str     x0, [x19, #0]
    str     xzr, [x19, #8]
    str     xzr, [x19, #16]
    str     xzr, [x19, #24]
    LOAD_ADDR x20, L_bst_iovt
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_batcher_memzero)
    str     x19, [x20, #IO_VT_CTX]
    LOAD_ADDR x0, L_bst_clock
    str     x0, [x20, #IO_VT_CLOCK_NS]
    LOAD_ADDR x0, L_bst_send
    str     x0, [x20, #IO_VT_NET_SEND]
    LOAD_ADDR x0, L_bst_sub
    mov     x1, x20
    mov     x2, #1
    mov     x3, #8
    mov     x4, #500
    mov     x5, #1000
    mov     x6, #10
    mov     x7, #50000
    bl      SYM(mako_submit_init)
    cbnz    x0, .Lbsu_fail
    /* ThrottleConfig + BlobFeePolicy */
    LOAD_ADDR x0, L_bst_thr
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
    LOAD_ADDR x0, L_bst_bfp
    mov     x1, #100
    mov     x2, #10000
    mov     x3, #90
    bl      SYM(mako_bfp_init)
    cbnz    x0, .Lbsu_fail
    /* BatchDriver: init_l1=50, init_safe_l2=10, flags=0 */
    LOAD_ADDR x4, L_bst_params
    mov     x0, #50
    str     x0, [x4, #0]
    mov     x0, #10
    str     x0, [x4, #8]
    str     xzr, [x4, #16]
    LOAD_ADDR x0, L_bst_drv
    LOAD_ADDR x1, L_bst_cm
    LOAD_ADDR x2, L_bst_sub
    LOAD_ADDR x3, L_bst_thr
    LOAD_ADDR x4, L_bst_bfp
    LOAD_ADDR x5, L_bst_fbuf
    mov     x6, #512
    LOAD_ADDR x7, L_bst_params
    bl      SYM(mako_drv_init)
    cbnz    x0, .Lbsu_fail
    /* Metrics + Sources */
    LOAD_ADDR x0, L_bst_met
    bl      SYM(mako_bmet_init)
    LOAD_ADDR x0, L_bst_blk
    mov     x1, #BSRC_BLK_SIZE
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_bst_blk
    mov     w1, #0x10
    strb    w1, [x0, #0]                /* hash[0] = 0x10 for safe block 10 */
    mov     x1, #10
    str     x1, [x0, #BSRC_BLK_NUM]
    mov     x1, #1000
    str     x1, [x0, #BSRC_BLK_TS]
    LOAD_ADDR x0, L_bst_l2src
    LOAD_ADDR x1, L_bst_blk
    mov     x2, #200                    /* 200ms poll interval */
    mov     x3, #1000
    bl      SYM(mako_bsrc_l2_init)
    LOAD_ADDR x0, L_bst_l1src
    mov     x1, #0                      /* poll mode */
    mov     x2, #1000
    mov     x3, #1000
    bl      SYM(mako_bsrc_l1_init)
    LOAD_ADDR x0, L_bst_snap
    mov     x1, #BSRC_SNAP_SIZE
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_bst_snap
    mov     x1, #10
    str     x1, [x0, #(BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM)]
    mov     x1, #50
    str     x1, [x0, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)]
    LOAD_ADDR x0, L_bst_dsrc
    LOAD_ADDR x1, L_bst_snap
    mov     x2, #200
    mov     x3, #1000
    bl      SYM(mako_bsrc_ds_init)
    /* ThrottlePusher, RollupNode, SequencerSet, SysCfg, Parity */
    LOAD_ADDR x0, L_bst_btp
    mov     x1, #0
    mov     x2, #0
    mov     x3, #1000
    mov     x4, #1000
    bl      SYM(mako_btp_init)
    LOAD_ADDR x0, L_bst_brn
    mov     x1, x21
    bl      SYM(mako_brn_init)
    LOAD_ADDR x0, L_bst_seq
    mov     x1, #2                      /* 2 sequencers -> refresh leader flag */
    bl      SYM(mako_bseq_init)
    LOAD_ADDR x0, L_bst_syscfg
    LOAD_ADDR x1, L_bst_signer
    movz    x2, #0x1c9, lsl #16
    movk    x2, #0xc380
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_bsyc_init)
    /* Authorize signer in syscfg (set auth_ok = 1 via batcher addr match) */
    LOAD_ADDR x0, L_bst_syscfg
    mov     x1, #1
    str     x1, [x0, #BSYC_AUTH_OK]
    LOAD_ADDR x0, L_bst_parity
    mov     x1, #11
    mov     x2, #10
    bl      SYM(mako_bpar_init)
    /* Fill payload */
    LOAD_ADDR x0, L_bst_payload
    mov     x1, #0
.Lbsu_pf:
    cmp     x1, #200
    b.hs    .Lbsu_wire
    add     x2, x1, #0x41
    strb    w2, [x0, x1]
    add     x1, x1, #1
    b       .Lbsu_pf
.Lbsu_wire:
    LOAD_ADDR x0, L_bst_wiring
    LOAD_ADDR x1, L_bst_cfg
    str     x1, [x0, #BSW_CFG_PTR]
    LOAD_ADDR x1, L_bst_drv
    str     x1, [x0, #BSW_DRV_PTR]
    LOAD_ADDR x1, L_bst_met
    str     x1, [x0, #BSW_MET_PTR]
    LOAD_ADDR x1, L_bst_l2src
    str     x1, [x0, #BSW_L2SRC_PTR]
    LOAD_ADDR x1, L_bst_l1src
    str     x1, [x0, #BSW_L1SRC_PTR]
    LOAD_ADDR x1, L_bst_dsrc
    str     x1, [x0, #BSW_DSRC_PTR]
    LOAD_ADDR x1, L_bst_btp
    cbz     x21, .Lbsu_btp_set
    mov     x1, #0                      /* shadow forbids throttle pusher */
.Lbsu_btp_set:
    str     x1, [x0, #BSW_BTP_PTR]
    LOAD_ADDR x1, L_bst_brn
    str     x1, [x0, #BSW_BRN_PTR]
    LOAD_ADDR x1, L_bst_seq
    str     x1, [x0, #BSW_SEQ_PTR]
    LOAD_ADDR x1, L_bst_syscfg
    str     x1, [x0, #BSW_SYSCFG_PTR]
    LOAD_ADDR x1, L_bst_parity
    str     x1, [x0, #BSW_PARITY_PTR]
    LOAD_ADDR x1, L_bst_health
    str     x1, [x0, #BSW_HEALTH_PTR]
    mov     x0, #0
    b       .Lbsu_ret
.Lbsu_fail:
    mov     x0, #1
.Lbsu_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

/* Test 1: Canonical lifecycle, WAIT_SYNC, 200ms tick loop, throttle, reorg, drain, and HTTP. */
FN_BEGIN mako_test_batcher_service_runtime
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]

    /* 1. Canonical init with WAIT_SYNC=1 */
    mov     x0, #0
    mov     x1, #1
    bl      L_bst_setup
    cbnz    x0, .Lbst1_fail

    /* 1a. Reject null syscfg in canonical mode */
    LOAD_ADDR x0, L_bst_wiring
    str     xzr, [x0, #BSW_SYSCFG_PTR]
    LOAD_ADDR x0, L_bst_srv
    LOAD_ADDR x1, L_bst_wiring
    mov     x2, #1000
    bl      SYM(mako_bsrv_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbst1_fail
    LOAD_ADDR x0, L_bst_srv
    ldr     x1, [x0, #BSRV_FATAL_REASON]
    cmp     x1, #BSRV_FAIL_CONFIG
    b.ne    .Lbst1_fail

    /* 1b. Restore syscfg and init cleanly */
    LOAD_ADDR x0, L_bst_wiring
    LOAD_ADDR x1, L_bst_syscfg
    str     x1, [x0, #BSW_SYSCFG_PTR]
    LOAD_ADDR x19, L_bst_srv
    mov     x0, x19
    LOAD_ADDR x1, L_bst_wiring
    mov     x2, #1000
    bl      SYM(mako_bsrv_init)
    cbnz    x0, .Lbst1_fail

    /* 1c. Auth failure check: set auth_ok=0 -> verify_startup fails with BSRV_FAIL_SYSCFG_AUTH */
    LOAD_ADDR x0, L_bst_syscfg
    str     xzr, [x0, #BSYC_AUTH_OK]
    mov     x0, x19
    mov     x1, #55
    mov     x2, #5000
    mov     x3, #1000
    bl      SYM(mako_bsrv_verify_startup)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lbst1_fail
    ldr     x1, [x19, #BSRV_FATAL_REASON]
    cmp     x1, #BSRV_FAIL_SYSCFG_AUTH
    b.ne    .Lbst1_fail

    /* 1d. Re-init with auth_ok=1 -> WAIT_SYNC until curr_l1 >= 55 */
    LOAD_ADDR x0, L_bst_syscfg
    mov     x1, #1
    str     x1, [x0, #BSYC_AUTH_OK]
    mov     x0, x19
    LOAD_ADDR x1, L_bst_wiring
    mov     x2, #1000
    bl      SYM(mako_bsrv_init)
    cbnz    x0, .Lbst1_fail
    mov     x0, x19
    mov     x1, #55
    mov     x2, #5000
    mov     x3, #1000
    bl      SYM(mako_bsrv_verify_startup)
    cbnz    x0, .Lbst1_fail
    ldr     x1, [x19, #BSRV_PHASE]
    cmp     x1, #BSRV_PHASE_WAIT_SYNC
    b.ne    .Lbst1_fail
    mov     x0, x19
    bl      SYM(mako_bsrv_is_ready)
    cbnz    x0, .Lbst1_fail

    /* 2. HTTP /readyz returns 503 while WAIT_SYNC, /healthz returns 200 */
    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_readyz
    mov     x2, #L_bst_req_readyz_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #18
    b.lt    .Lbst1_fail
    LOAD_ADDR x0, L_bst_resp
    LOAD_ADDR x1, L_bst_p503
    mov     x2, #18
    bl      L_bst_prefix_eq
    cmp     x0, #1
    b.ne    .Lbst1_fail

    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_healthz
    mov     x2, #L_bst_req_healthz_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #15
    b.lt    .Lbst1_fail
    LOAD_ADDR x0, L_bst_resp
    LOAD_ADDR x1, L_bst_p200
    mov     x2, #15
    bl      L_bst_prefix_eq
    cmp     x0, #1
    b.ne    .Lbst1_fail

    /* 3. Derivation status reaches curr_l1=55 -> RUNNING & /readyz 200 */
    LOAD_ADDR x0, L_bst_snap
    mov     x1, #10
    str     x1, [x0, #(BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM)]
    mov     x1, #55
    str     x1, [x0, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)]
    mov     x0, x19
    LOAD_ADDR x1, L_bst_snap
    mov     x2, #1200
    bl      SYM(mako_bsrv_on_derivation_status)
    cmp     x0, #1
    b.ne    .Lbst1_fail
    mov     x0, x19
    bl      SYM(mako_bsrv_is_ready)
    cmp     x0, #1
    b.ne    .Lbst1_fail

    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_readyz
    mov     x2, #L_bst_req_readyz_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #15
    b.lt    .Lbst1_fail
    LOAD_ADDR x0, L_bst_resp
    LOAD_ADDR x1, L_bst_p200
    mov     x2, #15
    bl      L_bst_prefix_eq
    cmp     x0, #1
    b.ne    .Lbst1_fail

    /* 4. L1 head advances + L2 blocks 11, 12, 13 feed -> step_tick dispatches submission! */
    mov     x0, x19
    mov     x1, #56
    mov     x2, #1
    mov     x3, #1400
    bl      SYM(mako_bsrv_on_l1_head)
    cmp     x0, #1
    b.ne    .Lbst1_fail

    mov     x20, #11                    /* feed L2 blocks 11..13 */
.Lbst1_feed:
    cmp     x20, #16
    b.hs    .Lbst1_tick
    LOAD_ADDR x0, L_bst_pb
    mov     x1, #BSRC_PB_SIZE
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_bst_pb
    add     x1, x20, #0x06              /* hash[0] = num + 6 -> 11:0x11, 12:0x12, 13:0x13 */
    strb    w1, [x0, #BSRC_PB_HASH]
    sub     x2, x1, #1                  /* parent[0] = prev hash[0] (10 was 0x10!) */
    strb    w2, [x0, #BSRC_PB_PARENT]
    str     x20, [x0, #BSRC_PB_NUM]
    mov     x1, #200
    mul     x1, x20, x1
    str     x1, [x0, #BSRC_PB_TS]
    mov     x0, x19
    LOAD_ADDR x1, L_bst_pb
    mov     x2, #CH_BATCH_SINGULAR
    LOAD_ADDR x3, L_bst_payload
    mov     x4, #160
    mov     x5, #1600
    bl      SYM(mako_bsrv_on_l2_block)
    cbnz    x0, .Lbst1_fail
    add     x20, x20, #1
    b       .Lbst1_feed

.Lbst1_tick:
    /* Run tick at t=2200ms -> should poll sources, refresh leader, push throttle & submit! */
    mov     x0, x19
    mov     x1, #2200
    mov     x2, #4
    LOAD_ADDR x3, L_bst_actions
    bl      SYM(mako_bsrv_step_tick)
    cmp     x0, #1
    b.lt    .Lbst1_fail
    LOAD_ADDR x0, L_bst_actions
    ldr     x1, [x0, #BTICK_FLAGS]
    tst     x1, #BTICK_F_WORK_STEP
    b.eq    .Lbst1_fail
    tst     x1, #BTICK_F_REFRESH_LEADER
    b.eq    .Lbst1_fail
    tst     x1, #BTICK_F_PUSH_THROTTLE
    b.eq    .Lbst1_fail

    /* 5. Confirm receipt for slot 0 -> records metrics & advances safe head */
    mov     x0, x19
    mov     x1, #0
    mov     x2, #1
    mov     x3, #57
    mov     x4, #BMET_DA_BLOB
    movz    x5, #0x1, lsl #16
    movk    x5, #0xfbfc
    mov     x6, #1
    mov     x7, #5000
    bl      SYM(mako_bsrv_on_receipt)
    cmp     x0, #0
    b.lt    .Lbst1_fail

    /* 6. HTTP GET /metrics -> 200 OK with Prometheus 0.0.4 Content-Type */
    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_metrics
    mov     x2, #L_bst_req_metrics_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #200
    b.lt    .Lbst1_fail
    mov     x21, x0
    LOAD_ADDR x0, L_bst_resp
    mov     x1, x21
    LOAD_ADDR x2, L_bst_prom_ct
    mov     x3, #54
    bl      L_bst_contains
    cmp     x0, #1
    b.ne    .Lbst1_fail

    /* 7. HTTP POST / admin_stopBatcher -> 200 OK & pauses driver; admin_startBatcher resumes */
    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_stop_fixed
    mov     x2, #L_bst_req_stop_fixed_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #50
    b.lt    .Lbst1_fail
    LOAD_ADDR x0, L_bst_drv
    ldr     x1, [x0, #DRV_STOPPED]
    cmp     x1, #1
    b.ne    .Lbst1_fail

    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_start
    mov     x2, #L_bst_req_start_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #50
    b.lt    .Lbst1_fail
    LOAD_ADDR x0, L_bst_drv
    ldr     x1, [x0, #DRV_STOPPED]
    cbnz    x1, .Lbst1_fail

    /* 8. HTTP error & ALB paths: GET / -> 200, /unknown -> 404, DELETE / -> 405, bad -> 400, inc */
    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_alb
    mov     x2, #L_bst_req_alb_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #15
    b.lt    .Lbst1_fail
    LOAD_ADDR x0, L_bst_resp
    LOAD_ADDR x1, L_bst_p200
    mov     x2, #15
    bl      L_bst_prefix_eq
    cmp     x0, #1
    b.ne    .Lbst1_fail

    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_404
    mov     x2, #L_bst_req_404_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    LOAD_ADDR x0, L_bst_resp
    LOAD_ADDR x1, L_bst_p404
    mov     x2, #22
    bl      L_bst_prefix_eq
    cmp     x0, #1
    b.ne    .Lbst1_fail

    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_405
    mov     x2, #L_bst_req_405_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    LOAD_ADDR x0, L_bst_resp
    LOAD_ADDR x1, L_bst_p405
    mov     x2, #31
    bl      L_bst_prefix_eq
    cmp     x0, #1
    b.ne    .Lbst1_fail

    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_bad
    mov     x2, #L_bst_req_bad_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    LOAD_ADDR x0, L_bst_resp
    LOAD_ADDR x1, L_bst_p400
    mov     x2, #24
    bl      L_bst_prefix_eq
    cmp     x0, #1
    b.ne    .Lbst1_fail

    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_inc
    mov     x2, #L_bst_req_inc_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbst1_fail

    /* 9. Graceful cancel with in_flight > 0 -> DRAINING -> receipt -> STOPPED */
    LOAD_ADDR x0, L_bst_drv
    mov     x1, #1
    str     x1, [x0, #DRV_IN_FLIGHT]
    mov     x0, x19
    bl      SYM(mako_bsrv_cancel)
    ldr     x1, [x19, #BSRV_PHASE]
    cmp     x1, #BSRV_PHASE_DRAINING
    b.ne    .Lbst1_fail
    mov     x0, x19
    bl      SYM(mako_bsrv_is_ready)
    cbnz    x0, .Lbst1_fail
    LOAD_ADDR x0, L_bst_drv
    str     xzr, [x0, #DRV_IN_FLIGHT]
    mov     x0, x19
    mov     x1, #2600
    mov     x2, #4
    LOAD_ADDR x3, L_bst_actions
    bl      SYM(mako_bsrv_step_tick)
    ldr     x1, [x19, #BSRV_PHASE]
    cmp     x1, #BSRV_PHASE_STOPPED
    b.ne    .Lbst1_fail

    /* 10. Fatal throttle transition -> FAILED + BSRV_FAIL_THROTTLE */
    mov     x0, #0
    mov     x1, #0
    bl      L_bst_setup
    cbnz    x0, .Lbst1_fail
    mov     x0, x19
    LOAD_ADDR x1, L_bst_wiring
    mov     x2, #1000
    bl      SYM(mako_bsrv_init)
    cbnz    x0, .Lbst1_fail
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    mov     x3, #1000
    bl      SYM(mako_bsrv_verify_startup)
    cbnz    x0, .Lbst1_fail
    LOAD_ADDR x0, L_bst_btp
    mov     x1, #1
    str     x1, [x0, #BTP_FATAL]
    mov     x0, x19
    mov     x1, #1200
    mov     x2, #4
    LOAD_ADDR x3, L_bst_actions
    bl      SYM(mako_bsrv_step_tick)
    cmp     x0, #MAKO_ERR_UNSUPPORTED
    b.ne    .Lbst1_fail
    ldr     x1, [x19, #BSRV_FATAL_REASON]
    cmp     x1, #BSRV_FAIL_THROTTLE
    b.ne    .Lbst1_fail

    /* 11. Shadow mode + parity alert + 64-round seeded DST fuzz */
    mov     x0, #1
    mov     x1, #0
    bl      L_bst_setup
    cbnz    x0, .Lbst1_fail
    mov     x0, x19
    LOAD_ADDR x1, L_bst_wiring
    mov     x2, #1000
    bl      SYM(mako_bsrv_init)
    cbnz    x0, .Lbst1_fail
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    mov     x3, #1000
    bl      SYM(mako_bsrv_verify_startup)
    cbnz    x0, .Lbst1_fail
    LOAD_ADDR x0, L_bst_parity
    mov     x1, #1
    str     x1, [x0, #PMON_DIVERGENCE]
    mov     x1, #20
    str     x1, [x0, #PMON_SEQ_UNSAFE]
    str     x1, [x0, #PMON_VAL_UNSAFE]

    /* Init 32-byte xoshiro256** PRNG state in BSS */
    LOAD_ADDR x20, L_bst_prng
    movz    x0, #0x9e37, lsl #48
    movk    x0, #0x79b9, lsl #32
    movk    x0, #0x7f4a, lsl #16
    movk    x0, #0x7c15
    str     x0, [x20, #0]
    add     x0, x0, #1
    str     x0, [x20, #8]
    add     x0, x0, #2
    str     x0, [x20, #16]
    add     x0, x0, #3
    str     x0, [x20, #24]

    mov     x21, #0
    mov     x22, #1200                  /* simulated clock ms */
.Lbst1_fuzz:
    cmp     x21, #64
    b.hs    .Lbst1_fuzz_chk
    mov     x0, x20
    bl      SYM(mako_prng_next)
    and     x1, x0, #3
    cmp     x1, #0
    b.eq    .Lbst1_f_tick
    cmp     x1, #1
    b.eq    .Lbst1_f_l1
    cmp     x1, #2
    b.eq    .Lbst1_f_http
    /* Feed L1 status update */
    LOAD_ADDR x0, L_bst_snap
    mov     x1, #10
    str     x1, [x0, #(BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM)]
    add     x1, x21, #55
    str     x1, [x0, #(BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM)]
    mov     x0, x19
    LOAD_ADDR x1, L_bst_snap
    mov     x2, x22
    bl      SYM(mako_bsrv_on_derivation_status)
    cmp     x0, #0
    b.lt    .Lbst1_fail
    b       .Lbst1_f_next
.Lbst1_f_tick:
    mov     x0, x19
    mov     x1, x22
    mov     x2, #2
    LOAD_ADDR x3, L_bst_actions
    bl      SYM(mako_bsrv_step_tick)
    cmp     x0, #0
    b.lt    .Lbst1_fail
    b       .Lbst1_f_next
.Lbst1_f_l1:
    mov     x0, x19
    add     x1, x21, #60
    mov     x2, #1
    mov     x3, x22
    bl      SYM(mako_bsrv_on_l1_head)
    b       .Lbst1_f_next
.Lbst1_f_http:
    mov     x0, x19
    LOAD_ADDR x1, L_bst_req_metrics
    mov     x2, #L_bst_req_metrics_len
    LOAD_ADDR x3, L_bst_scratch
    mov     x4, #8192
    LOAD_ADDR x5, L_bst_resp
    mov     x6, #8192
    bl      SYM(mako_bsrv_handle_http)
    cmp     x0, #0
    b.le    .Lbst1_fail
.Lbst1_f_next:
    add     x22, x22, #200
    add     x21, x21, #1
    b       .Lbst1_fuzz

.Lbst1_fuzz_chk:
    ldr     x0, [x19, #BSRV_PARITY_ALERTS]
    cbz     x0, .Lbst1_fail
    mov     x0, #0
    b       .Lbst1_ret
.Lbst1_fail:
    mov     x0, #1
.Lbst1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_test_batcher_service_runtime
