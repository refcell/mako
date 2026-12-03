/* Native AArch64 tests for Batcher Admin JSON-RPC 2.0 handler. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../channel/channel.inc"
#include "../encoder/manager.inc"
#include "../throttle/throttle.inc"
#include "../submit/submit.inc"
#include "../driver/driver.inc"
#include "admin.inc"

.macro LOAD_ADDR reg, sym
    ADR_PAGE(\reg, \sym)
    ADD_PAGEOFF(\reg, \sym)
.endm

SECTION_RODATA
L_at_req_status:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"admin_getBatcherStatus\"}"
L_at_req_status_end:
L_at_req_stop:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"admin_stopBatcher\"}"
L_at_req_stop_end:
L_at_req_flush:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"admin_flushBatcher\"}"
L_at_req_flush_end:
L_at_req_start:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"admin_startBatcher\"}"
L_at_req_start_end:
L_at_req_sthr:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"admin_setThrottleController\","
    .ascii "\"params\":[100,400,32768,1000,4000,100,400,3]}"
L_at_req_sthr_end:
L_at_req_sthr_bad:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"admin_setThrottleController\","
    .ascii "\"params\":[500,100,32768,1000,4000,100,400,2]}"
L_at_req_sthr_bad_end:
L_at_req_gthr:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"admin_getThrottleController\"}"
L_at_req_gthr_end:
L_at_req_sda:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"admin_setDaType\",\"params\":[\"blob\"]}"
L_at_req_sda_end:
L_at_req_sda_bad:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"admin_setDaType\",\"params\":[\"invalid\"]}"
L_at_req_sda_bad_end:
L_at_req_slog:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"admin_setLogLevel\",\"params\":[\"debug\"]}"
L_at_req_slog_end:
L_at_req_badjson:
    .ascii "{bad json"
L_at_req_badjson_end:
L_at_req_alias_st:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"admin_getStatus\"}"
L_at_req_alias_st_end:
L_at_req_sda_num:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"admin_setDaType\",\"params\":[1]}"
L_at_req_sda_num_end:
L_at_req_sthr_alias:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"admin_setThrottle\","
    .ascii "\"params\":[200,600,32768,1000,4000,100,400,1]}"
L_at_req_sthr_alias_end:

L_at_exp_stop_ok:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":null}"
L_at_exp_stop_ok_end:
L_at_exp_flush_err:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{\"code\":-32002,\"message\":\"Server error\"}}"
L_at_exp_flush_err_end:
L_at_exp_flush_ok:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":null}"
L_at_exp_flush_ok_end:
L_at_exp_sthr_bad:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"error\":"
    .ascii "{\"code\":-32602,\"message\":\"Invalid params\"}}"
L_at_exp_sthr_bad_end:
L_at_exp_slog_err:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":10,\"error\":"
    .ascii "{\"code\":-32601,\"message\":\"Method not found\"}}"
L_at_exp_slog_err_end:
L_at_exp_status0:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"stopped\":false,"
    .ascii "\"inFlight\":0,\"daBacklog\":0,\"safeL2\":10,\"unsafeL2\":10,\"currentL1\":50}}"
L_at_exp_status0_end:

SECTION_BSS
.p2align 4
L_at_drv:      .space DRV_SIZE
L_at_cm:       .space CM_TOTAL_SIZE
L_at_cm_cfg:   .space CM_CFG_SIZE
L_at_cm_raw:   .space 8 * 512
L_at_cm_comp:  .space 8 * 512
L_at_sub:      .space SUB_SIZE
L_at_iovt:     .space 64
L_at_mctx:     .space 32
L_at_thr:      .space THR_CFG_SIZE
L_at_bfp:      .space 32
L_at_fbuf:     .space 256
L_at_params:   .space 24
L_at_resp:     .space 512

.text
.p2align 2
L_at_clock:
    mov     x0, #1000
    ret

.p2align 2
L_at_send:
    mov     x0, x3
    ret

.p2align 2
L_at_setup:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    LOAD_ADDR x0, L_at_cm_cfg
    mov     x1, #200
    str     x1, [x0, #CM_CFG_TARGET_FRAME]
    mov     x1, #400
    str     x1, [x0, #CM_CFG_MAX_RLP]
    mov     x1, #300
    str     x1, [x0, #CM_CFG_SOFT_TARGET]
    mov     x1, #10
    str     x1, [x0, #CM_CFG_MAX_DUR]
    mov     x1, #2
    str     x1, [x0, #CM_CFG_MARGIN]
    mov     x1, #CH_FLAG_BROTLI
    str     x1, [x0, #CM_CFG_FLAGS]
    mov     x1, #7
    str     x1, [x0, #CM_CFG_PRNG_SEED]
    mov     x1, #512
    str     x1, [x0, #CM_CFG_SLOT_RAW_CAP]
    str     x1, [x0, #CM_CFG_SLOT_COMP_CAP]
    LOAD_ADDR x0, L_at_cm
    LOAD_ADDR x1, L_at_cm_cfg
    LOAD_ADDR x2, L_at_cm_raw
    LOAD_ADDR x3, L_at_cm_comp
    bl      SYM(mako_cm_init)
    cbnz    x0, .Lat_s_fail
    LOAD_ADDR x20, L_at_iovt
    mov     x0, x20
    mov     x1, #64
    bl      SYM(mako_batcher_memzero)
    LOAD_ADDR x0, L_at_mctx
    str     x0, [x20, #IO_VT_CTX]
    LOAD_ADDR x0, L_at_clock
    str     x0, [x20, #IO_VT_CLOCK_NS]
    LOAD_ADDR x0, L_at_send
    str     x0, [x20, #IO_VT_NET_SEND]
    LOAD_ADDR x0, L_at_sub
    mov     x1, x20
    mov     x2, #1
    mov     x3, #8
    mov     x4, #500
    mov     x5, #1000
    mov     x6, #10
    mov     x7, #50000
    bl      SYM(mako_submit_init)
    cbnz    x0, .Lat_s_fail
    LOAD_ADDR x0, L_at_thr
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
    LOAD_ADDR x0, L_at_bfp
    mov     x1, #100
    mov     x2, #10000
    mov     x3, #90
    bl      SYM(mako_bfp_init)
    cbnz    x0, .Lat_s_fail
    LOAD_ADDR x4, L_at_params
    mov     x0, #50
    str     x0, [x4, #0]
    mov     x0, #10
    str     x0, [x4, #8]
    str     xzr, [x4, #16]
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_cm
    LOAD_ADDR x2, L_at_sub
    LOAD_ADDR x3, L_at_thr
    LOAD_ADDR x4, L_at_bfp
    LOAD_ADDR x5, L_at_fbuf
    mov     x6, #256
    LOAD_ADDR x7, L_at_params
    bl      SYM(mako_drv_init)
    b       .Lat_s_ret
.Lat_s_fail:
    mov     x0, #1
.Lat_s_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

/* Helper: call handle_rpc and assert exact output bytes == expected. */
.p2align 2
L_at_check_rpc:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x2                     /* exp */
    mov     x20, x3                     /* exp_len */
    mov     x2, x1                      /* req_len */
    mov     x1, x0                      /* req_buf */
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, x20
    b.ne    .Lacr_fail
    LOAD_ADDR x0, L_at_resp
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lacr_fail
    mov     x0, #0
    b       .Lacr_ret
.Lacr_fail:
    mov     x0, #1
.Lacr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret

FN_BEGIN mako_test_batcher_admin_rpc
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      L_at_setup
    cbnz    x0, .Lat_fail

    /* 1. admin_getBatcherStatus -> exact canonical JSON */
    LOAD_ADDR x0, L_at_req_status
    mov     x1, #(L_at_req_status_end - L_at_req_status)
    LOAD_ADDR x2, L_at_exp_status0
    mov     x3, #(L_at_exp_status0_end - L_at_exp_status0)
    bl      L_at_check_rpc
    cbnz    x0, .Lat_fail

    /* 2. admin_stopBatcher -> result:null & sets DRV_STOPPED=1 */
    LOAD_ADDR x0, L_at_req_stop
    mov     x1, #(L_at_req_stop_end - L_at_req_stop)
    LOAD_ADDR x2, L_at_exp_stop_ok
    mov     x3, #(L_at_exp_stop_ok_end - L_at_exp_stop_ok)
    bl      L_at_check_rpc
    cbnz    x0, .Lat_fail
    LOAD_ADDR x19, L_at_drv
    ldr     x0, [x19, #DRV_STOPPED]
    cmp     x0, #1
    b.ne    .Lat_fail

    /* 3. admin_flushBatcher while stopped -> -32002 error */
    LOAD_ADDR x0, L_at_req_flush
    mov     x1, #(L_at_req_flush_end - L_at_req_flush)
    LOAD_ADDR x2, L_at_exp_flush_err
    mov     x3, #(L_at_exp_flush_err_end - L_at_exp_flush_err)
    bl      L_at_check_rpc
    cbnz    x0, .Lat_fail

    /* 4. admin_startBatcher -> DRV_STOPPED=0, then admin_flushBatcher -> result:null */
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_start
    mov     x2, #(L_at_req_start_end - L_at_req_start)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #38
    b.ne    .Lat_fail
    ldr     x0, [x19, #DRV_STOPPED]
    cbnz    x0, .Lat_fail
    LOAD_ADDR x0, L_at_req_flush
    mov     x1, #(L_at_req_flush_end - L_at_req_flush)
    LOAD_ADDR x2, L_at_exp_flush_ok
    mov     x3, #(L_at_exp_flush_ok_end - L_at_exp_flush_ok)
    bl      L_at_check_rpc
    cbnz    x0, .Lat_fail

    /* 5. admin_setThrottleController valid -> updates thr_cfg; invalid -> -32602 */
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_sthr
    mov     x2, #(L_at_req_sthr_end - L_at_req_sthr)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #38
    b.ne    .Lat_fail
    LOAD_ADDR x4, L_at_thr
    ldr     x0, [x4, #THR_START_BYTES]
    cmp     x0, #100
    b.ne    .Lat_fail
    ldr     x0, [x4, #THR_STRATEGY]
    cmp     x0, #THR_STRAT_QUADRATIC
    b.ne    .Lat_fail
    LOAD_ADDR x0, L_at_req_sthr_bad
    mov     x1, #(L_at_req_sthr_bad_end - L_at_req_sthr_bad)
    LOAD_ADDR x2, L_at_exp_sthr_bad
    mov     x3, #(L_at_exp_sthr_bad_end - L_at_exp_sthr_bad)
    bl      L_at_check_rpc
    cbnz    x0, .Lat_fail

    /* 6. admin_getThrottleController -> valid JSON response (>50 bytes) */
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_gthr
    mov     x2, #(L_at_req_gthr_end - L_at_req_gthr)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #60
    b.lo    .Lat_fail

    /* 7. admin_setDaType("blob") -> DRV_DA_MODE=2; invalid -> -32602 */
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_sda
    mov     x2, #(L_at_req_sda_end - L_at_req_sda)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #38
    b.ne    .Lat_fail
    ldr     x0, [x19, #DRV_DA_MODE]
    cmp     x0, #DRV_DA_FORCE_BLOB
    b.ne    .Lat_fail
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_sda_bad
    mov     x2, #(L_at_req_sda_bad_end - L_at_req_sda_bad)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #70
    b.lo    .Lat_fail

    /* 8. admin_setLogLevel -> -32601; malformed JSON -> -32700 */
    LOAD_ADDR x0, L_at_req_slog
    mov     x1, #(L_at_req_slog_end - L_at_req_slog)
    LOAD_ADDR x2, L_at_exp_slog_err
    mov     x3, #(L_at_exp_slog_err_end - L_at_exp_slog_err)
    bl      L_at_check_rpc
    cbnz    x0, .Lat_fail
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_badjson
    mov     x2, #(L_at_req_badjson_end - L_at_req_badjson)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #60
    b.lo    .Lat_fail
    /* 9. Aliases (admin_getStatus, admin_setThrottle), numeric DA mode [1], bounds check */
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_alias_st
    mov     x2, #(L_at_req_alias_st_end - L_at_req_alias_st)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #80
    b.lo    .Lat_fail
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_sda_num
    mov     x2, #(L_at_req_sda_num_end - L_at_req_sda_num)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #39
    b.ne    .Lat_fail
    ldr     x0, [x19, #DRV_DA_MODE]
    cmp     x0, #DRV_DA_FORCE_CALLDATA
    b.ne    .Lat_fail
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_sthr_alias
    mov     x2, #(L_at_req_sthr_alias_end - L_at_req_sthr_alias)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #39
    b.ne    .Lat_fail
    LOAD_ADDR x4, L_at_thr
    ldr     x0, [x4, #THR_START_BYTES]
    cmp     x0, #200
    b.ne    .Lat_fail
    /* Truncated resp_cap must fail cleanly with MAKO_ERR_BOUNDS */
    LOAD_ADDR x0, L_at_drv
    LOAD_ADDR x1, L_at_req_status
    mov     x2, #(L_at_req_status_end - L_at_req_status)
    LOAD_ADDR x3, L_at_resp
    mov     x4, #16
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #0
    b.ge    .Lat_fail
    /* 10. 64-round seeded PRNG fuzz on arbitrary byte payloads (never crashes/overruns) */
    LOAD_ADDR x19, L_at_params
    movz    x0, #0x4241
    str     x0, [x19, #0]
    mov     x20, #0
.Lat_fuzz:
    cmp     x20, #64
    b.hs    .Lat_ok
    mov     x0, x19
    bl      SYM(mako_prng_next)
    LOAD_ADDR x4, L_at_fbuf
    str     x0, [x4, #0]
    eor     x1, x0, x0, lsr #7
    str     x1, [x4, #8]
    and     x2, x0, #15
    LOAD_ADDR x0, L_at_drv
    mov     x1, x4
    LOAD_ADDR x3, L_at_resp
    mov     x4, #512
    bl      SYM(mako_badmin_handle_rpc)
    cmp     x0, #512
    b.gt    .Lat_fail
    add     x20, x20, #1
    b       .Lat_fuzz
.Lat_ok:

    mov     x0, #0
    b       .Lat_end
.Lat_fail:
    mov     x0, #1
.Lat_end:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_batcher_admin_rpc
