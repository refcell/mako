/* Unit tests and end-to-end integration test for ThrottlePusher and RollupNode RPC clients. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "service.inc"
#include "../source/source.inc"

SECTION_RODATA
L_trc_exp_tp1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"miner_setMaxDASize\","
    .ascii "\"params\":[\"0x20000\",\"0x80000\"]}"
L_trc_exp_tp1_end:

L_trc_resp_true:
    .ascii "  {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":true}"
L_trc_resp_true_end:

L_trc_resp_false:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":false}"
L_trc_resp_false_end:

L_trc_resp_unsup:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,"
    .ascii "\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}"
L_trc_resp_unsup_end:

L_trc_resp_interr:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"error\":{\"code\":-32603,\"message\":\"busy\"}}"
L_trc_resp_interr_end:

L_trc_exp_rn1:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"optimism_syncStatus\",\"params\":[]}"
L_trc_exp_rn1_end:

L_trc_sync_ok:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{"
    .ascii "\"local_safe_l2\":{\"hash\":\"0x11111111111111111111111111111111"
    .ascii "11111111111111111111111111111111\",\"number\":420,\"timestamp\":1700000840},"
    .ascii "\"current_l1\":{\"hash\":\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    .ascii "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"number\":\"0x64\",\"timestamp\":\"0x6553f100\"}}}"
L_trc_sync_ok_end:

L_trc_sync_fallback:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{"
    .ascii "\"safe_l2\":{\"hash\":\"0x22222222222222222222222222222222"
    .ascii "22222222222222222222222222222222\",\"number\":421,\"timestamp\":1700000842},"
    .ascii "\"current_l1\":{\"hash\":\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    .ascii "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"number\":101,\"timestamp\":1700000012}}}"
L_trc_sync_fallback_end:

L_trc_sync_bad:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"local_safe_l2\":{\"hash\":\"0xdead\"}}}"
L_trc_sync_bad_end:

.text

FN_BEGIN mako_test_batcher_service_rpc_clients
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #800
    /* Stack layout:
     *   [sp+0..79]    : ThrottlePusherState (80B)
     *   [sp+80..119]  : RollupNodeState (40B)
     *   [sp+128..319] : SequencerSet (192B)
     *   [sp+320..415] : DerivationStatusSnapshot (96B)
     *   [sp+416..559] : DerivationStatusPoller (144B)
     *   [sp+560..799] : JSON output scratch (240B) */

    /* ---- 1. ThrottlePusher init, publish, needs_push, build_req ---- */
    mov     x0, sp
    movz    x1, #0x0000
    movk    x1, #0x0002, lsl #16            /* 0x20000 = 131072 */
    movz    x2, #0x0000
    movk    x2, #0x0008, lsl #16            /* 0x80000 = 524288 */
    mov     x3, #0                          /* default 10_000 ms */
    mov     x4, #1000
    bl      SYM(mako_btp_init)
    cbnz    x0, .Ltrc_fail
    ldr     x8, [sp, #BTP_REFRESH_INT]
    movz    x9, #BTP_DEFAULT_REFRESH_MS
    cmp     x8, x9
    b.ne    .Ltrc_fail

    /* Same limits -> publish returns 0 */
    mov     x0, sp
    movz    x1, #0x0000
    movk    x1, #0x0002, lsl #16
    movz    x2, #0x0000
    movk    x2, #0x0008, lsl #16
    bl      SYM(mako_btp_publish)
    cbnz    x0, .Ltrc_fail

    /* Needs push is 1 initially (DIRTY=1) */
    mov     x0, sp
    mov     x1, #1000
    bl      SYM(mako_btp_needs_push)
    cmp     x0, #1
    b.ne    .Ltrc_fail

    /* Build JSON-RPC request & compare verbatim */
    mov     x0, sp
    add     x1, sp, #560
    mov     x2, #240
    bl      SYM(mako_btp_build_req)
    mov     x19, x0
    ADR_PAGE(x1, L_trc_exp_tp1)
    ADD_PAGEOFF(x1, L_trc_exp_tp1)
    ADR_PAGE(x2, L_trc_exp_tp1_end)
    ADD_PAGEOFF(x2, L_trc_exp_tp1_end)
    sub     x2, x2, x1
    cmp     x19, x2
    b.ne    .Ltrc_fail
    add     x0, sp, #560
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltrc_fail

    /* Too-small output buffer returns MAKO_ERR_BOUNDS */
    mov     x0, sp
    add     x1, sp, #560
    mov     x2, #16
    bl      SYM(mako_btp_build_req)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltrc_fail

    /* Classify result:true -> APPLIED, DIRTY cleared, next_push = 1000 + 10000 */
    mov     x0, sp
    ADR_PAGE(x1, L_trc_resp_true)
    ADD_PAGEOFF(x1, L_trc_resp_true)
    ADR_PAGE(x2, L_trc_resp_true_end)
    ADD_PAGEOFF(x2, L_trc_resp_true_end)
    sub     x2, x2, x1
    mov     x3, #1000
    bl      SYM(mako_btp_classify_resp)
    cmp     x0, #BTP_RES_APPLIED
    b.ne    .Ltrc_fail

    /* Needs push: 0 at t=5000, 1 at t=11000 (refresh interval) */
    mov     x0, sp
    mov     x1, #5000
    bl      SYM(mako_btp_needs_push)
    cbnz    x0, .Ltrc_fail
    mov     x0, sp
    movz    x1, #11000
    bl      SYM(mako_btp_needs_push)
    cmp     x0, #1
    b.ne    .Ltrc_fail

    /* Publish new limit -> returns 1 and makes needs_push(5000) == 1 immediately */
    mov     x0, sp
    movz    x1, #0x4000
    movz    x2, #0x0000
    movk    x2, #0x0004, lsl #16
    bl      SYM(mako_btp_publish)
    cmp     x0, #1
    b.ne    .Ltrc_fail
    mov     x0, sp
    mov     x1, #5000
    bl      SYM(mako_btp_needs_push)
    cmp     x0, #1
    b.ne    .Ltrc_fail

    /* Classify result:false -> REFUSED */
    mov     x0, sp
    ADR_PAGE(x1, L_trc_resp_false)
    ADD_PAGEOFF(x1, L_trc_resp_false)
    ADR_PAGE(x2, L_trc_resp_false_end)
    ADD_PAGEOFF(x2, L_trc_resp_false_end)
    sub     x2, x2, x1
    mov     x3, #5000
    bl      SYM(mako_btp_classify_resp)
    cmp     x0, #BTP_RES_REFUSED
    b.ne    .Ltrc_fail

    /* Classify -32603 -> TRANSIENT */
    mov     x0, sp
    ADR_PAGE(x1, L_trc_resp_interr)
    ADD_PAGEOFF(x1, L_trc_resp_interr)
    ADR_PAGE(x2, L_trc_resp_interr_end)
    ADD_PAGEOFF(x2, L_trc_resp_interr_end)
    sub     x2, x2, x1
    mov     x3, #6000
    bl      SYM(mako_btp_classify_resp)
    cmp     x0, #BTP_RES_TRANSIENT
    b.ne    .Ltrc_fail

    /* Classify -32601 -> FATAL_UNSUP latches FATAL permanently */
    mov     x0, sp
    ADR_PAGE(x1, L_trc_resp_unsup)
    ADD_PAGEOFF(x1, L_trc_resp_unsup)
    ADR_PAGE(x2, L_trc_resp_unsup_end)
    ADD_PAGEOFF(x2, L_trc_resp_unsup_end)
    sub     x2, x2, x1
    mov     x3, #7000
    bl      SYM(mako_btp_classify_resp)
    cmp     x0, #BTP_RES_FATAL_UNSUP
    b.ne    .Ltrc_fail
    ldr     x8, [sp, #BTP_FATAL]
    cmp     x8, #1
    b.ne    .Ltrc_fail
    mov     x0, sp
    movz    x1, #65535
    bl      SYM(mako_btp_needs_push)
    cbnz    x0, .Ltrc_fail

    /* ---- 2. RollupNode active-leader vs shadow-validator selection ---- */
    add     x0, sp, #128
    mov     x1, #3
    bl      SYM(mako_bseq_init)
    cbnz    x0, .Ltrc_fail
    /* Make sequencer #2 the sole active leader via 3-entry probe array at [sp+560] */
    mov     x8, #BSEQ_ST_NOT_LEADER
    str     x8, [sp, #560]
    mov     x8, #BSEQ_ST_STOPPED
    str     x8, [sp, #568]
    mov     x8, #BSEQ_ST_ACTIVE
    str     x8, [sp, #576]
    add     x0, sp, #128
    add     x1, sp, #560
    mov     x2, #3
    bl      SYM(mako_bseq_refresh_leader)
    cmp     x0, #2
    b.ne    .Ltrc_fail

    /* Active mode selects leader 2 */
    add     x0, sp, #80
    mov     x1, #0
    bl      SYM(mako_brn_init)
    add     x0, sp, #80
    add     x1, sp, #128
    bl      SYM(mako_brn_select_target)
    cmp     x0, #2
    b.ne    .Ltrc_fail

    /* Shadow mode always targets BRN_TARGET_VALIDATOR (~0) */
    add     x0, sp, #80
    mov     x1, #1
    bl      SYM(mako_brn_init)
    add     x0, sp, #80
    add     x1, sp, #128
    bl      SYM(mako_brn_select_target)
    cmn     x0, #1
    b.ne    .Ltrc_fail

    /* ---- 3. Build optimism_syncStatus req & parse both variants -> DerivationStatusPoller ---- */
    add     x0, sp, #80
    add     x1, sp, #560
    mov     x2, #240
    bl      SYM(mako_brn_build_sync_status_req)
    mov     x19, x0
    ADR_PAGE(x1, L_trc_exp_rn1)
    ADD_PAGEOFF(x1, L_trc_exp_rn1)
    ADR_PAGE(x2, L_trc_exp_rn1_end)
    ADD_PAGEOFF(x2, L_trc_exp_rn1_end)
    sub     x2, x2, x1
    cmp     x19, x2
    b.ne    .Ltrc_fail
    add     x0, sp, #560
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltrc_fail

    /* Parse primary response (local_safe_l2 decimal + current_l1 hex) */
    add     x0, sp, #80
    ADR_PAGE(x1, L_trc_sync_ok)
    ADD_PAGEOFF(x1, L_trc_sync_ok)
    ADR_PAGE(x2, L_trc_sync_ok_end)
    ADD_PAGEOFF(x2, L_trc_sync_ok_end)
    sub     x2, x2, x1
    add     x3, sp, #320
    bl      SYM(mako_brn_parse_sync_status)
    cbnz    x0, .Ltrc_fail
    ldr     x8, [sp, #320 + BSRC_SNAP_SAFE_L2 + BSRC_BLK_NUM]
    cmp     x8, #420
    b.ne    .Ltrc_fail
    ldr     x8, [sp, #320 + BSRC_SNAP_CURR_L1 + BSRC_BLK_NUM]
    cmp     x8, #100                        /* 0x64 */
    b.ne    .Ltrc_fail
    ldrb    w8, [sp, #320 + BSRC_SNAP_SAFE_L2]
    cmp     w8, #0x11
    b.ne    .Ltrc_fail
    ldrb    w8, [sp, #320 + BSRC_SNAP_CURR_L1]
    cmp     w8, #0xaa
    b.ne    .Ltrc_fail

    /* Feed straight into DerivationStatusPoller */
    add     x0, sp, #416
    add     x1, sp, #320
    mov     x2, #200
    mov     x3, #1000
    bl      SYM(mako_bsrc_ds_init)
    /* Same snap -> SKIP_DUP */
    add     x0, sp, #416
    add     x1, sp, #320
    mov     x2, #1200
    bl      SYM(mako_bsrc_ds_on_poll)
    cmp     x0, #BSRC_DS_SKIP_DUP
    b.ne    .Ltrc_fail

    /* Parse fallback safe_l2 response -> EMIT in poller */
    add     x0, sp, #80
    ADR_PAGE(x1, L_trc_sync_fallback)
    ADD_PAGEOFF(x1, L_trc_sync_fallback)
    ADR_PAGE(x2, L_trc_sync_fallback_end)
    ADD_PAGEOFF(x2, L_trc_sync_fallback_end)
    sub     x2, x2, x1
    add     x3, sp, #320
    bl      SYM(mako_brn_parse_sync_status)
    cbnz    x0, .Ltrc_fail
    add     x0, sp, #416
    add     x1, sp, #320
    mov     x2, #1400
    bl      SYM(mako_bsrc_ds_on_poll)
    cmp     x0, #BSRC_DS_EMIT
    b.ne    .Ltrc_fail

    /* Malformed sync_status response increments POLLS_ERR and returns INVALID */
    add     x0, sp, #80
    ADR_PAGE(x1, L_trc_sync_bad)
    ADD_PAGEOFF(x1, L_trc_sync_bad)
    ADR_PAGE(x2, L_trc_sync_bad_end)
    ADD_PAGEOFF(x2, L_trc_sync_bad_end)
    sub     x2, x2, x1
    add     x3, sp, #320
    bl      SYM(mako_brn_parse_sync_status)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltrc_fail
    ldr     x8, [sp, #80 + BRN_POLLS_OK]
    cmp     x8, #2
    b.ne    .Ltrc_fail
    ldr     x8, [sp, #80 + BRN_POLLS_ERR]
    cmp     x8, #1
    b.ne    .Ltrc_fail

    mov     x0, #0
    b       .Ltrc_done
.Ltrc_fail:
    mov     x0, #1
.Ltrc_done:
    add     sp, sp, #800
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_batcher_service_rpc_clients
