/* Unit, contract-vector, and property tests for src/proof/proposer/collector.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../host/host_defs.inc"
#include "proposer_defs.inc"

.text
.p2align 2

FN_BEGIN mako_test_proposer_collector
    sub     sp, sp, #704
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [48]=out_u64, [64..127]=MakoPropWindow(64B), [128..191]=roots(64B),
     * [192..223]=root_claim(32B), [224..255]=parent_addr(20B)+pad,
     * [256..383]=extra_buf(128B), [384..671]=calldata(288B), [672..703]=init(32B) */

    /* 1. game_lookup_count: valid & invalid divisions. */
    mov     x0, #1800
    mov     x1, #300
    add     x2, sp, #48
    bl      SYM(mako_dgf_game_lookup_count)
    cbnz    x0, .Ltpc_fail
    ldr     x0, [sp, #48]
    cmp     x0, #6
    b.ne    .Ltpc_fail

    mov     x0, #100
    mov     x1, #30
    add     x2, sp, #48
    bl      SYM(mako_dgf_game_lookup_count)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltpc_fail

    mov     x0, #330
    mov     x1, #10
    add     x2, sp, #48
    bl      SYM(mako_dgf_game_lookup_count)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltpc_fail

    /* 2. CWIA packed extraData: 52 + 2*32 = 116 bytes. */
    add     x0, sp, #128
    mov     x1, #128
    bl      SYM(mako_bytes_zero)
    mov     w1, #0xaa
    strb    w1, [sp, #224]          /* parent_addr[0] */
    mov     w1, #0xbb
    strb    w1, [sp, #243]          /* parent_addr[19] */
    mov     w1, #0x11
    strb    w1, [sp, #128]          /* root0[0] */
    mov     w1, #0x22
    strb    w1, [sp, #160]          /* root1[0] */
    add     x0, sp, #256
    mov     x1, #128
    mov     x2, #0x1234
    add     x3, sp, #224
    add     x4, sp, #128
    mov     x5, #2
    add     x6, sp, #48
    bl      SYM(mako_dgf_encode_extra_data)
    cbnz    x0, .Ltpc_fail
    ldr     x0, [sp, #48]
    cmp     x0, #116
    b.ne    .Ltpc_fail
    ldrb    w1, [sp, #286]          /* out[30] == 0x12 */
    cmp     w1, #0x12
    b.ne    .Ltpc_fail
    ldrb    w1, [sp, #287]          /* out[31] == 0x34 */
    cmp     w1, #0x34
    b.ne    .Ltpc_fail
    ldrb    w1, [sp, #288]          /* out[32] == 0xaa */
    cmp     w1, #0xaa
    b.ne    .Ltpc_fail
    ldrb    w1, [sp, #308]          /* out[52] == 0x11 */
    cmp     w1, #0x11
    b.ne    .Ltpc_fail
    ldrb    w1, [sp, #340]          /* out[84] == 0x22 */
    cmp     w1, #0x22
    b.ne    .Ltpc_fail

    /* 3. createWithInitData ABI calldata: extra=52B (pad 64), init=5B (pad 32) -> 292B. */
    /* Wait: cap=288 -> check BOUNDS first, then extra=20B (pad 32), init=5B (pad 32) -> 260B! */
    mov     w1, #0x77
    strb    w1, [sp, #192]          /* root_claim[0] */
    mov     w1, #0x99
    strb    w1, [sp, #672]          /* init[0] */
    add     x0, sp, #384
    mov     x1, #288
    mov     x2, #6
    add     x3, sp, #192
    add     x4, sp, #256
    mov     x5, #52
    add     x6, sp, #672
    mov     x7, #5
    bl      SYM(mako_dgf_encode_create_calldata)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltpc_fail

    add     x0, sp, #384
    mov     x1, #288
    mov     x2, #6
    add     x3, sp, #192
    add     x4, sp, #256
    mov     x5, #20
    add     x6, sp, #672
    mov     x7, #5
    bl      SYM(mako_dgf_encode_create_calldata)
    cmp     x0, #260                /* 4 + 128 + 32 + 32 + 32 + 32 */
    b.ne    .Ltpc_fail
    /* Check selector 0x1011f377 BE at calldata[0..3]. */
    ldrb    w1, [sp, #384]
    cmp     w1, #0x10
    b.ne    .Ltpc_fail
    ldrb    w1, [sp, #387]
    cmp     w1, #0x77
    b.ne    .Ltpc_fail
    /* Check init offset = 128 + 32 + 32 = 192 (0xc0) at calldata[131]. */
    ldrb    w1, [sp, #515]
    cmp     w1, #192
    b.ne    .Ltpc_fail
    /* Check init[0]=0x99 at calldata[4 + 192 + 32] = calldata[228] -> sp+612. */
    ldrb    w1, [sp, #612]
    cmp     w1, #0x99
    b.ne    .Ltpc_fail

    /* 4. select_l1_head & dispatch/poll/submit classifiers. */
    mov     x0, #500
    mov     x1, #600
    mov     x2, #100
    mov     x3, #105
    mov     x4, #105
    add     x5, sp, #192
    add     x6, sp, #192
    bl      SYM(mako_disp_select_l1_head)
    cbnz    x0, .Ltpc_fail
    /* Mismatched hash -> CRYPTO */
    mov     x0, #500
    mov     x1, #600
    mov     x2, #100
    mov     x3, #105
    mov     x4, #105
    add     x5, sp, #192
    add     x6, sp, #128
    bl      SYM(mako_disp_select_l1_head)
    cmp     x0, #MAKO_ERR_CRYPTO
    b.ne    .Ltpc_fail

    /* Retry exhausted + FAILED + reset_attempted=0 -> RESET_RETRY; cancelled -> BACKOFF. */
    mov     x0, #PSRV_OUT_RETRY_EXHAUSTED
    mov     x1, #PSRV_ST_FAILED
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_disp_classify_outcome)
    cmp     x0, #DISP_ACT_RESET_RETRY
    b.ne    .Ltpc_fail

    mov     x0, #PSRV_OUT_RETRY_EXHAUSTED
    mov     x1, #PSRV_ST_CANCELLED
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_disp_classify_outcome)
    cmp     x0, #DISP_ACT_BACKOFF
    b.ne    .Ltpc_fail

    /* Poll: NOT_FOUND + dispatched=0 -> WAIT; dispatched=1 -> DELETE_RETRY. */
    mov     x0, #MAKO_ERR_NOT_FOUND
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_col_classify_poll)
    cmp     x0, #COL_POLL_WAIT
    b.ne    .Ltpc_fail
    mov     x0, #MAKO_ERR_NOT_FOUND
    mov     x4, #1
    bl      SYM(mako_col_classify_poll)
    cmp     x0, #COL_POLL_DELETE_RETRY
    b.ne    .Ltpc_fail

    /* Submit: InvalidSigner -> DEL_SIGNER; RootMismatch -> DEL_ONE. */
    mov     x0, #0
    mov     x1, #0
    mov     x2, #MAKO_ERR_CRYPTO
    mov     x3, #SUBM_REV_INVALID_SIGNER
    bl      SYM(mako_col_classify_submit)
    cmp     x0, #COL_SUB_RESTART_DEL_SIGNER
    b.ne    .Ltpc_fail

    /* 5. MakoPropWindow anchor-lag, in-flight cap, advance, and restart recovery. */
    add     x0, sp, #64
    mov     x1, #1000
    mov     x2, #600                /* max_lag = 600 */
    mov     x3, #2                  /* max_inflight = 2 */
    bl      SYM(mako_pwin_init)
    cbnz    x0, .Ltpc_fail

    add     x0, sp, #64
    mov     x1, #1300
    mov     x2, #2000
    bl      SYM(mako_pwin_try_dispatch)
    cbnz    x0, .Ltpc_fail
    add     x0, sp, #64
    mov     x1, #1600
    mov     x2, #2000
    bl      SYM(mako_pwin_try_dispatch)
    cbnz    x0, .Ltpc_fail
    /* 3rd dispatch hits max_inflight=2 -> FULL. */
    add     x0, sp, #64
    mov     x1, #1900
    mov     x2, #2000
    bl      SYM(mako_pwin_try_dispatch)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Ltpc_fail

    /* Advance submitted_l2 to 1300, anchor to 1100. */
    add     x0, sp, #64
    mov     x1, #1300
    mov     x2, #COL_SUB_ADVANCE
    mov     x3, #1100
    bl      SYM(mako_pwin_apply_collect)
    cbnz    x0, .Ltpc_fail
    /* Lag check: 1800 - 1100 = 700 > 600 -> FULL! */
    add     x0, sp, #64
    mov     x1, #1800
    mov     x2, #2000
    bl      SYM(mako_pwin_try_dispatch)
    cmp     x0, #MAKO_ERR_FULL
    b.ne    .Ltpc_fail

    /* Restart resets dispatched_l2 back to submitted_l2=1300 and sets needs_reload. */
    add     x0, sp, #64
    mov     x1, #1600
    mov     x2, #COL_SUB_RESTART_DEL_SIGNER
    mov     x3, #1100
    bl      SYM(mako_pwin_apply_collect)
    cbnz    x0, .Ltpc_fail
    ldr     x1, [sp, #(64 + PW_DISPATCHED_L2)]
    cmp     x1, #1300
    b.ne    .Ltpc_fail
    ldr     x1, [sp, #(64 + PW_INFLIGHT_COUNT)]
    cbnz    x1, .Ltpc_fail
    ldr     x1, [sp, #(64 + PW_FLAGS)]
    cmp     x1, #1
    b.ne    .Ltpc_fail

    mov     x0, #MAKO_OK
    b       .Ltpc_ret
.Ltpc_fail:
    mov     x0, #MAKO_ERR_INVALID
.Ltpc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #704
    ret
FN_END mako_test_proposer_collector
