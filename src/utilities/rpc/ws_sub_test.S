/* Native AArch64 tests for JSON-RPC 2.0 WebSocket PubSub (eth_subscribe / eth_subscription). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"
#include "../http/http_defs.inc"

SECTION_RODATA
L_wst_heads:   .ascii "newHeads"
L_wst_logs:    .ascii "logs"
L_wst_ptxs:    .ascii "newPendingTransactions"
L_wst_sync:    .ascii "syncing"
L_wst_bad:     .ascii "unknownTopic"
L_wst_id7:     .ascii "7"
L_wst_hdr_res: .ascii "{\"number\":\"0x1\"}"
L_wst_exp_sub: .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\"0x1\"}"
L_wst_exp_sub_e:
L_wst_exp_not: .ascii "{\"jsonrpc\":\"2.0\",\"method\":\"eth_subscription\","
               .ascii "\"params\":{\"subscription\":\"0x1\",\"result\":{\"number\":\"0x1\"}}}"
L_wst_exp_not_e:
L_wst_exp_un1: .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":true}"
L_wst_exp_un1_e:

.text

/* i64 mako_test_rpc_ws_pubsub(void) -> 0 on pass, -1 on failure. */
FN_BEGIN mako_test_rpc_ws_pubsub
    sub     sp, sp, #1760
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout:
     *   [sp, #48..1087]:  MakoWsSubReg (1040B)
     *   [sp, #1088..1119]: MakoJsonWriter (32B)
     *   [sp, #1120..1375]: json out buf (256B)
     *   [sp, #1376..1647]: ws frame buf (272B)
     *   [sp, #1648..1695]: MakoWsFrameHdr (48B)
     *   [sp, #1696..1727]: out_sub_ids (4 x u64 = 32B)
     *   [sp, #1728..1759]: out_conn_ids (4 x u64 = 32B) */

    /* 1. Parse all 4 standard Ethereum subscription kinds + reject unknown */
    ADR_PAGE(x0, L_wst_heads)
    ADD_PAGEOFF(x0, L_wst_heads)
    mov     x1, #8
    bl      SYM(mako_wssub_parse_kind)
    cmp     x0, #WSSUB_KIND_NEW_HEADS
    b.ne    .Lwst_fail

    ADR_PAGE(x0, L_wst_logs)
    ADD_PAGEOFF(x0, L_wst_logs)
    mov     x1, #4
    bl      SYM(mako_wssub_parse_kind)
    cmp     x0, #WSSUB_KIND_LOGS
    b.ne    .Lwst_fail

    ADR_PAGE(x0, L_wst_ptxs)
    ADD_PAGEOFF(x0, L_wst_ptxs)
    mov     x1, #22
    bl      SYM(mako_wssub_parse_kind)
    cmp     x0, #WSSUB_KIND_PENDING_TXS
    b.ne    .Lwst_fail

    ADR_PAGE(x0, L_wst_sync)
    ADD_PAGEOFF(x0, L_wst_sync)
    mov     x1, #7
    bl      SYM(mako_wssub_parse_kind)
    cmp     x0, #WSSUB_KIND_SYNCING
    b.ne    .Lwst_fail

    ADR_PAGE(x0, L_wst_bad)
    ADD_PAGEOFF(x0, L_wst_bad)
    mov     x1, #12
    bl      SYM(mako_wssub_parse_kind)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lwst_fail

    /* 2. Init registry, subscribe conn 10 (newHeads->1), conn 20 (newHeads->2, logs->3) */
    add     x0, sp, #48
    bl      SYM(mako_wssub_init)

    add     x0, sp, #48
    mov     x1, #10
    mov     x2, #WSSUB_KIND_NEW_HEADS
    bl      SYM(mako_wssub_subscribe)
    cmp     x0, #1
    b.ne    .Lwst_fail

    add     x0, sp, #48
    mov     x1, #20
    mov     x2, #WSSUB_KIND_NEW_HEADS
    bl      SYM(mako_wssub_subscribe)
    cmp     x0, #2
    b.ne    .Lwst_fail

    add     x0, sp, #48
    mov     x1, #20
    mov     x2, #WSSUB_KIND_LOGS
    bl      SYM(mako_wssub_subscribe)
    cmp     x0, #3
    b.ne    .Lwst_fail

    /* 3. Collect targets for newHeads -> 2 matches: (1,10) and (2,20) */
    add     x0, sp, #48
    mov     x1, #WSSUB_KIND_NEW_HEADS
    add     x2, sp, #1696
    add     x3, sp, #1728
    mov     x4, #4
    bl      SYM(mako_wssub_collect_targets)
    cmp     x0, #2
    b.ne    .Lwst_fail
    ldr     x8, [sp, #1696]
    cmp     x8, #1
    b.ne    .Lwst_fail
    ldr     x8, [sp, #1704]
    cmp     x8, #2
    b.ne    .Lwst_fail
    ldr     x8, [sp, #1728]
    cmp     x8, #10
    b.ne    .Lwst_fail
    ldr     x8, [sp, #1736]
    cmp     x8, #20
    b.ne    .Lwst_fail

    /* 4. Encode subscribe response & verify exact bytes */
    add     x0, sp, #1088
    add     x1, sp, #1120
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1088
    ADR_PAGE(x1, L_wst_id7)
    ADD_PAGEOFF(x1, L_wst_id7)
    mov     x2, #1
    mov     x3, #1
    bl      SYM(mako_wssub_write_sub_resp)
    cbnz    x0, .Lwst_fail
    ldr     x19, [sp, #(1088 + JSON_W_LEN)]
    ADR_PAGE(x20, L_wst_exp_sub)
    ADD_PAGEOFF(x20, L_wst_exp_sub)
    ADR_PAGE(x21, L_wst_exp_sub_e)
    ADD_PAGEOFF(x21, L_wst_exp_sub_e)
    sub     x21, x21, x20
    cmp     x19, x21
    b.ne    .Lwst_fail
    add     x0, sp, #1120
    mov     x1, x20
    mov     x2, x19
    bl      SYM(mako_wssub_eq)
    cmp     x0, #1
    b.ne    .Lwst_fail

    /* 5. Encode eth_subscription push notification & wrap in RFC 6455 TEXT frame! */
    add     x0, sp, #1088
    add     x1, sp, #1120
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1088
    mov     x1, #1
    ADR_PAGE(x2, L_wst_hdr_res)
    ADD_PAGEOFF(x2, L_wst_hdr_res)
    mov     x3, #16
    bl      SYM(mako_wssub_write_notify)
    cbnz    x0, .Lwst_fail
    ldr     x19, [sp, #(1088 + JSON_W_LEN)]
    ADR_PAGE(x20, L_wst_exp_not)
    ADD_PAGEOFF(x20, L_wst_exp_not)
    ADR_PAGE(x21, L_wst_exp_not_e)
    ADD_PAGEOFF(x21, L_wst_exp_not_e)
    sub     x21, x21, x20
    cmp     x19, x21
    b.ne    .Lwst_fail
    add     x0, sp, #1120
    mov     x1, x20
    mov     x2, x19
    bl      SYM(mako_wssub_eq)
    cmp     x0, #1
    b.ne    .Lwst_fail

    /* Wrap notification into RFC 6455 TEXT frame and round-trip header parse */
    add     x0, sp, #1120
    mov     x1, x19
    add     x2, sp, #1376
    mov     x3, #272
    bl      SYM(mako_wssub_frame_text)
    cmp     x0, #0
    b.le    .Lwst_fail
    mov     x22, x0
    add     x0, sp, #1376
    mov     x1, x22
    add     x2, sp, #1648
    bl      SYM(mako_ws_parse_hdr)
    cmp     x0, #2
    b.ne    .Lwst_fail
    ldr     x8, [sp, #(1648 + WS_HDR_OPCODE)]
    cmp     x8, #WS_OP_TEXT
    b.ne    .Lwst_fail
    ldr     x8, [sp, #(1648 + WS_HDR_PAYLOAD_LEN)]
    cmp     x8, x19
    b.ne    .Lwst_fail

    /* 6. Unsubscribe (conn isolation check: wrong conn returns 0, right conn returns 1) */
    add     x0, sp, #48
    mov     x1, #20
    mov     x2, #1
    bl      SYM(mako_wssub_unsubscribe)
    cbnz    x0, .Lwst_fail

    add     x0, sp, #48
    mov     x1, #10
    mov     x2, #1
    bl      SYM(mako_wssub_unsubscribe)
    cmp     x0, #1
    b.ne    .Lwst_fail

    /* Write unsub response (true) */
    add     x0, sp, #1088
    add     x1, sp, #1120
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1088
    ADR_PAGE(x1, L_wst_id7)
    ADD_PAGEOFF(x1, L_wst_id7)
    mov     x2, #1
    mov     x3, #1
    bl      SYM(mako_wssub_write_unsub_resp)
    cbnz    x0, .Lwst_fail
    ldr     x19, [sp, #(1088 + JSON_W_LEN)]
    ADR_PAGE(x20, L_wst_exp_un1)
    ADD_PAGEOFF(x20, L_wst_exp_un1)
    ADR_PAGE(x21, L_wst_exp_un1_e)
    ADD_PAGEOFF(x21, L_wst_exp_un1_e)
    sub     x21, x21, x20
    cmp     x19, x21
    b.ne    .Lwst_fail

    /* 7. Drop conn 20 -> removes 2 remaining subs; active_cnt == 0 */
    add     x0, sp, #48
    mov     x1, #20
    bl      SYM(mako_wssub_drop_conn)
    cmp     x0, #2
    b.ne    .Lwst_fail
    ldr     x8, [sp, #(48 + WSSUB_REG_ACTIVE_CNT)]
    cbnz    x8, .Lwst_fail

    mov     x0, #0
    b       .Lwst_ret
.Lwst_fail:
    mov     x0, #-1
.Lwst_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #1760
    ret
FN_END mako_test_rpc_ws_pubsub
