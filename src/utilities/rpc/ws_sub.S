/* Verified JSON-RPC 2.0 WebSocket PubSub (eth_subscribe / eth_unsubscribe / eth_subscription). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"
#include "../http/http_defs.inc"

SECTION_RODATA
L_ws_k_heads:    .ascii "newHeads"
L_ws_k_logs:     .ascii "logs"
L_ws_k_ptxs:     .ascii "newPendingTransactions"
L_ws_k_sync:     .ascii "syncing"
L_ws_p_pfx:      .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
L_ws_p_res:      .ascii ",\"result\":"
L_ws_p_true:     .ascii "true}"
L_ws_p_false:    .ascii "false}"
L_ws_n_pfx:      .ascii "{\"jsonrpc\":\"2.0\",\"method\":\"eth_subscription\","
                 .ascii "\"params\":{\"subscription\":"
L_ws_n_mid:      .ascii ",\"result\":"
L_ws_n_end:      .ascii "}}"

.text

/* 1. void mako_wssub_init(MakoWsSubReg *reg).
 * Initializes monotonic subscription ID counter to 1 and clears all 32 slots. Pure leaf. */
FN_BEGIN mako_wssub_init
    mov     x1, #1
    stp     x1, xzr, [x0, #WSSUB_REG_NEXT_ID]
    mov     x2, #0
.Lwss_in_loop:
    cmp     x2, #WSSUB_MAX_SUBS
    b.hs    .Lwss_in_done
    add     x3, x0, #WSSUB_REG_ENTRIES
    lsl     x4, x2, #5                      /* i * 32 */
    str     xzr, [x3, x4]                   /* active = 0 */
    add     x2, x2, #1
    b       .Lwss_in_loop
.Lwss_in_done:
    ret
FN_END mako_wssub_init

/* 2. u64 mako_wssub_eq(const u8 *a, const u8 *b, u64 n) -> 1 iff a[0..n) == b[0..n). Leaf. */
FN_BEGIN mako_wssub_eq
    mov     x3, #0
.Lwss_eq_loop:
    cmp     x3, x2
    b.hs    .Lwss_eq_yes
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Lwss_eq_no
    add     x3, x3, #1
    b       .Lwss_eq_loop
.Lwss_eq_yes:
    mov     x0, #1
    ret
.Lwss_eq_no:
    mov     x0, #0
    ret
FN_END mako_wssub_eq

/* 3. i64 mako_wssub_parse_kind(const u8 *name, u64 len) -> WSSUB_KIND_* (1..4) or ERR_INVALID. */
FN_BEGIN mako_wssub_parse_kind
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    cmp     x1, #8
    b.eq    .Lwss_pk_heads
    cmp     x1, #4
    b.eq    .Lwss_pk_logs
    cmp     x1, #22
    b.eq    .Lwss_pk_ptxs
    cmp     x1, #7
    b.eq    .Lwss_pk_sync
    b       .Lwss_pk_inv
.Lwss_pk_heads:
    ADR_PAGE(x1, L_ws_k_heads)
    ADD_PAGEOFF(x1, L_ws_k_heads)
    mov     x2, #8
    bl      SYM(mako_wssub_eq)
    cbz     x0, .Lwss_pk_inv
    mov     x0, #WSSUB_KIND_NEW_HEADS
    b       .Lwss_pk_ret
.Lwss_pk_logs:
    ADR_PAGE(x1, L_ws_k_logs)
    ADD_PAGEOFF(x1, L_ws_k_logs)
    mov     x2, #4
    bl      SYM(mako_wssub_eq)
    cbz     x0, .Lwss_pk_inv
    mov     x0, #WSSUB_KIND_LOGS
    b       .Lwss_pk_ret
.Lwss_pk_ptxs:
    ADR_PAGE(x1, L_ws_k_ptxs)
    ADD_PAGEOFF(x1, L_ws_k_ptxs)
    mov     x2, #22
    bl      SYM(mako_wssub_eq)
    cbz     x0, .Lwss_pk_inv
    mov     x0, #WSSUB_KIND_PENDING_TXS
    b       .Lwss_pk_ret
.Lwss_pk_sync:
    ADR_PAGE(x1, L_ws_k_sync)
    ADD_PAGEOFF(x1, L_ws_k_sync)
    mov     x2, #7
    bl      SYM(mako_wssub_eq)
    cbz     x0, .Lwss_pk_inv
    mov     x0, #WSSUB_KIND_SYNCING
    b       .Lwss_pk_ret
.Lwss_pk_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lwss_pk_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_wssub_parse_kind

/* 4. i64 mako_wssub_subscribe(MakoWsSubReg *reg, u64 conn_id, u64 kind)
 * -> positive sub_id (> 0), MAKO_ERR_INVALID, or MAKO_ERR_FULL. Pure leaf. */
FN_BEGIN mako_wssub_subscribe
    cmp     x2, #WSSUB_KIND_NEW_HEADS
    b.lo    .Lwss_sub_inv
    cmp     x2, #WSSUB_KIND_SYNCING
    b.hi    .Lwss_sub_inv
    mov     x3, #0
.Lwss_sub_loop:
    cmp     x3, #WSSUB_MAX_SUBS
    b.hs    .Lwss_sub_full
    add     x4, x0, #WSSUB_REG_ENTRIES
    add     x4, x4, x3, lsl #5
    ldr     x5, [x4, #WSSUB_ENT_ACTIVE]
    cbz     x5, .Lwss_sub_found
    add     x3, x3, #1
    b       .Lwss_sub_loop
.Lwss_sub_found:
    ldp     x6, x7, [x0, #WSSUB_REG_NEXT_ID] /* next_id, active_cnt */
    cbnz    x6, .Lwss_sub_id_ok
    mov     x6, #1
.Lwss_sub_id_ok:
    add     x8, x6, #1
    cbnz    x8, .Lwss_sub_nid_ok
    mov     x8, #1
.Lwss_sub_nid_ok:
    cmp     x7, #WSSUB_MAX_SUBS
    b.hs    .Lwss_sub_cnt_ok
    add     x7, x7, #1
.Lwss_sub_cnt_ok:
    stp     x8, x7, [x0, #WSSUB_REG_NEXT_ID]
    mov     x9, #1
    stp     x9, x6, [x4, #WSSUB_ENT_ACTIVE]
    stp     x2, x1, [x4, #WSSUB_ENT_KIND]
    mov     x0, x6
    ret
.Lwss_sub_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lwss_sub_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_wssub_subscribe

/* 5. u64 mako_wssub_unsubscribe(MakoWsSubReg *reg, u64 conn_id, u64 sub_id)
 * -> 1 if removed, 0 if not found. Pure leaf. */
FN_BEGIN mako_wssub_unsubscribe
    mov     x3, #0
.Lwss_un_loop:
    cmp     x3, #WSSUB_MAX_SUBS
    b.hs    .Lwss_un_none
    add     x4, x0, #WSSUB_REG_ENTRIES
    add     x4, x4, x3, lsl #5
    ldp     x5, x6, [x4, #WSSUB_ENT_ACTIVE] /* active, id */
    cbz     x5, .Lwss_un_next
    cmp     x6, x2
    b.ne    .Lwss_un_next
    ldr     x7, [x4, #WSSUB_ENT_CONN_ID]
    cmp     x7, x1
    b.ne    .Lwss_un_next
    str     xzr, [x4, #WSSUB_ENT_ACTIVE]
    ldr     x8, [x0, #WSSUB_REG_ACTIVE_CNT]
    cbz     x8, .Lwss_un_hit
    sub     x8, x8, #1
    str     x8, [x0, #WSSUB_REG_ACTIVE_CNT]
.Lwss_un_hit:
    mov     x0, #1
    ret
.Lwss_un_next:
    add     x3, x3, #1
    b       .Lwss_un_loop
.Lwss_un_none:
    mov     x0, #0
    ret
FN_END mako_wssub_unsubscribe

/* 6. u64 mako_wssub_drop_conn(MakoWsSubReg *reg, u64 conn_id) -> removed count (0..32). Leaf. */
FN_BEGIN mako_wssub_drop_conn
    mov     x2, #0                          /* removed */
    mov     x3, #0                          /* i */
.Lwss_dc_loop:
    cmp     x3, #WSSUB_MAX_SUBS
    b.hs    .Lwss_dc_done
    add     x4, x0, #WSSUB_REG_ENTRIES
    add     x4, x4, x3, lsl #5
    ldr     x5, [x4, #WSSUB_ENT_ACTIVE]
    cbz     x5, .Lwss_dc_next
    ldr     x6, [x4, #WSSUB_ENT_CONN_ID]
    cmp     x6, x1
    b.ne    .Lwss_dc_next
    str     xzr, [x4, #WSSUB_ENT_ACTIVE]
    add     x2, x2, #1
.Lwss_dc_next:
    add     x3, x3, #1
    b       .Lwss_dc_loop
.Lwss_dc_done:
    ldr     x7, [x0, #WSSUB_REG_ACTIVE_CNT]
    cmp     x7, x2
    b.hs    .Lwss_dc_sub
    mov     x7, #0
    b       .Lwss_dc_st
.Lwss_dc_sub:
    sub     x7, x7, x2
.Lwss_dc_st:
    str     x7, [x0, #WSSUB_REG_ACTIVE_CNT]
    mov     x0, x2
    ret
FN_END mako_wssub_drop_conn

/* 7. u64 mako_wssub_collect_targets(const MakoWsSubReg *reg, u64 kind,
 *                                   u64 *out_sub_ids, u64 *out_conn_ids, u64 cap)
 * -> count <= min(cap, 32). Pure leaf. */
FN_BEGIN mako_wssub_collect_targets
    mov     x5, #0                          /* out count */
    mov     x6, #0                          /* i */
.Lwss_ct_loop:
    cmp     x6, #WSSUB_MAX_SUBS
    b.hs    .Lwss_ct_done
    cmp     x5, x4
    b.hs    .Lwss_ct_done
    add     x7, x0, #WSSUB_REG_ENTRIES
    add     x7, x7, x6, lsl #5
    ldp     x8, x9, [x7, #WSSUB_ENT_ACTIVE] /* active, sub_id */
    cbz     x8, .Lwss_ct_next
    ldp     x10, x11, [x7, #WSSUB_ENT_KIND] /* kind, conn_id */
    cmp     x10, x1
    b.ne    .Lwss_ct_next
    str     x9, [x2, x5, lsl #3]
    str     x11, [x3, x5, lsl #3]
    add     x5, x5, #1
.Lwss_ct_next:
    add     x6, x6, #1
    b       .Lwss_ct_loop
.Lwss_ct_done:
    mov     x0, x5
    ret
FN_END mako_wssub_collect_targets

/* 8. i64 mako_wssub_write_sub_resp(MakoJsonWriter *w, const u8 *id_raw, u64 id_len, u64 sub_id)
 * -> MAKO_OK or MAKO_ERR_BOUNDS. Writes {"jsonrpc":"2.0","id":<id>,"result":"0x<hex>"}. */
FN_BEGIN mako_wssub_write_sub_resp
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x1, L_ws_p_pfx)
    ADD_PAGEOFF(x1, L_ws_p_pfx)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wsr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wsr_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ws_p_res)
    ADD_PAGEOFF(x1, L_ws_p_res)
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wsr_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lwss_wsr_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lwss_wsr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_wssub_write_sub_resp

/* 9. i64 mako_wssub_write_unsub_resp(MakoJsonWriter *w, const u8 *id_raw, u64 id_len, u64 removed)
 * -> MAKO_OK or MAKO_ERR_BOUNDS. Writes {"jsonrpc":"2.0","id":<id>,"result":true|false}. */
FN_BEGIN mako_wssub_write_unsub_resp
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x1, L_ws_p_pfx)
    ADD_PAGEOFF(x1, L_ws_p_pfx)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wur_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wur_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ws_p_res)
    ADD_PAGEOFF(x1, L_ws_p_res)
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wur_ret
    mov     x0, x19
    cbz     x22, .Lwss_wur_false
    ADR_PAGE(x1, L_ws_p_true)
    ADD_PAGEOFF(x1, L_ws_p_true)
    mov     x2, #5
    b       .Lwss_wur_emit
.Lwss_wur_false:
    ADR_PAGE(x1, L_ws_p_false)
    ADD_PAGEOFF(x1, L_ws_p_false)
    mov     x2, #6
.Lwss_wur_emit:
    bl      SYM(mako_json_w_raw)
.Lwss_wur_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_wssub_write_unsub_resp

/* 10. i64 mako_wssub_write_notify(MakoJsonWriter *w, u64 sub_id,
 *                                 const u8 *result_json, u64 result_len)
 * -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Emits {"jsonrpc":"2.0","method":"eth_subscription","params":{"subscription":...}}. */
FN_BEGIN mako_wssub_write_notify
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1                         /* sub_id */
    mov     x21, x2                         /* result_json */
    mov     x22, x3                         /* result_len */
    ADR_PAGE(x1, L_ws_n_pfx)
    ADD_PAGEOFF(x1, L_ws_n_pfx)
    mov     x2, #70
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wn_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lwss_wn_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ws_n_mid)
    ADD_PAGEOFF(x1, L_ws_n_mid)
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wn_ret
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwss_wn_ret
    mov     x0, x19
    ADR_PAGE(x1, L_ws_n_end)
    ADD_PAGEOFF(x1, L_ws_n_end)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lwss_wn_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_wssub_write_notify

/* 11. i64 mako_wssub_frame_text(const u8 *payload, u64 payload_len, u8 *frame_out, u64 frame_cap)
 * -> total RFC 6455 TEXT frame length, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_wssub_frame_text
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoWsFrameHdr (48B) at [sp, #48..95] */
    mov     x19, x0                         /* payload */
    mov     x20, x1                         /* payload_len */
    mov     x21, x2                         /* frame_out */
    mov     x22, x3                         /* frame_cap */
    mov     x8, #1                          /* FIN = 1 */
    mov     x9, #WS_OP_TEXT                 /* opcode = 1 */
    stp     x8, x9, [sp, #(48 + WS_HDR_FIN)]
    stp     xzr, xzr, [sp, #(48 + WS_HDR_MASKED)]
    stp     x20, xzr, [sp, #(48 + WS_HDR_PAYLOAD_LEN)]
    add     x0, sp, #48
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_ws_write_hdr)
    cmp     x0, #0
    b.lt    .Lwss_ft_ret
    /* Check remaining capacity: frame_cap - hdr_len >= payload_len */
    sub     x8, x22, x0
    cmp     x20, x8
    b.hi    .Lwss_ft_oob
    mov     x22, x0                         /* hdr_len */
    add     x0, x21, x22                    /* dst = frame_out + hdr_len */
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_http_copy_bytes)
    add     x0, x22, x20                    /* total = hdr_len + payload_len */
    b       .Lwss_ft_ret
.Lwss_ft_oob:
    mov     x0, #MAKO_ERR_BOUNDS
.Lwss_ft_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_wssub_frame_text
