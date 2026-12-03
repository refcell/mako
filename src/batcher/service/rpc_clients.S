/* Pure AArch64 ThrottlePusher and RollupNode JSON-RPC clients for the Base batcher.
 *
 * Matches base/base crates/batcher/service/src/{throttle.rs,rollup_node.rs}:
 *   - ThrottlePusher (mako_btp_*): publishes dynamic DA limits to block builders via
 *     `miner_setMaxDASize`, refreshes on a configurable interval (default 10s), detects
 *     fatal -32601 MethodNotFound (latching shutdown), and tracks applied/refused/transient.
 *   - RollupNode (mako_brn_*): selects active leader sequencer or shadow parity validator,
 *     encodes `optimism_syncStatus` requests, and decodes responses straight into a
 *     DerivationStatusSnapshot (`BSRC_SNAP_SAFE_L2` + `BSRC_SNAP_CURR_L1`). */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "service.inc"
#include "../source/source.inc"
#include "../../utilities/rpc/rpc_defs.inc"

SECTION_RODATA
L_btp_p1:       .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
L_btp_p2:       .ascii ",\"method\":\"miner_setMaxDASize\",\"params\":["
L_btp_p3:       .ascii "]}"
L_btp_true:     .ascii "true"
L_btp_false:    .ascii "false"

L_brn_p2:       .ascii ",\"method\":\"optimism_syncStatus\",\"params\":[]}"
L_brn_k_lsafe:  .ascii "local_safe_l2"
L_brn_k_safe:   .ascii "safe_l2"
L_brn_k_cl1:    .ascii "current_l1"
L_brn_k_hash:   .ascii "hash"
L_brn_k_num:    .ascii "number"
L_brn_k_ts:     .ascii "timestamp"

.text

/* ============================================================================
 * 1. ThrottlePusher (6 functions)
 * ============================================================================ */

/* 1. i64 mako_btp_init(ThrottlePusherState *st, u64 max_tx, u64 max_blk,
 *                      u64 refresh_ms, u64 now_ms) -> MAKO_OK. Leaf. */
FN_BEGIN mako_btp_init
    movz    x5, #BTP_DEFAULT_REFRESH_MS
    cmp     x3, #0
    csel    x3, x5, x3, eq
    mov     x6, #1
    stp     x1, x2, [x0, #BTP_MAX_TX_SIZE]
    stp     x3, x4, [x0, #BTP_REFRESH_INT]
    stp     x6, xzr, [x0, #BTP_DIRTY]
    stp     xzr, xzr, [x0, #BTP_APPLIED]
    stp     xzr, x6, [x0, #BTP_TRANSIENT]
    mov     x0, #MAKO_OK
    ret
FN_END mako_btp_init

/* 2. u64 mako_btp_publish(ThrottlePusherState *st, u64 max_tx, u64 max_blk)
 *      -> 1 if limits changed (DIRTY latched), else 0. Leaf. */
FN_BEGIN mako_btp_publish
    ldp     x3, x4, [x0, #BTP_MAX_TX_SIZE]
    eor     x5, x3, x1
    eor     x6, x4, x2
    orr     x5, x5, x6
    cbz     x5, .Lbtp_pub_same
    stp     x1, x2, [x0, #BTP_MAX_TX_SIZE]
    mov     x7, #1
    str     x7, [x0, #BTP_DIRTY]
    mov     x0, #1
    ret
.Lbtp_pub_same:
    mov     x0, #0
    ret
FN_END mako_btp_publish

/* 3. u64 mako_btp_needs_push(const ThrottlePusherState *st, u64 now_ms)
 *      -> 0 if FATAL latched; else 1 iff DIRTY != 0 || now_ms >= NEXT_PUSH. Leaf. */
FN_BEGIN mako_btp_needs_push
    ldr     x2, [x0, #BTP_FATAL]
    cbnz    x2, .Lbtp_np_no
    ldr     x3, [x0, #BTP_DIRTY]
    cbnz    x3, .Lbtp_np_yes
    ldr     x4, [x0, #BTP_NEXT_PUSH]
    cmp     x1, x4
    cset    x0, hs
    ret
.Lbtp_np_yes:
    mov     x0, #1
    ret
.Lbtp_np_no:
    mov     x0, #0
    ret
FN_END mako_btp_needs_push

/* 4. i64 mako_btp_build_req(ThrottlePusherState *st, u8 *out, u64 out_cap)
 *      -> encoded byte length (>= 0) or MAKO_ERR_BOUNDS.
 * Emits: {"jsonrpc":"2.0","id":<seq>,"method":"miner_setMaxDASize","params":["0x..","0x.."]} */
FN_BEGIN mako_btp_build_req
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* MakoJsonWriter at [sp, #64..87] (24 bytes) */
    mov     x19, x0                         /* st */
    mov     x20, x1                         /* out */
    mov     x21, x2                         /* out_cap */
    mov     x1, #BTP_SEQ_ID
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0                         /* seq_id */
    adds    x2, x22, #1
    csinv   x2, x2, xzr, cc                 /* sat_add(seq_id, 1) */
    mov     x0, x19
    mov     x1, #BTP_SEQ_ID
    bl      SYM(mako_channel_store_u64)
    mov     x0, x19
    mov     x1, #BTP_MAX_TX_SIZE
    bl      SYM(mako_channel_load_u64)
    mov     x23, x0                         /* max_tx */
    mov     x0, x19
    mov     x1, #BTP_MAX_BLK_SIZE
    bl      SYM(mako_channel_load_u64)
    mov     x24, x0                         /* max_blk */
    add     x0, sp, #64
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    ADR_PAGE(x1, L_btp_p1)
    ADD_PAGEOFF(x1, L_btp_p1)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbtp_br_err
    add     x0, sp, #64
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lbtp_br_err
    add     x0, sp, #64
    ADR_PAGE(x1, L_btp_p2)
    ADD_PAGEOFF(x1, L_btp_p2)
    mov     x2, #41
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbtp_br_err
    add     x0, sp, #64
    mov     x1, x23
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lbtp_br_err
    add     x0, sp, #64
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lbtp_br_err
    add     x0, sp, #64
    mov     x1, x24
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lbtp_br_err
    add     x0, sp, #64
    ADR_PAGE(x1, L_btp_p3)
    ADD_PAGEOFF(x1, L_btp_p3)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbtp_br_err
    ldr     x0, [sp, #64 + JSON_W_LEN]
    b       .Lbtp_br_ret
.Lbtp_br_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbtp_br_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_btp_build_req

/* 5. u64 mako_btp_apply_outcome(ThrottlePusherState *st, u64 outcome, u64 now_ms) -> outcome.
 * Updates NEXT_PUSH, DIRTY, FATAL (monotonic latch), and outcome counters. Leaf. */
FN_BEGIN mako_btp_apply_outcome
    ldr     x3, [x0, #BTP_REFRESH_INT]
    adds    x4, x2, x3
    csinv   x4, x4, xzr, cc                 /* sat_add(now, refresh_int) */
    str     x4, [x0, #BTP_NEXT_PUSH]
    cmp     x1, #BTP_RES_FATAL_UNSUP
    b.ne    .Lbtp_ao_not_fat
    mov     x5, #1
    str     x5, [x0, #BTP_FATAL]
    str     xzr, [x0, #BTP_DIRTY]
    mov     x0, x1
    ret
.Lbtp_ao_not_fat:
    cmp     x1, #BTP_RES_APPLIED
    b.ne    .Lbtp_ao_not_app
    str     xzr, [x0, #BTP_DIRTY]
    ldr     x5, [x0, #BTP_APPLIED]
    adds    x5, x5, #1
    csinv   x5, x5, xzr, cc
    str     x5, [x0, #BTP_APPLIED]
    mov     x0, x1
    ret
.Lbtp_ao_not_app:
    cmp     x1, #BTP_RES_REFUSED
    b.ne    .Lbtp_ao_trans
    str     xzr, [x0, #BTP_DIRTY]
    ldr     x5, [x0, #BTP_REFUSED]
    adds    x5, x5, #1
    csinv   x5, x5, xzr, cc
    str     x5, [x0, #BTP_REFUSED]
    mov     x0, x1
    ret
.Lbtp_ao_trans:
    ldr     x5, [x0, #BTP_TRANSIENT]
    adds    x5, x5, #1
    csinv   x5, x5, xzr, cc
    str     x5, [x0, #BTP_TRANSIENT]
    mov     x0, #BTP_RES_TRANSIENT
    ret
FN_END mako_btp_apply_outcome

/* 6. u64 mako_btp_classify_resp(ThrottlePusherState *st, const u8 *resp,
 *                               u64 resp_len, u64 now_ms) -> BTP_RES_*. */
FN_BEGIN mako_btp_classify_resp
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoRpcResp at [sp, #64..127] (64 bytes) */
    mov     x19, x0                         /* st */
    mov     x20, x1                         /* resp */
    mov     x21, x2                         /* resp_len */
    mov     x22, x3                         /* now_ms */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    bl      SYM(mako_json_skip_ws)
    mov     x1, x0
    mov     x0, x20
    mov     x2, x21
    add     x3, sp, #64
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lbtp_cr_trans
    ldr     x4, [sp, #64 + RPC_RESP_FLAGS]
    cmp     x4, #RPC_RESP_FLAG_ERR
    b.eq    .Lbtp_cr_err
    cmp     x4, #RPC_RESP_FLAG_OK
    b.ne    .Lbtp_cr_trans
    ldp     x5, x6, [sp, #64 + RPC_RESP_RESULT_OFF]
    cmp     x6, #4
    b.ne    .Lbtp_cr_chk_false
    add     x0, x20, x5
    ADR_PAGE(x1, L_btp_true)
    ADD_PAGEOFF(x1, L_btp_true)
    mov     x2, #4
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lbtp_cr_trans
    mov     x1, #BTP_RES_APPLIED
    b       .Lbtp_cr_apply
.Lbtp_cr_chk_false:
    cmp     x6, #5
    b.ne    .Lbtp_cr_trans
    add     x0, x20, x5
    ADR_PAGE(x1, L_btp_false)
    ADD_PAGEOFF(x1, L_btp_false)
    mov     x2, #5
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lbtp_cr_trans
    mov     x1, #BTP_RES_REFUSED
    b       .Lbtp_cr_apply
.Lbtp_cr_err:
    ldr     x5, [sp, #64 + RPC_RESP_ERR_CODE]
    movn    x6, #32600                      /* -32601 = RPC_ERR_METHOD_NOT_FOUND */
    cmp     x5, x6
    mov     x7, #BTP_RES_FATAL_UNSUP
    mov     x8, #BTP_RES_TRANSIENT
    csel    x1, x7, x8, eq
    b       .Lbtp_cr_apply
.Lbtp_cr_trans:
    mov     x1, #BTP_RES_TRANSIENT
.Lbtp_cr_apply:
    mov     x0, x19
    mov     x2, x22
    bl      SYM(mako_btp_apply_outcome)
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
FN_END mako_btp_classify_resp

/* ============================================================================
 * 2. RollupNode (8 functions)
 * ============================================================================ */

/* 7. i64 mako_brn_init(RollupNodeState *rn, u64 is_shadow) -> MAKO_OK. Leaf. */
FN_BEGIN mako_brn_init
    cmp     x1, #0
    cset    x2, ne                          /* BRN_MODE_VALIDATOR (1) or LEADER (0) */
    csetm   x3, ne                          /* BRN_TARGET_VALIDATOR (~0) or 0 */
    mov     x4, #1
    stp     x2, x3, [x0, #BRN_MODE]
    stp     xzr, xzr, [x0, #BRN_POLLS_OK]
    str     x4, [x0, #BRN_SEQ_ID]
    mov     x0, #MAKO_OK
    ret
FN_END mako_brn_init

/* 8. u64 mako_brn_select_target(RollupNodeState *rn, const SequencerSet *seq_set)
 *      -> BRN_TARGET_VALIDATOR (~0) in shadow mode, else seq_set->BSEQ_LEADER. Leaf. */
FN_BEGIN mako_brn_select_target
    ldr     x2, [x0, #BRN_MODE]
    ldr     x3, [x1, #BSEQ_LEADER]
    mov     x4, #-1                         /* BRN_TARGET_VALIDATOR */
    cmp     x2, #0
    csel    x3, x4, x3, ne
    str     x3, [x0, #BRN_ACTIVE_IDX]
    mov     x0, x3
    ret
FN_END mako_brn_select_target

/* 9. i64 mako_brn_build_sync_status_req(RollupNodeState *rn, u8 *out, u64 out_cap)
 *      -> encoded byte length (>= 0) or MAKO_ERR_BOUNDS.
 * Emits: {"jsonrpc":"2.0","id":<seq>,"method":"optimism_syncStatus","params":[]} */
FN_BEGIN mako_brn_build_sync_status_req
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* MakoJsonWriter at [sp, #48..71] (24 bytes) */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #BRN_SEQ_ID
    bl      SYM(mako_channel_load_u64)
    mov     x22, x0
    adds    x2, x22, #1
    csinv   x2, x2, xzr, cc
    mov     x0, x19
    mov     x1, #BRN_SEQ_ID
    bl      SYM(mako_channel_store_u64)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    ADR_PAGE(x1, L_btp_p1)
    ADD_PAGEOFF(x1, L_btp_p1)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbrn_br_err
    add     x0, sp, #48
    mov     x1, x22
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lbrn_br_err
    add     x0, sp, #48
    ADR_PAGE(x1, L_brn_p2)
    ADD_PAGEOFF(x1, L_brn_p2)
    mov     x2, #44
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lbrn_br_err
    ldr     x0, [sp, #48 + JSON_W_LEN]
    b       .Lbrn_br_ret
.Lbrn_br_err:
    mov     x0, #MAKO_ERR_BOUNDS
.Lbrn_br_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_brn_build_sync_status_req

/* 10. i64 mako_brn_hex_qty_to_u64(const u8 *src, u64 len, u64 *out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses 1..16 ASCII hex digits into u64. Leaf. */
FN_BEGIN mako_brn_hex_qty_to_u64
    cbz     x1, .Lbrn_hq_inv
    cmp     x1, #16
    b.hi    .Lbrn_hq_inv
    mov     x3, #0                          /* acc */
    mov     x4, #0                          /* i */
    mov     x10, #MAKO_ERR_INVALID
.Lbrn_hq_loop:
    cmp     x4, x1
    b.hs    .Lbrn_hq_ok
    ldrb    w5, [x0, x4]
    sub     x6, x5, #48
    orr     x7, x5, #0x20
    sub     x7, x7, #97
    add     x8, x7, #10
    cmp     x7, #6
    csel    x8, x8, x10, lo
    cmp     x6, #10
    csel    x9, x6, x8, lo
    tbnz    x9, #63, .Lbrn_hq_inv
    orr     x3, x9, x3, lsl #4
    add     x4, x4, #1
    b       .Lbrn_hq_loop
.Lbrn_hq_ok:
    str     x3, [x2]
    mov     x0, #MAKO_OK
    ret
.Lbrn_hq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brn_hex_qty_to_u64

/* 11. i64 mako_brn_parse_hex32_str(const u8 *val_ptr, u64 val_len, u8 out32[32])
 *       -> MAKO_OK or MAKO_ERR_INVALID. Expects quoted "\"0x<64 hex chars>\"". */
FN_BEGIN mako_brn_parse_hex32_str
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cmp     x1, #68
    b.ne    .Lbrn_h32_inv
    mov     x19, x0                         /* val_ptr */
    mov     x20, x1                         /* 68 */
    mov     x21, x2                         /* out32 */
    mov     x1, #0
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                         /* '"' */
    b.ne    .Lbrn_h32_inv
    mov     x0, x19
    mov     x1, #1
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #48                         /* '0' */
    b.ne    .Lbrn_h32_inv
    mov     x0, x19
    mov     x1, #2
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    orr     x0, x0, #0x20
    cmp     x0, #120                        /* 'x' or 'X' */
    b.ne    .Lbrn_h32_inv
    mov     x0, x19
    mov     x1, #67
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                         /* '"' */
    b.ne    .Lbrn_h32_inv
    mov     x0, x21
    add     x1, x19, #3
    mov     x2, #64
    bl      SYM(mako_hex_decode)
    cmp     x0, #32
    b.ne    .Lbrn_h32_inv
    mov     x0, #MAKO_OK
    b       .Lbrn_h32_ret
.Lbrn_h32_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbrn_h32_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_brn_parse_hex32_str

/* 12. i64 mako_brn_parse_u64_field(const u8 *val_ptr, u64 val_len, u64 *out_u64)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Accepts JSON decimal u64 or quoted "\"0x...\"". */
FN_BEGIN mako_brn_parse_u64_field
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    cbz     x1, .Lbrn_u64_inv
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #0
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                         /* '"' -> quoted hex quantity */
    b.eq    .Lbrn_u64_hex
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lbrn_u64_inv
    b       .Lbrn_u64_ret
.Lbrn_u64_hex:
    cmp     x20, #5
    b.lo    .Lbrn_u64_inv
    cmp     x20, #20
    b.hi    .Lbrn_u64_inv
    mov     x0, x19
    mov     x1, #1
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #48                         /* '0' */
    b.ne    .Lbrn_u64_inv
    mov     x0, x19
    mov     x1, #2
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    orr     x0, x0, #0x20
    cmp     x0, #120                        /* 'x' or 'X' */
    b.ne    .Lbrn_u64_inv
    mov     x0, x19
    sub     x1, x20, #1
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                         /* '"' */
    b.ne    .Lbrn_u64_inv
    add     x0, x19, #3
    sub     x1, x20, #4
    mov     x2, x21
    bl      SYM(mako_brn_hex_qty_to_u64)
    b       .Lbrn_u64_ret
.Lbrn_u64_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbrn_u64_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_brn_parse_u64_field

/* 13. i64 mako_brn_parse_block_info(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                   BlockInfo *out_blk) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_brn_parse_block_info
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=vo, [sp,#56]=vl, [sp,#64]=num_tmp, [sp,#72]=ts_tmp */
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* obj_off */
    mov     x21, x2                         /* buf_len */
    mov     x22, x3                         /* out_blk */
    /* Extract "hash" */
    ADR_PAGE(x3, L_brn_k_hash)
    ADD_PAGEOFF(x3, L_brn_k_hash)
    mov     x4, #4
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lbrn_bi_inv
    ldp     x8, x9, [sp, #48]
    add     x0, x19, x8
    mov     x1, x9
    mov     x2, x22                         /* out_blk + BSRC_BLK_HASH (0) */
    bl      SYM(mako_brn_parse_hex32_str)
    cbnz    x0, .Lbrn_bi_inv
    /* Extract "number" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_brn_k_num)
    ADD_PAGEOFF(x3, L_brn_k_num)
    mov     x4, #6
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lbrn_bi_inv
    ldp     x8, x9, [sp, #48]
    add     x0, x19, x8
    mov     x1, x9
    add     x2, sp, #64
    bl      SYM(mako_brn_parse_u64_field)
    cbnz    x0, .Lbrn_bi_inv
    mov     x0, x22
    mov     x1, #BSRC_BLK_NUM
    ldr     x2, [sp, #64]
    bl      SYM(mako_channel_store_u64)
    /* Extract "timestamp" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_brn_k_ts)
    ADD_PAGEOFF(x3, L_brn_k_ts)
    mov     x4, #9
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lbrn_bi_inv
    ldp     x8, x9, [sp, #48]
    add     x0, x19, x8
    mov     x1, x9
    add     x2, sp, #72
    bl      SYM(mako_brn_parse_u64_field)
    cbnz    x0, .Lbrn_bi_inv
    mov     x0, x22
    mov     x1, #BSRC_BLK_TS
    ldr     x2, [sp, #72]
    bl      SYM(mako_channel_store_u64)
    mov     x0, #MAKO_OK
    b       .Lbrn_bi_ret
.Lbrn_bi_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lbrn_bi_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_brn_parse_block_info

/* 14. i64 mako_brn_bump_poll(RollupNodeState *rn, u64 is_ok) -> MAKO_OK or MAKO_ERR_INVALID.
 * Saturating increment of POLLS_OK (is_ok != 0) or POLLS_ERR (is_ok == 0). Leaf. */
FN_BEGIN mako_brn_bump_poll
    cbz     x1, .Lbrn_bp_err
    ldr     x2, [x0, #BRN_POLLS_OK]
    adds    x2, x2, #1
    csinv   x2, x2, xzr, cc
    str     x2, [x0, #BRN_POLLS_OK]
    mov     x0, #MAKO_OK
    ret
.Lbrn_bp_err:
    ldr     x2, [x0, #BRN_POLLS_ERR]
    adds    x2, x2, #1
    csinv   x2, x2, xzr, cc
    str     x2, [x0, #BRN_POLLS_ERR]
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_brn_bump_poll

/* 14. i64 mako_brn_parse_sync_status(RollupNodeState *rn, const u8 *resp,
 *                                    u64 resp_len, DerivationStatusSnapshot *out_snap)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Updates POLLS_OK / POLLS_ERR. */
FN_BEGIN mako_brn_parse_sync_status
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..127]=MakoRpcResp, [sp,#128]=vo, [sp,#136]=vl */
    mov     x19, x0                         /* rn */
    mov     x20, x1                         /* resp */
    mov     x21, x2                         /* resp_len */
    mov     x22, x3                         /* out_snap */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    bl      SYM(mako_json_skip_ws)
    mov     x1, x0
    mov     x0, x20
    mov     x2, x21
    add     x3, sp, #64
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lbrn_ss_err
    ldr     x4, [sp, #64 + RPC_RESP_FLAGS]
    cmp     x4, #RPC_RESP_FLAG_OK
    b.ne    .Lbrn_ss_err
    ldr     x23, [sp, #64 + RPC_RESP_RESULT_OFF]
    /* Try "local_safe_l2" first, fall back to "safe_l2" */
    mov     x0, x20
    mov     x1, x23
    mov     x2, x21
    ADR_PAGE(x3, L_brn_k_lsafe)
    ADD_PAGEOFF(x3, L_brn_k_lsafe)
    mov     x4, #13
    add     x5, sp, #128
    add     x6, sp, #136
    bl      SYM(mako_json_obj_get)
    cbz     x0, .Lbrn_ss_parse_safe
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lbrn_ss_err
    mov     x0, x20
    mov     x1, x23
    mov     x2, x21
    ADR_PAGE(x3, L_brn_k_safe)
    ADD_PAGEOFF(x3, L_brn_k_safe)
    mov     x4, #7
    add     x5, sp, #128
    add     x6, sp, #136
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lbrn_ss_err
.Lbrn_ss_parse_safe:
    mov     x0, x20
    ldr     x1, [sp, #128]
    mov     x2, x21
    mov     x3, x22                         /* out_snap + BSRC_SNAP_SAFE_L2 (0) */
    bl      SYM(mako_brn_parse_block_info)
    cbnz    x0, .Lbrn_ss_err
    /* Extract "current_l1" */
    mov     x0, x20
    mov     x1, x23
    mov     x2, x21
    ADR_PAGE(x3, L_brn_k_cl1)
    ADD_PAGEOFF(x3, L_brn_k_cl1)
    mov     x4, #10
    add     x5, sp, #128
    add     x6, sp, #136
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lbrn_ss_err
    mov     x0, x20
    ldr     x1, [sp, #128]
    mov     x2, x21
    add     x3, x22, #BSRC_SNAP_CURR_L1
    bl      SYM(mako_brn_parse_block_info)
    cbnz    x0, .Lbrn_ss_err
    mov     x0, x19
    mov     x1, #1
    bl      SYM(mako_brn_bump_poll)
    b       .Lbrn_ss_ret
.Lbrn_ss_err:
    mov     x0, x19
    mov     x1, #0
    bl      SYM(mako_brn_bump_poll)
.Lbrn_ss_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_brn_parse_sync_status
