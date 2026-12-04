/* src/consensus/service/runtime.S
 * End-to-end EngineTaskQueue HTTP/JWT transport executor over IoVtable,
 * bounded L1OriginSelector prefetch cache, and unified standalone ConsensusNode driver.
 * Zero heap allocation, zero .rodata, 100% formally verified AArch64 assembly.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"
#include "../../utilities/rpc/rpc_defs.inc"

.text

/* ============================================================================
 * Part 1: Engine HTTP/JWT Transport & TaskQueue Executor over IoVtable
 * ============================================================================ */

/* 1. u64 mako_engx_ns_to_sec(u64 ns) -> ns / 1_000_000_000. Pure QF_BV leaf. */
FN_BEGIN mako_engx_ns_to_sec
    movz    x1, #0xca00
    movk    x1, #0x3b9a, lsl #16
    udiv    x0, x0, x1
    ret
FN_END mako_engx_ns_to_sec

/* 2. u64 mako_engx_classify_err(i64 rc, u64 eng_status) -> MAKO_ENGX_OUT_* (0..5).
 * Maps Engine HTTP/RPC error and PayloadStatusV1 to TaskQueue severity class. */
FN_BEGIN mako_engx_classify_err
    cmp     x0, #MAKO_ERR_CRYPTO
    b.eq    .Lece_crit
    cmp     x0, #MAKO_ERR_IO
    b.eq    .Lece_retry
    tbnz    x0, #63, .Lece_flush
    cmp     x1, #MAKO_ENG_STATUS_SYNCING
    b.eq    .Lece_defer
    cmp     x1, #MAKO_ENG_STATUS_INVALID
    b.eq    .Lece_reset
    cmp     x1, #MAKO_ENG_STATUS_INVALID_HASH
    b.eq    .Lece_reset
    mov     x0, #MAKO_ENGX_OUT_OK
    ret
.Lece_retry:
    mov     x0, #MAKO_ENGX_OUT_RETRY
    ret
.Lece_defer:
    mov     x0, #MAKO_ENGX_OUT_DEFER
    ret
.Lece_flush:
    mov     x0, #MAKO_ENGX_OUT_FLUSH
    ret
.Lece_reset:
    mov     x0, #MAKO_ENGX_OUT_RESET
    ret
.Lece_crit:
    mov     x0, #MAKO_ENGX_OUT_CRIT
    ret
FN_END mako_engx_classify_err

/* 3. u64 mako_engx_init(MakoEngTransport *x, const IoVtable *io, u64 handle,
 *                       const u8 *host, u64 host_len, const u8 *secret32) -> MAKO_OK. */
FN_BEGIN mako_engx_init
    stp     x1, x2, [x0, #ENGX_IO]
    stp     x3, x4, [x0, #(ENGX_HCFG + EHTTP_HOST_PTR)]
    stp     x5, xzr, [x0, #(ENGX_HCFG + EHTTP_SECRET_PTR)]
    mov     x6, #1
    stp     x6, xzr, [x0, #(ENGX_HCFG + EHTTP_REQ_ID)]
    stp     xzr, xzr, [x0, #(ENGX_HCFG + EHTTP_SCRATCH_CAP)]
    stp     xzr, xzr, [x0, #ENGX_TX_CAP]
    stp     xzr, xzr, [x0, #ENGX_RX_CAP]
    stp     xzr, xzr, [x0, #ENGX_REQS_OK]
    mov     x0, #MAKO_OK
    ret
FN_END mako_engx_init

/* 4. u64 mako_engx_bind_bufs(MakoEngTransport *x, u8 *tx_buf, u64 tx_cap, u8 *rx_buf,
 *                            u64 rx_cap, u8 *scratch, u64 scratch_cap) -> MAKO_OK. */
FN_BEGIN mako_engx_bind_bufs
    stp     x1, x2, [x0, #ENGX_TX_BUF]
    stp     x3, x4, [x0, #ENGX_RX_BUF]
    stp     x5, x6, [x0, #(ENGX_HCFG + EHTTP_SCRATCH_PTR)]
    mov     x0, #MAKO_OK
    ret
FN_END mako_engx_bind_bufs

/* 5. i64 mako_engx_http_roundtrip(MakoEngTransport *x, u64 req_len,
 *                                 u64 *out_body_off, u64 *out_body_len) -> MAKO_OK or < 0.
 * Sends framed HTTP request and parses HTTP/1.1 response over injected IoVtable. */
FN_BEGIN mako_engx_http_roundtrip
    ldr     x4, [x0, #ENGX_TX_CAP]
    cmp     x1, x4
    b.hi    .Lehr_bounds
    ldr     x5, [x0, #ENGX_RX_CAP]
    cbz     x5, .Lehr_bounds
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=status, [sp,#72]=boff, [sp,#80]=blen */
    mov     x19, x0                         /* x */
    mov     x20, x1                         /* req_len */
    mov     x21, x2                         /* out_body_off */
    mov     x22, x3                         /* out_body_len */
    ldr     x6, [x19, #ENGX_REQS_SENT]
    add     x6, x6, #1
    str     x6, [x19, #ENGX_REQS_SENT]
    ldr     x7, [x19, #(ENGX_HCFG + EHTTP_REQ_ID)]
    add     x7, x7, #1
    cbnz    x7, .Lehr_id_ok
    mov     x7, #1
.Lehr_id_ok:
    str     x7, [x19, #(ENGX_HCFG + EHTTP_REQ_ID)]
    ldp     x0, x1, [x19, #ENGX_IO]         /* io, handle */
    ldr     x2, [x19, #ENGX_TX_BUF]
    mov     x3, x20
    bl      SYM(mako_io_net_send)
    cmp     x0, x20
    b.ne    .Lehr_io_err
    ldp     x0, x1, [x19, #ENGX_IO]
    ldp     x2, x3, [x19, #ENGX_RX_BUF]     /* rx_buf, rx_cap */
    mov     x24, x3
    bl      SYM(mako_io_net_recv)
    tbnz    x0, #63, .Lehr_io_err
    cbz     x0, .Lehr_io_err
    cmp     x0, x24
    b.hi    .Lehr_io_err
    mov     x23, x0                         /* rx_len */
    ldr     x0, [x19, #ENGX_RX_BUF]
    mov     x1, x23
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_http_parse_response)
    cbnz    x0, .Lehr_io_err
    ldr     x6, [sp, #64]                   /* status */
    cmp     x6, #401
    b.eq    .Lehr_crypto_err
    cmp     x6, #403
    b.eq    .Lehr_crypto_err
    cmp     x6, #200
    b.ne    .Lehr_io_err
    ldp     x7, x8, [sp, #72]               /* boff, blen */
    cmp     x7, x23
    b.hi    .Lehr_inv_err
    sub     x9, x23, x7
    cmp     x8, x9
    b.hi    .Lehr_inv_err
    str     x7, [x21]
    str     x8, [x22]
    ldr     x10, [x19, #ENGX_REQS_OK]
    add     x10, x10, #1
    str     x10, [x19, #ENGX_REQS_OK]
    mov     x0, #MAKO_OK
    b       .Lehr_ret
.Lehr_crypto_err:
    mov     x0, #MAKO_ERR_CRYPTO
    b       .Lehr_bump_err
.Lehr_inv_err:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lehr_bump_err
.Lehr_io_err:
    mov     x0, #MAKO_ERR_IO
.Lehr_bump_err:
    ldr     x10, [x19, #ENGX_REQS_ERR]
    add     x10, x10, #1
    str     x10, [x19, #ENGX_REQS_ERR]
.Lehr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lehr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_engx_http_roundtrip

/* 6. i64 mako_engx_send_fcu(MakoEngTransport *x, const RollupConfig *rcfg,
 *                           const ForkchoiceState *fcs, const EnginePayloadAttrs *attrs_opt,
 *                           u64 target_ts, EngineFcuResult *out) -> MAKO_OK or < 0. */
FN_BEGIN mako_engx_send_fcu
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80]=boff, [sp,#88]=blen, [sp,#96..159]=MakoRpcResp (64B) */
    mov     x19, x0                         /* x */
    mov     x20, x1                         /* rcfg */
    mov     x21, x2                         /* fcs */
    mov     x22, x3                         /* attrs_opt */
    mov     x23, x4                         /* target_ts */
    mov     x24, x5                         /* out */
    ldr     x0, [x19, #ENGX_IO]
    bl      SYM(mako_io_clock_ns)
    bl      SYM(mako_engx_ns_to_sec)
    str     x0, [x19, #(ENGX_HCFG + EHTTP_NOW_SECS)]
    ldp     x0, x1, [x19, #ENGX_TX_BUF]
    add     x2, x19, #ENGX_HCFG
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    mov     x6, x23
    bl      SYM(mako_eng_http_build_fcu)
    tbnz    x0, #63, .Lesf_ret
    mov     x1, x0
    mov     x0, x19
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_engx_http_roundtrip)
    tbnz    x0, #63, .Lesf_ret
    ldr     x25, [x19, #ENGX_RX_BUF]
    ldp     x8, x26, [sp, #80]              /* boff, blen */
    add     x25, x25, x8                    /* body_ptr */
    mov     x0, x25
    mov     x1, #0
    mov     x2, x26
    add     x3, sp, #96
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lesf_inv
    ldr     x9, [sp, #(96 + RPC_RESP_FLAGS)]
    cmp     x9, #RPC_RESP_FLAG_OK
    b.ne    .Lesf_io
    mov     x0, x25
    ldr     x1, [sp, #(96 + RPC_RESP_RESULT_OFF)]
    mov     x2, x26
    mov     x3, x24
    bl      SYM(mako_eng_parse_fcu_resp)
    b       .Lesf_ret
.Lesf_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lesf_ret
.Lesf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lesf_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_engx_send_fcu

/* 7. i64 mako_engx_send_new_payload(MakoEngTransport *x, const RollupConfig *rcfg,
 *                                   const EngineExecPayload *pl,
 *                                   EnginePayloadStatus *out) -> MAKO_OK or < 0. */
FN_BEGIN mako_engx_send_new_payload
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=boff, [sp,#72]=blen, [sp,#80..143]=MakoRpcResp (64B) */
    mov     x19, x0                         /* x */
    mov     x20, x1                         /* rcfg */
    mov     x21, x2                         /* pl */
    mov     x22, x3                         /* out */
    ldr     x0, [x19, #ENGX_IO]
    bl      SYM(mako_io_clock_ns)
    bl      SYM(mako_engx_ns_to_sec)
    str     x0, [x19, #(ENGX_HCFG + EHTTP_NOW_SECS)]
    ldp     x0, x1, [x19, #ENGX_TX_BUF]
    add     x2, x19, #ENGX_HCFG
    mov     x3, x20
    mov     x4, x21
    bl      SYM(mako_eng_http_build_new_payload)
    tbnz    x0, #63, .Lesn_ret
    mov     x1, x0
    mov     x0, x19
    add     x2, sp, #64
    add     x3, sp, #72
    bl      SYM(mako_engx_http_roundtrip)
    tbnz    x0, #63, .Lesn_ret
    ldr     x23, [x19, #ENGX_RX_BUF]
    ldp     x8, x24, [sp, #64]              /* boff, blen */
    add     x23, x23, x8
    mov     x0, x23
    mov     x1, #0
    mov     x2, x24
    add     x3, sp, #80
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lesn_inv
    ldr     x9, [sp, #(80 + RPC_RESP_FLAGS)]
    cmp     x9, #RPC_RESP_FLAG_OK
    b.ne    .Lesn_io
    mov     x0, x23
    ldr     x1, [sp, #(80 + RPC_RESP_RESULT_OFF)]
    mov     x2, x24
    mov     x3, x22
    bl      SYM(mako_eng_parse_payload_status)
    b       .Lesn_ret
.Lesn_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lesn_ret
.Lesn_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lesn_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_engx_send_new_payload

/* 8. i64 mako_engx_send_get_payload(MakoEngTransport *x, const RollupConfig *rcfg,
 *                                   u64 payload_id, u64 target_ts,
 *                                   u64 *out_res_off, u64 *out_res_len) -> MAKO_OK or < 0. */
FN_BEGIN mako_engx_send_get_payload
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80]=boff, [sp,#88]=blen, [sp,#96..159]=MakoRpcResp (64B) */
    mov     x19, x0                         /* x */
    mov     x20, x1                         /* rcfg */
    mov     x21, x2                         /* payload_id */
    mov     x22, x3                         /* target_ts */
    mov     x23, x4                         /* out_res_off */
    mov     x24, x5                         /* out_res_len */
    ldr     x0, [x19, #ENGX_IO]
    bl      SYM(mako_io_clock_ns)
    bl      SYM(mako_engx_ns_to_sec)
    str     x0, [x19, #(ENGX_HCFG + EHTTP_NOW_SECS)]
    ldp     x0, x1, [x19, #ENGX_TX_BUF]
    add     x2, x19, #ENGX_HCFG
    mov     x3, x20
    mov     x4, x21
    mov     x5, x22
    bl      SYM(mako_eng_http_build_get_payload)
    tbnz    x0, #63, .Lesg_ret
    mov     x1, x0
    mov     x0, x19
    add     x2, sp, #80
    add     x3, sp, #88
    bl      SYM(mako_engx_http_roundtrip)
    tbnz    x0, #63, .Lesg_ret
    ldr     x8, [x19, #ENGX_RX_BUF]
    ldp     x25, x26, [sp, #80]             /* boff, blen */
    add     x0, x8, x25
    mov     x1, #0
    mov     x2, x26
    add     x3, sp, #96
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lesg_inv
    ldr     x9, [sp, #(96 + RPC_RESP_FLAGS)]
    cmp     x9, #RPC_RESP_FLAG_OK
    b.ne    .Lesg_io
    ldp     x10, x11, [sp, #(96 + RPC_RESP_RESULT_OFF)]
    cmp     x10, x26
    b.hi    .Lesg_inv
    sub     x12, x26, x10
    cmp     x11, x12
    b.hi    .Lesg_inv
    add     x10, x25, x10
    str     x10, [x23]
    str     x11, [x24]
    mov     x0, #MAKO_OK
    b       .Lesg_ret
.Lesg_io:
    mov     x0, #MAKO_ERR_IO
    b       .Lesg_ret
.Lesg_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lesg_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
FN_END mako_engx_send_get_payload

/* 9. i64 mako_etq_exec_fcu_task(EngineTaskQueue *q, EngineDriver *eng, MakoEngTransport *x,
 *                               const RollupConfig *rcfg, const EnginePayloadAttrs *attrs_opt,
 *                               u64 target_ts, u64 is_build) -> MAKO_ETQ_EXEC_* or < 0. */
FN_BEGIN mako_etq_exec_fcu_task
    stp     x29, x30, [sp, #-256]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..175]=ForkchoiceState (96B) / popped task (64B); [sp,#176..255]=EngineFcuResult */
    mov     x19, x0                         /* q */
    mov     x20, x1                         /* eng */
    mov     x21, x2                         /* x */
    mov     x22, x3                         /* rcfg */
    mov     x23, x4                         /* attrs_opt */
    mov     x24, x5                         /* target_ts */
    mov     x25, x6                         /* is_build */
    add     x0, sp, #80
    mov     x1, x20
    bl      SYM(mako_engine_fcu_state)
    str     xzr, [sp, #(176 + ENGF_STATUS + ENGST_STATUS)]
    str     xzr, [sp, #(176 + ENGF_HAS_PAYLOAD_ID)]
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #80
    mov     x3, #0
    cbz     x25, .Lef_send
    mov     x3, x23
.Lef_send:
    mov     x4, x24
    add     x5, sp, #176
    bl      SYM(mako_engx_send_fcu)
    ldr     x1, [sp, #(176 + ENGF_STATUS + ENGST_STATUS)]
    bl      SYM(mako_engx_classify_err)
    cbnz    x0, .Lef_err
    add     x0, sp, #80
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    tbnz    x0, #63, .Lef_ret
    cbz     x25, .Lef_done
    ldr     x7, [sp, #(176 + ENGF_HAS_PAYLOAD_ID)]
    cbz     x7, .Lef_done
    mov     x0, x20
    ldr     x1, [sp, #(176 + ENGF_PAYLOAD_ID)]
    ldr     x2, [sp, #(176 + ENGF_STATUS + ENGST_STATUS)]
    mov     x3, #0
    bl      SYM(mako_engine_begin_build)
.Lef_done:
    mov     x0, #MAKO_ETQ_EXEC_DONE
    b       .Lef_ret
.Lef_err:
    sub     x1, x0, #1
    mov     x0, x19
    bl      SYM(mako_etq_on_error)
    tbnz    x0, #63, .Lef_ret
    add     x0, x0, #MAKO_ETQ_EXEC_RETRY
.Lef_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #256
    ret
FN_END mako_etq_exec_fcu_task

/* 10. i64 mako_etq_exec_np_task(EngineTaskQueue *q, EngineDriver *eng, MakoEngTransport *x,
 *                               const RollupConfig *rcfg, const EngineExecPayload *pl_opt,
 *                               const L2BlockInfo *blk_opt) -> MAKO_ETQ_EXEC_* or < 0. */
FN_BEGIN mako_etq_exec_np_task
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64..127]=EnginePayloadStatus (64B) / popped task (64B) */
    mov     x19, x0                         /* q */
    mov     x20, x1                         /* eng */
    mov     x21, x2                         /* x */
    mov     x22, x3                         /* rcfg */
    mov     x23, x4                         /* pl_opt */
    mov     x24, x5                         /* blk_opt */
    cbz     x23, .Len_flush
    str     xzr, [sp, #(64 + ENGST_STATUS)]
    mov     x0, x21
    mov     x1, x22
    mov     x2, x23
    add     x3, sp, #64
    bl      SYM(mako_engx_send_new_payload)
    ldr     x1, [sp, #(64 + ENGST_STATUS)]
    bl      SYM(mako_engx_classify_err)
    cbnz    x0, .Len_err
    add     x0, sp, #64
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    tbnz    x0, #63, .Len_ret
    cbz     x24, .Len_done
    mov     x0, x20
    mov     x1, x24
    bl      SYM(mako_engine_promote_unsafe)
.Len_done:
    mov     x0, #MAKO_ETQ_EXEC_DONE
    b       .Len_ret
.Len_flush:
    mov     x0, x19
    mov     x1, #MAKO_ESEV_FLUSH
    bl      SYM(mako_etq_on_error)
    tbnz    x0, #63, .Len_ret
    add     x0, x0, #MAKO_ETQ_EXEC_RETRY
    b       .Len_ret
.Len_err:
    sub     x1, x0, #1
    mov     x0, x19
    bl      SYM(mako_etq_on_error)
    tbnz    x0, #63, .Len_ret
    add     x0, x0, #MAKO_ETQ_EXEC_RETRY
.Len_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_etq_exec_np_task

/* 11. i64 mako_etq_exec_step(EngineTaskQueue *q, EngineDriver *eng, MakoEngTransport *x,
 *                            const RollupConfig *rcfg, const EnginePayloadAttrs *attrs_opt,
 *                            const EngineExecPayload *pl_opt, const L2BlockInfo *blk_opt)
 *       -> MAKO_ETQ_EXEC_* (0..7) or < 0.
 * Peeks highest-priority task and executes it over the JWT HTTP Engine transport. */
FN_BEGIN mako_etq_exec_step
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..143]=EngineTaskItem (64B) */
    mov     x19, x0                         /* q */
    mov     x20, x1                         /* eng */
    mov     x21, x2                         /* x */
    mov     x22, x3                         /* rcfg */
    mov     x23, x4                         /* attrs_opt */
    mov     x24, x5                         /* pl_opt */
    mov     x25, x6                         /* blk_opt */
    add     x0, sp, #80
    mov     x1, x19
    bl      SYM(mako_etq_peek)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Les_idle
    tbnz    x0, #63, .Les_ret
    ldr     x8, [sp, #(80 + ETASK_KIND)]
    ldr     x9, [sp, #(80 + ETASK_ARG0)]
    cmp     x8, #MAKO_ETASK_RESET
    b.eq    .Les_reset
    cmp     x8, #MAKO_ETASK_INSERT_UNSAFE
    b.eq    .Les_np
    cmp     x8, #MAKO_ETASK_BUILD
    b.eq    .Les_build
    cmp     x8, #MAKO_ETASK_CONSOLIDATE
    b.eq    .Les_fcu
    cmp     x8, #MAKO_ETASK_FINALIZE
    b.ne    .Les_inv
.Les_fcu:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, #0
    mov     x5, x9
    mov     x6, #0
    bl      SYM(mako_etq_exec_fcu_task)
    b       .Les_ret
.Les_build:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    mov     x5, x9
    mov     x6, #1
    bl      SYM(mako_etq_exec_fcu_task)
    b       .Les_ret
.Les_np:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_etq_exec_np_task)
    b       .Les_ret
.Les_reset:
    add     x0, sp, #80
    mov     x1, x19
    bl      SYM(mako_etq_pop)
    tbnz    x0, #63, .Les_ret
    mov     x10, #1
    str     x10, [x20, #ENG_NEED_RESET]
    ldr     x11, [x19, #ETQ_RESET_COUNT]
    add     x11, x11, #1
    str     x11, [x19, #ETQ_RESET_COUNT]
    mov     x0, #MAKO_ETQ_EXEC_RESET
    b       .Les_ret
.Les_idle:
    mov     x0, #MAKO_ETQ_EXEC_IDLE
    b       .Les_ret
.Les_inv:
    mov     x0, #MAKO_ERR_INVALID
.Les_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_etq_exec_step

/* ============================================================================
 * Part 2: Bounded L1OriginSelector Prefetch Cache & PrefetchedChainProvider
 * ============================================================================ */

/* 12. u64 mako_osel_init(MakoOriginSel *s) -> MAKO_OK. Zeroes 320-byte selector state. */
FN_BEGIN mako_osel_init
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #OSEL_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_osel_init

/* 13. u64 mako_osel_set_chain_view(MakoOriginSel *s, const u8 head_hash[32]) -> MAKO_OK.
 * Records the latest observed L1 head hash (load-all-then-store-all, zero-spill). */
FN_BEGIN mako_osel_set_chain_view
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    mov     x6, #1
    str     x6, [x0, #OSEL_HAS_VIEW]
    stp     x2, x3, [x0, #OSEL_VIEW_HASH]
    stp     x4, x5, [x0, #(OSEL_VIEW_HASH + 16)]
    mov     x0, #MAKO_OK
    ret
FN_END mako_osel_set_chain_view

/* 14. u64 mako_osel_clear_chain_view(MakoOriginSel *s) -> MAKO_OK.
 * Drops observed chain view and invalidates any speculative next origin. */
FN_BEGIN mako_osel_clear_chain_view
    str     xzr, [x0, #OSEL_HAS_VIEW]
    str     xzr, [x0, #OSEL_NEXT_STATE]
    str     xzr, [x0, #OSEL_NEXT_HAS_RCPTS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_osel_clear_chain_view

/* 15. i64 mako_osel_begin_prefetch(MakoOriginSel *s) -> next_l1_num (>= 0) or < 0.
 * Initiates speculative fetch of current.number + 1 unless already Ready/InFlight for
 * the current view and parent hash. */
FN_BEGIN mako_osel_begin_prefetch
    ldr     x1, [x0, #OSEL_HAS_CURRENT]
    cbz     x1, .Lobp_nf
    ldr     x2, [x0, #OSEL_HAS_VIEW]
    cbz     x2, .Lobp_nf
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    ldr     x20, [x19, #OSEL_NEXT_STATE]
    cbz     x20, .Lobp_start
    add     x0, x19, #OSEL_READY_VIEW
    add     x1, x19, #OSEL_VIEW_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lobp_start
    cmp     x20, #MAKO_OSEL_READY
    b.eq    .Lobp_chk_ready
    add     x0, x19, #OSEL_INFLIGHT_PARENT
    add     x1, x19, #(OSEL_CURRENT + BINFO_HASH)
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Lobp_dup
    b       .Lobp_start
.Lobp_chk_ready:
    add     x0, x19, #(OSEL_NEXT + BINFO_PARENT_HASH)
    add     x1, x19, #(OSEL_CURRENT + BINFO_HASH)
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Lobp_dup
.Lobp_start:
    ldr     x3, [x19, #(OSEL_CURRENT + BINFO_NUMBER)]
    adds    x4, x3, #1
    b.cs    .Lobp_ovf
    tbnz    x4, #63, .Lobp_ovf
    ldp     x5, x6, [x19, #(OSEL_CURRENT + BINFO_HASH)]
    ldp     x7, x8, [x19, #(OSEL_CURRENT + BINFO_HASH + 16)]
    ldp     x9, x10, [x19, #OSEL_VIEW_HASH]
    ldp     x11, x12, [x19, #(OSEL_VIEW_HASH + 16)]
    stp     x5, x6, [x19, #OSEL_INFLIGHT_PARENT]
    stp     x7, x8, [x19, #(OSEL_INFLIGHT_PARENT + 16)]
    stp     x9, x10, [x19, #OSEL_READY_VIEW]
    stp     x11, x12, [x19, #(OSEL_READY_VIEW + 16)]
    mov     x13, #MAKO_OSEL_INFLIGHT
    str     x13, [x19, #OSEL_NEXT_STATE]
    str     xzr, [x19, #OSEL_NEXT_HAS_RCPTS]
    mov     x0, x4
    b       .Lobp_ret
.Lobp_dup:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lobp_ret
.Lobp_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lobp_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lobp_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_osel_begin_prefetch

/* 16. i64 mako_osel_adopt_next(MakoOriginSel *s, const BlockInfo *fetched,
 *                              const u8 fetch_view[32], u64 has_receipts)
 *       -> MAKO_OK or MAKO_OSEL_ERR_ORPHANED (-112).
 * Discards stale-view fetches before ancestry check; detects true L1 reorgs via parent_hash. */
FN_BEGIN mako_osel_adopt_next
    ldr     x4, [x0, #OSEL_HAS_CURRENT]
    cbz     x4, .Loan_drop_fast
    ldr     x5, [x0, #OSEL_HAS_VIEW]
    cbz     x5, .Loan_drop_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* s */
    mov     x20, x1                         /* fetched */
    mov     x21, x2                         /* fetch_view */
    mov     x22, x3                         /* has_receipts */
    mov     x0, x21
    add     x1, x19, #OSEL_VIEW_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Loan_drop
    add     x0, x20, #BINFO_PARENT_HASH
    add     x1, x19, #(OSEL_CURRENT + BINFO_HASH)
    bl      SYM(mako_u256_eq)
    cbz     x0, .Loan_orphan
    cbz     x22, .Loan_drop
    add     x0, x19, #OSEL_NEXT
    mov     x1, x20
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    ldp     x6, x7, [x21, #0]
    ldp     x8, x9, [x21, #16]
    stp     x6, x7, [x19, #OSEL_READY_VIEW]
    stp     x8, x9, [x19, #(OSEL_READY_VIEW + 16)]
    mov     x10, #MAKO_OSEL_READY
    mov     x11, #1
    str     x10, [x19, #OSEL_NEXT_STATE]
    str     x11, [x19, #OSEL_NEXT_HAS_RCPTS]
    mov     x0, #MAKO_OK
    b       .Loan_ret
.Loan_orphan:
    str     xzr, [x19, #OSEL_NEXT_STATE]
    str     xzr, [x19, #OSEL_NEXT_HAS_RCPTS]
    ldr     x6, [x19, #OSEL_ORPHAN_COUNT]
    add     x6, x6, #1
    str     x6, [x19, #OSEL_ORPHAN_COUNT]
    mov     x0, #MAKO_OSEL_ERR_ORPHANED
    b       .Loan_ret
.Loan_drop:
    str     xzr, [x19, #OSEL_NEXT_STATE]
    str     xzr, [x19, #OSEL_NEXT_HAS_RCPTS]
    mov     x0, #MAKO_OK
.Loan_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Loan_drop_fast:
    str     xzr, [x0, #OSEL_NEXT_STATE]
    str     xzr, [x0, #OSEL_NEXT_HAS_RCPTS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_osel_adopt_next

/* 17. i64 mako_osel_sync_current(MakoOriginSel *s, const L2BlockInfo *unsafe_head,
 *                                MakoL1Cache *l1_cache) -> MAKO_OK or MAKO_ERR_NOT_FOUND.
 * Synchronizes current L1 origin with unsafe_head: stay, promote Ready next, or cache lookup. */
FN_BEGIN mako_osel_sync_current
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* s */
    mov     x20, x1                         /* unsafe_head */
    mov     x21, x2                         /* l1_cache */
    ldr     x3, [x19, #OSEL_HAS_CURRENT]
    cbz     x3, .Losc_chk_next
    add     x0, x19, #(OSEL_CURRENT + BINFO_HASH)
    add     x1, x20, #L2BINFO_L1_HASH
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Losc_ok
.Losc_chk_next:
    ldr     x4, [x19, #OSEL_NEXT_STATE]
    cmp     x4, #MAKO_OSEL_READY
    b.ne    .Losc_cold
    add     x0, x19, #(OSEL_NEXT + BINFO_HASH)
    add     x1, x20, #L2BINFO_L1_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Losc_cold
    add     x0, x19, #OSEL_CURRENT
    add     x1, x19, #OSEL_NEXT
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x5, #1
    str     x5, [x19, #OSEL_HAS_CURRENT]
    str     xzr, [x19, #OSEL_NEXT_STATE]
    str     xzr, [x19, #OSEL_NEXT_HAS_RCPTS]
    ldr     x6, [x19, #OSEL_ADVANCE_COUNT]
    add     x6, x6, #1
    str     x6, [x19, #OSEL_ADVANCE_COUNT]
    b       .Losc_ok
.Losc_cold:
    str     xzr, [x19, #OSEL_NEXT_STATE]
    str     xzr, [x19, #OSEL_NEXT_HAS_RCPTS]
    mov     x0, x21
    add     x1, x20, #L2BINFO_L1_HASH
    add     x2, x19, #OSEL_CURRENT
    bl      SYM(mako_l1cache_get_by_hash)
    cbnz    x0, .Losc_miss
    mov     x5, #1
    str     x5, [x19, #OSEL_HAS_CURRENT]
    ldr     x6, [x19, #OSEL_BUF_HITS]
    add     x6, x6, #1
    str     x6, [x19, #OSEL_BUF_HITS]
.Losc_ok:
    mov     x0, #MAKO_OK
    b       .Losc_ret
.Losc_miss:
    str     xzr, [x19, #OSEL_HAS_CURRENT]
    ldr     x6, [x19, #OSEL_BUF_MISSES]
    add     x6, x6, #1
    str     x6, [x19, #OSEL_BUF_MISSES]
    mov     x0, #MAKO_ERR_NOT_FOUND
.Losc_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_osel_sync_current

/* 18. u64 mako_osel_next_valid(const MakoOriginSel *s) -> 0 or 1.
 * Returns 1 iff next is Ready with receipts, matches current.hash, and matches chain view. */
FN_BEGIN mako_osel_next_valid
    ldr     x1, [x0, #OSEL_HAS_CURRENT]
    cbz     x1, .Lonv_no_fast
    ldr     x2, [x0, #OSEL_NEXT_STATE]
    cmp     x2, #MAKO_OSEL_READY
    b.ne    .Lonv_no_fast
    ldr     x3, [x0, #OSEL_NEXT_HAS_RCPTS]
    cbz     x3, .Lonv_no_fast
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    add     x0, x19, #(OSEL_NEXT + BINFO_PARENT_HASH)
    add     x1, x19, #(OSEL_CURRENT + BINFO_HASH)
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lonv_no
    ldr     x4, [x19, #OSEL_HAS_VIEW]
    cbz     x4, .Lonv_yes
    add     x0, x19, #OSEL_READY_VIEW
    add     x1, x19, #OSEL_VIEW_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lonv_no
.Lonv_yes:
    mov     x0, #1
    b       .Lonv_ret
.Lonv_no:
    mov     x0, #0
.Lonv_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lonv_no_fast:
    mov     x0, #0
    ret
FN_END mako_osel_next_valid

/* 19. i64 mako_osel_choose_origin(const MakoOriginSel *s, const RollupConfig *cfg,
 *                                 const L2BlockInfo *unsafe_head, u64 next_l2_ts,
 *                                 BlockInfo *out)
 *       -> MAKO_OK, MAKO_ERR_NOT_FOUND, or MAKO_OSEL_ERR_NOT_ENOUGH_DATA (-111).
 * Exact base-ref L1 origin policy: Denim same-second pin, Ready successor advance,
 * sequencer drift bound, and post-drift defer when next L1 origin is not yet ready. */
FN_BEGIN mako_osel_choose_origin
    ldr     x5, [x0, #OSEL_HAS_CURRENT]
    cbz     x5, .Loco_nf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* s */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* unsafe_head */
    mov     x22, x3                         /* next_l2_ts */
    mov     x23, x4                         /* out */
    ldr     x6, [x21, #L2BINFO_TIMESTAMP]
    cmp     x22, x6
    b.ne    .Loco_chk_next
    mov     x0, x20
    mov     x1, #MAKO_FORK_DENIM
    mov     x2, x22
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Loco_pick_cur
.Loco_chk_next:
    mov     x0, x19
    bl      SYM(mako_osel_next_valid)
    mov     x24, x0                         /* valid_next */
    cbz     x24, .Loco_drift
    ldr     x7, [x19, #(OSEL_NEXT + BINFO_TIMESTAMP)]
    cmp     x22, x7
    b.hs    .Loco_pick_next
.Loco_drift:
    mov     x0, x20
    ldr     x1, [x19, #(OSEL_CURRENT + BINFO_TIMESTAMP)]
    bl      SYM(mako_rollup_max_seq_drift)
    ldr     x8, [x19, #(OSEL_CURRENT + BINFO_TIMESTAMP)]
    cmp     x22, x8
    b.ls    .Loco_pick_cur
    sub     x9, x22, x8
    cmp     x9, x0
    b.ls    .Loco_pick_cur
    cbnz    x24, .Loco_pick_cur
    mov     x0, #MAKO_OSEL_ERR_NOT_ENOUGH_DATA
    b       .Loco_ret
.Loco_pick_next:
    mov     x0, x23
    add     x1, x19, #OSEL_NEXT
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Loco_ret
.Loco_pick_cur:
    mov     x0, x23
    add     x1, x19, #OSEL_CURRENT
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
.Loco_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Loco_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_osel_choose_origin

/* 20. i64 mako_osel_next_l1_origin(MakoOriginSel *s, const RollupConfig *cfg,
 *                                  const L2BlockInfo *unsafe_head, u64 next_l2_ts,
 *                                  MakoL1Cache *l1_cache, BlockInfo *out) -> MAKO_OK or < 0. */
FN_BEGIN mako_osel_next_l1_origin
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* s */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* unsafe_head */
    mov     x22, x3                         /* next_l2_ts */
    mov     x23, x5                         /* out */
    mov     x1, x21
    mov     x2, x4                          /* l1_cache */
    bl      SYM(mako_osel_sync_current)
    tbnz    x0, #63, .Lonlo_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_osel_choose_origin)
.Lonlo_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_osel_next_l1_origin

/* 21. i64 mako_osel_prefetched_header(MakoOriginSel *s, const u8 hash[32],
 *                                     MakoL1Cache *fallback_cache, BlockInfo *out)
 *       -> MAKO_OK or MAKO_ERR_NOT_FOUND.
 * PrefetchedChainProvider::header_by_hash: checks current/Ready next before fallback cache. */
FN_BEGIN mako_osel_prefetched_header
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* s */
    mov     x20, x1                         /* hash */
    mov     x21, x2                         /* fallback_cache */
    mov     x22, x3                         /* out */
    ldr     x4, [x19, #OSEL_HAS_CURRENT]
    cbz     x4, .Loph_chk_next
    add     x0, x19, #(OSEL_CURRENT + BINFO_HASH)
    mov     x1, x20
    bl      SYM(mako_u256_eq)
    cbnz    x0, .Loph_hit_cur
.Loph_chk_next:
    ldr     x5, [x19, #OSEL_NEXT_STATE]
    cmp     x5, #MAKO_OSEL_READY
    b.ne    .Loph_fb
    add     x0, x19, #(OSEL_NEXT + BINFO_HASH)
    mov     x1, x20
    bl      SYM(mako_u256_eq)
    cbz     x0, .Loph_fb
    ldr     x6, [x19, #OSEL_BUF_HITS]
    add     x6, x6, #1
    str     x6, [x19, #OSEL_BUF_HITS]
    mov     x0, x22
    add     x1, x19, #OSEL_NEXT
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Loph_ret
.Loph_hit_cur:
    ldr     x6, [x19, #OSEL_BUF_HITS]
    add     x6, x6, #1
    str     x6, [x19, #OSEL_BUF_HITS]
    mov     x0, x22
    add     x1, x19, #OSEL_CURRENT
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x0, #MAKO_OK
    b       .Loph_ret
.Loph_fb:
    ldr     x6, [x19, #OSEL_BUF_MISSES]
    add     x6, x6, #1
    str     x6, [x19, #OSEL_BUF_MISSES]
    mov     x0, x21
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_l1cache_get_by_hash)
.Loph_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_osel_prefetched_header

/* ============================================================================
 * Part 3: Unified Standalone ConsensusNode Driver
 * ============================================================================ */

/* 22. u64 mako_sdrv_init(MakoStandaloneDriver *d, ConsensusNode *node, CondState *cond,
 *                        EngineTaskQueue *etq, MakoEngTransport *engx, MakoOriginSel *osel,
 *                        L1Watcher *l1w, MakoL1Cache *l1c) -> MAKO_OK. */
FN_BEGIN mako_sdrv_init
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x26, x7
    mov     x1, #SDRV_SIZE
    bl      SYM(mako_bytes_zero)
    stp     x20, x21, [x19, #SDRV_NODE]
    stp     x22, x23, [x19, #SDRV_ETQ]
    stp     x24, x25, [x19, #SDRV_OSEL]
    str     x26, [x19, #SDRV_L1C]
    mov     x8, #MAKO_SDRV_F_RUNNING
    str     x8, [x19, #SDRV_FLAGS]
    mov     x0, #MAKO_OK
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_sdrv_init

/* 23. u64 mako_sdrv_bind_aux(MakoStandaloneDriver *d, MakoL2Cache *l2c,
 *                            OpRpcExtCtx *ext_rpc, u64 extra_flags) -> MAKO_OK. */
FN_BEGIN mako_sdrv_bind_aux
    stp     x1, x2, [x0, #SDRV_L2C]
    ldr     x4, [x0, #SDRV_FLAGS]
    orr     x4, x4, x3
    str     x4, [x0, #SDRV_FLAGS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_sdrv_bind_aux

/* 24. u64 mako_sdrv_set_standalone_origin(MakoStandaloneDriver *d, const BlockInfo *origin,
 *                                         u64 boundary_seq) -> MAKO_OK.
 * Pins a static snapshot L1 origin for L1-free standalone sequencer mode. */
FN_BEGIN mako_sdrv_set_standalone_origin
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* d */
    mov     x20, x1                         /* origin */
    mov     x21, x2                         /* boundary_seq */
    add     x0, x19, #SDRV_SNAPSHOT_ORIGIN
    mov     x1, x20
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    str     x21, [x19, #SDRV_BOUNDARY_SEQ]
    ldr     x4, [x19, #SDRV_FLAGS]
    orr     x4, x4, #MAKO_SDRV_F_STANDALONE
    str     x4, [x19, #SDRV_FLAGS]
    ldr     x22, [x19, #SDRV_OSEL]
    add     x0, x22, #OSEL_CURRENT
    mov     x1, x20
    mov     x2, #BINFO_SIZE
    bl      SYM(mako_bytes_copy)
    mov     x5, #1
    str     x5, [x22, #OSEL_HAS_CURRENT]
    str     xzr, [x22, #OSEL_NEXT_STATE]
    str     xzr, [x22, #OSEL_NEXT_HAS_RCPTS]
    ldr     x0, [x19, #SDRV_L1C]
    mov     x1, x20
    mov     x2, #MAKO_PCACHE_F_CANON
    bl      SYM(mako_l1cache_put)
    mov     x0, #MAKO_OK
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_sdrv_set_standalone_origin

/* 25. i64 mako_sdrv_on_l1_head(MakoStandaloneDriver *d, const BlockInfo *head_l1)
 *       -> MAKO_L1W_DUP (0), MAKO_L1W_ADVANCED (1), MAKO_L1W_REORG (2), or < 0.
 * Routes L1 head updates through L1Watcher, L1/L2 caches, L1OriginSelector, ConsensusNode,
 * and enqueues EngineTaskQueue Reset on any reorg. */
FN_BEGIN mako_sdrv_on_l1_head
    ldr     x2, [x0, #SDRV_FLAGS]
    tbnz    x2, #2, .Lsol_standalone        /* MAKO_SDRV_F_STANDALONE == 4 */
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* d */
    mov     x20, x1                         /* head_l1 */
    ldr     x0, [x19, #SDRV_L1W]
    mov     x1, x20
    bl      SYM(mako_l1w_on_head)
    tbnz    x0, #63, .Lsol_ret
    cbz     x0, .Lsol_ret                   /* MAKO_L1W_DUP == 0: idempotent skip */
    mov     x21, x0                         /* wrc */
    ldr     x0, [x19, #SDRV_OSEL]
    add     x1, x20, #BINFO_HASH
    bl      SYM(mako_osel_set_chain_view)
    cmp     x21, #MAKO_L1W_REORG
    b.ne    .Lsol_cache_put
    ldr     x0, [x19, #SDRV_L1C]
    ldr     x1, [x20, #BINFO_NUMBER]
    bl      SYM(mako_l1cache_invalidate_from)
    ldr     x0, [x19, #SDRV_L2C]
    cbz     x0, .Lsol_cache_put
    ldr     x3, [x19, #SDRV_NODE]
    add     x3, x3, #CNODE_ENG
    ldr     x1, [x3, #(ENG_SAFE_HEAD + L2BINFO_NUMBER)]
    bl      SYM(mako_l2cache_invalidate_from)
.Lsol_cache_put:
    ldr     x0, [x19, #SDRV_L1C]
    mov     x1, x20
    mov     x2, #MAKO_PCACHE_F_CANON
    bl      SYM(mako_l1cache_put)
    ldr     x0, [x19, #SDRV_NODE]
    mov     x1, x20
    bl      SYM(mako_cnode_on_l1_head)
    mov     x22, x0                         /* crc */
    cmp     x21, #MAKO_L1W_REORG
    b.eq    .Lsol_do_reorg
    tbz     x22, #63, .Lsol_ok
.Lsol_do_reorg:
    ldr     x4, [x19, #SDRV_L1_REORGS]
    add     x4, x4, #1
    str     x4, [x19, #SDRV_L1_REORGS]
    ldr     x0, [x19, #SDRV_ETQ]
    mov     x1, #MAKO_ETASK_RESET
    ldr     x2, [x20, #BINFO_NUMBER]
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    mov     x0, #MAKO_L1W_REORG
    b       .Lsol_ret
.Lsol_ok:
    mov     x0, x21
.Lsol_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lsol_standalone:
    mov     x0, #MAKO_L1W_DUP
    ret
FN_END mako_sdrv_on_l1_head

/* 26. u64 mako_sdrv_request_stop(MakoStandaloneDriver *d) -> 0 (stopped) or 1 (draining).
 * Requests graceful shutdown: stops immediately only when sealer & EngineTaskQueue are idle. */
FN_BEGIN mako_sdrv_request_stop
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    ldr     x1, [x19, #SDRV_FLAGS]
    orr     x1, x1, #MAKO_SDRV_F_STOP_REQ
    str     x1, [x19, #SDRV_FLAGS]
    ldr     x0, [x19, #SDRV_COND]
    ldr     x2, [x19, #SDRV_NODE]
    add     x1, x2, #CNODE_SEQ
    bl      SYM(mako_cond_request_stop)
    cbnz    x0, .Lsrs_drain
    ldr     x3, [x19, #SDRV_ETQ]
    ldr     x4, [x3, #ETQ_LEN]
    cbnz    x4, .Lsrs_drain
    ldr     x5, [x19, #SDRV_FLAGS]
    and     x5, x5, #~MAKO_SDRV_F_RUNNING
    str     x5, [x19, #SDRV_FLAGS]
    mov     x0, #0
    b       .Lsrs_ret
.Lsrs_drain:
    mov     x0, #1
.Lsrs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sdrv_request_stop

/* 27. u64 mako_sdrv_poll_stop(MakoStandaloneDriver *d) -> 1 (running) or 0 (stopped).
 * Clears MAKO_SDRV_F_RUNNING once STOP_REQ is set and sealer + EngineTaskQueue are idle. */
FN_BEGIN mako_sdrv_poll_stop
    ldr     x1, [x0, #SDRV_FLAGS]
    tbz     x1, #0, .Lsps_stopped
    tbz     x1, #1, .Lsps_running
    ldr     x2, [x0, #SDRV_COND]
    ldr     x3, [x2, #COND_SEAL_STATE]
    cbnz    x3, .Lsps_running
    ldr     x4, [x0, #SDRV_ETQ]
    ldr     x5, [x4, #ETQ_LEN]
    cbnz    x5, .Lsps_running
    and     x1, x1, #~MAKO_SDRV_F_RUNNING
    str     x1, [x0, #SDRV_FLAGS]
.Lsps_stopped:
    mov     x0, #0
    ret
.Lsps_running:
    mov     x0, #1
    ret
FN_END mako_sdrv_poll_stop

/* 27. i64 mako_sdrv_tick(MakoStandaloneDriver *d, const EnginePayloadAttrs *attrs_opt,
 *                        const EngineExecPayload *pl_opt, const L2BlockInfo *blk_opt)
 *       -> MAKO_CNODE_ACT_*.
 * Single deterministic step of the unified standalone ConsensusNode driver over IoVtable. */
FN_BEGIN mako_sdrv_tick
    ldr     x4, [x0, #SDRV_FLAGS]
    tbz     x4, #0, .Lsdt_stopped           /* MAKO_SDRV_F_RUNNING == 1 */
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=no_tx_pool */
    mov     x19, x0                         /* d */
    mov     x20, x1                         /* attrs_opt */
    mov     x21, x2                         /* pl_opt */
    mov     x22, x3                         /* blk_opt */
    ldr     x23, [x19, #SDRV_NODE]
    ldr     x0, [x23, #CNODE_IO]
    bl      SYM(mako_io_clock_ns)
    str     x0, [x19, #SDRV_LAST_TICK_NS]
    ldr     x5, [x19, #SDRV_TICKS]
    add     x5, x5, #1
    str     x5, [x19, #SDRV_TICKS]
    ldr     x1, [x19, #SDRV_EXT_RPC]
    cbz     x1, .Lsdt_step
    ldr     x0, [x19, #SDRV_COND]
    bl      SYM(mako_cond_sync_rpc_ext)
.Lsdt_step:
    str     xzr, [sp, #64]
    mov     x0, x23
    ldr     x1, [x19, #SDRV_COND]
    add     x2, sp, #64
    bl      SYM(mako_cnode_step_conducted)
    mov     x24, x0                         /* act */
    cmp     x24, #MAKO_CNODE_ACT_RESET
    b.eq    .Lsdt_enq_reset
    cmp     x24, #MAKO_CNODE_ACT_SEQ_BUILD
    b.ne    .Lsdt_drain_etq
    ldr     x6, [x19, #SDRV_BLOCKS_BUILT]
    add     x6, x6, #1
    str     x6, [x19, #SDRV_BLOCKS_BUILT]
    add     x7, x23, #CNODE_ENG
    ldr     x2, [x7, #(ENG_UNSAFE_HEAD + L2BINFO_TIMESTAMP)]
    cbz     x20, .Lsdt_push_build
    ldr     x2, [x20, #ENGATTR_TIMESTAMP]
.Lsdt_push_build:
    ldr     x0, [x19, #SDRV_ETQ]
    mov     x1, #MAKO_ETASK_BUILD
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
    b       .Lsdt_drain_etq
.Lsdt_enq_reset:
    ldr     x0, [x19, #SDRV_ETQ]
    mov     x1, #MAKO_ETASK_RESET
    mov     x2, #0
    mov     x3, #0
    mov     x4, #0
    bl      SYM(mako_etq_push)
.Lsdt_drain_etq:
    ldr     x2, [x19, #SDRV_ENGX]
    cbz     x2, .Lsdt_chk_stop
    ldr     x0, [x19, #SDRV_ETQ]
    add     x1, x23, #CNODE_ENG
    ldr     x3, [x23, #CNODE_CFG]
    mov     x4, x20
    mov     x5, x21
    mov     x6, x22
    bl      SYM(mako_etq_exec_step)
    str     x0, [x19, #SDRV_LAST_ERR]
    tbnz    x0, #63, .Lsdt_chk_stop
    cbz     x0, .Lsdt_chk_stop
    ldr     x8, [x19, #SDRV_TASKS_EXEC]
    add     x8, x8, #1
    str     x8, [x19, #SDRV_TASKS_EXEC]
.Lsdt_chk_stop:
    mov     x0, x19
    bl      SYM(mako_sdrv_poll_stop)
.Lsdt_done:
    str     x24, [x19, #SDRV_LAST_ACT]
    mov     x0, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lsdt_stopped:
    mov     x0, #MAKO_CNODE_ACT_NONE
    ret
FN_END mako_sdrv_tick

/* 28. u64 mako_sdrv_snapshot_sync_status(const MakoStandaloneDriver *d, SyncStatus *out)
 *       -> 1 iff SyncStatus monotonicity invariants hold, else 0. */
FN_BEGIN mako_sdrv_snapshot_sync_status
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1                         /* out */
    ldr     x6, [x0, #SDRV_NODE]
    ldr     x7, [x0, #SDRV_L1W]
    mov     x0, x19
    add     x1, x6, #CNODE_ENG
    add     x2, x6, #CNODE_HEAD_L1
    add     x3, x7, #L1W_HEAD_L1
    add     x4, x7, #L1W_SAFE_L1
    add     x5, x7, #L1W_FINALIZED_L1
    bl      SYM(mako_sync_status_from_engine)
    mov     x0, x19
    bl      SYM(mako_sync_status_check_invariants)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_sdrv_snapshot_sync_status
