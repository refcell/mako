/* Full JSON-RPC 2.0 request parser, parameter decoder, and response router for OP Stack
 * optimism_* and admin_*Sequencer consensus RPC methods with RFC 8259 error envelopes. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

SECTION_RODATA
L_adm_m_stop:   .ascii "admin_stopSequencer"
L_adm_m_start:  .ascii "admin_startSequencer"
L_adm_m_active: .ascii "admin_sequencerActive"
L_j_true:       .ascii "true"
L_j_false:      .ascii "false"
L_j_null:       .ascii "null"

/* i64 mako_oprpc_parse_hex_u64(const u8 *src, u64 len, u64 *out)
 *   -> MAKO_OK (0), MAKO_ERR_INVALID (-1), or MAKO_ERR_OVERFLOW (-2).
 * Strict Ethereum hex QUANTITY parser ("0x" + 1..16 ASCII hex digits, case-insensitive). */
FN_BEGIN mako_oprpc_parse_hex_u64
    cmp     x1, #3
    b.lo    .Lph_inv
    cmp     x1, #18
    b.hi    .Lph_ovf
    ldrb    w3, [x0, #0]
    cmp     w3, #48                     /* '0' */
    b.ne    .Lph_inv
    ldrb    w3, [x0, #1]
    orr     w3, w3, #0x20
    cmp     w3, #120                    /* 'x' or 'X' */
    b.ne    .Lph_inv
    mov     x4, #0                      /* acc = 0 */
    mov     x5, #2                      /* i = 2 */
    mov     x9, #MAKO_ERR_INVALID
.Lph_loop:
    cmp     x5, x1
    b.hs    .Lph_ok
    ldrb    w6, [x0, x5]
    sub     x7, x6, #48                 /* '0'..'9' -> 0..9 */
    orr     x8, x6, #0x20
    sub     x8, x8, #97                 /* 'a'..'f' -> 0..5 */
    add     x10, x8, #10
    cmp     x8, #6
    csel    x10, x10, x9, lo
    cmp     x7, #10
    csel    x7, x7, x10, lo
    tbnz    x7, #63, .Lph_inv
    lsl     x4, x4, #4
    orr     x4, x4, x7
    add     x5, x5, #1
    b       .Lph_loop
.Lph_ok:
    str     x4, [x2]
    mov     x0, #MAKO_OK
    ret
.Lph_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lph_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_oprpc_parse_hex_u64

/* i64 mako_oprpc_extract_first_param(const u8 *buf, u64 params_off, u64 params_len, u64 buf_len,
 *                                    u64 *elem_off_out, u64 *elem_len_out)
 *   -> MAKO_OK (0) or RPC_ERR_INVALID_PARAMS (-32602).
 * Extracts the sole element of a 1-element JSON array `[ <elem> ]` inside params slice. */
FN_BEGIN mako_oprpc_extract_first_param
    cmp     x2, #2
    b.lo    .Lefp_bad_fast
    adds    x6, x1, x2                  /* end = params_off + params_len */
    b.cs    .Lefp_bad_fast
    cmp     x6, x3
    b.hi    .Lefp_bad_fast
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* params_off */
    mov     x21, x6                     /* end */
    mov     x22, x4                     /* elem_off_out */
    mov     x23, x5                     /* elem_len_out */
    mov     x2, x21
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #91                     /* '[' */
    b.ne    .Lefp_bad
    mov     x0, x19
    add     x1, x20, #1
    mov     x2, x21
    bl      SYM(mako_json_skip_ws)
    mov     x20, x0                     /* elem_off */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_peek_byte)
    tbnz    x0, #63, .Lefp_bad
    cmp     x0, #93                     /* empty "[]" -> reject */
    b.eq    .Lefp_bad
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_skip_value)
    tbnz    x0, #63, .Lefp_bad
    mov     x24, x0                     /* elem_end */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    bl      SYM(mako_json_skip_ws)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x21
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #93                     /* must close immediately with ']' */
    b.ne    .Lefp_bad
    sub     x2, x24, x20                /* elem_len */
    mov     x1, x20                     /* elem_off */
    mov     x3, x22
    mov     x4, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x1, [x3]
    str     x2, [x4]
    mov     x0, #MAKO_OK
    ret
.Lefp_bad:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
.Lefp_bad_fast:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    ret
FN_END mako_oprpc_extract_first_param

/* i64 mako_oprpc_parse_u64_param(const u8 *buf, u64 params_off, u64 params_len, u64 buf_len,
 *                                u64 *out) -> MAKO_OK (0) or RPC_ERR_INVALID_PARAMS (-32602).
 * Accepts ["0x<hex>"] or [<dec>] explicit block number; rejects tags like "latest". */
FN_BEGIN mako_oprpc_parse_u64_param
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* eo=[sp,#64], el=[sp,#72] */
    mov     x19, x0                     /* buf */
    mov     x20, x3                     /* buf_len */
    mov     x21, x4                     /* out */
    add     x4, sp, #64
    add     x5, sp, #72
    bl      SYM(mako_oprpc_extract_first_param)
    cbnz    x0, .Lpu_bad
    ldp     x22, x23, [sp, #64]         /* eo, el */
    cbz     x23, .Lpu_bad
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                     /* '"' -> quoted hex quantity */
    b.eq    .Lpu_hex
    add     x0, x19, x22
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_dec_to_u64)
    cbnz    x0, .Lpu_bad
    b       .Lpu_ok
.Lpu_hex:
    cmp     x23, #5                     /* min "\"0x0\"" = 5 */
    b.lo    .Lpu_bad
    add     x1, x22, x23
    sub     x1, x1, #1
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34
    b.ne    .Lpu_bad
    add     x0, x19, x22
    add     x0, x0, #1
    sub     x1, x23, #2
    mov     x2, x21
    bl      SYM(mako_oprpc_parse_hex_u64)
    cbnz    x0, .Lpu_bad
.Lpu_ok:
    mov     x0, #MAKO_OK
    b       .Lpu_ret
.Lpu_bad:
    mov     x0, #RPC_ERR_INVALID_PARAMS
.Lpu_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_oprpc_parse_u64_param

/* i64 mako_oprpc_parse_b256_param(const u8 *buf, u64 params_off, u64 params_len, u64 buf_len,
 *                                 u8 out[32]) -> MAKO_OK (0) or RPC_ERR_INVALID_PARAMS (-32602).
 * Accepts ["0x<64-hex-digits>"] (exact 68-byte quoted B256 hash). */
FN_BEGIN mako_oprpc_parse_b256_param
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* eo=[sp,#48], el=[sp,#56] */
    mov     x19, x0                     /* buf */
    mov     x20, x3                     /* buf_len */
    mov     x21, x4                     /* out[32] */
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_oprpc_extract_first_param)
    cbnz    x0, .Lpb_bad
    ldp     x22, x2, [sp, #48]          /* eo, el */
    cmp     x2, #68
    b.ne    .Lpb_bad
    mov     x0, x19
    mov     x1, x22
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                     /* '"' */
    b.ne    .Lpb_bad
    mov     x0, x19
    add     x1, x22, #1
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #48                     /* '0' */
    b.ne    .Lpb_bad
    mov     x0, x19
    add     x1, x22, #2
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    orr     x0, x0, #0x20
    cmp     x0, #120                    /* 'x' */
    b.ne    .Lpb_bad
    mov     x0, x19
    add     x1, x22, #67
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                     /* '"' */
    b.ne    .Lpb_bad
    mov     x0, x21
    add     x1, x19, x22
    add     x1, x1, #3
    mov     x2, #64
    bl      SYM(mako_hex_decode)
    cmp     x0, #32
    b.ne    .Lpb_bad
    mov     x0, #MAKO_OK
    b       .Lpb_ret
.Lpb_bad:
    mov     x0, #RPC_ERR_INVALID_PARAMS
.Lpb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_oprpc_parse_b256_param

/* i64 mako_oprpc_route_method(const u8 *name, u64 len) -> 1..7 or MAKO_ERR_NOT_FOUND (-13).
 * Routes all 4 optimism_* methods and 3 admin_*Sequencer methods. */
FN_BEGIN mako_oprpc_route_method
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_oprpc_method_id)
    tbz     x0, #63, .Lrm_ret           /* matched optimism_* (1..4) */
    cmp     x20, #19
    b.eq    .Lrm_stop
    cmp     x20, #20
    b.eq    .Lrm_start
    cmp     x20, #21
    b.eq    .Lrm_active
    b       .Lrm_nf
.Lrm_stop:
    mov     x0, x19
    ADR_PAGE(x1, L_adm_m_stop)
    ADD_PAGEOFF(x1, L_adm_m_stop)
    mov     x2, #19
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrm_nf
    mov     x0, #MAKO_OPRPC_ADMIN_STOP_SEQ
    b       .Lrm_ret
.Lrm_start:
    mov     x0, x19
    ADR_PAGE(x1, L_adm_m_start)
    ADD_PAGEOFF(x1, L_adm_m_start)
    mov     x2, #20
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrm_nf
    mov     x0, #MAKO_OPRPC_ADMIN_START_SEQ
    b       .Lrm_ret
.Lrm_active:
    mov     x0, x19
    ADR_PAGE(x1, L_adm_m_active)
    ADD_PAGEOFF(x1, L_adm_m_active)
    mov     x2, #21
    bl      SYM(mako_oprpc_bytes_eq)
    cbz     x0, .Lrm_nf
    mov     x0, #MAKO_OPRPC_ADMIN_SEQ_ACTIVE
    b       .Lrm_ret
.Lrm_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
.Lrm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_oprpc_route_method

/* i64 mako_oprpc_exec_optimism(u64 mid, const u8 *buf, u64 len, const MakoRpcReq *req,
 *                              const OpRpcCtx *ctx, MakoJsonWriter *res_w)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (-4), RPC_ERR_INVALID_PARAMS (-32602), or -32000. */
FN_BEGIN mako_oprpc_exec_optimism
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* num_out at [sp, #64] */
    mov     x19, x1                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* req */
    mov     x22, x4                     /* ctx */
    mov     x23, x5                     /* res_w */
    cmp     x0, #MAKO_OPRPC_SYNC_STATUS
    b.eq    .Leo_sync
    cmp     x0, #MAKO_OPRPC_ROLLUP_CONFIG
    b.eq    .Leo_cfg
    cmp     x0, #MAKO_OPRPC_OUTPUT_AT_BLOCK
    b.eq    .Leo_out
    cmp     x0, #MAKO_OPRPC_SAFE_HEAD_AT_L1
    b.eq    .Leo_safe
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    b       .Leo_ret
.Leo_sync:
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_CTX_CUR_L1]
    ldr     x2, [x22, #OPRPC_CTX_HEAD_L1]
    ldr     x3, [x22, #OPRPC_CTX_ENG]
    bl      SYM(mako_oprpc_sync_status)
    b       .Leo_ret
.Leo_cfg:
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_CTX_CFG]
    bl      SYM(mako_oprpc_rollup_config)
    b       .Leo_ret
.Leo_out:
    ldr     x4, [x21, #RPC_REQ_FLAGS]
    tbz     x4, #1, .Leo_invp           /* RPC_FLAG_HAS_PARAMS required */
    mov     x0, x19
    ldp     x1, x2, [x21, #RPC_REQ_PARAMS_OFF]
    mov     x3, x20
    add     x4, sp, #64
    bl      SYM(mako_oprpc_parse_u64_param)
    cbnz    x0, .Leo_ret
    ldr     x4, [sp, #64]
    ldr     x3, [x22, #OPRPC_CTX_OUT_BLK]
    ldr     x5, [x3, #L2BINFO_NUMBER]
    cmp     x4, x5
    b.ne    .Leo_srv
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_CTX_OUT_STATE]
    ldr     x2, [x22, #OPRPC_CTX_OUT_BRIDGE]
    bl      SYM(mako_oprpc_output_at_block)
    b       .Leo_ret
.Leo_safe:
    ldr     x4, [x21, #RPC_REQ_FLAGS]
    tbz     x4, #1, .Leo_invp
    mov     x0, x19
    ldp     x1, x2, [x21, #RPC_REQ_PARAMS_OFF]
    mov     x3, x20
    add     x4, sp, #64
    bl      SYM(mako_oprpc_parse_u64_param)
    cbnz    x0, .Leo_ret
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_CTX_SAFEDB]
    ldr     x2, [sp, #64]
    bl      SYM(mako_oprpc_safe_head_at_l1)
    cmn     x0, #13                     /* MAKO_ERR_NOT_FOUND -> -32000 */
    b.eq    .Leo_srv
    b       .Leo_ret
.Leo_invp:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    b       .Leo_ret
.Leo_srv:
    mov     x0, #MAKO_OPRPC_ERR_SERVER
.Leo_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_oprpc_exec_optimism

/* i64 mako_oprpc_exec_admin(u64 mid, const u8 *buf, u64 len, const MakoRpcReq *req,
 *                           const OpRpcCtx *ctx, MakoJsonWriter *res_w)
 *   -> MAKO_OK, MAKO_ERR_BOUNDS (-4), -32601 (disabled), -32602, or -32000 (tip mismatch). */
FN_BEGIN mako_oprpc_exec_admin
    ldr     x6, [x4, #OPRPC_CTX_ADMIN_EN]
    cbz     x6, .Lea_nometh_fast
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* hash[32] at [sp, #64..96] */
    mov     x19, x1                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* req */
    mov     x22, x4                     /* ctx */
    mov     x23, x5                     /* res_w */
    cmp     x0, #MAKO_OPRPC_ADMIN_SEQ_ACTIVE
    b.eq    .Lea_active
    cmp     x0, #MAKO_OPRPC_ADMIN_START_SEQ
    b.eq    .Lea_start
    cmp     x0, #MAKO_OPRPC_ADMIN_STOP_SEQ
    b.eq    .Lea_stop
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    b       .Lea_ret
.Lea_active:
    ldr     x4, [x22, #OPRPC_CTX_SEQ]
    ldr     x5, [x4, #SEQ_STATE]
    mov     x0, x23
    cbz     x5, .Lea_false
    ADR_PAGE(x1, L_j_true)
    ADD_PAGEOFF(x1, L_j_true)
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lea_ret
.Lea_false:
    ADR_PAGE(x1, L_j_false)
    ADD_PAGEOFF(x1, L_j_false)
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    b       .Lea_ret
.Lea_start:
    ldr     x4, [x21, #RPC_REQ_FLAGS]
    tbz     x4, #1, .Lea_invp
    mov     x0, x19
    ldp     x1, x2, [x21, #RPC_REQ_PARAMS_OFF]
    mov     x3, x20
    add     x4, sp, #64
    bl      SYM(mako_oprpc_parse_b256_param)
    cbnz    x0, .Lea_ret
    ldr     x1, [x22, #OPRPC_CTX_ENG]
    add     x1, x1, #ENG_UNSAFE_HEAD    /* L2BINFO_HASH is offset 0 */
    add     x0, sp, #64
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lea_srv                /* hash != unsafe_head.hash */
    ldr     x0, [x22, #OPRPC_CTX_SEQ]
    bl      SYM(mako_seq_start)
    mov     x0, x23
    ADR_PAGE(x1, L_j_null)
    ADD_PAGEOFF(x1, L_j_null)
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    b       .Lea_ret
.Lea_stop:
    ldr     x0, [x22, #OPRPC_CTX_SEQ]
    bl      SYM(mako_seq_stop)
    mov     x0, x23
    ldr     x1, [x22, #OPRPC_CTX_ENG]
    add     x1, x1, #ENG_UNSAFE_HEAD
    bl      SYM(mako_oprpc_write_b256)
    b       .Lea_ret
.Lea_invp:
    mov     x0, #RPC_ERR_INVALID_PARAMS
    b       .Lea_ret
.Lea_srv:
    mov     x0, #MAKO_OPRPC_ERR_SERVER
.Lea_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lea_nometh_fast:
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    ret
FN_END mako_oprpc_exec_admin

/* i64 mako_oprpc_handle_request(const OpRpcCtx *ctx, const u8 *req_buf, u64 req_len,
 *                               u8 *resp_buf, u64 resp_cap, u8 *scratch, u64 scratch_cap)
 *   -> response bytes written (>= 0) or MAKO_ERR_BOUNDS (-4).
 * Full single-request JSON-RPC 2.0 parser, router, executor, and RFC 8259 envelope writer. */
FN_BEGIN mako_oprpc_handle_request
    stp     x29, x30, [sp, #-192]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* req[64]=[sp,#80..144], resp_w[24]=[sp,#144..168], res_w[24]=[sp,#168..192] */
    mov     x19, x0                     /* ctx */
    mov     x20, x1                     /* req_buf */
    mov     x21, x2                     /* req_len */
    mov     x22, x5                     /* scratch */
    mov     x23, x6                     /* scratch_cap */
    add     x0, sp, #144
    mov     x1, x3                      /* resp_buf */
    mov     x2, x4                      /* resp_cap */
    bl      SYM(mako_json_w_init)
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_rpc_is_batch)
    tbnz    x0, #63, .Lhr_err_noid      /* -32700 parse error */
    cbnz    x0, .Lhr_invreq_noid        /* batch array -> -32600 on single endpoint */
    mov     x0, x20
    mov     x1, #0
    mov     x2, x21
    add     x3, sp, #80
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Lhr_err_noid           /* -32700 or -32600 */
    ldp     x24, x25, [sp, #(80 + RPC_REQ_ID_OFF)]
    ldr     x4, [sp, #(80 + RPC_REQ_FLAGS)]
    add     x24, x20, x24               /* id_ptr */
    tst     x4, #RPC_FLAG_HAS_ID
    csel    x25, x25, xzr, ne           /* id_len = 0 if omitted */
    ldp     x0, x1, [sp, #(80 + RPC_REQ_METHOD_OFF)]
    add     x0, x20, x0
    bl      SYM(mako_oprpc_route_method)
    tbnz    x0, #63, .Lhr_nometh
    mov     x26, x0                     /* method_id 1..7 */
    add     x0, sp, #168
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_init)
    mov     x0, x26
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #80
    mov     x4, x19
    add     x5, sp, #168
    cmp     x26, #MAKO_OPRPC_SAFE_HEAD_AT_L1
    b.hi    .Lhr_call_adm
    bl      SYM(mako_oprpc_exec_optimism)
    b       .Lhr_after_exec
.Lhr_call_adm:
    bl      SYM(mako_oprpc_exec_admin)
.Lhr_after_exec:
    cmn     x0, #4                      /* MAKO_ERR_BOUNDS -> propagate */
    b.eq    .Lhr_ret
    cbnz    x0, .Lhr_err_id
    add     x0, sp, #144
    mov     x1, x24
    mov     x2, x25
    mov     x3, x22
    ldr     x4, [sp, #(168 + JSON_W_LEN)]
    bl      SYM(mako_rpc_write_result)
    cbnz    x0, .Lhr_ret
    ldr     x0, [sp, #(144 + JSON_W_LEN)]
    b       .Lhr_ret
.Lhr_nometh:
    mov     x0, #RPC_ERR_METHOD_NOT_FOUND
    b       .Lhr_err_id
.Lhr_invreq_noid:
    mov     x0, #RPC_ERR_INVALID_REQ
.Lhr_err_noid:
    mov     x24, #0
    mov     x25, #0
.Lhr_err_id:
    mov     x3, x0
    add     x0, sp, #144
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_rpc_write_error)
    cbnz    x0, .Lhr_ret
    ldr     x0, [sp, #(144 + JSON_W_LEN)]
.Lhr_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #192
    ret
FN_END mako_oprpc_handle_request
