/* Zero-alloc JSON-RPC 2.0 envelope parser, method router, error formatter, and batch iterator. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"

SECTION_RODATA
L_rpc_k_ver:    .ascii "jsonrpc"
L_rpc_k_meth:   .ascii "method"
L_rpc_k_params: .ascii "params"
L_rpc_k_id:     .ascii "id"
L_rpc_pfx:      .ascii "{\"jsonrpc\":\"2.0\",\"id\":"
L_rpc_null:     .ascii "null"
L_rpc_res:      .ascii ",\"result\":"
L_rpc_err_a:    .ascii ",\"error\":{\"code\":"
L_rpc_err_b:    .ascii ",\"message\":\""
L_rpc_err_c:    .ascii "\"}}"
L_emsg_parse:   .ascii "Parse error"
L_emsg_invreq:  .ascii "Invalid Request"
L_emsg_nometh:  .ascii "Method not found"
L_emsg_params:  .ascii "Invalid params"
L_emsg_intern:  .ascii "Internal error"
L_emsg_server:  .ascii "Server error"

/* u64 mako_rpc_check_v2(const u8 *buf, u64 off, u64 len) -> 1 iff slice == "\"2.0\"", else 0. */
FN_BEGIN mako_rpc_check_v2
    cmp     x2, #5
    b.ne    .Lrpc_v2_no
    add     x3, x0, x1
    ldr     w4, [x3, #0]
    movz    w5, #0x3222                 /* "\"2.0" */
    movk    w5, #0x302e, lsl #16
    cmp     w4, w5
    b.ne    .Lrpc_v2_no
    ldrb    w4, [x3, #4]
    cmp     w4, #34                     /* '"' */
    b.ne    .Lrpc_v2_no
    mov     x0, #1
    ret
.Lrpc_v2_no:
    mov     x0, #0
    ret
FN_END mako_rpc_check_v2

/* i64 mako_rpc_is_batch(const u8 *buf, u64 len)
 *   -> 1 if batch ('['), 0 if single object ('{'), or RPC_ERR_PARSE (-32700). */
FN_BEGIN mako_rpc_is_batch
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* len */
    mov     x2, x1
    mov     x1, #0
    bl      SYM(mako_json_skip_ws)
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #91                     /* '[' */
    b.eq    .Lrpc_ib_yes
    cmp     x0, #123                    /* '{' */
    b.eq    .Lrpc_ib_no
    movn    x0, #0x7fbb                 /* -32700 */
    b       .Lrpc_ib_ret
.Lrpc_ib_yes:
    mov     x0, #1
    b       .Lrpc_ib_ret
.Lrpc_ib_no:
    mov     x0, #0
.Lrpc_ib_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rpc_is_batch

/* i64 mako_rpc_parse_req_opt(const u8 *buf, u64 obj_pos, u64 len, MakoRpcReq *out)
 *   -> MAKO_OK, RPC_ERR_PARSE, or RPC_ERR_INVALID_REQ. Parses optional params & id fields. */
FN_BEGIN mako_rpc_parse_req_opt
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vo=[sp,#64], vl=[sp,#72] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_pos */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* out */
    mov     x23, #0                     /* flags */
    /* Optional "params" (must be '[' or '{' if present) */
    ADR_PAGE(x3, L_rpc_k_params)
    ADD_PAGEOFF(x3, L_rpc_k_params)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lrpc_po_id
    cbnz    x0, .Lrpc_po_parse_err
    ldp     x24, x1, [sp, #64]          /* po, pl */
    str     x24, [x22, #RPC_REQ_PARAMS_OFF]
    str     x1, [x22, #RPC_REQ_PARAMS_LEN]
    mov     x0, x19
    mov     x1, x24
    mov     x2, x21
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #91                     /* '[' */
    b.eq    .Lrpc_po_p_ok
    cmp     x0, #123                    /* '{' */
    b.ne    .Lrpc_po_invreq
.Lrpc_po_p_ok:
    orr     x23, x23, #RPC_FLAG_HAS_PARAMS
.Lrpc_po_id:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_rpc_k_id)
    ADD_PAGEOFF(x3, L_rpc_k_id)
    mov     x4, #2
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lrpc_po_ok
    cbnz    x0, .Lrpc_po_parse_err
    ldp     x1, x2, [sp, #64]
    str     x1, [x22, #RPC_REQ_ID_OFF]
    str     x2, [x22, #RPC_REQ_ID_LEN]
    orr     x23, x23, #RPC_FLAG_HAS_ID
.Lrpc_po_ok:
    mov     x1, x22
    mov     x2, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x2, [x1, #RPC_REQ_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lrpc_po_invreq:
    movn    x0, #0x7f57                 /* -32600 */
    b       .Lrpc_po_ret
.Lrpc_po_parse_err:
    movn    x0, #0x7fbb                 /* -32700 */
.Lrpc_po_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rpc_parse_req_opt

/* i64 mako_rpc_parse_req(const u8 *buf, u64 obj_pos, u64 len, MakoRpcReq *out)
 *   -> MAKO_OK, RPC_ERR_PARSE (-32700), or RPC_ERR_INVALID_REQ (-32600). */
FN_BEGIN mako_rpc_parse_req
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vo=[sp,#64], vl=[sp,#72] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_pos */
    mov     x21, x2                     /* len */
    mov     x22, x3                     /* out */
    /* Required "jsonrpc": "2.0" */
    ADR_PAGE(x3, L_rpc_k_ver)
    ADD_PAGEOFF(x3, L_rpc_k_ver)
    mov     x4, #7
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lrpc_pr_invreq
    cbnz    x0, .Lrpc_pr_parse_err
    mov     x0, x19
    ldp     x1, x2, [sp, #64]
    bl      SYM(mako_rpc_check_v2)
    cbz     x0, .Lrpc_pr_invreq
    /* Required "method": "<string>" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_rpc_k_meth)
    ADD_PAGEOFF(x3, L_rpc_k_meth)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lrpc_pr_invreq
    cbnz    x0, .Lrpc_pr_parse_err
    ldp     x23, x24, [sp, #64]         /* mo, ml */
    cmp     x24, #2
    b.lo    .Lrpc_pr_invreq
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                     /* '"' */
    b.ne    .Lrpc_pr_invreq
    add     x23, x23, #1                /* unquoted off */
    sub     x24, x24, #2                /* unquoted len */
    stp     x23, x24, [x22, #RPC_REQ_METHOD_OFF]
    stp     xzr, xzr, [x22, #RPC_REQ_PARAMS_OFF]
    stp     xzr, xzr, [x22, #RPC_REQ_ID_OFF]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_rpc_parse_req_opt)
    b       .Lrpc_pr_ret
.Lrpc_pr_invreq:
    movn    x0, #0x7f57                 /* -32600 */
    b       .Lrpc_pr_ret
.Lrpc_pr_parse_err:
    movn    x0, #0x7fbb                 /* -32700 */
.Lrpc_pr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rpc_parse_req

/* i64 mako_rpc_route_lookup(const MakoRpcRoute *routes, u64 count,
 *                           const u8 *method, u64 method_len, u64 *handler_out)
 *   -> MAKO_OK or RPC_ERR_METHOD_NOT_FOUND (-32601). */
FN_BEGIN mako_rpc_route_lookup
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* routes */
    mov     x20, x1                     /* count */
    mov     x21, x2                     /* method */
    mov     x22, x3                     /* method_len */
    mov     x23, x4                     /* handler_out */
    mov     x24, #0                     /* i = 0 */
.Lrpc_rl_loop:
    cmp     x24, x20
    b.hs    .Lrpc_rl_nf
    add     x5, x24, x24, lsl #1        /* 3 * i */
    lsl     x5, x5, #3                  /* 24 * i */
    add     x6, x19, x5                 /* &routes[i] */
    ldp     x0, x1, [x6, #RPC_ROUTE_NAME_PTR]
    cmp     x1, x22
    b.ne    .Lrpc_rl_next
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lrpc_rl_next
    add     x5, x24, x24, lsl #1
    lsl     x5, x5, #3
    add     x6, x19, x5
    ldr     x0, [x6, #RPC_ROUTE_HANDLER]
    mov     x1, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    str     x0, [x1]
    mov     x0, #MAKO_OK
    ret
.Lrpc_rl_next:
    add     x24, x24, #1
    b       .Lrpc_rl_loop
.Lrpc_rl_nf:
    movn    x0, #0x7f58                 /* -32601 */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_rpc_route_lookup

/* u64 mako_rpc_err_msg(i64 code, const u8 **ptr_out) -> msg_len in [11, 16]. */
FN_BEGIN mako_rpc_err_msg
    movn    x2, #0x7fbb                 /* -32700 */
    cmp     x0, x2
    b.ne    .Lrem_t1
    ADR_PAGE(x3, L_emsg_parse)
    ADD_PAGEOFF(x3, L_emsg_parse)
    mov     x0, #11
    b       .Lrem_ret
.Lrem_t1:
    movn    x2, #0x7f57                 /* -32600 */
    cmp     x0, x2
    b.ne    .Lrem_t2
    ADR_PAGE(x3, L_emsg_invreq)
    ADD_PAGEOFF(x3, L_emsg_invreq)
    mov     x0, #15
    b       .Lrem_ret
.Lrem_t2:
    movn    x2, #0x7f58                 /* -32601 */
    cmp     x0, x2
    b.ne    .Lrem_t3
    ADR_PAGE(x3, L_emsg_nometh)
    ADD_PAGEOFF(x3, L_emsg_nometh)
    mov     x0, #16
    b       .Lrem_ret
.Lrem_t3:
    movn    x2, #0x7f59                 /* -32602 */
    cmp     x0, x2
    b.ne    .Lrem_t4
    ADR_PAGE(x3, L_emsg_params)
    ADD_PAGEOFF(x3, L_emsg_params)
    mov     x0, #14
    b       .Lrem_ret
.Lrem_t4:
    movn    x2, #0x7f5a                 /* -32603 */
    cmp     x0, x2
    b.ne    .Lrem_def
    ADR_PAGE(x3, L_emsg_intern)
    ADD_PAGEOFF(x3, L_emsg_intern)
    mov     x0, #14
    b       .Lrem_ret
.Lrem_def:
    ADR_PAGE(x3, L_emsg_server)
    ADD_PAGEOFF(x3, L_emsg_server)
    mov     x0, #12
.Lrem_ret:
    str     x3, [x1]
    ret
FN_END mako_rpc_err_msg

/* i64 mako_rpc_write_id_pfx(MakoJsonWriter *w, const u8 *id_raw, u64 id_len)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Writes "{\"jsonrpc\":\"2.0\",\"id\":<id_raw|null>". */
FN_BEGIN mako_rpc_write_id_pfx
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x1, L_rpc_pfx)
    ADD_PAGEOFF(x1, L_rpc_pfx)
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrwip_ret
    cbz     x21, .Lrwip_null
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    b       .Lrwip_ret
.Lrwip_null:
    mov     x0, x19
    ADR_PAGE(x1, L_rpc_null)
    ADD_PAGEOFF(x1, L_rpc_null)
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
.Lrwip_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rpc_write_id_pfx

/* i64 mako_rpc_write_result(MakoJsonWriter *w, const u8 *id_raw, u64 id_len,
 *                           const u8 *res_json, u64 res_len) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rpc_write_result
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    bl      SYM(mako_rpc_write_id_pfx)
    cbnz    x0, .Lrwr_ret
    mov     x0, x19
    ADR_PAGE(x1, L_rpc_res)
    ADD_PAGEOFF(x1, L_rpc_res)
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrwr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrwr_ret
    mov     x0, x19
    mov     x1, #125                    /* '}' */
    bl      SYM(mako_json_w_byte)
.Lrwr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_rpc_write_result

/* i64 mako_rpc_write_error(MakoJsonWriter *w, const u8 *id_raw, u64 id_len, i64 code)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_rpc_write_error
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* code_buf=[sp,#48..71] (24), msg_ptr=[sp,#72] */
    mov     x19, x0                     /* w */
    mov     x20, x3                     /* code */
    bl      SYM(mako_rpc_write_id_pfx)
    cbnz    x0, .Lrwe_ret
    mov     x0, x19
    ADR_PAGE(x1, L_rpc_err_a)
    ADD_PAGEOFF(x1, L_rpc_err_a)
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrwe_ret
    mov     x0, x20
    add     x1, sp, #48
    bl      SYM(mako_i64_to_dec)
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrwe_ret
    mov     x0, x19
    ADR_PAGE(x1, L_rpc_err_b)
    ADD_PAGEOFF(x1, L_rpc_err_b)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrwe_ret
    mov     x0, x20
    add     x1, sp, #72
    bl      SYM(mako_rpc_err_msg)
    mov     x2, x0
    mov     x0, x19
    ldr     x1, [sp, #72]
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrwe_ret
    mov     x0, x19
    ADR_PAGE(x1, L_rpc_err_c)
    ADD_PAGEOFF(x1, L_rpc_err_c)
    mov     x2, #3
    bl      SYM(mako_json_w_raw)
.Lrwe_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_rpc_write_error

/* i64 mako_rpc_batch_next(const u8 *buf, u64 pos, u64 len,
 *                         u64 *item_off_out, u64 *item_len_out, u64 *next_pos_out)
 *   -> 1 (item yielded), 0 (closing ']' reached), or RPC_ERR_PARSE (-32700). */
FN_BEGIN mako_rpc_batch_next
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* item_start=[sp,#64], item_end=[sp,#72] */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* len */
    mov     x21, x3                     /* item_off_out */
    mov     x22, x4                     /* item_len_out */
    mov     x23, x5                     /* next_pos_out */
    bl      SYM(mako_json_skip_ws)
    mov     x24, x0                     /* item_start */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #0
    b.lt    .Lrbn_err
    cmp     x0, #93                     /* ']' -> end of batch */
    b.eq    .Lrbn_end
    str     x24, [sp, #64]
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_json_skip_value)
    cmp     x0, #0
    b.lt    .Lrbn_err
    str     x0, [sp, #72]               /* item_end */
    mov     x1, x0
    mov     x0, x19
    mov     x2, x20
    bl      SYM(mako_json_skip_ws)
    mov     x24, x0                     /* pos after item + ws */
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #44                     /* ',' -> advance past comma */
    b.eq    .Lrbn_comma
    cmp     x0, #93                     /* ']' -> leave cursor at ']' */
    b.ne    .Lrbn_err
    b       .Lrbn_yield
.Lrbn_comma:
    add     x24, x24, #1
.Lrbn_yield:
    ldp     x1, x2, [sp, #64]           /* item_start, item_end */
    sub     x2, x2, x1                  /* item_len */
    mov     x3, x21
    mov     x4, x22
    mov     x5, x23
    mov     x6, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x3]
    str     x2, [x4]
    str     x6, [x5]
    mov     x0, #1
    ret
.Lrbn_end:
    add     x6, x24, #1
    mov     x5, x23
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x6, [x5]
    mov     x0, #0
    ret
.Lrbn_err:
    movn    x0, #0x7fbb                 /* -32700 */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_rpc_batch_next
