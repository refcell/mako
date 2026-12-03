/* Native AArch64 tests for JSON-RPC 2.0 client response parser, ID matcher & batch demux. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"

SECTION_RODATA
.p2align 3
L_rct_ok_resp:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":42,\"result\":\"0x1a4\"}"
.set L_rct_ok_resp_len, . - L_rct_ok_resp
L_rct_ok_res_exp:
    .ascii  "\"0x1a4\""
L_rct_err_resp:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":\"req-9\","
    .ascii  "\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}"
.set L_rct_err_resp_len, . - L_rct_err_resp
L_rct_err_id:
    .ascii  "\"req-9\""
L_rct_err_msg:
    .ascii  "Method not found"
L_rct_both_resp:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1,\"error\":{\"code\":-1,\"message\":\"x\"}}"
.set L_rct_both_resp_len, . - L_rct_both_resp
L_rct_neither_resp:
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":1}"
.set L_rct_neither_resp_len, . - L_rct_neither_resp
L_rct_batch:
    .ascii  "[{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":true},"
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":20,"
    .ascii  "\"error\":{\"code\":-32000,\"message\":\"rate limited\"}},"
    .ascii  "{\"jsonrpc\":\"2.0\",\"id\":30,\"result\":{\"head\":99}}]"
.set L_rct_batch_len, . - L_rct_batch
L_rct_id20:
    .ascii  "20"
L_rct_id30:
    .ascii  "30"
L_rct_id99:
    .ascii  "99"
L_rct_msg_rl:
    .ascii  "rate limited"

.text

FN_BEGIN mako_test_rpc_client_response
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..95]  = MakoRpcResp (64B)
     * [sp+96..103] = id_u64 */

    /* 1. Valid result response: id=42, result="0x1a4" */
    ADR_PAGE(x19, L_rct_ok_resp)
    ADD_PAGEOFF(x19, L_rct_ok_resp)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #L_rct_ok_resp_len
    add     x3, sp, #32
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lrct_fail
    add     x0, sp, #32
    bl      SYM(mako_rpc_resp_is_ok)
    cmp     x0, #1
    b.ne    .Lrct_fail
    add     x0, sp, #32
    bl      SYM(mako_rpc_resp_is_err)
    cbnz    x0, .Lrct_fail
    mov     x0, x19
    add     x1, sp, #32
    add     x2, sp, #96
    bl      SYM(mako_rpc_resp_id_u64)
    cbnz    x0, .Lrct_fail
    ldr     x8, [sp, #96]
    cmp     x8, #42
    b.ne    .Lrct_fail
    ldr     x8, [sp, #(32 + RPC_RESP_RESULT_OFF)]
    ldr     x9, [sp, #(32 + RPC_RESP_RESULT_LEN)]
    cmp     x9, #7
    b.ne    .Lrct_fail
    add     x0, x19, x8
    ADR_PAGE(x1, L_rct_ok_res_exp)
    ADD_PAGEOFF(x1, L_rct_ok_res_exp)
    mov     x2, #7
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrct_fail

    /* 2. Valid error response: id="req-9", code=-32601, message="Method not found" */
    ADR_PAGE(x19, L_rct_err_resp)
    ADD_PAGEOFF(x19, L_rct_err_resp)
    mov     x0, x19
    mov     x1, #0
    mov     x2, #L_rct_err_resp_len
    add     x3, sp, #32
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Lrct_fail
    add     x0, sp, #32
    bl      SYM(mako_rpc_resp_is_err)
    cmp     x0, #1
    b.ne    .Lrct_fail
    ldr     x8, [sp, #(32 + RPC_RESP_ERR_CODE)]
    movn    x9, #32600                  /* -32601 */
    cmp     x8, x9
    b.ne    .Lrct_fail
    mov     x0, x19
    add     x1, sp, #32
    ADR_PAGE(x2, L_rct_err_id)
    ADD_PAGEOFF(x2, L_rct_err_id)
    mov     x3, #7
    bl      SYM(mako_rpc_resp_id_eq)
    cmp     x0, #1
    b.ne    .Lrct_fail
    ldr     x8, [sp, #(32 + RPC_RESP_ERR_MSG_OFF)]
    ldr     x9, [sp, #(32 + RPC_RESP_ERR_MSG_LEN)]
    cmp     x9, #16
    b.ne    .Lrct_fail
    add     x0, x19, x8
    ADR_PAGE(x1, L_rct_err_msg)
    ADD_PAGEOFF(x1, L_rct_err_msg)
    mov     x2, #16
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrct_fail

    /* 3. Mutual exclusion: reject both result & error, and reject neither */
    ADR_PAGE(x0, L_rct_both_resp)
    ADD_PAGEOFF(x0, L_rct_both_resp)
    mov     x1, #0
    mov     x2, #L_rct_both_resp_len
    add     x3, sp, #32
    bl      SYM(mako_rpc_parse_resp)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrct_fail

    ADR_PAGE(x0, L_rct_neither_resp)
    ADD_PAGEOFF(x0, L_rct_neither_resp)
    mov     x1, #0
    mov     x2, #L_rct_neither_resp_len
    add     x3, sp, #32
    bl      SYM(mako_rpc_parse_resp)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lrct_fail

    /* 4. Batch demux: find id=20 (error -32000 "rate limited"), id=30 (ok), id=99 (NOT_FOUND) */
    ADR_PAGE(x19, L_rct_batch)
    ADD_PAGEOFF(x19, L_rct_batch)
    mov     x0, x19
    mov     x1, #L_rct_batch_len
    ADR_PAGE(x2, L_rct_id20)
    ADD_PAGEOFF(x2, L_rct_id20)
    mov     x3, #2
    add     x4, sp, #32
    bl      SYM(mako_rpc_batch_find_id)
    cbnz    x0, .Lrct_fail
    ldr     x8, [sp, #(32 + RPC_RESP_ERR_CODE)]
    movn    x9, #31999                  /* -32000 */
    cmp     x8, x9
    b.ne    .Lrct_fail
    ldr     x8, [sp, #(32 + RPC_RESP_ERR_MSG_OFF)]
    ldr     x9, [sp, #(32 + RPC_RESP_ERR_MSG_LEN)]
    cmp     x9, #12
    b.ne    .Lrct_fail
    add     x0, x19, x8
    ADR_PAGE(x1, L_rct_msg_rl)
    ADD_PAGEOFF(x1, L_rct_msg_rl)
    mov     x2, #12
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    b.ne    .Lrct_fail

    mov     x0, x19
    mov     x1, #L_rct_batch_len
    ADR_PAGE(x2, L_rct_id30)
    ADD_PAGEOFF(x2, L_rct_id30)
    mov     x3, #2
    add     x4, sp, #32
    bl      SYM(mako_rpc_batch_find_id)
    cbnz    x0, .Lrct_fail
    add     x0, sp, #32
    bl      SYM(mako_rpc_resp_is_ok)
    cmp     x0, #1
    b.ne    .Lrct_fail

    mov     x0, x19
    mov     x1, #L_rct_batch_len
    ADR_PAGE(x2, L_rct_id99)
    ADD_PAGEOFF(x2, L_rct_id99)
    mov     x3, #2
    add     x4, sp, #32
    bl      SYM(mako_rpc_batch_find_id)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lrct_fail

    mov     x0, #0
    b       .Lrct_ret
.Lrct_fail:
    mov     x0, #1
.Lrct_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_test_rpc_client_response
