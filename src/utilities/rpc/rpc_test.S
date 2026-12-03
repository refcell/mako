/* Native AArch64 unit, router, batch, error-code, and fuzz tests for utilities/rpc. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"

SECTION_RODATA
L_t_rpc_ok:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"eth_chainId\",\"params\":[]}"
L_t_rpc_ok_end:

L_t_rpc_badv:
    .ascii "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"eth_chainId\"}"
L_t_rpc_badv_end:

L_t_rpc_badp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\",\"params\":123}"
L_t_rpc_badp_end:

L_t_rpc_batch:
    .ascii "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_chainId\"},"
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_blockNumber\"}]"
L_t_rpc_batch_end:

L_t_m_chain:  .ascii "eth_chainId"
L_t_m_blk:    .ascii "eth_blockNumber"
L_t_m_miss:   .ascii "web3_nope"
L_t_res_hex:  .ascii "\"0x2105\""
L_t_id_7:     .ascii "7"
L_t_k_err:    .ascii "error"
L_t_k_res:    .ascii "result"

SECTION_RELRO
.p2align 3
L_t_routes:
    .quad L_t_m_chain
    .quad 11
    .quad 0x1111
    .quad L_t_m_blk
    .quad 15
    .quad 0x2222

/* Test 1: JSON-RPC 2.0 single request parse, method router, result/error formatters. */
FN_BEGIN mako_test_rpc_envelope_and_router
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    /* req=[sp,#16..79], hout=[sp,#80], w=[sp,#88..111], vo=[sp,#112], vl=[sp,#120]
     * out_buf=[sp,#128..351] (224 bytes) */

    /* Detect single vs batch */
    ADR_PAGE(x0, L_t_rpc_ok)
    ADD_PAGEOFF(x0, L_t_rpc_ok)
    mov     x1, #(L_t_rpc_ok_end - L_t_rpc_ok)
    bl      SYM(mako_rpc_is_batch)
    cbnz    x0, .Ltr_fail

    /* Parse valid request */
    ADR_PAGE(x0, L_t_rpc_ok)
    ADD_PAGEOFF(x0, L_t_rpc_ok)
    mov     x1, #0
    mov     x2, #(L_t_rpc_ok_end - L_t_rpc_ok)
    add     x3, sp, #16
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Ltr_fail

    /* Check method_len == 11, flags == 3 (has_id | has_params) */
    ldr     x1, [sp, #16 + RPC_REQ_METHOD_LEN]
    cmp     x1, #11
    b.ne    .Ltr_fail
    ldr     x1, [sp, #16 + RPC_REQ_FLAGS]
    cmp     x1, #3
    b.ne    .Ltr_fail

    /* Route lookup for parsed method -> handler 0x1111 */
    ADR_PAGE(x0, L_t_routes)
    ADD_PAGEOFF(x0, L_t_routes)
    mov     x1, #2
    ADR_PAGE(x2, L_t_rpc_ok)
    ADD_PAGEOFF(x2, L_t_rpc_ok)
    ldr     x3, [sp, #16 + RPC_REQ_METHOD_OFF]
    add     x2, x2, x3
    ldr     x3, [sp, #16 + RPC_REQ_METHOD_LEN]
    add     x4, sp, #80
    bl      SYM(mako_rpc_route_lookup)
    cbnz    x0, .Ltr_fail
    ldr     x1, [sp, #80]
    mov     x2, #0x1111
    cmp     x1, x2
    b.ne    .Ltr_fail

    /* Missing method -> -32601 */
    ADR_PAGE(x0, L_t_routes)
    ADD_PAGEOFF(x0, L_t_routes)
    mov     x1, #2
    ADR_PAGE(x2, L_t_m_miss)
    ADD_PAGEOFF(x2, L_t_m_miss)
    mov     x3, #9
    add     x4, sp, #80
    bl      SYM(mako_rpc_route_lookup)
    movn    x1, #0x7f58                 /* -32601 */
    cmp     x0, x1
    b.ne    .Ltr_fail

    /* Reject jsonrpc != "2.0" and non-structured params -> -32600 */
    ADR_PAGE(x0, L_t_rpc_badv)
    ADD_PAGEOFF(x0, L_t_rpc_badv)
    mov     x1, #0
    mov     x2, #(L_t_rpc_badv_end - L_t_rpc_badv)
    add     x3, sp, #16
    bl      SYM(mako_rpc_parse_req)
    movn    x1, #0x7f57                 /* -32600 */
    cmp     x0, x1
    b.ne    .Ltr_fail

    ADR_PAGE(x0, L_t_rpc_badp)
    ADD_PAGEOFF(x0, L_t_rpc_badp)
    mov     x1, #0
    mov     x2, #(L_t_rpc_badp_end - L_t_rpc_badp)
    add     x3, sp, #16
    bl      SYM(mako_rpc_parse_req)
    movn    x1, #0x7f57
    cmp     x0, x1
    b.ne    .Ltr_fail

    /* Format result response and validate as RFC 8259 JSON with "result" key */
    add     x0, sp, #88
    add     x1, sp, #128
    mov     x2, #224
    bl      SYM(mako_json_w_init)
    add     x0, sp, #88
    ADR_PAGE(x1, L_t_id_7)
    ADD_PAGEOFF(x1, L_t_id_7)
    mov     x2, #1
    ADR_PAGE(x3, L_t_res_hex)
    ADD_PAGEOFF(x3, L_t_res_hex)
    mov     x4, #8
    bl      SYM(mako_rpc_write_result)
    cbnz    x0, .Ltr_fail
    ldr     x2, [sp, #88 + JSON_W_LEN]
    add     x0, sp, #128
    mov     x1, #0
    ADR_PAGE(x3, L_t_k_res)
    ADD_PAGEOFF(x3, L_t_k_res)
    mov     x4, #6
    add     x5, sp, #112
    add     x6, sp, #120
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Ltr_fail
    ldr     x1, [sp, #120]
    cmp     x1, #8
    b.ne    .Ltr_fail

    /* Format error response (-32601, null id) and validate as RFC 8259 JSON */
    add     x0, sp, #88
    add     x1, sp, #128
    mov     x2, #224
    bl      SYM(mako_json_w_init)
    add     x0, sp, #88
    mov     x1, #0
    mov     x2, #0
    movn    x3, #0x7f58                 /* -32601 */
    bl      SYM(mako_rpc_write_error)
    cbnz    x0, .Ltr_fail
    ldr     x2, [sp, #88 + JSON_W_LEN]
    add     x0, sp, #128
    mov     x1, #0
    ADR_PAGE(x3, L_t_k_err)
    ADD_PAGEOFF(x3, L_t_k_err)
    mov     x4, #5
    add     x5, sp, #112
    add     x6, sp, #120
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Ltr_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #368
    ret
.Ltr_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_rpc_envelope_and_router

/* Test 2: Streaming JSON-RPC 2.0 batch iterator + error code formatter fuzz. */
FN_BEGIN mako_test_rpc_batch_and_fuzz
    stp     x29, x30, [sp, #-368]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* req=[sp,#32..95], ioff=[sp,#96], ilen=[sp,#104], npos=[sp,#112]
     * prng=[sp,#128..159], w=[sp,#160..183], buf=[sp,#192..351] (160) */

    ADR_PAGE(x0, L_t_rpc_batch)
    ADD_PAGEOFF(x0, L_t_rpc_batch)
    mov     x1, #(L_t_rpc_batch_end - L_t_rpc_batch)
    bl      SYM(mako_rpc_is_batch)
    cmp     x0, #1
    b.ne    .Ltrb_fail

    /* Iterate 2 batch items starting after '[' (pos = 1) */
    mov     x19, #1                     /* pos */
    mov     x20, #0                     /* count */
.Ltrb_loop:
    ADR_PAGE(x0, L_t_rpc_batch)
    ADD_PAGEOFF(x0, L_t_rpc_batch)
    mov     x1, x19
    mov     x2, #(L_t_rpc_batch_end - L_t_rpc_batch)
    add     x3, sp, #96
    add     x4, sp, #104
    add     x5, sp, #112
    bl      SYM(mako_rpc_batch_next)
    cmp     x0, #0
    b.lt    .Ltrb_fail
    cbz     x0, .Ltrb_done
    /* Parse each yielded batch item as a valid JSON-RPC 2.0 request */
    ADR_PAGE(x0, L_t_rpc_batch)
    ADD_PAGEOFF(x0, L_t_rpc_batch)
    ldr     x1, [sp, #96]
    ldr     x2, [sp, #104]
    add     x2, x1, x2
    add     x3, sp, #32
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Ltrb_fail
    add     x20, x20, #1
    ldr     x19, [sp, #112]
    b       .Ltrb_loop
.Ltrb_done:
    cmp     x20, #2
    b.ne    .Ltrb_fail

    /* Seeded 512-iter fuzz: random error codes serialize to valid JSON */
    add     x0, sp, #128
    movz    x1, #0x2000
    movk    x1, #0x8545, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #512
.Ltrb_fuzz:
    cbz     x19, .Ltrb_ok
    sub     x19, x19, #1
    add     x0, sp, #128
    bl      SYM(mako_prng_next)
    asr     x20, x0, #48                /* signed 16-bit code */
    add     x0, sp, #160
    add     x1, sp, #192
    mov     x2, #160
    bl      SYM(mako_json_w_init)
    add     x0, sp, #160
    mov     x1, #0
    mov     x2, #0
    mov     x3, x20
    bl      SYM(mako_rpc_write_error)
    cbnz    x0, .Ltrb_fail
    ldr     x2, [sp, #160 + JSON_W_LEN]
    add     x0, sp, #192
    mov     x1, #0
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #160 + JSON_W_LEN]
    cmp     x0, x2
    b.ne    .Ltrb_fail
    b       .Ltrb_fuzz

.Ltrb_ok:
    mov     x0, #0
    b       .Ltrb_exit
.Ltrb_fail:
    mov     x0, #1
.Ltrb_exit:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #368
    ret
FN_END mako_test_rpc_batch_and_fuzz
