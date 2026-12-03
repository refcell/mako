/* Native AArch64 tests for optimism-rpc request builders & response parsers. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "op_rpc_defs.inc"

SECTION_RODATA
.p2align 3
L_opt_exp_sync:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"optimism_syncStatus\",\"params\":[]}"
L_opt_exp_out:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"optimism_outputAtBlock\","
    .ascii "\"params\":[\"safe\"]}"
L_opt_exp_raw:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"debug_getRawBlock\","
    .ascii "\"params\":[\"0x2a\"]}"
L_opt_sample_out:
    .ascii "{\"outputRoot\":\"0x00000000000000000000000000000000000000000000000000000000000000aa\","
    .ascii "\"blockRef\":{\"hash\":"
    .ascii "\"0x0000000000000000000000000000000000000000000000000000000000000003\","
    .ascii "\"number\":200,\"parentHash\":"
    .ascii "\"0x0000000000000000000000000000000000000000000000000000000000000002\","
    .ascii "\"timestamp\":1234567900,\"l1origin\":{\"hash\":"
    .ascii "\"0x0000000000000000000000000000000000000000000000000000000000000001\","
    .ascii "\"number\":100},\"sequenceNumber\":5}}"
L_opt_sample_out_end:

.text

FN_BEGIN mako_test_op_rpc_codecs
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp+32..191]  = MakoOpOutputAtBlock (160B)
     * [sp+192..351] = JSON output buffer (160B) */

    /* 1. optimism_syncStatus request builder */
    mov     x0, #7
    add     x1, sp, #192
    mov     x2, #160
    bl      SYM(mako_op_rpc_req_sync_status)
    cmp     x0, #67
    b.ne    .Lopt_fail
    ADR_PAGE(x19, L_opt_exp_sync)
    ADD_PAGEOFF(x19, L_opt_exp_sync)
    mov     x8, #0
.Lopt_c1:
    cmp     x8, #67
    b.hs    .Lopt_t2
    add     x10, sp, #192
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lopt_fail
    add     x8, x8, #1
    b       .Lopt_c1

.Lopt_t2:
    /* 2. optimism_outputAtBlock("safe") request builder & invalid tag rejection */
    mov     x0, #9
    mov     x1, #OP_TAG_SAFE
    mov     x2, #0
    add     x3, sp, #192
    mov     x4, #160
    bl      SYM(mako_op_rpc_req_output_at_block)
    cmp     x0, #76
    b.ne    .Lopt_fail
    ADR_PAGE(x19, L_opt_exp_out)
    ADD_PAGEOFF(x19, L_opt_exp_out)
    mov     x8, #0
.Lopt_c2:
    cmp     x8, #76
    b.hs    .Lopt_t2b
    add     x10, sp, #192
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lopt_fail
    add     x8, x8, #1
    b       .Lopt_c2

.Lopt_t2b:
    mov     x0, #9
    mov     x1, #99
    mov     x2, #0
    add     x3, sp, #192
    mov     x4, #160
    bl      SYM(mako_op_rpc_req_output_at_block)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lopt_fail

    /* 3. debug_getRawBlock(42 -> "0x2a") */
    mov     x0, #11
    mov     x1, #42
    add     x2, sp, #192
    mov     x3, #160
    bl      SYM(mako_op_rpc_req_raw_block)
    cmp     x0, #72
    b.ne    .Lopt_fail
    ADR_PAGE(x19, L_opt_exp_raw)
    ADD_PAGEOFF(x19, L_opt_exp_raw)
    mov     x8, #0
.Lopt_c3:
    cmp     x8, #72
    b.hs    .Lopt_t4
    add     x10, sp, #192
    ldrb    w9, [x10, x8]
    ldrb    w11, [x19, x8]
    cmp     w9, w11
    b.ne    .Lopt_fail
    add     x8, x8, #1
    b       .Lopt_c3

.Lopt_t4:
    /* 4. Parse OutputAtBlock JSON (exact base-ref schema) */
    ADR_PAGE(x0, L_opt_sample_out)
    ADD_PAGEOFF(x0, L_opt_sample_out)
    ADR_PAGE(x1, L_opt_sample_out_end)
    ADD_PAGEOFF(x1, L_opt_sample_out_end)
    sub     x1, x1, x0
    add     x2, sp, #32
    bl      SYM(mako_op_rpc_parse_output_at_block)
    cbnz    x0, .Lopt_fail
    ldrb    w8, [sp, #(32 + OP_OUT_ROOT + 31)]
    cmp     w8, #0xAA
    b.ne    .Lopt_fail
    ldrb    w8, [sp, #(32 + OP_OUT_BLOCK_REF + OP_L2REF_HASH + 31)]
    cmp     w8, #3
    b.ne    .Lopt_fail
    ldr     x8, [sp, #(32 + OP_OUT_BLOCK_REF + OP_L2REF_NUMBER)]
    cmp     x8, #200
    b.ne    .Lopt_fail
    ldrb    w8, [sp, #(32 + OP_OUT_BLOCK_REF + OP_L2REF_L1_HASH + 31)]
    cmp     w8, #1
    b.ne    .Lopt_fail
    ldr     x8, [sp, #(32 + OP_OUT_BLOCK_REF + OP_L2REF_L1_NUMBER)]
    cmp     x8, #100
    b.ne    .Lopt_fail
    ldr     x8, [sp, #(32 + OP_OUT_BLOCK_REF + OP_L2REF_SEQ_NUM)]
    cmp     x8, #5
    b.ne    .Lopt_fail

    /* 5. sync_heads_ordered: 198 <= 199 <= 200 ok; 200 <= 199 -> INVALID */
    mov     x0, #198
    mov     x1, #199
    mov     x2, #200
    bl      SYM(mako_op_rpc_sync_heads_ordered)
    cbnz    x0, .Lopt_fail
    mov     x0, #200
    mov     x1, #199
    mov     x2, #200
    bl      SYM(mako_op_rpc_sync_heads_ordered)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lopt_fail

    mov     x0, #0
    b       .Lopt_ret
.Lopt_fail:
    mov     x0, #1
.Lopt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    ret
FN_END mako_test_op_rpc_codecs
