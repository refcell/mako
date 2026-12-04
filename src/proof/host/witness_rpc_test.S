/* Tests for src/proof/host/witness_rpc.S (RpcError retry classification & 500B truncation,
 * debug_executionWitness / prover_submitJob / prover_getJobStatus JSON-RPC request builders,
 * execution witness preimage ingestion into MakoWitnessStore, and job-status parsing). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../preimage/preimage_defs.inc"
#include "../mpt/mpt_defs.inc"
#include "host_defs.inc"

SECTION_RODATA
.p2align 3
L_tw_exp_ew:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,"
    .ascii "\"method\":\"debug_executionWitness\",\"params\":[\"0x10\"]}"
L_tw_exp_gs:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"prover_getJobStatus\",\"params\":[42]}"
L_tw_ew_resp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{"
    .ascii "\"state\":[\"0xaa01\",\"0xbb02\"],"
    .ascii "\"codes\":[\"0x6000\"],\"headers\":[\"0xdeadbeef\"]}}"
L_tw_gs_resp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"status\":2,\"attempts\":3}}"
L_tw_gs_bad:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"status\":9,\"attempts\":1}}"
L_tw_item0:
    .byte 0xaa, 0x01
L_tw_item3:
    .byte 0xde, 0xad, 0xbe, 0xef

.text
.p2align 2

FN_BEGIN mako_test_proof_host_witness_rpc
    sub     sp, sp, #2048
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    /* [32..351]=req_buf(320B), [352]=out_len, [360]=status, [368]=attempts, [376]=total,
     * [384..431]=store(48B), [432..463]=key(32B), [464]=val_ptr, [472]=val_len,
     * [480..991]=entries(8*64=512B), [992..1247]=data(256B), [1248..1407]=scratch(160B),
     * [1408..1951]=trunc_out(544B) */

    /* 1. RpcError retry classification. */
    mov     x0, #WRPC_ERR_TRANSPORT
    bl      SYM(mako_wrpc_classify_err)
    cmp     x0, #1
    b.ne    .Ltw_fail
    mov     x0, #WRPC_ERR_CONNECTION
    bl      SYM(mako_wrpc_classify_err)
    cmp     x0, #1
    b.ne    .Ltw_fail
    mov     x0, #WRPC_ERR_WITNESS_NF
    bl      SYM(mako_wrpc_classify_err)
    cbnz    x0, .Ltw_fail
    mov     x0, #0
    bl      SYM(mako_wrpc_classify_err)
    cbnz    x0, .Ltw_fail

    /* 2. Truncation at 500B + "... (truncated)" = 515B. */
    add     x0, sp, #1408
    mov     x1, #544
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #480                /* reuse 512B region filled with 'A' */
    mov     x1, #0
.Ltw_fill_a:
    cmp     x1, #512
    b.hs    .Ltw_fill_done
    mov     w2, #65
    strb    w2, [x0, x1]
    add     x1, x1, #1
    b       .Ltw_fill_a
.Ltw_fill_done:
    add     x0, sp, #480
    mov     x1, #510                    /* > 500 -> truncates to 515 */
    add     x2, sp, #1408
    mov     x3, #544
    add     x4, sp, #352
    bl      SYM(mako_wrpc_truncate_err)
    cbnz    x0, .Ltw_fail
    ldr     x1, [sp, #352]
    cmp     x1, #515
    b.ne    .Ltw_fail
    ldrb    w1, [sp, #1408 + 500]
    cmp     w1, #46                     /* '.' */
    b.ne    .Ltw_fail
    ldrb    w1, [sp, #1408 + 514]
    cmp     w1, #41                     /* ')' */
    b.ne    .Ltw_fail

    /* 3. debug_executionWitness request builder (id=7, block=16 -> "0x10"). */
    mov     x0, #7
    mov     x1, #16
    add     x2, sp, #32
    mov     x3, #320
    add     x4, sp, #352
    bl      SYM(mako_wrpc_req_exec_witness)
    cbnz    x0, .Ltw_fail
    ldr     x2, [sp, #352]
    cmp     x2, #76
    b.ne    .Ltw_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_tw_exp_ew)
    ADD_PAGEOFF(x1, L_tw_exp_ew)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltw_fail

    /* 4. prover_submitJob request builder (rejects num_blocks=0, builds valid request). */
    mov     x0, #8
    mov     x1, #100
    mov     x2, #0
    mov     x3, #1
    add     x4, sp, #432
    add     x5, sp, #32
    mov     x6, #320
    add     x7, sp, #352
    bl      SYM(mako_wrpc_req_submit_job)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltw_fail
    add     x0, sp, #432
    mov     x1, #32
    bl      SYM(mako_bytes_zero)
    mov     x0, #8
    mov     x1, #100
    mov     x2, #10
    mov     x3, #1
    add     x4, sp, #432
    add     x5, sp, #32
    mov     x6, #320
    add     x7, sp, #352
    bl      SYM(mako_wrpc_req_submit_job)
    cbnz    x0, .Ltw_fail
    ldr     x1, [sp, #352]
    cmp     x1, #130
    b.lo    .Ltw_fail

    /* 5. prover_getJobStatus request builder. */
    mov     x0, #9
    mov     x1, #42
    add     x2, sp, #32
    mov     x3, #320
    add     x4, sp, #352
    bl      SYM(mako_wrpc_req_job_status)
    cbnz    x0, .Ltw_fail
    ldr     x2, [sp, #352]
    cmp     x2, #69
    b.ne    .Ltw_fail
    add     x0, sp, #32
    ADR_PAGE(x1, L_tw_exp_gs)
    ADD_PAGEOFF(x1, L_tw_exp_gs)
    bl      SYM(mako_bytes_eq)
    cmp     x0, #1
    b.ne    .Ltw_fail

    /* 6. debug_executionWitness preimage ingestion into MakoWitnessStore (4 items total). */
    add     x0, sp, #384
    add     x1, sp, #480
    mov     x2, #8
    add     x3, sp, #992
    mov     x4, #256
    bl      SYM(mako_mpt_store_init)
    add     x0, sp, #384
    ADR_PAGE(x1, L_tw_ew_resp)
    ADD_PAGEOFF(x1, L_tw_ew_resp)
    mov     x2, #107
    add     x3, sp, #1248
    mov     x4, #160
    add     x5, sp, #376
    bl      SYM(mako_wrpc_ingest_exec_witness)
    cbnz    x0, .Ltw_fail
    ldr     x1, [sp, #376]
    cmp     x1, #4
    b.ne    .Ltw_fail

    /* Verify keccak256(0xdeadbeef) key is retrievable from store with 4 bytes. */
    add     x0, sp, #432
    ADR_PAGE(x1, L_tw_item3)
    ADD_PAGEOFF(x1, L_tw_item3)
    mov     x2, #4
    bl      SYM(mako_keccak256)
    mov     w1, #PREIMAGE_KEY_KECCAK256
    strb    w1, [sp, #432]
    add     x0, sp, #384
    add     x1, sp, #432
    add     x2, sp, #464
    add     x3, sp, #472
    bl      SYM(mako_mpt_store_get)
    cbnz    x0, .Ltw_fail
    ldr     x1, [sp, #472]
    cmp     x1, #4
    b.ne    .Ltw_fail

    /* 7. prover_getJobStatus response parsing (valid status=2, attempts=3; reject status=9). */
    ADR_PAGE(x0, L_tw_gs_resp)
    ADD_PAGEOFF(x0, L_tw_gs_resp)
    mov     x1, #59
    add     x2, sp, #360
    add     x3, sp, #368
    bl      SYM(mako_wrpc_parse_job_status)
    cbnz    x0, .Ltw_fail
    ldr     x1, [sp, #360]
    cmp     x1, #2
    b.ne    .Ltw_fail
    ldr     x1, [sp, #368]
    cmp     x1, #3
    b.ne    .Ltw_fail
    ADR_PAGE(x0, L_tw_gs_bad)
    ADD_PAGEOFF(x0, L_tw_gs_bad)
    mov     x1, #59
    add     x2, sp, #360
    add     x3, sp, #368
    bl      SYM(mako_wrpc_parse_job_status)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Ltw_fail

    mov     x0, #0
    b       .Ltw_ret
.Ltw_fail:
    mov     x0, #1
.Ltw_ret:
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #2048
    ret
FN_END mako_test_proof_host_witness_rpc
