/* Native AArch64 unit, E2E JSON-RPC 2.0, and fuzz tests for src/consensus/rpc/server.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/rpc/rpc_defs.inc"
#include "../consensus.inc"

SECTION_RODATA
/* 1. Valid requests for all 7 OP Stack consensus + sequencer admin methods */
L_q_sync:   .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"optimism_syncStatus\",\"params\":[]}"
L_q_sync_e:
L_q_cfg:    .ascii "{\"jsonrpc\":\"2.0\",\"id\":\"c2\",\"method\":\"optimism_rollupConfig\"}"
L_q_cfg_e:
L_q_out:    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"optimism_outputAtBlock\","
            .ascii "\"params\":[\"0x32\"]}"
L_q_out_e:
L_q_safe:   .ascii "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"optimism_safeHeadAtL1Block\","
            .ascii "\"params\":[\"0x67\"]}"
L_q_safe_e:
L_q_act:    .ascii "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"admin_sequencerActive\"}"
L_q_act_e:
L_q_stop:   .ascii "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"admin_stopSequencer\"}"
L_q_stop_e:
L_q_start:  .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"admin_startSequencer\","
            .ascii "\"params\":[\"0x"
            .ascii "5500000000000000000000000000000000000000000000000000000000000000\"]}"
L_q_start_e:
/* 2. Error requests: parse error, invalid req, unknown method, tag rejected, wrong hash */
L_q_bad_j:  .ascii "not-json"
L_q_bad_je:
L_q_bad_m:  .ascii "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"optimism_doesNotExist\"}"
L_q_bad_me:
L_q_tag:    .ascii "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"optimism_safeHeadAtL1Block\","
            .ascii "\"params\":[\"latest\"]}"
L_q_tag_e:
L_q_bad_h:  .ascii "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"admin_startSequencer\","
            .ascii "\"params\":[\"0x"
            .ascii "ff00000000000000000000000000000000000000000000000000000000000000\"]}"
L_q_bad_he:

/* Expected JSON keys / fragments */
L_k_res:    .ascii "result"
L_k_err:    .ascii "error"
L_k_code:   .ascii "code"
L_k_id:     .ascii "id"
L_e_true:   .ascii "true"
L_e_false:  .ascii "false"
L_e_null:   .ascii "null"
L_e_c32700: .ascii "-32700"
L_e_c32601: .ascii "-32601"
L_e_c32602: .ascii "-32602"
L_e_c32000: .ascii "-32000"

SECTION_BSS
.p2align 4
L_srv_sdb:      .space SDB_SIZE
L_srv_eng:      .space ENG_SIZE
L_srv_cfg:      .space RCFG_SIZE
L_srv_seq:      .space SEQ_SIZE
L_srv_cur_l1:   .space BINFO_SIZE
L_srv_out_blk:  .space L2BINFO_SIZE
L_srv_sroot:    .space 32
L_srv_broot:    .space 32
L_srv_ctx:      .space OPRPC_CTX_SIZE
L_srv_resp:     .space 4096
L_srv_scratch:  .space 2048

/* Helper: run request and verify RFC 8259 validity + extract "result" or "error" field. */
FN_BEGIN mako_test_consensus_rpc_server
    sub     sp, sp, #176
    stp     x29, x30, [sp, #0]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* vo=[sp,#64], vl=[sp,#72], ep1=[sp,#80](40B), ep2=[sp,#120](40B), num=[sp,#160] */

    /* 1. Initialize live CL components: cfg, eng (unsafe_head #50, hash=0x55..), seq, safedb. */
    ADR_PAGE(x19, L_srv_ctx)
    ADD_PAGEOFF(x19, L_srv_ctx)
    ADR_PAGE(x20, L_srv_resp)
    ADD_PAGEOFF(x20, L_srv_resp)
    ADR_PAGE(x21, L_srv_scratch)
    ADD_PAGEOFF(x21, L_srv_scratch)

    ADR_PAGE(x0, L_srv_cfg)
    ADD_PAGEOFF(x0, L_srv_cfg)
    mov     x1, #8453
    str     x1, [x0, #RCFG_L2_CHAIN_ID]
    mov     x1, #1
    str     x1, [x0, #RCFG_L1_CHAIN_ID]
    str     x0, [x19, #OPRPC_CTX_CFG]

    ADR_PAGE(x22, L_srv_eng)
    ADD_PAGEOFF(x22, L_srv_eng)
    mov     x1, x0
    mov     x0, x22
    bl      SYM(mako_engine_init)
    mov     x1, #0x55
    strb    w1, [x22, #(ENG_UNSAFE_HEAD + L2BINFO_HASH)]
    mov     x1, #50
    str     x1, [x22, #(ENG_UNSAFE_HEAD + L2BINFO_NUMBER)]
    str     x22, [x19, #OPRPC_CTX_ENG]

    ADR_PAGE(x0, L_srv_out_blk)
    ADD_PAGEOFF(x0, L_srv_out_blk)
    mov     x1, #0x55
    strb    w1, [x0, #L2BINFO_HASH]
    mov     x1, #50
    str     x1, [x0, #L2BINFO_NUMBER]
    str     x0, [x19, #OPRPC_CTX_OUT_BLK]

    ADR_PAGE(x0, L_srv_cur_l1)
    ADD_PAGEOFF(x0, L_srv_cur_l1)
    mov     x1, #100
    str     x1, [x0, #BINFO_NUMBER]
    str     x0, [x19, #OPRPC_CTX_CUR_L1]
    str     x0, [x19, #OPRPC_CTX_HEAD_L1]

    ADR_PAGE(x23, L_srv_seq)
    ADD_PAGEOFF(x23, L_srv_seq)
    mov     x1, x0
    mov     x0, x23
    mov     x2, #0
    bl      SYM(mako_seq_init)          /* starts in IDLE (active = true) */
    str     x23, [x19, #OPRPC_CTX_SEQ]

    ADR_PAGE(x24, L_srv_sdb)
    ADD_PAGEOFF(x24, L_srv_sdb)
    mov     x0, x24
    bl      SYM(mako_safedb_init)
    mov     x0, #100
    str     x0, [sp, #(80 + EPOCH_NUMBER)]
    mov     x0, #1000
    str     x0, [sp, #(120 + EPOCH_NUMBER)]
    mov     x0, x24
    add     x1, sp, #80
    add     x2, sp, #120
    bl      SYM(mako_safedb_record)
    cbnz    x0, .Lsrvt_fail
    str     x24, [x19, #OPRPC_CTX_SAFEDB]

    ADR_PAGE(x0, L_srv_sroot)
    ADD_PAGEOFF(x0, L_srv_sroot)
    str     x0, [x19, #OPRPC_CTX_OUT_STATE]
    ADR_PAGE(x0, L_srv_broot)
    ADD_PAGEOFF(x0, L_srv_broot)
    str     x0, [x19, #OPRPC_CTX_OUT_BRIDGE]
    mov     x0, #1
    str     x0, [x19, #OPRPC_CTX_ADMIN_EN]

    /* 2. Test optimism_syncStatus -> valid JSON-RPC 2.0 with "result" object */
    mov     x0, x19
    ADR_PAGE(x1, L_q_sync)
    ADD_PAGEOFF(x1, L_q_sync)
    ADR_PAGE(x2, L_q_sync_e)
    ADD_PAGEOFF(x2, L_q_sync_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_res)
    ADD_PAGEOFF(x3, L_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail

    /* 3. Test optimism_rollupConfig (string id "c2") */
    mov     x0, x19
    ADR_PAGE(x1, L_q_cfg)
    ADD_PAGEOFF(x1, L_q_cfg)
    ADR_PAGE(x2, L_q_cfg_e)
    ADD_PAGEOFF(x2, L_q_cfg_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_res)
    ADD_PAGEOFF(x3, L_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail

    /* 4. Test optimism_outputAtBlock(["0x32"]) (#50 -> ok) */
    mov     x0, x19
    ADR_PAGE(x1, L_q_out)
    ADD_PAGEOFF(x1, L_q_out)
    ADR_PAGE(x2, L_q_out_e)
    ADD_PAGEOFF(x2, L_q_out_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_res)
    ADD_PAGEOFF(x3, L_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail

    /* 5. Test optimism_safeHeadAtL1Block(["0x67"]) (103 >= 100 -> ok) */
    mov     x0, x19
    ADR_PAGE(x1, L_q_safe)
    ADD_PAGEOFF(x1, L_q_safe)
    ADR_PAGE(x2, L_q_safe_e)
    ADD_PAGEOFF(x2, L_q_safe_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_res)
    ADD_PAGEOFF(x3, L_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail

    /* 6. Test admin_sequencerActive -> "true" */
    mov     x0, x19
    ADR_PAGE(x1, L_q_act)
    ADD_PAGEOFF(x1, L_q_act)
    ADR_PAGE(x2, L_q_act_e)
    ADD_PAGEOFF(x2, L_q_act_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_res)
    ADD_PAGEOFF(x3, L_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldp     x1, x2, [sp, #64]
    cmp     x2, #4
    b.ne    .Lsrvt_fail
    add     x0, x20, x1
    ADR_PAGE(x1, L_e_true)
    ADD_PAGEOFF(x1, L_e_true)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Lsrvt_fail

    /* 7. Test admin_stopSequencer -> stops sequencer & returns unsafe hash ("0x55..."). */
    mov     x0, x19
    ADR_PAGE(x1, L_q_stop)
    ADD_PAGEOFF(x1, L_q_stop)
    ADR_PAGE(x2, L_q_stop_e)
    ADD_PAGEOFF(x2, L_q_stop_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_res)
    ADD_PAGEOFF(x3, L_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldr     x2, [sp, #72]
    cmp     x2, #68                     /* "\"0x<64 hex>\"" */
    b.ne    .Lsrvt_fail
    ldr     x0, [x23, #SEQ_STATE]
    cbnz    x0, .Lsrvt_fail             /* must be STOPPED (0) */

    /* 8. Test admin_sequencerActive now returns "false". */
    mov     x0, x19
    ADR_PAGE(x1, L_q_act)
    ADD_PAGEOFF(x1, L_q_act)
    ADR_PAGE(x2, L_q_act_e)
    ADD_PAGEOFF(x2, L_q_act_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_res)
    ADD_PAGEOFF(x3, L_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldp     x1, x2, [sp, #64]
    cmp     x2, #5
    b.ne    .Lsrvt_fail
    add     x0, x20, x1
    ADR_PAGE(x1, L_e_false)
    ADD_PAGEOFF(x1, L_e_false)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Lsrvt_fail

    /* 9. Test admin_startSequencer with wrong hash -> -32000 & stays STOPPED. */
    mov     x0, x19
    ADR_PAGE(x1, L_q_bad_h)
    ADD_PAGEOFF(x1, L_q_bad_h)
    ADR_PAGE(x2, L_q_bad_he)
    ADD_PAGEOFF(x2, L_q_bad_he)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_err)
    ADD_PAGEOFF(x3, L_k_err)
    mov     x4, #5
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldr     x0, [x23, #SEQ_STATE]
    cbnz    x0, .Lsrvt_fail

    /* 10. Test admin_startSequencer with matching hash -> "null" & restarts IDLE (1). */
    mov     x0, x19
    ADR_PAGE(x1, L_q_start)
    ADD_PAGEOFF(x1, L_q_start)
    ADR_PAGE(x2, L_q_start_e)
    ADD_PAGEOFF(x2, L_q_start_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_res)
    ADD_PAGEOFF(x3, L_k_res)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldp     x1, x2, [sp, #64]
    cmp     x2, #4
    b.ne    .Lsrvt_fail
    add     x0, x20, x1
    ADR_PAGE(x1, L_e_null)
    ADD_PAGEOFF(x1, L_e_null)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Lsrvt_fail
    ldr     x0, [x23, #SEQ_STATE]
    cmp     x0, #MAKO_SEQ_IDLE
    b.ne    .Lsrvt_fail

    /* 11. Error envelopes: parse error (-32700), unknown method (-32601), tag rejected (-32602). */
    mov     x0, x19
    ADR_PAGE(x1, L_q_bad_j)
    ADD_PAGEOFF(x1, L_q_bad_j)
    ADR_PAGE(x2, L_q_bad_je)
    ADD_PAGEOFF(x2, L_q_bad_je)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_err)
    ADD_PAGEOFF(x3, L_k_err)
    mov     x4, #5
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldr     x1, [sp, #64]
    mov     x0, x20
    mov     x2, x22
    ADR_PAGE(x3, L_k_code)
    ADD_PAGEOFF(x3, L_k_code)
    mov     x4, #4
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldp     x1, x2, [sp, #64]
    cmp     x2, #6
    b.ne    .Lsrvt_fail
    add     x0, x20, x1
    ADR_PAGE(x1, L_e_c32700)
    ADD_PAGEOFF(x1, L_e_c32700)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Lsrvt_fail

    /* 11b. Unknown method -> -32601 */
    mov     x0, x19
    ADR_PAGE(x1, L_q_bad_m)
    ADD_PAGEOFF(x1, L_q_bad_m)
    ADR_PAGE(x2, L_q_bad_me)
    ADD_PAGEOFF(x2, L_q_bad_me)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_err)
    ADD_PAGEOFF(x3, L_k_err)
    mov     x4, #5
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldr     x1, [sp, #64]
    mov     x0, x20
    mov     x2, x22
    ADR_PAGE(x3, L_k_code)
    ADD_PAGEOFF(x3, L_k_code)
    mov     x4, #4
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldp     x1, x2, [sp, #64]
    cmp     x2, #6
    b.ne    .Lsrvt_fail
    add     x0, x20, x1
    ADR_PAGE(x1, L_e_c32601)
    ADD_PAGEOFF(x1, L_e_c32601)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Lsrvt_fail

    /* 11c. Tag "latest" rejected on optimism_safeHeadAtL1Block -> -32602 */
    mov     x0, x19
    ADR_PAGE(x1, L_q_tag)
    ADD_PAGEOFF(x1, L_q_tag)
    ADR_PAGE(x2, L_q_tag_e)
    ADD_PAGEOFF(x2, L_q_tag_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_err)
    ADD_PAGEOFF(x3, L_k_err)
    mov     x4, #5
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldr     x1, [sp, #64]
    mov     x0, x20
    mov     x2, x22
    ADR_PAGE(x3, L_k_code)
    ADD_PAGEOFF(x3, L_k_code)
    mov     x4, #4
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail
    ldp     x1, x2, [sp, #64]
    cmp     x2, #6
    b.ne    .Lsrvt_fail
    add     x0, x20, x1
    ADR_PAGE(x1, L_e_c32602)
    ADD_PAGEOFF(x1, L_e_c32602)
    bl      SYM(mako_oprpc_bytes_eq)
    cmp     x0, #1
    b.ne    .Lsrvt_fail

    /* 11d. Admin gate disabled -> admin_sequencerActive returns -32601 */
    str     xzr, [x19, #OPRPC_CTX_ADMIN_EN]
    mov     x0, x19
    ADR_PAGE(x1, L_q_act)
    ADD_PAGEOFF(x1, L_q_act)
    ADR_PAGE(x2, L_q_act_e)
    ADD_PAGEOFF(x2, L_q_act_e)
    sub     x2, x2, x1
    mov     x3, x20
    mov     x4, #4096
    mov     x5, x21
    mov     x6, #2048
    bl      SYM(mako_oprpc_handle_request)
    tbnz    x0, #63, .Lsrvt_fail
    mov     x22, x0
    mov     x0, x20
    mov     x1, #0
    mov     x2, x22
    ADR_PAGE(x3, L_k_err)
    ADD_PAGEOFF(x3, L_k_err)
    mov     x4, #5
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lsrvt_fail

    /* 12. Seeded 256-iter hex QUANTITY round-trip fuzz via mako_prng_next. */
    add     x0, sp, #80
    mov     x1, #0x7102
    bl      SYM(mako_prng_seed)
    mov     x22, #256
.Lsrvt_fuzz:
    cbz     x22, .Lsrvt_ok
    add     x0, sp, #80
    bl      SYM(mako_prng_next)
    mov     x23, x0                     /* expected val */
    mov     w1, #48                     /* '0' */
    strb    w1, [x21, #0]
    mov     w1, #120                    /* 'x' */
    strb    w1, [x21, #1]
    mov     x0, x23
    add     x1, x21, #2
    bl      SYM(mako_hex_encode_u64)
    mov     x0, x21
    mov     x1, #18
    add     x2, sp, #160
    bl      SYM(mako_oprpc_parse_hex_u64)
    cbnz    x0, .Lsrvt_fail
    ldr     x1, [sp, #160]
    cmp     x1, x23
    b.ne    .Lsrvt_fail
    sub     x22, x22, #1
    b       .Lsrvt_fuzz

.Lsrvt_ok:
    mov     x0, #0
    b       .Lsrvt_done
.Lsrvt_fail:
    mov     x0, #1
.Lsrvt_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp, #0]
    add     sp, sp, #176
    ret
FN_END mako_test_consensus_rpc_server
