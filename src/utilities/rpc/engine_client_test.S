/* Unit, golden-vector, HTTP+JWT, and fuzz tests for src/utilities/rpc/engine_client.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"
#include "../http/http_defs.inc"

SECTION_RODATA
.p2align 3
L_et_host:
    .ascii "127.0.0.1:8551"
L_et_secret:
    .byte 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88
    .byte 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01
    .byte 0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x10
    .byte 0x32,0x54,0x76,0x98,0xba,0xdc,0xfe,0x09
L_et_pid:
    .byte 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08
L_et_gp4_exp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"engine_getPayloadV4\","
    .ascii "\"params\":[\"0x0102030405060708\"]}"
L_et_payload_json:
    .ascii "{\"blockNumber\":\"0x10\"}"
L_et_exec_reqs:
    .ascii "[\"0x0001\"]"
L_et_ps_valid:
    .ascii "{\"status\":\"VALID\",\"latestValidHash\":"
    .ascii "\"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    .ascii "\"validationError\":null}"
L_et_ps_invalid:
    .ascii "{\"status\":\"INVALID\",\"latestValidHash\":null,"
    .ascii "\"validationError\":\"bad state root\"}"
L_et_err_str:
    .ascii "bad state root"
L_et_fcu_ok_body:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"payloadStatus\":{\"status\":\"VALID\","
    .ascii "\"latestValidHash\":"
    .ascii "\"0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"},"
    .ascii "\"payloadId\":\"0xdeadbeefcafebabe\"}}"
L_et_fcu_null_pid:
    .ascii "{\"payloadStatus\":{\"status\":\"SYNCING\",\"latestValidHash\":null,"
    .ascii "\"validationError\":null},\"payloadId\":null}"
L_et_rpc_err_body:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"error\":"
    .ascii "{\"code\":-38001,\"message\":\"Unknown payload\"}}"
L_et_http_401:
    .ascii "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
L_et_http_partial:
    .ascii "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{\"jsonrpc\":"
L_et_st_ibh:
    .ascii "\"INVALID_BLOCK_HASH\""
L_et_st_acc:
    .ascii "\"ACCEPTED\""
L_et_st_bad:
    .ascii "\"UNKNOWN\""
L_et_m_fcu3:
    .ascii "engine_forkchoiceUpdatedV3"
L_et_m_np3:
    .ascii "engine_newPayloadV3"
L_et_m_np4:
    .ascii "engine_newPayloadV4"
L_et_sub_notx:
    .ascii "\"noTxPool\":true"
L_et_sub_1559:
    .ascii "\"eip1559Params\":\"0x"

.text

/* Local helper: fill dst[0..len) with constant byte val. */
.Let_fill:
    mov     x3, #0
.Let_fill_loop:
    cmp     x3, x1
    b.hs    .Let_fill_done
    strb    w2, [x0, x3]
    add     x3, x3, #1
    b       .Let_fill_loop
.Let_fill_done:
    ret

/* Local helper: search haystack[0..hlen) for needle[0..nlen) -> 1 if found, 0 else. */
.Let_contains:
    cmp     x3, x1
    b.hi    .Let_c_no
    sub     x4, x1, x3                  /* max start */
    mov     x5, #0
.Let_c_outer:
    cmp     x5, x4
    b.hi    .Let_c_no
    mov     x6, #0
.Let_c_inner:
    cmp     x6, x3
    b.hs    .Let_c_yes
    add     x7, x5, x6
    ldrb    w8, [x0, x7]
    ldrb    w9, [x2, x6]
    cmp     w8, w9
    b.ne    .Let_c_next
    add     x6, x6, #1
    b       .Let_c_inner
.Let_c_next:
    add     x5, x5, #1
    b       .Let_c_outer
.Let_c_yes:
    mov     x0, #1
    ret
.Let_c_no:
    mov     x0, #0
    ret

/* Test 1: cfg_init, next_id, is_engine_err, status_is_syncing, get_payload, fcu_v3, new_payload. */
.Let_part_builders:
    sub     sp, sp, #2304
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout:
     * [sp+64..127]    MakoEapiClientCfg (64B)
     * [sp+128..223]   MakoEapiFcuState (96B)
     * [sp+224..351]   MakoEapiAttrsV3 (128B)
     * [sp+352..415]   MakoEapiNewPayloadReq (64B)
     * [sp+416..479]   MakoRpcReq (64B)
     * [sp+480..543]   2 x 32B blob hashes (64B)
     * [sp+544..575]   parent_beacon (32B)
     * [sp+576..2111]  out_buf (1536B)
     */

    /* 1. cfg_init invalid cases */
    add     x0, sp, #64
    mov     x1, #0
    mov     x2, #14
    ADR_PAGE(x3, L_et_secret)
    ADD_PAGEOFF(x3, L_et_secret)
    bl      SYM(mako_eapi_cfg_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Let_pb_fail

    add     x0, sp, #64
    ADR_PAGE(x1, L_et_host)
    ADD_PAGEOFF(x1, L_et_host)
    mov     x2, #257
    ADR_PAGE(x3, L_et_secret)
    ADD_PAGEOFF(x3, L_et_secret)
    bl      SYM(mako_eapi_cfg_init)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Let_pb_fail

    /* Valid cfg_init + next_id monotonic & saturation */
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_host)
    ADD_PAGEOFF(x1, L_et_host)
    mov     x2, #14
    ADR_PAGE(x3, L_et_secret)
    ADD_PAGEOFF(x3, L_et_secret)
    bl      SYM(mako_eapi_cfg_init)
    cbnz    x0, .Let_pb_fail

    add     x0, sp, #64
    bl      SYM(mako_eapi_next_id)
    cmp     x0, #1
    b.ne    .Let_pb_fail
    add     x0, sp, #64
    bl      SYM(mako_eapi_next_id)
    cmp     x0, #2
    b.ne    .Let_pb_fail
    ldr     x8, [sp, #64 + EAPI_CFG_SENT_CNT]
    cmp     x8, #2
    b.ne    .Let_pb_fail

    /* Saturating next_id at UINT64_MAX */
    mov     x8, #-1
    str     x8, [sp, #64 + EAPI_CFG_NEXT_ID]
    add     x0, sp, #64
    bl      SYM(mako_eapi_next_id)
    cmp     x0, #-1
    b.ne    .Let_pb_fail
    ldr     x8, [sp, #64 + EAPI_CFG_NEXT_ID]
    cmp     x8, #-1
    b.ne    .Let_pb_fail

    /* 2. is_engine_err & status_is_syncing boundaries */
    mov     x0, #EAPI_ERR_UNKNOWN_PAYLOAD
    bl      SYM(mako_eapi_is_engine_err)
    cmp     x0, #1
    b.ne    .Let_pb_fail
    mov     x0, #EAPI_ERR_UNSUPPORTED_FORK
    bl      SYM(mako_eapi_is_engine_err)
    cmp     x0, #1
    b.ne    .Let_pb_fail
    mov     x0, #EAPI_ERR_UNSUPPORTED_FORK
    sub     x0, x0, #1
    bl      SYM(mako_eapi_is_engine_err)
    cbnz    x0, .Let_pb_fail
    mov     x0, #RPC_ERR_INVALID_PARAMS
    bl      SYM(mako_eapi_is_engine_err)
    cbnz    x0, .Let_pb_fail

    mov     x0, #EAPI_STATUS_SYNCING
    bl      SYM(mako_eapi_status_is_syncing)
    cmp     x0, #1
    b.ne    .Let_pb_fail
    mov     x0, #EAPI_STATUS_ACCEPTED
    bl      SYM(mako_eapi_status_is_syncing)
    cmp     x0, #1
    b.ne    .Let_pb_fail
    mov     x0, #EAPI_STATUS_VALID
    bl      SYM(mako_eapi_status_is_syncing)
    cbnz    x0, .Let_pb_fail
    mov     x0, #EAPI_STATUS_INVALID_BLK_HASH
    bl      SYM(mako_eapi_status_is_syncing)
    cbnz    x0, .Let_pb_fail

    /* 3. build_get_payload V4 exact golden match */
    mov     x0, #EAPI_VER_V4
    mov     x1, #42
    ADR_PAGE(x2, L_et_pid)
    ADD_PAGEOFF(x2, L_et_pid)
    add     x3, sp, #576
    mov     x4, #1536
    bl      SYM(mako_eapi_build_get_payload)
    cmp     x0, #88
    b.ne    .Let_pb_fail
    add     x0, sp, #576
    mov     x1, #88
    ADR_PAGE(x2, L_et_gp4_exp)
    ADD_PAGEOFF(x2, L_et_gp4_exp)
    mov     x3, #88
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Let_pb_fail

    /* Invalid version -> MAKO_ERR_INVALID */
    mov     x0, #2
    mov     x1, #1
    ADR_PAGE(x2, L_et_pid)
    ADD_PAGEOFF(x2, L_et_pid)
    add     x3, sp, #576
    mov     x4, #1536
    bl      SYM(mako_eapi_build_get_payload)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Let_pb_fail

    /* 4. build_fcu_v3 with null attrs and with full Base/OP V3 attrs */
    add     x0, sp, #128
    mov     x1, #32
    mov     x2, #0x11
    bl      .Let_fill
    add     x0, sp, #160
    mov     x1, #32
    mov     x2, #0x22
    bl      .Let_fill
    add     x0, sp, #192
    mov     x1, #32
    mov     x2, #0x33
    bl      .Let_fill

    mov     x0, #7
    add     x1, sp, #128
    mov     x2, #0
    add     x3, sp, #576
    mov     x4, #1536
    bl      SYM(mako_eapi_build_fcu_v3)
    cmp     x0, #0
    b.le    .Let_pb_fail
    mov     x19, x0                     /* len */
    /* Verify valid JSON-RPC 2.0 request envelope + method name */
    add     x0, sp, #576
    mov     x1, #0
    mov     x2, x19
    add     x3, sp, #416
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Let_pb_fail
    ldp     x8, x9, [sp, #416 + RPC_REQ_METHOD_OFF]
    add     x0, sp, #576
    add     x0, x0, x8
    mov     x1, x9
    ADR_PAGE(x2, L_et_m_fcu3)
    ADD_PAGEOFF(x2, L_et_m_fcu3)
    mov     x3, #26
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Let_pb_fail

    /* Populate full Base V3 attrs (all 4 optional flags) */
    add     x0, sp, #224
    mov     x1, #EAPI_ATTR_SIZE
    mov     x2, #0
    bl      .Let_fill
    movz    x8, #0x6700, lsl #16
    str     x8, [sp, #224 + EAPI_ATTR_TIMESTAMP]
    add     x0, sp, #224 + EAPI_ATTR_PREV_RANDAO
    mov     x1, #32
    mov     x2, #0x44
    bl      .Let_fill
    add     x0, sp, #224 + EAPI_ATTR_FEE_RECIP
    mov     x1, #20
    mov     x2, #0x55
    bl      .Let_fill
    add     x0, sp, #224 + EAPI_ATTR_PARENT_BEACON
    mov     x1, #32
    mov     x2, #0x66
    bl      .Let_fill
    movz    x8, #0x1c9, lsl #16         /* ~30M gas */
    str     x8, [sp, #224 + EAPI_ATTR_GAS_LIMIT]
    add     x0, sp, #224 + EAPI_ATTR_EIP1559
    mov     x1, #8
    mov     x2, #0x77
    bl      .Let_fill
    mov     x8, #1000
    str     x8, [sp, #224 + EAPI_ATTR_MIN_BASE_FEE]
    mov     x8, #15                     /* all 4 optional Base V3 flags */
    str     x8, [sp, #224 + EAPI_ATTR_FLAGS]

    mov     x0, #8
    add     x1, sp, #128
    add     x2, sp, #224
    add     x3, sp, #576
    mov     x4, #1536
    bl      SYM(mako_eapi_build_fcu_v3)
    cmp     x0, #0
    b.le    .Let_pb_fail
    mov     x19, x0
    add     x0, sp, #576
    mov     x1, #0
    mov     x2, x19
    add     x3, sp, #416
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Let_pb_fail
    add     x0, sp, #576
    mov     x1, x19
    ADR_PAGE(x2, L_et_sub_notx)
    ADD_PAGEOFF(x2, L_et_sub_notx)
    mov     x3, #15
    bl      .Let_contains
    cmp     x0, #1
    b.ne    .Let_pb_fail
    add     x0, sp, #576
    mov     x1, x19
    ADR_PAGE(x2, L_et_sub_1559)
    ADD_PAGEOFF(x2, L_et_sub_1559)
    mov     x3, #19
    bl      .Let_contains
    cmp     x0, #1
    b.ne    .Let_pb_fail

    /* Tight buffer -> MAKO_ERR_BOUNDS */
    mov     x0, #8
    add     x1, sp, #128
    add     x2, sp, #224
    add     x3, sp, #576
    mov     x4, #64
    bl      SYM(mako_eapi_build_fcu_v3)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Let_pb_fail

    /* 5. build_new_payload V3 (2 blobs) & V4 (exec requests) */
    add     x0, sp, #480
    mov     x1, #64
    mov     x2, #0x9a
    bl      .Let_fill
    add     x0, sp, #544
    mov     x1, #32
    mov     x2, #0xbc
    bl      .Let_fill

    mov     x8, #EAPI_VER_V3
    str     x8, [sp, #352 + EAPI_NP_VER]
    ADR_PAGE(x8, L_et_payload_json)
    ADD_PAGEOFF(x8, L_et_payload_json)
    mov     x9, #22
    stp     x8, x9, [sp, #352 + EAPI_NP_PAYLOAD_PTR]
    add     x8, sp, #480
    mov     x9, #2
    stp     x8, x9, [sp, #352 + EAPI_NP_BLOBS_PTR]
    add     x8, sp, #544
    str     x8, [sp, #352 + EAPI_NP_PARENT_BEACON]
    stp     xzr, xzr, [sp, #352 + EAPI_NP_REQS_PTR]

    mov     x0, #99
    add     x1, sp, #352
    add     x2, sp, #576
    mov     x3, #1536
    bl      SYM(mako_eapi_build_new_payload)
    cmp     x0, #0
    b.le    .Let_pb_fail
    mov     x19, x0
    add     x0, sp, #576
    mov     x1, #0
    mov     x2, x19
    add     x3, sp, #416
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Let_pb_fail
    ldp     x8, x9, [sp, #416 + RPC_REQ_METHOD_OFF]
    add     x0, sp, #576
    add     x0, x0, x8
    mov     x1, x9
    ADR_PAGE(x2, L_et_m_np3)
    ADD_PAGEOFF(x2, L_et_m_np3)
    mov     x3, #19
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Let_pb_fail

    /* V4 with executionRequests */
    mov     x8, #EAPI_VER_V4
    str     x8, [sp, #352 + EAPI_NP_VER]
    str     xzr, [sp, #352 + EAPI_NP_BLOBS_CNT]
    ADR_PAGE(x8, L_et_exec_reqs)
    ADD_PAGEOFF(x8, L_et_exec_reqs)
    mov     x9, #10
    stp     x8, x9, [sp, #352 + EAPI_NP_REQS_PTR]
    mov     x0, #100
    add     x1, sp, #352
    add     x2, sp, #576
    mov     x3, #1536
    bl      SYM(mako_eapi_build_new_payload)
    cmp     x0, #0
    b.le    .Let_pb_fail
    mov     x19, x0
    add     x0, sp, #576
    mov     x1, #0
    mov     x2, x19
    add     x3, sp, #416
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Let_pb_fail
    ldp     x8, x9, [sp, #416 + RPC_REQ_METHOD_OFF]
    add     x0, sp, #576
    add     x0, x0, x8
    mov     x1, x9
    ADR_PAGE(x2, L_et_m_np4)
    ADD_PAGEOFF(x2, L_et_m_np4)
    mov     x3, #19
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Let_pb_fail

    /* Too many blobs (65 > 64) -> MAKO_ERR_INVALID */
    mov     x8, #65
    str     x8, [sp, #352 + EAPI_NP_BLOBS_CNT]
    mov     x0, #101
    add     x1, sp, #352
    add     x2, sp, #576
    mov     x3, #1536
    bl      SYM(mako_eapi_build_new_payload)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Let_pb_fail

    mov     x0, #0
    b       .Let_pb_ret
.Let_pb_fail:
    mov     x0, #1
.Let_pb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #2304
    ret

/* Test 2: PayloadStatusV1, ForkchoiceUpdatedResponse, HTTP+JWT framing & unwrap. */
.Let_part_parsers_http:
    sub     sp, sp, #2560
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* Layout:
     * [sp+64..127]    MakoEapiClientCfg (64B)
     * [sp+128..191]   MakoEapiPayloadStatus (64B)
     * [sp+192..271]   MakoEapiFcuResp (80B)
     * [sp+272..335]   MakoRpcResp (64B)
     * [sp+336..415]   MakoHttpReq (80B)
     * [sp+416..423]   iat_out (8B)
     * [sp+448..543]   MakoEapiFcuState (96B)
     * [sp+544..1055]  json_buf (512B)
     * [sp+1056..2559] http_buf (1504B)
     */

    /* 1. parse_status_tok: ACCEPTED, INVALID_BLOCK_HASH, unknown */
    ADR_PAGE(x0, L_et_st_ibh)
    ADD_PAGEOFF(x0, L_et_st_ibh)
    mov     x1, #20
    bl      SYM(mako_eapi_parse_status_tok)
    cmp     x0, #EAPI_STATUS_INVALID_BLK_HASH
    b.ne    .Let_pp_fail

    ADR_PAGE(x0, L_et_st_acc)
    ADD_PAGEOFF(x0, L_et_st_acc)
    mov     x1, #10
    bl      SYM(mako_eapi_parse_status_tok)
    cmp     x0, #EAPI_STATUS_ACCEPTED
    b.ne    .Let_pp_fail

    ADR_PAGE(x0, L_et_st_bad)
    ADD_PAGEOFF(x0, L_et_st_bad)
    mov     x1, #9
    bl      SYM(mako_eapi_parse_status_tok)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Let_pp_fail

    /* 2. parse_payload_status VALID + 32B LVH + null err */
    ADR_PAGE(x0, L_et_ps_valid)
    ADD_PAGEOFF(x0, L_et_ps_valid)
    mov     x1, #0
    mov     x2, #128
    add     x3, sp, #128
    bl      SYM(mako_eapi_parse_payload_status)
    cbnz    x0, .Let_pp_fail
    ldr     x8, [sp, #128 + EAPI_PS_STATUS]
    cmp     x8, #EAPI_STATUS_VALID
    b.ne    .Let_pp_fail
    ldr     x8, [sp, #128 + EAPI_PS_FLAGS]
    cmp     x8, #EAPI_PS_FLAG_HAS_LVH
    b.ne    .Let_pp_fail
    ldrb    w8, [sp, #128 + EAPI_PS_LVH]
    cmp     w8, #0xaa
    b.ne    .Let_pp_fail
    ldrb    w8, [sp, #128 + EAPI_PS_LVH + 31]
    cmp     w8, #0xaa
    b.ne    .Let_pp_fail

    /* 3. parse_payload_status INVALID + null LVH + "bad state root" */
    ADR_PAGE(x0, L_et_ps_invalid)
    ADD_PAGEOFF(x0, L_et_ps_invalid)
    mov     x1, #0
    mov     x2, #78
    add     x3, sp, #128
    bl      SYM(mako_eapi_parse_payload_status)
    cbnz    x0, .Let_pp_fail
    ldr     x8, [sp, #128 + EAPI_PS_STATUS]
    cmp     x8, #EAPI_STATUS_INVALID
    b.ne    .Let_pp_fail
    ldr     x8, [sp, #128 + EAPI_PS_FLAGS]
    cmp     x8, #EAPI_PS_FLAG_HAS_VAL_ERR
    b.ne    .Let_pp_fail
    ldr     x8, [sp, #128 + EAPI_PS_LVH]
    cbnz    x8, .Let_pp_fail
    ldp     x8, x9, [sp, #128 + EAPI_PS_ERR_OFF]
    ADR_PAGE(x0, L_et_ps_invalid)
    ADD_PAGEOFF(x0, L_et_ps_invalid)
    add     x0, x0, x8
    mov     x1, x9
    ADR_PAGE(x2, L_et_err_str)
    ADD_PAGEOFF(x2, L_et_err_str)
    mov     x3, #14
    bl      SYM(mako_msel_bytes_eq)
    cmp     x0, #1
    b.ne    .Let_pp_fail

    /* 4. parse_fcu_resp with null payloadId */
    ADR_PAGE(x0, L_et_fcu_null_pid)
    ADD_PAGEOFF(x0, L_et_fcu_null_pid)
    mov     x1, #0
    mov     x2, #101
    add     x3, sp, #192
    bl      SYM(mako_eapi_parse_fcu_resp)
    cbnz    x0, .Let_pp_fail
    ldr     x8, [sp, #192 + EAPI_FCUR_STATUS + EAPI_PS_STATUS]
    cmp     x8, #EAPI_STATUS_SYNCING
    b.ne    .Let_pp_fail
    ldr     x8, [sp, #192 + EAPI_FCUR_FLAGS]
    cbnz    x8, .Let_pp_fail
    ldr     x8, [sp, #192 + EAPI_FCUR_PID]
    cbnz    x8, .Let_pp_fail

    /* 5. End-to-end HTTP/1.1 + HS256 JWT framing & server auth verification */
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_host)
    ADD_PAGEOFF(x1, L_et_host)
    mov     x2, #14
    ADR_PAGE(x3, L_et_secret)
    ADD_PAGEOFF(x3, L_et_secret)
    bl      SYM(mako_eapi_cfg_init)
    cbnz    x0, .Let_pp_fail

    add     x0, sp, #448
    mov     x1, #96
    mov     x2, #0x3c
    bl      .Let_fill
    mov     x0, #1
    add     x1, sp, #448
    mov     x2, #0
    add     x3, sp, #544
    mov     x4, #512
    bl      SYM(mako_eapi_build_fcu_v3)
    cmp     x0, #0
    b.le    .Let_pp_fail
    mov     x19, x0                     /* json_len */

    add     x0, sp, #64
    movz    x1, #0x6740, lsl #16        /* now_secs = 0x67400000 */
    add     x2, sp, #544
    mov     x3, x19
    add     x4, sp, #1056
    mov     x5, #1504
    bl      SYM(mako_eapi_frame_http_req)
    cmp     x0, #0
    b.le    .Let_pp_fail
    mov     x20, x0                     /* http_len */

    /* Server-side HS256 JWT + HTTP POST check must pass with exact iat! */
    add     x0, sp, #1056
    mov     x1, x20
    ADR_PAGE(x2, L_et_secret)
    ADD_PAGEOFF(x2, L_et_secret)
    movz    x3, #0x6740, lsl #16
    add     x4, sp, #336
    add     x5, sp, #416
    bl      SYM(mako_http_engine_auth_check)
    cbnz    x0, .Let_pp_fail
    ldr     x8, [sp, #416]
    movz    x9, #0x6740, lsl #16
    cmp     x8, x9
    b.ne    .Let_pp_fail
    ldr     x8, [sp, #336 + HTTP_REQ_BODY_LEN]
    cmp     x8, x19
    b.ne    .Let_pp_fail

    mov     x0, #0
    b       .Let_pp_ret
.Let_pp_fail:
    mov     x0, #1
.Let_pp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #2560
    ret

/* Test 3: HTTP response unwrap (200 OK + FCU parse, RPC -38001, HTTP 401, ID mismatch, partial). */
.Let_part_unwrap_and_fuzz:
    sub     sp, sp, #2560
    stp     x29, x30, [sp]
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Layout:
     * [sp+64..127]    MakoEapiClientCfg (64B)
     * [sp+128..191]   MakoRpcResp (64B)
     * [sp+192..271]   MakoEapiFcuResp (80B)
     * [sp+272..303]   MakoPrng (32B)
     * [sp+304..399]   MakoEapiFcuState (96B)
     * [sp+400..527]   MakoEapiAttrsV3 (128B)
     * [sp+528..591]   MakoRpcReq (64B)
     * [sp+592..623]   MakoJsonWriter (24B) + pid_dec(8B)
     * [sp+624..2559]  scratch (1936B)
     */
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_host)
    ADD_PAGEOFF(x1, L_et_host)
    mov     x2, #14
    ADR_PAGE(x3, L_et_secret)
    ADD_PAGEOFF(x3, L_et_secret)
    bl      SYM(mako_eapi_cfg_init)
    cbnz    x0, .Let_uf_fail

    /* Format clean HTTP 200 response carrying FCU result using mako_http_write_response */
    ADR_PAGE(x19, L_et_fcu_ok_body)
    ADD_PAGEOFF(x19, L_et_fcu_ok_body)
    mov     x20, #190                   /* exact byte len of JSON body */
    add     x0, sp, #624
    mov     x1, #1936
    mov     x2, #200
    mov     x3, x19
    mov     x4, x20
    bl      SYM(mako_http_write_response)
    cmp     x0, #0
    b.le    .Let_uf_fail
    mov     x21, x0                     /* total HTTP resp len */

    /* Unwrap with expected_id = 1 -> MAKO_OK */
    add     x0, sp, #64
    add     x1, sp, #624
    mov     x2, x21
    mov     x3, #1
    add     x4, sp, #128
    bl      SYM(mako_eapi_unwrap_http_resp)
    cbnz    x0, .Let_uf_fail
    ldr     x8, [sp, #64 + EAPI_CFG_LAST_HTTP]
    cmp     x8, #200
    b.ne    .Let_uf_fail
    ldr     x8, [sp, #64 + EAPI_CFG_ERR_CNT]
    cbnz    x8, .Let_uf_fail

    /* Parse FCU response directly from zero-copy result slice */
    ldp     x8, x9, [sp, #128 + RPC_RESP_RESULT_OFF]
    add     x0, sp, #624
    mov     x1, x8
    add     x2, x8, x9
    add     x3, sp, #192
    bl      SYM(mako_eapi_parse_fcu_resp)
    cbnz    x0, .Let_uf_fail
    ldr     x8, [sp, #192 + EAPI_FCUR_STATUS + EAPI_PS_STATUS]
    cmp     x8, #EAPI_STATUS_VALID
    b.ne    .Let_uf_fail
    ldr     x8, [sp, #192 + EAPI_FCUR_FLAGS]
    cmp     x8, #EAPI_FCU_FLAG_HAS_PID
    b.ne    .Let_uf_fail
    ldrb    w8, [sp, #192 + EAPI_FCUR_PID]
    cmp     w8, #0xde
    b.ne    .Let_uf_fail
    ldrb    w8, [sp, #192 + EAPI_FCUR_PID + 7]
    cmp     w8, #0xbe
    b.ne    .Let_uf_fail

    /* ID mismatch (expected 99 vs got 1) -> MAKO_ERR_INVALID, err_cnt=1 */
    add     x0, sp, #64
    add     x1, sp, #624
    mov     x2, x21
    mov     x3, #99
    add     x4, sp, #128
    bl      SYM(mako_eapi_unwrap_http_resp)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Let_uf_fail
    ldr     x8, [sp, #64 + EAPI_CFG_ERR_CNT]
    cmp     x8, #1
    b.ne    .Let_uf_fail

    /* JSON-RPC error -38001 -> MAKO_ERR_IO, last_rpc_err = -38001, err_cnt = 2 */
    ADR_PAGE(x19, L_et_rpc_err_body)
    ADD_PAGEOFF(x19, L_et_rpc_err_body)
    mov     x20, #76                    /* exact JSON body len */
    add     x0, sp, #624
    mov     x1, #1936
    mov     x2, #200
    mov     x3, x19
    mov     x4, x20
    bl      SYM(mako_http_write_response)
    cmp     x0, #0
    b.le    .Let_uf_fail
    mov     x21, x0
    add     x0, sp, #64
    add     x1, sp, #624
    mov     x2, x21
    mov     x3, #2
    add     x4, sp, #128
    bl      SYM(mako_eapi_unwrap_http_resp)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .Let_uf_fail
    ldr     x8, [sp, #64 + EAPI_CFG_LAST_RPC_ERR]
    mov     x9, #EAPI_ERR_UNKNOWN_PAYLOAD
    cmp     x8, x9
    b.ne    .Let_uf_fail
    ldr     x8, [sp, #64 + EAPI_CFG_ERR_CNT]
    cmp     x8, #2
    b.ne    .Let_uf_fail

    /* HTTP 401 -> MAKO_ERR_IO, last_http = 401, err_cnt = 3 */
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_http_401)
    ADD_PAGEOFF(x1, L_et_http_401)
    mov     x2, #48
    mov     x3, #3
    add     x4, sp, #128
    bl      SYM(mako_eapi_unwrap_http_resp)
    cmp     x0, #MAKO_ERR_IO
    b.ne    .Let_uf_fail
    ldr     x8, [sp, #64 + EAPI_CFG_LAST_HTTP]
    cmp     x8, #401
    b.ne    .Let_uf_fail
    ldr     x8, [sp, #64 + EAPI_CFG_ERR_CNT]
    cmp     x8, #3
    b.ne    .Let_uf_fail

    /* Incomplete HTTP stream -> MAKO_ERR_NOT_FOUND, err_cnt unchanged (3) */
    add     x0, sp, #64
    ADR_PAGE(x1, L_et_http_partial)
    ADD_PAGEOFF(x1, L_et_http_partial)
    mov     x2, #50
    mov     x3, #3
    add     x4, sp, #128
    bl      SYM(mako_eapi_unwrap_http_resp)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Let_uf_fail
    ldr     x8, [sp, #64 + EAPI_CFG_ERR_CNT]
    cmp     x8, #3
    b.ne    .Let_uf_fail

    /* 128-round deterministic PRNG fuzz: quoted hex round-trip + fcu_v3 JSON validity */
    add     x0, sp, #272
    movz    x1, #0xea11
    movk    x1, #0x2026, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x22, #0
.Let_fuzz_loop:
    cmp     x22, #128
    b.hs    .Let_uf_ok
    add     x0, sp, #272
    bl      SYM(mako_prng_next)
    mov     x23, x0                     /* rand word 1 */
    add     x0, sp, #272
    bl      SYM(mako_prng_next)
    mov     x24, x0                     /* rand word 2 */
    str     x23, [sp, #304 + EAPI_FCS_HEAD]
    str     x24, [sp, #304 + EAPI_FCS_SAFE]
    eor     x8, x23, x24
    str     x8, [sp, #304 + EAPI_FCS_FINALIZED]
    /* Round-trip 8-byte payloadId through w_quoted_b64 -> parse_quoted_hex */
    str     x23, [sp, #400]
    add     x0, sp, #592
    add     x1, sp, #624
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    add     x0, sp, #592
    add     x1, sp, #400
    bl      SYM(mako_eapi_w_quoted_b64)
    cbnz    x0, .Let_uf_fail
    add     x0, sp, #624
    mov     x1, #20
    add     x2, sp, #616
    mov     x3, #8
    bl      SYM(mako_eapi_parse_quoted_hex)
    cbnz    x0, .Let_uf_fail
    ldr     x8, [sp, #616]
    cmp     x8, x23
    b.ne    .Let_uf_fail
    /* Random AttrsV3 flags -> build_fcu_v3 -> parse back via mako_rpc_parse_req */
    str     x24, [sp, #400 + EAPI_ATTR_TIMESTAMP]
    and     x8, x23, #15
    str     x8, [sp, #400 + EAPI_ATTR_FLAGS]
    add     x0, x22, #1
    add     x1, sp, #304
    add     x2, sp, #400
    add     x3, sp, #624
    mov     x4, #1936
    bl      SYM(mako_eapi_build_fcu_v3)
    cmp     x0, #0
    b.le    .Let_uf_fail
    mov     x2, x0
    add     x0, sp, #624
    mov     x1, #0
    add     x3, sp, #528
    bl      SYM(mako_rpc_parse_req)
    cbnz    x0, .Let_uf_fail
    add     x22, x22, #1
    b       .Let_fuzz_loop
.Let_uf_ok:
    mov     x0, #0
    b       .Let_uf_ret
.Let_uf_fail:
    mov     x0, #1
.Let_uf_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp]
    add     sp, sp, #2560
    ret

/* Exported test entrypoint (auto-discovered by etc/scripts/build.sh). */
FN_BEGIN mako_test_rpc_engine_client
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      .Let_part_builders
    cbnz    x0, .Let_main_ret
    bl      .Let_part_parsers_http
    cbnz    x0, .Let_main_ret
    bl      .Let_part_unwrap_and_fuzz
.Let_main_ret:
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_test_rpc_engine_client
