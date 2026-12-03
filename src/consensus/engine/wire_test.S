/* Unit, base-ref golden vector, and PRNG fuzz tests for src/consensus/engine/wire.S. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../../utilities/json/json_defs.inc"
#include "../consensus.inc"

SECTION_RODATA

L_gp4_exp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"engine_getPayloadV4\","
    .ascii "\"params\":[\"0x0301020304050607\"]}"
L_gp4_exp_end:

L_fcu2_exp:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"engine_forkchoiceUpdatedV2\","
    .ascii "\"params\":[{\"headBlockHash\":\"0x"
    .ascii "1111111111111111111111111111111111111111111111111111111111111111"
    .ascii "\",\"safeBlockHash\":\"0x"
    .ascii "2222222222222222222222222222222222222222222222222222222222222222"
    .ascii "\",\"finalizedBlockHash\":\"0x"
    .ascii "3333333333333333333333333333333333333333333333333333333333333333"
    .ascii "\"},null]}"
L_fcu2_exp_end:

/* Exact golden BaseExecutionPayloadV4 JSON from base-ref rpc-types-engine/src/envelope.rs:605. */
L_ep4_exp:
    .ascii "{\"parentHash\":\"0x"
    .ascii "e927a1448525fb5d32cb50ee1408461a945ba6c39bd5cf5621407d500ecc8de9"
    .ascii "\",\"feeRecipient\":\"0x0000000000000000000000000000000000000000"
    .ascii "\",\"stateRoot\":\"0x"
    .ascii "10f8a0830000e8edef6d00cc727ff833f064b1950afd591ae41357f97e543119"
    .ascii "\",\"receiptsRoot\":\"0x"
    .ascii "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
    .ascii "\",\"logsBloom\":\"0x"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "0000000000000000000000000000000000000000000000000000000000000000"
    .ascii "\",\"prevRandao\":\"0x"
    .ascii "e0d8b4521a7da1582a713244ffb6a86aa1726932087386e2dc7973f43fc6cb24"
    .ascii "\",\"blockNumber\":\"0x1\",\"gasLimit\":\"0x2ffbd2\",\"gasUsed\":\"0x0\","
    .ascii "\"timestamp\":\"0x1235\",\"extraData\":\"0x"
    .ascii "d883010d00846765746888676f312e32312e30856c696e7578"
    .ascii "\",\"baseFeePerGas\":\"0x342770c0\",\"blockHash\":\"0x"
    .ascii "44d0fa5f2f73a938ebb96a2a21679eb8dea3e7b7dd8fd9f35aa756dda8bf0a8a"
    .ascii "\",\"transactions\":[],\"withdrawals\":[],\"blobGasUsed\":\"0x0\","
    .ascii "\"excessBlobGas\":\"0x0\",\"withdrawalsRoot\":\"0x"
    .ascii "10f8a0830000e8edef6d00cc727ff833f064b1950afd591ae41357f97e543119\"}"
L_ep4_exp_end:

L_ep4_parent:
    .byte 0xe9,0x27,0xa1,0x44,0x85,0x25,0xfb,0x5d,0x32,0xcb,0x50,0xee,0x14,0x08,0x46,0x1a
    .byte 0x94,0x5b,0xa6,0xc3,0x9b,0xd5,0xcf,0x56,0x21,0x40,0x7d,0x50,0x0e,0xcc,0x8d,0xe9
L_ep4_state:
    .byte 0x10,0xf8,0xa0,0x83,0x00,0x00,0xe8,0xed,0xef,0x6d,0x00,0xcc,0x72,0x7f,0xf8,0x33
    .byte 0xf0,0x64,0xb1,0x95,0x0a,0xfd,0x59,0x1a,0xe4,0x13,0x57,0xf9,0x7e,0x54,0x31,0x19
L_ep4_rcpt:
    .byte 0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e
    .byte 0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21
L_ep4_randao:
    .byte 0xe0,0xd8,0xb4,0x52,0x1a,0x7d,0xa1,0x58,0x2a,0x71,0x32,0x44,0xff,0xb6,0xa8,0x6a
    .byte 0xa1,0x72,0x69,0x32,0x08,0x73,0x86,0xe2,0xdc,0x79,0x73,0xf4,0x3f,0xc6,0xcb,0x24
L_ep4_bhash:
    .byte 0x44,0xd0,0xfa,0x5f,0x2f,0x73,0xa9,0x38,0xeb,0xb9,0x6a,0x2a,0x21,0x67,0x9e,0xb8
    .byte 0xde,0xa3,0xe7,0xb7,0xdd,0x8f,0xd9,0xf3,0x5a,0xa7,0x56,0xdd,0xa8,0xbf,0x0a,0x8a
L_ep4_extra:
    .byte 0xd8,0x83,0x01,0x0d,0x00,0x84,0x67,0x65,0x74,0x68,0x88,0x67,0x6f,0x31,0x2e,0x32
    .byte 0x31,0x2e,0x30,0x85,0x6c,0x69,0x6e,0x75,0x78

L_pa3_tx0:
    .byte 0x7e,0x01,0x02,0x03
L_pa3_tx1:
    .byte 0x02,0xaa,0xbb

L_pa3_exp:
    .ascii "{\"timestamp\":\"0x68e8f68b\",\"prevRandao\":\"0x"
    .ascii "4444444444444444444444444444444444444444444444444444444444444444"
    .ascii "\",\"suggestedFeeRecipient\":\"0x"
    .ascii "4200000000000000000000000000000000000011"
    .ascii "\",\"withdrawals\":[],\"parentBeaconBlockRoot\":\"0x"
    .ascii "5555555555555555555555555555555555555555555555555555555555555555"
    .ascii "\",\"transactions\":[\"0x7e010203\",\"0x02aabb\"],"
    .ascii "\"noTxPool\":true,\"gasLimit\":\"0x1c9c380\","
    .ascii "\"eip1559Params\":\"0x000000fa00000006\",\"minBaseFee\":100}"
L_pa3_exp_end:

L_resp_fcu_ok:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"payloadStatus\":"
    .ascii "{\"status\":\"VALID\",\"latestValidHash\":\"0x"
    .ascii "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    .ascii "\",\"validationError\":null},\"payloadId\":\"0x03aabbccddeeff01\"}}"
L_resp_fcu_ok_end:

L_resp_inv:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"status\":\"INVALID\","
    .ascii "\"latestValidHash\":\"0x"
    .ascii "0000000000000000000000000000000000000000000000000000000000000001"
    .ascii "\",\"validationError\":\"bad state root\"}}"
L_resp_inv_end:

L_resp_sync:
    .ascii "{\"status\":\"SYNCING\",\"latestValidHash\":null,\"validationError\":null}"
L_resp_sync_end:

L_resp_acc:
    .ascii "{\"status\":\"ACCEPTED\"}"
L_resp_acc_end:

L_resp_invh:
    .ascii "{\"status\":\"INVALID_BLOCK_HASH\"}"
L_resp_invh_end:

L_resp_rpc_err:
    .ascii "{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{\"code\":-38001,\"message\":\"unknown\"}}"
L_resp_rpc_err_end:

L_resp_bad_st:
    .ascii "{\"status\":\"BOGUS\"}"
L_resp_bad_st_end:

L_resp_bad_pid:
    .ascii "{\"payloadStatus\":{\"status\":\"VALID\"},\"payloadId\":\"0x1234\"}"
L_resp_bad_pid_end:

L_err_msg_exp:
    .ascii "bad state root"

.text

/* Test helper: zero-fill len bytes (len multiple of 8). */
FN_BEGIN L_ewt_zero
    mov     x2, #0
.Lewtz_lp:
    cmp     x2, x1
    b.hs    .Lewtz_dn
    str     xzr, [x0, x2]
    add     x2, x2, #8
    b       .Lewtz_lp
.Lewtz_dn:
    ret
FN_END L_ewt_zero

/* Test helper: fill len bytes with byte val. */
FN_BEGIN L_ewt_fill
    mov     x3, #0
.Lewtf_lp:
    cmp     x3, x2
    b.hs    .Lewtf_dn
    strb    w1, [x0, x3]
    add     x3, x3, #1
    b       .Lewtf_lp
.Lewtf_dn:
    ret
FN_END L_ewt_fill

/* Test helper: memcpy n bytes. */
FN_BEGIN L_ewt_cpy
    mov     x3, #0
.Lewtc_lp:
    cmp     x3, x2
    b.hs    .Lewtc_dn
    ldrb    w4, [x1, x3]
    strb    w4, [x0, x3]
    add     x3, x3, #1
    b       .Lewtc_lp
.Lewtc_dn:
    ret
FN_END L_ewt_cpy

/* i64 mako_test_consensus_engine_wire(void) -> 0 on pass, nonzero error line code on fail. */
FN_BEGIN mako_test_consensus_engine_wire
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Large scratch arena on stack (6144 bytes):
     *   [sp,#0..319]      RollupConfig (320B)
     *   [sp,#320..415]    ForkchoiceState (96B)
     *   [sp,#416..559]    EnginePayloadAttrs (144B)
     *   [sp,#560..1183]   EngineExecPayload (624B)
     *   [sp,#1184..1207]  MakoJsonWriter (24B)
     *   [sp,#1216..1295]  EngineFcuResult (80B)
     *   [sp,#1296..1359]  EnginePayloadStatus (64B)
     *   [sp,#1360..1391]  2x EngineTxSlice (32B)
     *   [sp,#1392..1423]  PRNG state (32B)
     *   [sp,#1424..1455]  scratch B256 (32B)
     *   [sp,#1456..1487]  val_off / val_len / pid_out (32B)
     *   [sp,#1536..5631]  JSON output buffer (4096B) */
    sub     sp, sp, #4096
    sub     sp, sp, #2048

    /* 1. mako_engine_get_payload_version (Bedrock..Delta->2, Ecotone->3, Isthmus->4). */
    mov     x0, sp
    mov     x1, #320
    bl      SYM(L_ewt_zero)
    mov     x1, #-1
    str     x1, [sp, #RCFG_REGOLITH_TIME]
    str     x1, [sp, #RCFG_CANYON_TIME]
    str     x1, [sp, #RCFG_DELTA_TIME]
    mov     x2, #100
    str     x2, [sp, #RCFG_ECOTONE_TIME]
    str     x1, [sp, #RCFG_FJORD_TIME]
    str     x1, [sp, #RCFG_GRANITE_TIME]
    str     x1, [sp, #RCFG_HOLOCENE_TIME]
    mov     x2, #200
    str     x2, [sp, #RCFG_ISTHMUS_TIME]
    str     x1, [sp, #RCFG_JOVIAN_TIME]
    str     x1, [sp, #RCFG_DENIM_TIME]

    mov     x0, sp
    mov     x1, #50
    bl      SYM(mako_engine_get_payload_version)
    cmp     x0, #2
    mov     x19, #1
    b.ne    .Lfail

    mov     x0, sp
    mov     x1, #150
    bl      SYM(mako_engine_get_payload_version)
    cmp     x0, #3
    mov     x19, #2
    b.ne    .Lfail

    mov     x0, sp
    mov     x1, #250
    bl      SYM(mako_engine_get_payload_version)
    cmp     x0, #4
    mov     x19, #3
    b.ne    .Lfail

    /* 2. engine_getPayloadV4 exact golden vector + invalid version rejection. */
    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1184
    mov     x1, #99
    mov     x2, #4
    movz    x3, #0x0607
    movk    x3, #0x0405, lsl #16
    movk    x3, #0x0203, lsl #32
    movk    x3, #0x0301, lsl #48
    bl      SYM(mako_eng_build_get_payload_req)
    mov     x19, #4
    cbnz    x0, .Lfail
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    ADR_PAGE(x1, L_gp4_exp)
    ADD_PAGEOFF(x1, L_gp4_exp)
    ADR_PAGE(x3, L_gp4_exp_end)
    ADD_PAGEOFF(x3, L_gp4_exp_end)
    sub     x3, x3, x1
    cmp     x2, x3
    mov     x19, #5
    b.ne    .Lfail
    add     x0, sp, #1536
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    mov     x19, #6
    b.ne    .Lfail

    add     x0, sp, #1184
    mov     x1, #1
    mov     x2, #5
    mov     x3, #0
    bl      SYM(mako_eng_build_get_payload_req)
    cmn     x0, #1
    mov     x19, #7
    b.ne    .Lfail

    /* 3. engine_forkchoiceUpdatedV2 with null attributes (exact golden). */
    add     x0, sp, #320
    mov     x1, #0x11
    mov     x2, #32
    bl      SYM(L_ewt_fill)
    add     x0, sp, #352
    mov     x1, #0x22
    mov     x2, #32
    bl      SYM(L_ewt_fill)
    add     x0, sp, #384
    mov     x1, #0x33
    mov     x2, #32
    bl      SYM(L_ewt_fill)
    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1184
    mov     x1, #7
    mov     x2, #2
    add     x3, sp, #320
    mov     x4, #0
    bl      SYM(mako_eng_build_fcu_req)
    mov     x19, #8
    cbnz    x0, .Lfail
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    ADR_PAGE(x1, L_fcu2_exp)
    ADD_PAGEOFF(x1, L_fcu2_exp)
    ADR_PAGE(x3, L_fcu2_exp_end)
    ADD_PAGEOFF(x3, L_fcu2_exp_end)
    sub     x3, x3, x1
    cmp     x2, x3
    mov     x19, #9
    b.ne    .Lfail
    add     x0, sp, #1536
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    mov     x19, #10
    b.ne    .Lfail

    /* 4. BasePayloadAttributes V3 with all optional OP Stack fields (exact golden). */
    add     x0, sp, #416
    mov     x1, #ENGATTR_SIZE
    bl      SYM(L_ewt_zero)
    movz    x1, #0xf68b
    movk    x1, #0x68e8, lsl #16
    str     x1, [sp, #(416 + ENGATTR_TIMESTAMP)]
    add     x0, sp, #(416 + ENGATTR_PREV_RANDAO)
    mov     x1, #0x44
    mov     x2, #32
    bl      SYM(L_ewt_fill)
    mov     w1, #0x42
    strb    w1, [sp, #(416 + ENGATTR_FEE_RECIPIENT)]
    mov     w1, #0x11
    strb    w1, [sp, #(416 + ENGATTR_FEE_RECIPIENT + 19)]
    add     x0, sp, #(416 + ENGATTR_BEACON_ROOT)
    mov     x1, #0x55
    mov     x2, #32
    bl      SYM(L_ewt_fill)
    ADR_PAGE(x1, L_pa3_tx0)
    ADD_PAGEOFF(x1, L_pa3_tx0)
    mov     x2, #4
    str     x1, [sp, #1360]
    str     x2, [sp, #1368]
    ADR_PAGE(x1, L_pa3_tx1)
    ADD_PAGEOFF(x1, L_pa3_tx1)
    mov     x2, #3
    str     x1, [sp, #1376]
    str     x2, [sp, #1384]
    add     x1, sp, #1360
    mov     x2, #2
    str     x1, [sp, #(416 + ENGATTR_TXS_PTR)]
    str     x2, [sp, #(416 + ENGATTR_TX_COUNT)]
    movz    x1, #0xc380
    movk    x1, #0x01c9, lsl #16
    str     x1, [sp, #(416 + ENGATTR_GAS_LIMIT)]
    /* eip1559Params bytes = 00 00 00 fa 00 00 00 06 */
    movz    x1, #0x0000
    movk    x1, #0xfa00, lsl #16
    movk    x1, #0x0600, lsl #48
    str     x1, [sp, #(416 + ENGATTR_EIP1559_PARAMS)]
    mov     x1, #100
    str     x1, [sp, #(416 + ENGATTR_MIN_BASE_FEE)]
    mov     x1, #63                         /* all 6 flags set */
    str     x1, [sp, #(416 + ENGATTR_FLAGS)]

    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1184
    mov     x1, #3
    add     x2, sp, #416
    bl      SYM(mako_eng_w_payload_attrs)
    mov     x19, #11
    cbnz    x0, .Lfail
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    ADR_PAGE(x1, L_pa3_exp)
    ADD_PAGEOFF(x1, L_pa3_exp)
    ADR_PAGE(x3, L_pa3_exp_end)
    ADD_PAGEOFF(x3, L_pa3_exp_end)
    sub     x3, x3, x1
    cmp     x2, x3
    mov     x19, #12
    b.ne    .Lfail
    add     x0, sp, #1536
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    mov     x19, #13
    b.ne    .Lfail

    /* Also check full engine_forkchoiceUpdatedV3 request parses cleanly as RFC 8259 JSON. */
    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1184
    mov     x1, #8
    mov     x2, #3
    add     x3, sp, #320
    add     x4, sp, #416
    bl      SYM(mako_eng_build_fcu_req)
    mov     x19, #14
    cbnz    x0, .Lfail
    add     x0, sp, #1536
    mov     x1, #0
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    cmp     x0, x2
    mov     x19, #15
    b.ne    .Lfail

    /* 5. BaseExecutionPayloadV4 exact golden vector from base-ref envelope.rs:605. */
    add     x0, sp, #560
    mov     x1, #ENGP_SIZE
    bl      SYM(L_ewt_zero)
    add     x0, sp, #(560 + ENGP_PARENT_HASH)
    ADR_PAGE(x1, L_ep4_parent)
    ADD_PAGEOFF(x1, L_ep4_parent)
    mov     x2, #32
    bl      SYM(L_ewt_cpy)
    add     x0, sp, #(560 + ENGP_STATE_ROOT)
    ADR_PAGE(x1, L_ep4_state)
    ADD_PAGEOFF(x1, L_ep4_state)
    mov     x2, #32
    bl      SYM(L_ewt_cpy)
    add     x0, sp, #(560 + ENGP_RECEIPTS_ROOT)
    ADR_PAGE(x1, L_ep4_rcpt)
    ADD_PAGEOFF(x1, L_ep4_rcpt)
    mov     x2, #32
    bl      SYM(L_ewt_cpy)
    add     x0, sp, #(560 + ENGP_PREV_RANDAO)
    ADR_PAGE(x1, L_ep4_randao)
    ADD_PAGEOFF(x1, L_ep4_randao)
    mov     x2, #32
    bl      SYM(L_ewt_cpy)
    movz    x1, #0x70c0
    movk    x1, #0x3427, lsl #16
    str     x1, [sp, #(560 + ENGP_BASE_FEE)]
    add     x0, sp, #(560 + ENGP_BLOCK_HASH)
    ADR_PAGE(x1, L_ep4_bhash)
    ADD_PAGEOFF(x1, L_ep4_bhash)
    mov     x2, #32
    bl      SYM(L_ewt_cpy)
    add     x0, sp, #(560 + ENGP_WITHDRAWALS_ROOT)
    ADR_PAGE(x1, L_ep4_state)
    ADD_PAGEOFF(x1, L_ep4_state)
    mov     x2, #32
    bl      SYM(L_ewt_cpy)
    add     x0, sp, #(560 + ENGP_BEACON_ROOT)
    mov     x1, #0x77
    mov     x2, #32
    bl      SYM(L_ewt_fill)
    mov     x1, #1
    str     x1, [sp, #(560 + ENGP_BLOCK_NUMBER)]
    movz    x1, #0xfbd2
    movk    x1, #0x002f, lsl #16
    str     x1, [sp, #(560 + ENGP_GAS_LIMIT)]
    movz    x1, #0x1235
    str     x1, [sp, #(560 + ENGP_TIMESTAMP)]
    ADR_PAGE(x1, L_ep4_extra)
    ADD_PAGEOFF(x1, L_ep4_extra)
    mov     x2, #25
    str     x1, [sp, #(560 + ENGP_EXTRA_PTR)]
    str     x2, [sp, #(560 + ENGP_EXTRA_LEN)]

    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1184
    mov     x1, #4
    add     x2, sp, #560
    bl      SYM(mako_eng_w_exec_payload)
    mov     x19, #16
    cbnz    x0, .Lfail
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    ADR_PAGE(x1, L_ep4_exp)
    ADD_PAGEOFF(x1, L_ep4_exp)
    ADR_PAGE(x3, L_ep4_exp_end)
    ADD_PAGEOFF(x3, L_ep4_exp_end)
    sub     x3, x3, x1
    cmp     x2, x3
    mov     x19, #17
    b.ne    .Lfail
    add     x0, sp, #1536
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    mov     x19, #18
    b.ne    .Lfail

    /* 6. engine_newPayloadV2 / V3 / V4 full requests validate as RFC 8259 JSON. */
    mov     x20, #2
.Lnp_vloop:
    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1184
    mov     x1, x20
    mov     x2, x20
    add     x3, sp, #560
    bl      SYM(mako_eng_build_new_payload_req)
    mov     x19, #19
    cbnz    x0, .Lfail
    add     x0, sp, #1536
    mov     x1, #0
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    cmp     x0, x2
    mov     x19, #20
    b.ne    .Lfail
    add     x20, x20, #1
    cmp     x20, #4
    b.ls    .Lnp_vloop

    /* Undersized output buffer -> MAKO_ERR_BOUNDS. */
    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #64
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1184
    mov     x1, #1
    mov     x2, #4
    add     x3, sp, #560
    bl      SYM(mako_eng_build_new_payload_req)
    cmn     x0, #4
    mov     x19, #21
    b.ne    .Lfail

    /* 7. Unwrap + parse ForkchoiceUpdatedV1 (VALID + latestValidHash + payloadId). */
    ADR_PAGE(x20, L_resp_fcu_ok)
    ADD_PAGEOFF(x20, L_resp_fcu_ok)
    ADR_PAGE(x21, L_resp_fcu_ok_end)
    ADD_PAGEOFF(x21, L_resp_fcu_ok_end)
    sub     x21, x21, x20
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #1456
    add     x3, sp, #1464
    bl      SYM(mako_eng_unwrap_rpc_result)
    mov     x19, #22
    cbnz    x0, .Lfail
    mov     x0, x20
    ldr     x1, [sp, #1456]
    mov     x2, x21
    add     x3, sp, #1216
    bl      SYM(mako_eng_parse_fcu_resp)
    mov     x19, #23
    cbnz    x0, .Lfail
    ldr     x0, [sp, #(1216 + ENGF_STATUS + ENGST_STATUS)]
    mov     x19, #24
    cbnz    x0, .Lfail                      /* VALID == 0 */
    ldr     x0, [sp, #(1216 + ENGF_STATUS + ENGST_HAS_VALID_HASH)]
    cmp     x0, #1
    mov     x19, #25
    b.ne    .Lfail
    ldrb    w0, [sp, #(1216 + ENGF_STATUS + ENGST_LATEST_VALID_HASH)]
    cmp     w0, #0xab
    mov     x19, #26
    b.ne    .Lfail
    ldr     x0, [sp, #(1216 + ENGF_HAS_PAYLOAD_ID)]
    cmp     x0, #1
    mov     x19, #27
    b.ne    .Lfail
    ldr     x0, [sp, #(1216 + ENGF_PAYLOAD_ID)]
    movz    x1, #0xff01
    movk    x1, #0xddee, lsl #16
    movk    x1, #0xbbcc, lsl #32
    movk    x1, #0x03aa, lsl #48
    cmp     x0, x1
    mov     x19, #28
    b.ne    .Lfail

    /* 8. Unwrap + parse INVALID PayloadStatusV1 with validationError slice. */
    ADR_PAGE(x20, L_resp_inv)
    ADD_PAGEOFF(x20, L_resp_inv)
    ADR_PAGE(x21, L_resp_inv_end)
    ADD_PAGEOFF(x21, L_resp_inv_end)
    sub     x21, x21, x20
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #1456
    add     x3, sp, #1464
    bl      SYM(mako_eng_unwrap_rpc_result)
    mov     x19, #29
    cbnz    x0, .Lfail
    mov     x0, x20
    ldr     x1, [sp, #1456]
    mov     x2, x21
    add     x3, sp, #1296
    bl      SYM(mako_eng_parse_payload_status)
    mov     x19, #30
    cbnz    x0, .Lfail
    ldr     x0, [sp, #(1296 + ENGST_STATUS)]
    cmp     x0, #MAKO_ENG_STATUS_INVALID
    mov     x19, #31
    b.ne    .Lfail
    ldr     x1, [sp, #(1296 + ENGST_VAL_ERR_OFF)]
    ldr     x2, [sp, #(1296 + ENGST_VAL_ERR_LEN)]
    cmp     x2, #14
    mov     x19, #32
    b.ne    .Lfail
    add     x0, x20, x1
    ADR_PAGE(x1, L_err_msg_exp)
    ADD_PAGEOFF(x1, L_err_msg_exp)
    mov     x2, #14
    bl      SYM(mako_json_bytes_eq)
    cmp     x0, #1
    mov     x19, #33
    b.ne    .Lfail

    /* 9. SYNCING, ACCEPTED, INVALID_BLOCK_HASH + negative rejections. */
    ADR_PAGE(x0, L_resp_sync)
    ADD_PAGEOFF(x0, L_resp_sync)
    ADR_PAGE(x2, L_resp_sync_end)
    ADD_PAGEOFF(x2, L_resp_sync_end)
    sub     x2, x2, x0
    mov     x1, #0
    add     x3, sp, #1296
    bl      SYM(mako_eng_parse_payload_status)
    mov     x19, #34
    cbnz    x0, .Lfail
    ldr     x0, [sp, #(1296 + ENGST_STATUS)]
    cmp     x0, #MAKO_ENG_STATUS_SYNCING
    mov     x19, #35
    b.ne    .Lfail
    ldr     x0, [sp, #(1296 + ENGST_HAS_VALID_HASH)]
    mov     x19, #36
    cbnz    x0, .Lfail

    ADR_PAGE(x0, L_resp_acc)
    ADD_PAGEOFF(x0, L_resp_acc)
    ADR_PAGE(x2, L_resp_acc_end)
    ADD_PAGEOFF(x2, L_resp_acc_end)
    sub     x2, x2, x0
    mov     x1, #0
    add     x3, sp, #1296
    bl      SYM(mako_eng_parse_payload_status)
    mov     x19, #37
    cbnz    x0, .Lfail
    ldr     x0, [sp, #(1296 + ENGST_STATUS)]
    cmp     x0, #MAKO_ENG_STATUS_ACCEPTED
    mov     x19, #38
    b.ne    .Lfail

    ADR_PAGE(x0, L_resp_invh)
    ADD_PAGEOFF(x0, L_resp_invh)
    ADR_PAGE(x2, L_resp_invh_end)
    ADD_PAGEOFF(x2, L_resp_invh_end)
    sub     x2, x2, x0
    mov     x1, #0
    add     x3, sp, #1296
    bl      SYM(mako_eng_parse_payload_status)
    mov     x19, #39
    cbnz    x0, .Lfail
    ldr     x0, [sp, #(1296 + ENGST_STATUS)]
    cmp     x0, #MAKO_ENG_STATUS_INVALID_HASH
    mov     x19, #40
    b.ne    .Lfail

    /* JSON-RPC error object rejected. */
    ADR_PAGE(x0, L_resp_rpc_err)
    ADD_PAGEOFF(x0, L_resp_rpc_err)
    ADR_PAGE(x1, L_resp_rpc_err_end)
    ADD_PAGEOFF(x1, L_resp_rpc_err_end)
    sub     x1, x1, x0
    add     x2, sp, #1456
    add     x3, sp, #1464
    bl      SYM(mako_eng_unwrap_rpc_result)
    cmn     x0, #1
    mov     x19, #41
    b.ne    .Lfail

    /* Unknown status string rejected. */
    ADR_PAGE(x0, L_resp_bad_st)
    ADD_PAGEOFF(x0, L_resp_bad_st)
    ADR_PAGE(x2, L_resp_bad_st_end)
    ADD_PAGEOFF(x2, L_resp_bad_st_end)
    sub     x2, x2, x0
    mov     x1, #0
    add     x3, sp, #1296
    bl      SYM(mako_eng_parse_payload_status)
    cmn     x0, #1
    mov     x19, #42
    b.ne    .Lfail

    /* Malformed payloadId rejected. */
    ADR_PAGE(x0, L_resp_bad_pid)
    ADD_PAGEOFF(x0, L_resp_bad_pid)
    ADR_PAGE(x2, L_resp_bad_pid_end)
    ADD_PAGEOFF(x2, L_resp_bad_pid_end)
    sub     x2, x2, x0
    mov     x1, #0
    add     x3, sp, #1216
    bl      SYM(mako_eng_parse_fcu_resp)
    cmn     x0, #1
    mov     x19, #43
    b.ne    .Lfail

    /* 10. 64-iteration seeded PRNG fuzz: PayloadId + B256 round-trip & FCU JSON validity. */
    add     x0, sp, #1392
    movz    x1, #0x454e
    movk    x1, #0x4757, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x20, #0
.Lfuzz_lp:
    cmp     x20, #64
    b.hs    .Lpass
    add     x0, sp, #1392
    bl      SYM(mako_prng_next)
    mov     x21, x0                         /* random payload_id */
    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    add     x0, sp, #1184
    mov     x1, x21
    bl      SYM(mako_eng_w_b64)
    mov     x19, #44
    cbnz    x0, .Lfail
    add     x0, sp, #1536
    ldr     x1, [sp, #(1184 + JSON_W_LEN)]
    add     x2, sp, #1472
    bl      SYM(mako_eng_parse_b64_quoted)
    mov     x19, #45
    cbnz    x0, .Lfail
    ldr     x0, [sp, #1472]
    cmp     x0, x21
    mov     x19, #46
    b.ne    .Lfail

    /* Fuzz EnginePayloadAttrs flag mask [0..63] with V2/V3 -> valid RFC 8259 JSON. */
    and     x1, x20, #63
    str     x1, [sp, #(416 + ENGATTR_FLAGS)]
    str     x21, [sp, #(416 + ENGATTR_TIMESTAMP)]
    add     x0, sp, #1184
    add     x1, sp, #1536
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    and     x2, x20, #1
    add     x2, x2, #2                      /* ver = 2 or 3 */
    add     x0, sp, #1184
    mov     x1, x20
    add     x3, sp, #320
    add     x4, sp, #416
    bl      SYM(mako_eng_build_fcu_req)
    mov     x19, #47
    cbnz    x0, .Lfail
    add     x0, sp, #1536
    mov     x1, #0
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    bl      SYM(mako_json_skip_value)
    ldr     x2, [sp, #(1184 + JSON_W_LEN)]
    cmp     x0, x2
    mov     x19, #48
    b.ne    .Lfail

    add     x20, x20, #1
    b       .Lfuzz_lp

.Lpass:
    mov     x0, #0
    b       .Ldone
.Lfail:
    mov     x0, x19
.Ldone:
    add     sp, sp, #2048
    add     sp, sp, #4096
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_consensus_engine_wire
