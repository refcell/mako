/* Ethereum & Base Engine API v3/v4 JSON-RPC 2.0 client codec & PayloadStatusV1 parser. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc_defs.inc"

SECTION_RODATA
.p2align 3
L_eapi_fcu_m:      .ascii "engine_forkchoiceUpdatedV3"
L_eapi_np3_m:      .ascii "engine_newPayloadV3"
L_eapi_np4_m:      .ascii "engine_newPayloadV4"
L_eapi_gp3_m:      .ascii "engine_getPayloadV3"
L_eapi_gp4_m:      .ascii "engine_getPayloadV4"
L_eapi_open_p:     .ascii "\",\"params\":["
L_eapi_close_p:    .ascii "]}"
L_eapi_null_end:   .ascii ",null]}"
L_eapi_empty_arr:  .ascii "[]"
L_eapi_k_head:     .ascii "{\"headBlockHash\":"
L_eapi_k_safe:     .ascii ",\"safeBlockHash\":"
L_eapi_k_fin:      .ascii ",\"finalizedBlockHash\":"
L_eapi_k_ts:       .ascii "{\"timestamp\":"
L_eapi_k_rand:     .ascii ",\"prevRandao\":"
L_eapi_k_fee:      .ascii ",\"suggestedFeeRecipient\":"
L_eapi_k_wpb:      .ascii ",\"withdrawals\":[],\"parentBeaconBlockRoot\":"
L_eapi_k_notx:     .ascii ",\"noTxPool\":true"
L_eapi_k_gas:      .ascii ",\"gasLimit\":"
L_eapi_k_1559:     .ascii ",\"eip1559Params\":"
L_eapi_k_mbf:      .ascii ",\"minBaseFee\":"
L_eapi_st_valid:   .ascii "\"VALID\""
L_eapi_st_inv:     .ascii "\"INVALID\""
L_eapi_st_sync:    .ascii "\"SYNCING\""
L_eapi_st_acc:     .ascii "\"ACCEPTED\""
L_eapi_st_ibh:     .ascii "\"INVALID_BLOCK_HASH\""
L_eapi_k_status:   .ascii "status"
L_eapi_k_lvh:      .ascii "latestValidHash"
L_eapi_k_verr:     .ascii "validationError"
L_eapi_k_pstat:    .ascii "payloadStatus"
L_eapi_k_pid:      .ascii "payloadId"
L_eapi_null:       .ascii "null"

.text

/* 1. i64 mako_eapi_cfg_init(MakoEapiClientCfg *cfg, const u8 *host, u64 host_len,
 *                           const u8 *secret32) -> MAKO_OK or MAKO_ERR_INVALID. Pure leaf. */
FN_BEGIN mako_eapi_cfg_init
    cbz     x1, .Leci_inv
    cbz     x2, .Leci_inv
    cmp     x2, #EAPI_MAX_HOST_LEN
    b.hi    .Leci_inv
    cbz     x3, .Leci_inv
    mov     x8, #1
    stp     x1, x2, [x0, #EAPI_CFG_HOST_PTR]
    stp     x3, x8, [x0, #EAPI_CFG_SECRET_PTR]
    stp     xzr, xzr, [x0, #EAPI_CFG_SENT_CNT]
    stp     xzr, xzr, [x0, #EAPI_CFG_LAST_HTTP]
    mov     x0, #MAKO_OK
    ret
.Leci_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_cfg_init

/* 2. u64 mako_eapi_next_id(MakoEapiClientCfg *cfg) -> current request id;
 *    saturatingly increments next_id and sent_cnt. Pure leaf. */
FN_BEGIN mako_eapi_next_id
    ldp     x8, x9, [x0, #EAPI_CFG_NEXT_ID]
    adds    x10, x8, #1
    csinv   x10, x10, xzr, cc
    adds    x11, x9, #1
    csinv   x11, x11, xzr, cc
    stp     x10, x11, [x0, #EAPI_CFG_NEXT_ID]
    mov     x0, x8
    ret
FN_END mako_eapi_next_id

/* 3. u64 mako_eapi_is_engine_err(i64 code) -> 1 iff code in [-38005, -38001]. Pure leaf. */
FN_BEGIN mako_eapi_is_engine_err
    mov     x8, #38005
    add     x9, x0, x8
    cmp     x9, #4
    cset    x0, ls
    ret
FN_END mako_eapi_is_engine_err

/* 4. u64 mako_eapi_status_is_syncing(u64 status) -> 1 iff SYNCING (3) or ACCEPTED (4). Leaf. */
FN_BEGIN mako_eapi_status_is_syncing
    sub     x8, x0, #EAPI_STATUS_SYNCING
    cmp     x8, #1
    cset    x0, ls
    ret
FN_END mako_eapi_status_is_syncing

/* 5. i64 mako_eapi_w_quoted_b256(MakoJsonWriter *w, const u8 *b32)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS. Writes "\"0x<64 lowercase hex>\"". */
FN_BEGIN mako_eapi_w_quoted_b256
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* b32 */
    mov     w8, #34                     /* '"' */
    strb    w8, [sp, #32]
    mov     x0, x20
    add     x1, sp, #33
    mov     x2, #66
    bl      SYM(mako_fmt_b256_0x)
    mov     w8, #34
    strb    w8, [sp, #99]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #68
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_eapi_w_quoted_b256

/* 6. i64 mako_eapi_w_quoted_addr(MakoJsonWriter *w, const u8 *addr20)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS. Writes "\"0x<40 lowercase hex>\"". */
FN_BEGIN mako_eapi_w_quoted_addr
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* addr20 */
    mov     w8, #34
    strb    w8, [sp, #32]
    mov     x0, x20
    add     x1, sp, #33
    mov     x2, #42
    bl      SYM(mako_fmt_addr_0x)
    mov     w8, #34
    strb    w8, [sp, #75]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #44
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_eapi_w_quoted_addr

/* 7. i64 mako_eapi_w_quoted_b64(MakoJsonWriter *w, const u8 *b8)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS. Writes "\"0x<16 lowercase hex>\""; payloadId/eip1559. */
FN_BEGIN mako_eapi_w_quoted_b64
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* b8 */
    mov     w8, #34                     /* '"' */
    strb    w8, [sp, #32]
    mov     w8, #48                     /* '0' */
    strb    w8, [sp, #33]
    mov     w8, #120                    /* 'x' */
    strb    w8, [sp, #34]
    add     x0, sp, #35
    mov     x1, x20
    mov     x2, #8
    bl      SYM(mako_hex_encode)
    mov     w8, #34
    strb    w8, [sp, #51]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #20
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_eapi_w_quoted_b64

/* 8. i64 mako_eapi_w_kv_b256(MakoJsonWriter *w, const u8 *pfx, u64 pfx_len, const u8 *b32)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eapi_w_kv_b256
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewkb_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_eapi_w_quoted_b256)
.Lewkb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eapi_w_kv_b256

/* 9. i64 mako_eapi_w_kv_hex_u64(MakoJsonWriter *w, const u8 *pfx, u64 pfx_len, u64 val)
 *      -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eapi_w_kv_hex_u64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewkh_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
.Lewkh_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eapi_w_kv_hex_u64

/* 10. i64 mako_eapi_w_kv_b64(MakoJsonWriter *w, const u8 *pfx, u64 pfx_len, const u8 *b8)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eapi_w_kv_b64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewk64_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_eapi_w_quoted_b64)
.Lewk64_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eapi_w_kv_b64

/* 11. i64 mako_eapi_w_fcu_state(MakoJsonWriter *w, const MakoEapiFcuState *st)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eapi_w_fcu_state
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_eapi_k_head)
    ADD_PAGEOFF(x1, L_eapi_k_head)
    mov     x2, #17
    add     x3, x20, #EAPI_FCS_HEAD
    bl      SYM(mako_eapi_w_kv_b256)
    cbnz    x0, .Lewf_ret
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_safe)
    ADD_PAGEOFF(x1, L_eapi_k_safe)
    mov     x2, #17
    add     x3, x20, #EAPI_FCS_SAFE
    bl      SYM(mako_eapi_w_kv_b256)
    cbnz    x0, .Lewf_ret
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_fin)
    ADD_PAGEOFF(x1, L_eapi_k_fin)
    mov     x2, #22
    add     x3, x20, #EAPI_FCS_FINALIZED
    bl      SYM(mako_eapi_w_kv_b256)
    cbnz    x0, .Lewf_ret
    mov     x0, x19
    mov     x1, #125                    /* '}' */
    bl      SYM(mako_json_w_byte)
.Lewf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eapi_w_fcu_state

/* 12. i64 mako_eapi_w_attrs_core(MakoJsonWriter *w, const MakoEapiAttrsV3 *a)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits required V3 fields (leaves object open). */
FN_BEGIN mako_eapi_w_attrs_core
    ldr     x8, [x1, #EAPI_ATTR_TIMESTAMP]
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, L_eapi_k_ts)
    ADD_PAGEOFF(x1, L_eapi_k_ts)
    mov     x2, #13
    mov     x3, x8
    bl      SYM(mako_eapi_w_kv_hex_u64)
    cbnz    x0, .Lewac_ret
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_rand)
    ADD_PAGEOFF(x1, L_eapi_k_rand)
    mov     x2, #14
    add     x3, x20, #EAPI_ATTR_PREV_RANDAO
    bl      SYM(mako_eapi_w_kv_b256)
    cbnz    x0, .Lewac_ret
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_fee)
    ADD_PAGEOFF(x1, L_eapi_k_fee)
    mov     x2, #25
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewac_ret
    mov     x0, x19
    add     x1, x20, #EAPI_ATTR_FEE_RECIP
    bl      SYM(mako_eapi_w_quoted_addr)
    cbnz    x0, .Lewac_ret
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_wpb)
    ADD_PAGEOFF(x1, L_eapi_k_wpb)
    mov     x2, #42
    add     x3, x20, #EAPI_ATTR_PARENT_BEACON
    bl      SYM(mako_eapi_w_kv_b256)
.Lewac_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eapi_w_attrs_core

/* 13. i64 mako_eapi_w_attrs_opt(MakoJsonWriter *w, const MakoEapiAttrsV3 *a)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits optional OP/Base V3 fields + closing '}'. */
FN_BEGIN mako_eapi_w_attrs_opt
    ldr     x8, [x1, #EAPI_ATTR_FLAGS]
    ldr     x9, [x1, #EAPI_ATTR_GAS_LIMIT]
    ldr     x10, [x1, #EAPI_ATTR_MIN_BASE_FEE]
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* a */
    mov     x21, x8                     /* flags */
    mov     x22, x9                     /* gas_limit */
    mov     x23, x10                    /* min_base_fee */
    tst     x21, #EAPI_ATTR_NO_TX_POOL
    b.eq    .Lewao_gas
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_notx)
    ADD_PAGEOFF(x1, L_eapi_k_notx)
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewao_ret
.Lewao_gas:
    tst     x21, #EAPI_ATTR_HAS_GAS_LIMIT
    b.eq    .Lewao_1559
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_gas)
    ADD_PAGEOFF(x1, L_eapi_k_gas)
    mov     x2, #12
    mov     x3, x22
    bl      SYM(mako_eapi_w_kv_hex_u64)
    cbnz    x0, .Lewao_ret
.Lewao_1559:
    tst     x21, #EAPI_ATTR_HAS_EIP1559
    b.eq    .Lewao_mbf
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_1559)
    ADD_PAGEOFF(x1, L_eapi_k_1559)
    mov     x2, #17
    add     x3, x20, #EAPI_ATTR_EIP1559
    bl      SYM(mako_eapi_w_kv_b64)
    cbnz    x0, .Lewao_ret
.Lewao_mbf:
    tst     x21, #EAPI_ATTR_HAS_MIN_BASE_FEE
    b.eq    .Lewao_close
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_k_mbf)
    ADD_PAGEOFF(x1, L_eapi_k_mbf)
    mov     x2, #14
    mov     x3, x23
    bl      SYM(mako_eapi_w_kv_hex_u64)
    cbnz    x0, .Lewao_ret
.Lewao_close:
    mov     x0, x19
    mov     x1, #125                    /* '}' */
    bl      SYM(mako_json_w_byte)
.Lewao_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_eapi_w_attrs_opt

/* 14. i64 mako_eapi_build_fcu_v3(u64 req_id, const MakoEapiFcuState *st,
 *                                const MakoEapiAttrsV3 *attrs_opt, u8 *dst, u64 dst_cap)
 *       -> bytes written or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eapi_build_fcu_v3
    cbz     x1, .Lebf_inv
    cbz     x3, .Lebf_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* stack writer at [sp+48..71] (JSON_W_SIZE = 24) */
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* st */
    mov     x21, x2                     /* attrs_opt */
    add     x0, sp, #48
    mov     x1, x3                      /* dst */
    mov     x2, x4                      /* dst_cap */
    bl      SYM(mako_json_w_init)
    add     x0, sp, #48
    mov     x1, x19
    ADR_PAGE(x2, L_eapi_fcu_m)
    ADD_PAGEOFF(x2, L_eapi_fcu_m)
    mov     x3, #26
    bl      SYM(mako_op_rpc_write_hdr)
    cbnz    x0, .Lebf_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_eapi_open_p)
    ADD_PAGEOFF(x1, L_eapi_open_p)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lebf_ret
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_eapi_w_fcu_state)
    cbnz    x0, .Lebf_ret
    cbnz    x21, .Lebf_attrs
    add     x0, sp, #48
    ADR_PAGE(x1, L_eapi_null_end)
    ADD_PAGEOFF(x1, L_eapi_null_end)
    mov     x2, #7
    bl      SYM(mako_json_w_raw)
    b       .Lebf_fin
.Lebf_attrs:
    add     x0, sp, #48
    mov     x1, #44                     /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lebf_ret
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_eapi_w_attrs_core)
    cbnz    x0, .Lebf_ret
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_eapi_w_attrs_opt)
    cbnz    x0, .Lebf_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_eapi_close_p)
    ADD_PAGEOFF(x1, L_eapi_close_p)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lebf_fin:
    cbnz    x0, .Lebf_ret
    ldr     x0, [sp, #48 + JSON_W_LEN]
.Lebf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lebf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_build_fcu_v3

/* 15. i64 mako_eapi_w_b256_array(MakoJsonWriter *w, const u8 *hashes, u64 count)
 *       -> MAKO_OK, MAKO_ERR_INVALID (count > 64 or null with count > 0), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eapi_w_b256_array
    cmp     x2, #EAPI_MAX_BLOB_HASHES
    b.hi    .Lewba_inv
    cbz     x2, .Lewba_enter
    cbz     x1, .Lewba_inv
.Lewba_enter:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* w */
    mov     x20, x1                     /* hashes */
    mov     x21, x2                     /* count */
    mov     x22, #0                     /* i */
    mov     x1, #91                     /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lewba_ret
.Lewba_loop:
    cmp     x22, x21
    b.hs    .Lewba_close
    cbz     x22, .Lewba_elem
    mov     x0, x19
    mov     x1, #44                     /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lewba_ret
.Lewba_elem:
    mov     x0, x19
    add     x1, x20, x22, lsl #5
    bl      SYM(mako_eapi_w_quoted_b256)
    cbnz    x0, .Lewba_ret
    add     x22, x22, #1
    b       .Lewba_loop
.Lewba_close:
    mov     x0, x19
    mov     x1, #93                     /* ']' */
    bl      SYM(mako_json_w_byte)
.Lewba_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lewba_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_w_b256_array

/* 16. i64 mako_eapi_w_new_payload_params(MakoJsonWriter *w, const MakoEapiNewPayloadReq *req)
 *       -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Emits params + "]}". */
FN_BEGIN mako_eapi_w_new_payload_params
    ldp     x8, x9, [x1, #EAPI_NP_PAYLOAD_PTR]
    ldp     x10, x11, [x1, #EAPI_NP_BLOBS_PTR]
    ldr     x12, [x1, #EAPI_NP_PARENT_BEACON]
    ldr     x13, [x1, #EAPI_NP_VER]
    ldp     x14, x15, [x1, #EAPI_NP_REQS_PTR]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* w */
    mov     x20, x10                    /* blobs_ptr */
    mov     x21, x11                    /* blobs_cnt */
    mov     x22, x12                    /* parent_beacon */
    mov     x23, x13                    /* ver */
    mov     x24, x14                    /* reqs_ptr */
    mov     x25, x15                    /* reqs_len */
    mov     x1, x8
    mov     x2, x9
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewnp_ret
    mov     x0, x19
    mov     x1, #44                     /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lewnp_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_eapi_w_b256_array)
    cbnz    x0, .Lewnp_ret
    mov     x0, x19
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lewnp_ret
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_eapi_w_quoted_b256)
    cbnz    x0, .Lewnp_ret
    cmp     x23, #EAPI_VER_V4
    b.ne    .Lewnp_end
    mov     x0, x19
    mov     x1, #44
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lewnp_ret
    mov     x0, x19
    cbnz    x25, .Lewnp_has_reqs
    ADR_PAGE(x1, L_eapi_empty_arr)
    ADD_PAGEOFF(x1, L_eapi_empty_arr)
    mov     x2, #2
    b       .Lewnp_w_reqs
.Lewnp_has_reqs:
    mov     x1, x24
    mov     x2, x25
.Lewnp_w_reqs:
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewnp_ret
.Lewnp_end:
    mov     x0, x19
    ADR_PAGE(x1, L_eapi_close_p)
    ADD_PAGEOFF(x1, L_eapi_close_p)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lewnp_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_eapi_w_new_payload_params

/* 17. i64 mako_eapi_build_new_payload(u64 req_id, const MakoEapiNewPayloadReq *req,
 *                                     u8 *dst, u64 dst_cap)
 *       -> bytes written or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eapi_build_new_payload
    cbz     x1, .Lebnp_inv
    cbz     x2, .Lebnp_inv
    ldr     x8, [x1, #EAPI_NP_VER]
    cmp     x8, #EAPI_VER_V3
    b.eq    .Lebnp_vok
    cmp     x8, #EAPI_VER_V4
    b.ne    .Lebnp_inv
.Lebnp_vok:
    ldp     x9, x10, [x1, #EAPI_NP_PAYLOAD_PTR]
    cbz     x9, .Lebnp_inv
    cbz     x10, .Lebnp_inv
    ldp     x11, x12, [x1, #EAPI_NP_BLOBS_PTR]
    cmp     x12, #EAPI_MAX_BLOB_HASHES
    b.hi    .Lebnp_inv
    cbz     x12, .Lebnp_bok
    cbz     x11, .Lebnp_inv
.Lebnp_bok:
    ldr     x13, [x1, #EAPI_NP_PARENT_BEACON]
    cbz     x13, .Lebnp_inv
    ldp     x14, x15, [x1, #EAPI_NP_REQS_PTR]
    cbz     x15, .Lebnp_rok
    cbz     x14, .Lebnp_inv
.Lebnp_rok:
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* req_id */
    mov     x20, x1                     /* req */
    mov     x21, x8                     /* ver */
    add     x0, sp, #48
    mov     x1, x2                      /* dst */
    mov     x2, x3                      /* dst_cap */
    bl      SYM(mako_json_w_init)
    cmp     x21, #EAPI_VER_V4
    b.eq    .Lebnp_m4
    ADR_PAGE(x2, L_eapi_np3_m)
    ADD_PAGEOFF(x2, L_eapi_np3_m)
    b       .Lebnp_hdr
.Lebnp_m4:
    ADR_PAGE(x2, L_eapi_np4_m)
    ADD_PAGEOFF(x2, L_eapi_np4_m)
.Lebnp_hdr:
    add     x0, sp, #48
    mov     x1, x19
    mov     x3, #19
    bl      SYM(mako_op_rpc_write_hdr)
    cbnz    x0, .Lebnp_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_eapi_open_p)
    ADD_PAGEOFF(x1, L_eapi_open_p)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lebnp_ret
    add     x0, sp, #48
    mov     x1, x20
    bl      SYM(mako_eapi_w_new_payload_params)
    cbnz    x0, .Lebnp_ret
    ldr     x0, [sp, #48 + JSON_W_LEN]
.Lebnp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lebnp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_build_new_payload

/* 18. i64 mako_eapi_build_get_payload(u64 ver, u64 req_id, const u8 *payload_id8,
 *                                     u8 *dst, u64 dst_cap)
 *       -> bytes written or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eapi_build_get_payload
    cmp     x0, #EAPI_VER_V3
    b.eq    .Lebgp_vok
    cmp     x0, #EAPI_VER_V4
    b.ne    .Lebgp_inv
.Lebgp_vok:
    cbz     x2, .Lebgp_inv
    cbz     x3, .Lebgp_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* ver */
    mov     x20, x1                     /* req_id */
    mov     x21, x2                     /* payload_id8 */
    add     x0, sp, #48
    mov     x1, x3                      /* dst */
    mov     x2, x4                      /* dst_cap */
    bl      SYM(mako_json_w_init)
    cmp     x19, #EAPI_VER_V4
    b.eq    .Lebgp_m4
    ADR_PAGE(x2, L_eapi_gp3_m)
    ADD_PAGEOFF(x2, L_eapi_gp3_m)
    b       .Lebgp_hdr
.Lebgp_m4:
    ADR_PAGE(x2, L_eapi_gp4_m)
    ADD_PAGEOFF(x2, L_eapi_gp4_m)
.Lebgp_hdr:
    add     x0, sp, #48
    mov     x1, x20
    mov     x3, #19
    bl      SYM(mako_op_rpc_write_hdr)
    cbnz    x0, .Lebgp_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_eapi_open_p)
    ADD_PAGEOFF(x1, L_eapi_open_p)
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lebgp_ret
    add     x0, sp, #48
    mov     x1, x21
    bl      SYM(mako_eapi_w_quoted_b64)
    cbnz    x0, .Lebgp_ret
    add     x0, sp, #48
    ADR_PAGE(x1, L_eapi_close_p)
    ADD_PAGEOFF(x1, L_eapi_close_p)
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lebgp_ret
    ldr     x0, [sp, #48 + JSON_W_LEN]
.Lebgp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lebgp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_build_get_payload

/* 19. i64 mako_eapi_parse_status_tok(const u8 *tok, u64 tok_len)
 *       -> EAPI_STATUS_* (1..5) or MAKO_ERR_INVALID. Length-dispatched (<= 2 calls/path). */
FN_BEGIN mako_eapi_parse_status_tok
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* tok */
    mov     x20, x1                     /* tok_len */
    cmp     x20, #7
    b.ne    .Lepst_9
    ADR_PAGE(x2, L_eapi_st_valid)
    ADD_PAGEOFF(x2, L_eapi_st_valid)
    mov     x3, #7
    bl      SYM(mako_msel_bytes_eq)
    cbz     x0, .Lepst_inv
    mov     x0, #EAPI_STATUS_VALID
    b       .Lepst_ret
.Lepst_9:
    cmp     x20, #9
    b.ne    .Lepst_10
    ADR_PAGE(x2, L_eapi_st_inv)
    ADD_PAGEOFF(x2, L_eapi_st_inv)
    mov     x3, #9
    bl      SYM(mako_msel_bytes_eq)
    cbz     x0, .Lepst_sync
    mov     x0, #EAPI_STATUS_INVALID
    b       .Lepst_ret
.Lepst_sync:
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, L_eapi_st_sync)
    ADD_PAGEOFF(x2, L_eapi_st_sync)
    mov     x3, #9
    bl      SYM(mako_msel_bytes_eq)
    cbz     x0, .Lepst_inv
    mov     x0, #EAPI_STATUS_SYNCING
    b       .Lepst_ret
.Lepst_10:
    cmp     x20, #10
    b.ne    .Lepst_20
    ADR_PAGE(x2, L_eapi_st_acc)
    ADD_PAGEOFF(x2, L_eapi_st_acc)
    mov     x3, #10
    bl      SYM(mako_msel_bytes_eq)
    cbz     x0, .Lepst_inv
    mov     x0, #EAPI_STATUS_ACCEPTED
    b       .Lepst_ret
.Lepst_20:
    cmp     x20, #20
    b.ne    .Lepst_inv
    ADR_PAGE(x2, L_eapi_st_ibh)
    ADD_PAGEOFF(x2, L_eapi_st_ibh)
    mov     x3, #20
    bl      SYM(mako_msel_bytes_eq)
    cbz     x0, .Lepst_inv
    mov     x0, #EAPI_STATUS_INVALID_BLK_HASH
    b       .Lepst_ret
.Lepst_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lepst_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eapi_parse_status_tok

/* 20. i64 mako_eapi_parse_quoted_hex(const u8 *tok, u64 tok_len, u8 *out, u64 out_bytes)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses "\"0x<2*out_bytes hex>\"". */
FN_BEGIN mako_eapi_parse_quoted_hex
    cbz     x3, .Lepqh_inv
    cmp     x3, #EAPI_MAX_QUOTED_HEX_BYTES
    b.hi    .Lepqh_inv
    lsl     x8, x3, #1                  /* hex_len = 2 * out_bytes */
    add     x9, x8, #4                  /* expected tok_len */
    cmp     x1, x9
    b.ne    .Lepqh_inv
    ldrb    w10, [x0]
    cmp     w10, #34                    /* '"' */
    b.ne    .Lepqh_inv
    ldrb    w10, [x0, #1]
    cmp     w10, #48                    /* '0' */
    b.ne    .Lepqh_inv
    ldrb    w10, [x0, #2]
    cmp     w10, #120                   /* 'x' */
    b.ne    .Lepqh_inv
    add     x11, x8, #3
    ldrb    w10, [x0, x11]
    cmp     w10, #34                    /* closing '"' */
    b.ne    .Lepqh_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x0, #3                  /* src = tok + 3 */
    mov     x0, x2                      /* dst = out */
    mov     x2, x8                      /* src_len = hex_len */
    bl      SYM(mako_hex_decode)
    cmp     x0, #0
    mov     x8, #MAKO_ERR_INVALID
    csel    x0, xzr, x8, ge
    ldp     x29, x30, [sp], #16
    ret
.Lepqh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_parse_quoted_hex

/* 21. i64 mako_eapi_parse_ps_lvh(const u8 *buf, u64 obj_pos, u64 buf_len,
 *                                u8 lvh_out[32], u64 *has_lvh_out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses optional/nullable "latestValidHash". */
FN_BEGIN mako_eapi_parse_ps_lvh
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=vo, [sp+72]=vl */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* buf_len */
    mov     x21, x3                     /* lvh_out */
    mov     x22, x4                     /* has_lvh_out */
    ADR_PAGE(x3, L_eapi_k_lvh)
    ADD_PAGEOFF(x3, L_eapi_k_lvh)
    mov     x4, #15
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lepl_none
    cbnz    x0, .Lepl_inv
    ldp     x23, x24, [sp, #64]         /* vo, vl */
    cmp     x23, x20
    b.hi    .Lepl_inv
    sub     x8, x20, x23
    cmp     x24, x8
    b.hi    .Lepl_inv
    add     x0, x19, x23
    mov     x1, x24
    ADR_PAGE(x2, L_eapi_null)
    ADD_PAGEOFF(x2, L_eapi_null)
    mov     x3, #4
    bl      SYM(mako_msel_bytes_eq)
    cbnz    x0, .Lepl_none
    add     x0, x19, x23
    mov     x1, x24
    mov     x2, x21
    mov     x3, #32
    bl      SYM(mako_eapi_parse_quoted_hex)
    cbnz    x0, .Lepl_inv
    mov     x8, x22
    mov     x9, #1
    b       .Lepl_ok
.Lepl_none:
    mov     x8, x22
    mov     x9, #0
.Lepl_ok:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x9, [x8]
    mov     x0, #MAKO_OK
    ret
.Lepl_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_parse_ps_lvh

/* 22. i64 mako_eapi_parse_ps_val_err(const u8 *buf, u64 obj_pos, u64 buf_len,
 *                                    u64 *off_out, u64 *len_out, u64 *has_err_out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses optional/nullable "validationError". */
FN_BEGIN mako_eapi_parse_ps_val_err
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp+80]=vo, [sp+88]=vl */
    mov     x19, x0                     /* buf */
    mov     x20, x2                     /* buf_len */
    mov     x21, x3                     /* off_out */
    mov     x22, x4                     /* len_out */
    mov     x23, x5                     /* has_err_out */
    ADR_PAGE(x3, L_eapi_k_verr)
    ADD_PAGEOFF(x3, L_eapi_k_verr)
    mov     x4, #15
    add     x5, sp, #80
    add     x6, sp, #88
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lepv_none
    cbnz    x0, .Lepv_inv
    ldp     x24, x25, [sp, #80]         /* vo, vl */
    cmp     x24, x20
    b.hi    .Lepv_inv
    sub     x8, x20, x24
    cmp     x25, x8
    b.hi    .Lepv_inv
    add     x0, x19, x24
    mov     x1, x25
    ADR_PAGE(x2, L_eapi_null)
    ADD_PAGEOFF(x2, L_eapi_null)
    mov     x3, #4
    bl      SYM(mako_msel_bytes_eq)
    cbnz    x0, .Lepv_none
    cmp     x25, #2
    b.lo    .Lepv_inv
    mov     x0, x19
    mov     x1, x24
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                     /* '"' */
    b.ne    .Lepv_inv
    mov     x0, x19
    add     x1, x24, x25
    sub     x1, x1, #1
    mov     x2, x20
    bl      SYM(mako_json_peek_byte)
    cmp     x0, #34                     /* closing '"' */
    b.ne    .Lepv_inv
    add     x11, x24, #1
    sub     x12, x25, #2
    mov     x13, #1
    b       .Lepv_ok
.Lepv_none:
    mov     x11, #0
    mov     x12, #0
    mov     x13, #0
.Lepv_ok:
    mov     x8, x21
    mov     x9, x22
    mov     x10, x23
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    str     x11, [x8]
    str     x12, [x9]
    str     x13, [x10]
    mov     x0, #MAKO_OK
    ret
.Lepv_inv:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_parse_ps_val_err

/* 23. i64 mako_eapi_parse_payload_status(const u8 *buf, u64 obj_pos, u64 buf_len,
 *                                        MakoEapiPayloadStatus *out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Atomic: writes out only on MAKO_OK. */
FN_BEGIN mako_eapi_parse_payload_status
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..79]=vo/vl, [sp+80]=has_lvh, [sp+88..103]=eo/el, [sp+104]=has_err,
     * [sp+112..143]=lvh_tmp[32] */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_pos */
    mov     x21, x2                     /* buf_len */
    mov     x22, x3                     /* out */
    ADR_PAGE(x3, L_eapi_k_status)
    ADD_PAGEOFF(x3, L_eapi_k_status)
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Leps_inv
    ldp     x8, x9, [sp, #64]           /* so, sl */
    cmp     x8, x21
    b.hi    .Leps_inv
    sub     x10, x21, x8
    cmp     x9, x10
    b.hi    .Leps_inv
    add     x0, x19, x8
    mov     x1, x9
    bl      SYM(mako_eapi_parse_status_tok)
    cmp     x0, #0
    b.lt    .Leps_inv
    mov     x23, x0                     /* status in 1..5 */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #112
    add     x4, sp, #80
    bl      SYM(mako_eapi_parse_ps_lvh)
    cbnz    x0, .Leps_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    add     x3, sp, #88
    add     x4, sp, #96
    add     x5, sp, #104
    bl      SYM(mako_eapi_parse_ps_val_err)
    cbnz    x0, .Leps_inv
    ldr     x6, [sp, #80]               /* has_lvh (0|1) */
    ldr     x7, [sp, #104]              /* has_err (0|1) */
    orr     x7, x6, x7, lsl #1          /* flags */
    ldp     x9, x10, [sp, #112]
    ldp     x11, x12, [sp, #128]
    cmp     x6, #0
    csel    x9, x9, xzr, ne
    csel    x10, x10, xzr, ne
    csel    x11, x11, xzr, ne
    csel    x12, x12, xzr, ne
    ldp     x13, x14, [sp, #88]         /* err_off, err_len */
    mov     x15, x23                    /* status */
    mov     x8, x22                     /* out */
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    stp     x15, x7, [x8, #EAPI_PS_STATUS]
    stp     x9, x10, [x8, #EAPI_PS_LVH]
    stp     x11, x12, [x8, #EAPI_PS_LVH + 16]
    stp     x13, x14, [x8, #EAPI_PS_ERR_OFF]
    mov     x0, #MAKO_OK
    ret
.Leps_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_parse_payload_status

/* 24. i64 mako_eapi_parse_fcu_resp(const u8 *buf, u64 obj_pos, u64 buf_len,
 *                                  MakoEapiFcuResp *out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses ForkchoiceUpdatedResponse. */
FN_BEGIN mako_eapi_parse_fcu_resp
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64..79]=vo/vl, [sp+80]=pid_tmp, [sp+88]=pso */
    mov     x19, x0                     /* buf */
    mov     x20, x1                     /* obj_pos */
    mov     x21, x2                     /* buf_len */
    mov     x22, x3                     /* out */
    ADR_PAGE(x3, L_eapi_k_pstat)
    ADD_PAGEOFF(x3, L_eapi_k_pstat)
    mov     x4, #13
    add     x5, sp, #88
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lepf_inv
    /* Parse optional/nullable "payloadId" before mutating out */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, L_eapi_k_pid)
    ADD_PAGEOFF(x3, L_eapi_k_pid)
    mov     x4, #9
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Lepf_nopid
    cbnz    x0, .Lepf_inv
    ldp     x23, x24, [sp, #64]         /* vo, vl */
    cmp     x23, x21
    b.hi    .Lepf_inv
    sub     x8, x21, x23
    cmp     x24, x8
    b.hi    .Lepf_inv
    add     x0, x19, x23
    mov     x1, x24
    ADR_PAGE(x2, L_eapi_null)
    ADD_PAGEOFF(x2, L_eapi_null)
    mov     x3, #4
    bl      SYM(mako_msel_bytes_eq)
    cbnz    x0, .Lepf_nopid
    add     x0, x19, x23
    mov     x1, x24
    add     x2, sp, #80
    mov     x3, #8
    bl      SYM(mako_eapi_parse_quoted_hex)
    cbnz    x0, .Lepf_inv
    mov     x23, #EAPI_FCU_FLAG_HAS_PID
    ldr     x24, [sp, #80]
    b       .Lepf_ps
.Lepf_nopid:
    mov     x23, #0
    mov     x24, #0
.Lepf_ps:
    mov     x0, x19
    ldr     x1, [sp, #88]               /* pso */
    mov     x2, x21
    mov     x3, x22                     /* out + EAPI_FCUR_STATUS (0) */
    bl      SYM(mako_eapi_parse_payload_status)
    cbnz    x0, .Lepf_inv
    mov     x8, x22
    mov     x9, x23
    mov     x10, x24
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    stp     x9, x10, [x8, #EAPI_FCUR_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lepf_inv:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_parse_fcu_resp

/* 25. i64 mako_eapi_frame_http_req(const MakoEapiClientCfg *cfg, u64 now_secs,
 *                                  const u8 *json_body, u64 body_len, u8 *dst, u64 dst_cap)
 *       -> bytes written or MAKO_ERR_INVALID / MAKO_ERR_BOUNDS.
 *     Signs fresh HS256 JWT (zeroizing stack token) and writes HTTP/1.1 Engine API POST. */
FN_BEGIN mako_eapi_frame_http_req
    cbz     x2, .Lefh_inv
    cbz     x3, .Lefh_inv
    cbz     x4, .Lefh_inv
    ldp     x8, x9, [x0, #EAPI_CFG_HOST_PTR]
    ldr     x10, [x0, #EAPI_CFG_SECRET_PTR]
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* writer at [sp+64..87] */
    mov     x19, x8                     /* host_ptr */
    mov     x20, x9                     /* host_len */
    mov     x21, x10                    /* secret_ptr */
    mov     x22, x1                     /* now_secs */
    mov     x23, x2                     /* json_body */
    mov     x24, x3                     /* body_len */
    add     x0, sp, #64
    mov     x1, x4                      /* dst */
    mov     x2, x5                      /* dst_cap */
    bl      SYM(mako_json_w_init)
    add     x0, sp, #64
    mov     x1, x19                     /* host */
    mov     x2, x20                     /* host_len */
    mov     x3, x21                     /* secret32 */
    mov     x4, x22                     /* now_secs */
    mov     x5, x23                     /* json_body */
    mov     x6, x24                     /* body_len */
    bl      SYM(mako_http_write_engine_req)
    cbnz    x0, .Lefh_ret
    ldr     x0, [sp, #64 + JSON_W_LEN]
.Lefh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
.Lefh_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_frame_http_req

/* 26. i64 mako_eapi_unwrap_rpc_body(const u8 *buf, u64 body_off, u64 body_len, u64 buf_len,
 *                                   u64 expected_id, MakoRpcResp *rpc_out)
 *       -> MAKO_OK or MAKO_ERR_INVALID. Parses JSON-RPC 2.0 response and checks numeric id. */
FN_BEGIN mako_eapi_unwrap_rpc_body
    cbz     x2, .Leurb_inv
    cmp     x1, x3
    b.hi    .Leurb_inv
    sub     x8, x3, x1
    cmp     x2, x8
    b.hi    .Leurb_inv
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp+48]=got_id */
    mov     x19, x0                     /* buf */
    mov     x20, x4                     /* expected_id */
    mov     x21, x5                     /* rpc_out */
    add     x2, x1, x2                  /* end = body_off + body_len */
    mov     x3, x21
    bl      SYM(mako_rpc_parse_resp)
    cbnz    x0, .Leurb_fail
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_rpc_resp_id_u64)
    cbnz    x0, .Leurb_fail
    ldr     x8, [sp, #48]
    cmp     x8, x20
    b.ne    .Leurb_fail
    mov     x0, #MAKO_OK
    b       .Leurb_ret
.Leurb_fail:
    mov     x0, #MAKO_ERR_INVALID
.Leurb_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Leurb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eapi_unwrap_rpc_body

/* 27. i64 mako_eapi_unwrap_http_resp(MakoEapiClientCfg *cfg, const u8 *resp_buf, u64 resp_len,
 *                                    u64 expected_id, MakoRpcResp *rpc_out)
 *       -> MAKO_OK, MAKO_ERR_NOT_FOUND (incomplete HTTP), MAKO_ERR_INVALID, or MAKO_ERR_IO. */
FN_BEGIN mako_eapi_unwrap_http_resp
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp+64]=http_status, [sp+72]=body_off, [sp+80]=body_len */
    mov     x19, x0                     /* cfg */
    mov     x20, x1                     /* resp_buf */
    mov     x21, x2                     /* resp_len */
    mov     x22, x3                     /* expected_id */
    mov     x23, x4                     /* rpc_out */
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #64
    add     x3, sp, #72
    add     x4, sp, #80
    bl      SYM(mako_http_parse_response)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.eq    .Leur_nf
    cbnz    x0, .Leur_bad_http
    ldr     x24, [sp, #64]              /* http_status */
    cmp     x24, #200
    b.ne    .Leur_non200
    mov     x0, x20
    ldp     x1, x2, [sp, #72]           /* body_off, body_len */
    mov     x3, x21                     /* resp_len */
    mov     x4, x22                     /* expected_id */
    mov     x5, x23                     /* rpc_out */
    bl      SYM(mako_eapi_unwrap_rpc_body)
    cbnz    x0, .Leur_inv200
    ldr     x9, [x23, #RPC_RESP_FLAGS]
    ldr     x12, [x23, #RPC_RESP_ERR_CODE]
    mov     x8, x19
    mov     x10, #200
    cmp     x9, #RPC_RESP_FLAG_OK
    b.ne    .Leur_rpc_err
    mov     x9, #1
    mov     x0, #MAKO_OK
    b       .Leur_done
.Leur_rpc_err:
    mov     x9, #2
    mov     x0, #MAKO_ERR_IO
    b       .Leur_done
.Leur_non200:
    mov     x8, x19
    mov     x10, x24
    mov     x9, #3
    mov     x0, #MAKO_ERR_IO
    b       .Leur_done
.Leur_bad_http:
    mov     x8, x19
    mov     x10, #0
    mov     x9, #3
    mov     x0, #MAKO_ERR_INVALID
    b       .Leur_done
.Leur_inv200:
    mov     x8, x19
    mov     x10, #200
    mov     x9, #3
    mov     x0, #MAKO_ERR_INVALID
    b       .Leur_done
.Leur_nf:
    mov     x9, #0
    mov     x0, #MAKO_ERR_NOT_FOUND
.Leur_done:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    cbz     x9, .Leur_ret
    str     x10, [x8, #EAPI_CFG_LAST_HTTP]
    cmp     x9, #1
    b.ne    .Leur_rec_err
    str     xzr, [x8, #EAPI_CFG_LAST_RPC_ERR]
    ret
.Leur_rec_err:
    cmp     x9, #2
    b.ne    .Leur_bump
    str     x12, [x8, #EAPI_CFG_LAST_RPC_ERR]
.Leur_bump:
    ldr     x11, [x8, #EAPI_CFG_ERR_CNT]
    adds    x11, x11, #1
    csinv   x11, x11, xzr, cc
    str     x11, [x8, #EAPI_CFG_ERR_CNT]
.Leur_ret:
    ret
FN_END mako_eapi_unwrap_http_resp
