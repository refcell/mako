/* OP Stack Engine API JSON-RPC 2.0 wire codec in pure AArch64 assembly.
 * Request builders for engine_forkchoiceUpdatedV2/V3, engine_newPayloadV2/V3/V4,
 * engine_getPayloadV2/V3/V4, and response parsers for PayloadStatusV1 / ForkchoiceUpdatedV1. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "../consensus.inc"

.text

/* u64 mako_engine_get_payload_version(const RollupConfig *cfg, u64 ts) -> 2, 3, or 4.
 * Bedrock..Delta -> V2, Ecotone..Holocene -> V3, Isthmus/Jovian -> V4. */
FN_BEGIN mako_engine_get_payload_version
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #MAKO_FORK_ISTHMUS
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lgpv_v4
    mov     x0, x19
    mov     x1, #MAKO_FORK_ECOTONE
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    add     x0, x0, #2
    b       .Lgpv_done
.Lgpv_v4:
    mov     x0, #4
.Lgpv_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_engine_get_payload_version

/* i64 mako_eng_w_addr(MakoJsonWriter *w, const u8 addr[20]) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Emits quoted "0x" + 40 lowercase hex digits (44 bytes). */
FN_BEGIN mako_eng_w_addr
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     w2, #34                         /* '"' */
    strb    w2, [sp, #32]
    mov     x0, x20
    add     x1, sp, #33
    mov     x2, #42
    bl      SYM(mako_fmt_addr_0x)
    mov     w2, #34
    strb    w2, [sp, #75]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #44
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_eng_w_addr

/* i64 mako_eng_w_b64(MakoJsonWriter *w, u64 be_val) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Emits quoted "0x" + 16 lowercase hex digits (20 bytes; PayloadId / eip1559Params). */
FN_BEGIN mako_eng_w_b64
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     w2, #34
    strb    w2, [sp, #32]
    mov     w2, #48
    strb    w2, [sp, #33]
    mov     w2, #120
    strb    w2, [sp, #34]
    mov     x0, x20
    add     x1, sp, #35
    bl      SYM(mako_hex_encode_u64)
    mov     w2, #34
    strb    w2, [sp, #51]
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #20
    bl      SYM(mako_json_w_raw)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_eng_w_b64

/* i64 mako_eng_w_u256_qty(MakoJsonWriter *w, const U256 *u) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Emits quoted canonical Ethereum QUANTITY ("0x0" or "0x<minimal hex>"). */
FN_BEGIN mako_eng_w_u256_qty
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #34                         /* '"' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lewu_ret
    mov     x0, x20
    add     x1, sp, #32
    mov     x2, #66
    bl      SYM(mako_u256_to_hex_qty)
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewu_ret
    mov     x0, x19
    mov     x1, #34
    bl      SYM(mako_json_w_byte)
.Lewu_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_eng_w_u256_qty

/* i64 mako_eng_w_hex_data(MakoJsonWriter *w, const u8 *data, u64 len) -> MAKO_OK or -4.
 * Emits quoted "0x" + 2*len lowercase hex digits in 32-byte chunks (bounded <= 1 MiB). */
FN_BEGIN mako_eng_w_hex_data
    mov     x3, #MAKO_ENG_MAX_DATA_LEN
    cmp     x2, x3
    b.hi    .Lewh_bnd_fast
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* data */
    mov     x21, x2                         /* len */
    mov     x22, #0                         /* off = 0 */
    ADR_PAGE(x1, SYM(mako_eng_s_q0x))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_q0x))
    mov     x2, #3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewh_ret
.Lewh_loop:
    cmp     x22, x21
    b.hs    .Lewh_end
    sub     x3, x21, x22
    mov     x2, #32
    cmp     x3, x2
    csel    x23, x3, x2, lo                 /* chunk = min(len - off, 32) */
    add     x0, sp, #64
    add     x1, x20, x22
    mov     x2, x23
    bl      SYM(mako_hex_encode)
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #64
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lewh_ret
    add     x22, x22, x23
    b       .Lewh_loop
.Lewh_end:
    mov     x0, x19
    mov     x1, #34                         /* '"' */
    bl      SYM(mako_json_w_byte)
.Lewh_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    ret
.Lewh_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_eng_w_hex_data

/* i64 mako_eng_w_tx_list(MakoJsonWriter *w, const EngineTxSlice *txs, u64 count)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits ["0x...","0x..."]. */
FN_BEGIN mako_eng_w_tx_list
    cmp     x2, #MAKO_ENG_MAX_TXS
    b.hi    .Lewt_bnd_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* txs */
    mov     x21, x2                         /* count */
    mov     x22, #0                         /* i = 0 */
    mov     x1, #91                         /* '[' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lewt_ret
.Lewt_loop:
    cmp     x22, x21
    b.hs    .Lewt_close
    cbz     x22, .Lewt_item
    mov     x0, x19
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lewt_ret
.Lewt_item:
    lsl     x3, x22, #4
    add     x3, x20, x3
    ldp     x1, x2, [x3, #ENGTX_PTR]
    mov     x0, x19
    bl      SYM(mako_eng_w_hex_data)
    cbnz    x0, .Lewt_ret
    add     x22, x22, #1
    b       .Lewt_loop
.Lewt_close:
    mov     x0, x19
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
.Lewt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lewt_bnd_fast:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_eng_w_tx_list

/* i64 mako_eng_w_kv_b256(MakoJsonWriter *w, const u8 *pfx, u64 plen, const u8 b[32])
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eng_w_kv_b256
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lkvb_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_oprpc_write_b256)
.Lkvb_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eng_w_kv_b256

/* i64 mako_eng_w_kv_hex_u64(MakoJsonWriter *w, const u8 *pfx, u64 plen, u64 val)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eng_w_kv_hex_u64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lkvh_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
.Lkvh_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eng_w_kv_hex_u64

/* i64 mako_eng_w_rpc_head(MakoJsonWriter *w, u64 id, const u8 *method, u64 mlen)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits {"jsonrpc":"2.0","id":<id>,"method":"<m>","params":[ */
FN_BEGIN mako_eng_w_rpc_head
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x1, SYM(mako_eng_s_rpc_pre))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_rpc_pre))
    mov     x2, #22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrh_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_u64)
    cbnz    x0, .Lrh_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_rpc_mid))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_rpc_mid))
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrh_ret
    mov     x0, x19
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lrh_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_rpc_par))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_rpc_par))
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
.Lrh_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_eng_w_rpc_head

/* i64 mako_eng_w_fcu_state(MakoJsonWriter *w, const ForkchoiceState *fcu) -> MAKO_OK or -4. */
FN_BEGIN mako_eng_w_fcu_state
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, SYM(mako_eng_s_fcu_head))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_fcu_head))
    mov     x2, #17
    add     x3, x20, #FCU_HEAD_HASH
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Lfcs_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_fcu_safe))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_fcu_safe))
    mov     x2, #17
    add     x3, x20, #FCU_SAFE_HASH
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Lfcs_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_fcu_fin))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_fcu_fin))
    mov     x2, #22
    add     x3, x20, #FCU_FINALIZED_HASH
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Lfcs_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lfcs_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eng_w_fcu_state

/* i64 mako_eng_w_payload_attrs_opt(MakoJsonWriter *w, const EnginePayloadAttrs *attr)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits optional OP Stack attributes tail fields. */
FN_BEGIN mako_eng_w_payload_attrs_opt
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    ldr     x21, [x20, #ENGATTR_FLAGS]
    tst     x21, #MAKO_ATTR_HAS_TXS
    b.eq    .Lpao_ntp
    ADR_PAGE(x1, SYM(mako_eng_s_pa_txs))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_txs))
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpao_ret
    mov     x0, x19
    ldp     x1, x2, [x20, #ENGATTR_TXS_PTR]
    bl      SYM(mako_eng_w_tx_list)
    cbnz    x0, .Lpao_ret
.Lpao_ntp:
    tst     x21, #MAKO_ATTR_HAS_NO_TX_POOL
    b.eq    .Lpao_glim
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_ntp))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_ntp))
    mov     x2, #12
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpao_ret
    mov     x0, x19
    tst     x21, #MAKO_ATTR_NO_TX_POOL_VAL
    b.eq    .Lpao_ntp_f
    ADR_PAGE(x1, SYM(mako_eng_s_true))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_true))
    mov     x2, #4
    b       .Lpao_ntp_w
.Lpao_ntp_f:
    ADR_PAGE(x1, SYM(mako_eng_s_false))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_false))
    mov     x2, #5
.Lpao_ntp_w:
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpao_ret
.Lpao_glim:
    tst     x21, #MAKO_ATTR_HAS_GAS_LIMIT
    b.eq    .Lpao_1559
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_glim))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_glim))
    mov     x2, #12
    ldr     x3, [x20, #ENGATTR_GAS_LIMIT]
    bl      SYM(mako_eng_w_kv_hex_u64)
    cbnz    x0, .Lpao_ret
.Lpao_1559:
    tst     x21, #MAKO_ATTR_HAS_EIP1559
    b.eq    .Lpao_mbf
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_e1559))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_e1559))
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpao_ret
    mov     x0, x19
    ldr     x1, [x20, #ENGATTR_EIP1559_PARAMS]
    rev     x1, x1
    bl      SYM(mako_eng_w_b64)
    cbnz    x0, .Lpao_ret
.Lpao_mbf:
    tst     x21, #MAKO_ATTR_HAS_MIN_BASE_FEE
    b.eq    .Lpao_ok
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_mbf))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_mbf))
    mov     x2, #14
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpao_ret
    mov     x0, x19
    ldr     x1, [x20, #ENGATTR_MIN_BASE_FEE]
    bl      SYM(mako_json_w_u64)
    b       .Lpao_ret
.Lpao_ok:
    mov     x0, #MAKO_OK
.Lpao_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_eng_w_payload_attrs_opt

/* i64 mako_eng_w_payload_attrs(MakoJsonWriter *w, u64 ver, const EnginePayloadAttrs *attr)
 *   -> MAKO_OK, MAKO_ERR_INVALID (ver not 2|3), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eng_w_payload_attrs
    cmp     x1, #MAKO_ENG_API_V2
    b.eq    .Lpa_vok
    cmp     x1, #MAKO_ENG_API_V3
    b.ne    .Lpa_inv_fast
.Lpa_vok:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* attr */
    ADR_PAGE(x1, SYM(mako_eng_s_pa_ts))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_ts))
    mov     x2, #13
    ldr     x3, [x21, #ENGATTR_TIMESTAMP]
    bl      SYM(mako_eng_w_kv_hex_u64)
    cbnz    x0, .Lpa_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_rand))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_rand))
    mov     x2, #14
    add     x3, x21, #ENGATTR_PREV_RANDAO
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Lpa_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_fee))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_fee))
    mov     x2, #25
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpa_ret
    mov     x0, x19
    add     x1, x21, #ENGATTR_FEE_RECIPIENT
    bl      SYM(mako_eng_w_addr)
    cbnz    x0, .Lpa_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_wd))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_wd))
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lpa_ret
    cmp     x20, #MAKO_ENG_API_V3
    b.ne    .Lpa_opt
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_beac))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_beac))
    mov     x2, #25
    add     x3, x21, #ENGATTR_BEACON_ROOT
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Lpa_ret
.Lpa_opt:
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_eng_w_payload_attrs_opt)
    cbnz    x0, .Lpa_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lpa_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpa_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_w_payload_attrs

/* i64 mako_eng_build_fcu_req(MakoJsonWriter *w, u64 id, u64 ver,
 *                            const ForkchoiceState *fcu, const EnginePayloadAttrs *attr_opt)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eng_build_fcu_req
    cmp     x2, #MAKO_ENG_API_V2
    b.eq    .Lfcr_v2
    cmp     x2, #MAKO_ENG_API_V3
    b.ne    .Lfcr_inv_fast
    ADR_PAGE(x5, SYM(mako_eng_s_m_fcu3))
    ADD_PAGEOFF(x5, SYM(mako_eng_s_m_fcu3))
    b       .Lfcr_go
.Lfcr_v2:
    ADR_PAGE(x5, SYM(mako_eng_s_m_fcu2))
    ADD_PAGEOFF(x5, SYM(mako_eng_s_m_fcu2))
.Lfcr_go:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x2                         /* ver */
    mov     x21, x3                         /* fcu */
    mov     x22, x4                         /* attr_opt */
    mov     x2, x5                          /* method */
    mov     x3, #26
    bl      SYM(mako_eng_w_rpc_head)
    cbnz    x0, .Lfcr_ret
    mov     x0, x19
    mov     x1, x21
    bl      SYM(mako_eng_w_fcu_state)
    cbnz    x0, .Lfcr_ret
    cbz     x22, .Lfcr_null
    mov     x0, x19
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lfcr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x22
    bl      SYM(mako_eng_w_payload_attrs)
    cbnz    x0, .Lfcr_ret
    b       .Lfcr_end
.Lfcr_null:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_c_null))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_c_null))
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lfcr_ret
.Lfcr_end:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_rpc_end))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_rpc_end))
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lfcr_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lfcr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_build_fcu_req

/* i64 mako_eng_w_exec_payload_hdr(MakoJsonWriter *w, const EngineExecPayload *p)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits ExecutionPayload fields parentHash..timestamp. */
FN_BEGIN mako_eng_w_exec_payload_hdr
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, SYM(mako_eng_s_ep_ph))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_ph))
    mov     x2, #14
    add     x3, x20, #ENGP_PARENT_HASH
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_fr))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_fr))
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    add     x1, x20, #ENGP_FEE_RECIPIENT
    bl      SYM(mako_eng_w_addr)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_sr))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_sr))
    mov     x2, #13
    add     x3, x20, #ENGP_STATE_ROOT
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_rr))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_rr))
    mov     x2, #16
    add     x3, x20, #ENGP_RECEIPTS_ROOT
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_lb))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_lb))
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    add     x1, x20, #ENGP_LOGS_BLOOM
    mov     x2, #256
    bl      SYM(mako_eng_w_hex_data)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_rand))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_rand))
    mov     x2, #14
    add     x3, x20, #ENGP_PREV_RANDAO
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_bn))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_bn))
    mov     x2, #15
    ldr     x3, [x20, #ENGP_BLOCK_NUMBER]
    bl      SYM(mako_eng_w_kv_hex_u64)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_glim))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_glim))
    mov     x2, #12
    ldr     x3, [x20, #ENGP_GAS_LIMIT]
    bl      SYM(mako_eng_w_kv_hex_u64)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_gu))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_gu))
    mov     x2, #11
    ldr     x3, [x20, #ENGP_GAS_USED]
    bl      SYM(mako_eng_w_kv_hex_u64)
    cbnz    x0, .Leph_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_ts))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_ts))
    mov     x2, #13
    ldr     x3, [x20, #ENGP_TIMESTAMP]
    bl      SYM(mako_eng_w_kv_hex_u64)
.Leph_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eng_w_exec_payload_hdr

/* i64 mako_eng_w_exec_payload_ext(MakoJsonWriter *w, u64 ver, const EngineExecPayload *p)
 *   -> MAKO_OK or MAKO_ERR_BOUNDS. Emits V3/V4 blob/withdrawalsRoot fields + closing '}'. */
FN_BEGIN mako_eng_w_exec_payload_ext
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cmp     x20, #MAKO_ENG_API_V3
    b.lo    .Lepe_close
    ADR_PAGE(x1, SYM(mako_eng_s_ep_bgu))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_bgu))
    mov     x2, #15
    ldr     x3, [x21, #ENGP_BLOB_GAS_USED]
    bl      SYM(mako_eng_w_kv_hex_u64)
    cbnz    x0, .Lepe_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_ebg))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_ebg))
    mov     x2, #17
    ldr     x3, [x21, #ENGP_EXCESS_BLOB_GAS]
    bl      SYM(mako_eng_w_kv_hex_u64)
    cbnz    x0, .Lepe_ret
    cmp     x20, #MAKO_ENG_API_V4
    b.ne    .Lepe_close
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_wr))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_wr))
    mov     x2, #19
    add     x3, x21, #ENGP_WITHDRAWALS_ROOT
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Lepe_ret
.Lepe_close:
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lepe_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_eng_w_exec_payload_ext

/* i64 mako_eng_w_exec_payload(MakoJsonWriter *w, u64 ver, const EngineExecPayload *p)
 *   -> MAKO_OK, MAKO_ERR_INVALID (ver not 2..4), or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eng_w_exec_payload
    sub     x3, x1, #MAKO_ENG_API_V2
    cmp     x3, #2
    b.hi    .Lep_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1                         /* ver */
    mov     x21, x2                         /* p */
    mov     x1, x21
    bl      SYM(mako_eng_w_exec_payload_hdr)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_ed))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_ed))
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    ldr     x1, [x21, #ENGP_EXTRA_PTR]
    ldr     x2, [x21, #ENGP_EXTRA_LEN]
    bl      SYM(mako_eng_w_hex_data)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_bf))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_bf))
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    add     x1, x21, #ENGP_BASE_FEE
    bl      SYM(mako_eng_w_u256_qty)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_ep_bh))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_ep_bh))
    mov     x2, #13
    add     x3, x21, #ENGP_BLOCK_HASH
    bl      SYM(mako_eng_w_kv_b256)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_txs))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_txs))
    mov     x2, #16
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    ldr     x1, [x21, #ENGP_TXS_PTR]
    ldr     x2, [x21, #ENGP_TX_COUNT]
    bl      SYM(mako_eng_w_tx_list)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_pa_wd))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_pa_wd))
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lep_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_eng_w_exec_payload_ext)
.Lep_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lep_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_w_exec_payload

/* i64 mako_eng_build_new_payload_req(MakoJsonWriter *w, u64 id, u64 ver,
 *                                    const EngineExecPayload *p)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eng_build_new_payload_req
    cmp     x2, #MAKO_ENG_API_V2
    b.eq    .Lnpr_v2
    cmp     x2, #MAKO_ENG_API_V3
    b.eq    .Lnpr_v3
    cmp     x2, #MAKO_ENG_API_V4
    b.ne    .Lnpr_inv_fast
    ADR_PAGE(x4, SYM(mako_eng_s_m_np4))
    ADD_PAGEOFF(x4, SYM(mako_eng_s_m_np4))
    b       .Lnpr_go
.Lnpr_v3:
    ADR_PAGE(x4, SYM(mako_eng_s_m_np3))
    ADD_PAGEOFF(x4, SYM(mako_eng_s_m_np3))
    b       .Lnpr_go
.Lnpr_v2:
    ADR_PAGE(x4, SYM(mako_eng_s_m_np2))
    ADD_PAGEOFF(x4, SYM(mako_eng_s_m_np2))
.Lnpr_go:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x2                         /* ver */
    mov     x21, x3                         /* p */
    mov     x2, x4                          /* method */
    mov     x3, #19
    bl      SYM(mako_eng_w_rpc_head)
    cbnz    x0, .Lnpr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_eng_w_exec_payload)
    cbnz    x0, .Lnpr_ret
    cmp     x20, #MAKO_ENG_API_V2
    b.eq    .Lnpr_end2
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_np_v3mid))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_np_v3mid))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lnpr_ret
    mov     x0, x19
    add     x1, x21, #ENGP_BEACON_ROOT
    bl      SYM(mako_oprpc_write_b256)
    cbnz    x0, .Lnpr_ret
    cmp     x20, #MAKO_ENG_API_V4
    b.ne    .Lnpr_end2
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_np_v4end))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_np_v4end))
    mov     x2, #5
    bl      SYM(mako_json_w_raw)
    b       .Lnpr_ret
.Lnpr_end2:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_rpc_end))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_rpc_end))
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lnpr_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lnpr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_build_new_payload_req

/* i64 mako_eng_build_get_payload_req(MakoJsonWriter *w, u64 id, u64 ver, u64 payload_id)
 *   -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_eng_build_get_payload_req
    cmp     x2, #MAKO_ENG_API_V2
    b.eq    .Lgpr_v2
    cmp     x2, #MAKO_ENG_API_V3
    b.eq    .Lgpr_v3
    cmp     x2, #MAKO_ENG_API_V4
    b.ne    .Lgpr_inv_fast
    ADR_PAGE(x4, SYM(mako_eng_s_m_gp4))
    ADD_PAGEOFF(x4, SYM(mako_eng_s_m_gp4))
    b       .Lgpr_go
.Lgpr_v3:
    ADR_PAGE(x4, SYM(mako_eng_s_m_gp3))
    ADD_PAGEOFF(x4, SYM(mako_eng_s_m_gp3))
    b       .Lgpr_go
.Lgpr_v2:
    ADR_PAGE(x4, SYM(mako_eng_s_m_gp2))
    ADD_PAGEOFF(x4, SYM(mako_eng_s_m_gp2))
.Lgpr_go:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3                         /* payload_id */
    mov     x2, x4                          /* method */
    mov     x3, #19
    bl      SYM(mako_eng_w_rpc_head)
    cbnz    x0, .Lgpr_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_eng_w_b64)
    cbnz    x0, .Lgpr_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_rpc_end))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_rpc_end))
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lgpr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lgpr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_build_get_payload_req

/* u64 mako_eng_is_null(const u8 *tok, u64 len) -> 1 if exact "null", else 0. */
FN_BEGIN mako_eng_is_null
    cmp     x1, #4
    b.ne    .Lein_no
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ADR_PAGE(x1, SYM(mako_eng_s_null))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_null))
    mov     x2, #4
    bl      SYM(mako_json_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lein_no:
    mov     x0, #0
    ret
FN_END mako_eng_is_null

/* i64 mako_eng_check_quoted(const u8 *tok, u64 len) -> MAKO_OK or MAKO_ERR_INVALID.
 * Checks len >= 2 and tok[0] == '"' && tok[len - 1] == '"'. Pure leaf function. */
FN_BEGIN mako_eng_check_quoted
    cmp     x1, #2
    b.lo    .Lecq_inv
    ldrb    w2, [x0, #0]
    cmp     w2, #34
    b.ne    .Lecq_inv
    sub     x3, x1, #1
    ldrb    w2, [x0, x3]
    cmp     w2, #34
    b.ne    .Lecq_inv
    mov     x0, #MAKO_OK
    ret
.Lecq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_check_quoted

/* i64 mako_eng_parse_status_str(const u8 *tok, u64 len) -> 0..4 or MAKO_ERR_INVALID (-1).
 * Matches quoted PayloadStatusV1 status: VALID, INVALID, SYNCING, ACCEPTED, INVALID_BLOCK_HASH. */
FN_BEGIN mako_eng_parse_status_str
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    cmp     x1, #7
    b.eq    .Lps_val
    cmp     x1, #9
    b.eq    .Lps_len9
    cmp     x1, #10
    b.eq    .Lps_acc
    cmp     x1, #20
    b.eq    .Lps_invh
    b       .Lps_bad
.Lps_val:
    ADR_PAGE(x1, SYM(mako_eng_s_st_val))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_st_val))
    mov     x2, #7
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lps_bad
    mov     x0, #MAKO_ENG_STATUS_VALID
    b       .Lps_ret
.Lps_len9:
    ADR_PAGE(x1, SYM(mako_eng_s_st_inv))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_st_inv))
    mov     x2, #9
    bl      SYM(mako_json_bytes_eq)
    cbnz    x0, .Lps_is_inv
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_eng_s_st_sync))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_st_sync))
    mov     x2, #9
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lps_bad
    mov     x0, #MAKO_ENG_STATUS_SYNCING
    b       .Lps_ret
.Lps_is_inv:
    mov     x0, #MAKO_ENG_STATUS_INVALID
    b       .Lps_ret
.Lps_acc:
    ADR_PAGE(x1, SYM(mako_eng_s_st_acc))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_st_acc))
    mov     x2, #10
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lps_bad
    mov     x0, #MAKO_ENG_STATUS_ACCEPTED
    b       .Lps_ret
.Lps_invh:
    ADR_PAGE(x1, SYM(mako_eng_s_st_invh))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_st_invh))
    mov     x2, #20
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lps_bad
    mov     x0, #MAKO_ENG_STATUS_INVALID_HASH
    b       .Lps_ret
.Lps_bad:
    mov     x0, #MAKO_ERR_INVALID
.Lps_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eng_parse_status_str

/* i64 mako_eng_parse_b64_quoted(const u8 *tok, u64 len, u64 *out_be) -> MAKO_OK or -1.
 * Strict parser for quoted 8-byte hex PayloadId ("0x" + 16 hex digits, length 20). */
FN_BEGIN mako_eng_parse_b64_quoted
    cmp     x1, #20
    b.ne    .Lpb64_inv_fast
    ldrb    w3, [x0, #0]
    cmp     w3, #34
    b.ne    .Lpb64_inv_fast
    ldrb    w3, [x0, #1]
    cmp     w3, #48
    b.ne    .Lpb64_inv_fast
    ldrb    w3, [x0, #2]
    cmp     w3, #120
    b.ne    .Lpb64_inv_fast
    ldrb    w3, [x0, #19]
    cmp     w3, #34
    b.ne    .Lpb64_inv_fast
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x2                         /* out_be */
    add     x1, x0, #3                      /* hex16 */
    add     x0, sp, #32                     /* dst8 */
    mov     x2, #16
    bl      SYM(mako_hex_decode)
    cmp     x0, #8
    b.ne    .Lpb64_inv
    ldr     x1, [sp, #32]
    rev     x1, x1
    mov     x2, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x2]
    mov     x0, #MAKO_OK
    ret
.Lpb64_inv:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #48
.Lpb64_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_parse_b64_quoted

/* i64 mako_eng_parse_b256_quoted(const u8 *tok, u64 len, u8 out32[32]) -> MAKO_OK or -1.
 * Strict parser for quoted B256 ("0x" + 64 hex digits, length 68). */
FN_BEGIN mako_eng_parse_b256_quoted
    cmp     x1, #68
    b.ne    .Lpb256_inv
    ldrb    w3, [x0, #0]
    cmp     w3, #34
    b.ne    .Lpb256_inv
    ldrb    w3, [x0, #67]
    cmp     w3, #34
    b.ne    .Lpb256_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #1
    mov     x1, #66
    bl      SYM(mako_fmt_parse_b256_0x)
    ldp     x29, x30, [sp], #16
    ret
.Lpb256_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_parse_b256_quoted

/* i64 mako_eng_parse_val_err_opt(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                EnginePayloadStatus *out) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_eng_parse_val_err_opt
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* val_off=[sp,#48], val_len=[sp,#56] */
    mov     x19, x0
    mov     x20, x3                         /* out */
    ADR_PAGE(x3, SYM(mako_eng_s_k_verr))
    ADD_PAGEOFF(x3, SYM(mako_eng_s_k_verr))
    mov     x4, #15
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lpve_ok
    cbnz    x0, .Lpve_inv
    ldp     x21, x22, [sp, #48]
    add     x0, x19, x21
    mov     x1, x22
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lpve_ok
    add     x0, x19, x21
    mov     x1, x22
    bl      SYM(mako_eng_check_quoted)
    cbnz    x0, .Lpve_inv
    add     x1, x21, #1
    sub     x2, x22, #2
    stp     x1, x2, [x20, #ENGST_VAL_ERR_OFF]
.Lpve_ok:
    mov     x0, #MAKO_OK
    b       .Lpve_ret
.Lpve_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpve_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_eng_parse_val_err_opt

/* i64 mako_eng_parse_payload_status(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                   EnginePayloadStatus *out) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_eng_parse_payload_status
    cmp     x1, x2
    b.hi    .Lpps_inv_fast
    stp     xzr, xzr, [x3, #0]
    stp     xzr, xzr, [x3, #16]
    stp     xzr, xzr, [x3, #32]
    stp     xzr, xzr, [x3, #48]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* val_off=[sp,#64], val_len=[sp,#72] */
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* obj_off */
    mov     x21, x2                         /* buf_len */
    mov     x22, x3                         /* out */
    ADR_PAGE(x3, SYM(mako_eng_s_k_status))
    ADD_PAGEOFF(x3, SYM(mako_eng_s_k_status))
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpps_inv
    ldp     x23, x24, [sp, #64]
    add     x0, x19, x23
    mov     x1, x24
    bl      SYM(mako_eng_parse_status_str)
    tbnz    x0, #63, .Lpps_inv
    str     x0, [x22, #ENGST_STATUS]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_eng_s_k_lvh))
    ADD_PAGEOFF(x3, SYM(mako_eng_s_k_lvh))
    mov     x4, #15
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lpps_verr
    cbnz    x0, .Lpps_inv
    ldp     x23, x24, [sp, #64]
    add     x0, x19, x23
    mov     x1, x24
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lpps_verr
    add     x0, x19, x23
    mov     x1, x24
    add     x2, x22, #ENGST_LATEST_VALID_HASH
    bl      SYM(mako_eng_parse_b256_quoted)
    cbnz    x0, .Lpps_inv
    mov     x1, #1
    str     x1, [x22, #ENGST_HAS_VALID_HASH]
.Lpps_verr:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_eng_parse_val_err_opt)
    b       .Lpps_ret
.Lpps_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpps_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpps_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_parse_payload_status

/* i64 mako_eng_parse_fcu_resp(const u8 *buf, u64 obj_off, u64 buf_len, EngineFcuResult *out)
 *   -> MAKO_OK or MAKO_ERR_INVALID. Parses ForkchoiceUpdatedV1 result object. */
FN_BEGIN mako_eng_parse_fcu_resp
    cmp     x1, x2
    b.hi    .Lpfr_inv_fast
    stp     xzr, xzr, [x3, #ENGF_HAS_PAYLOAD_ID]
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* val_off=[sp,#64], val_len=[sp,#72] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x3, SYM(mako_eng_s_k_ps))
    ADD_PAGEOFF(x3, SYM(mako_eng_s_k_ps))
    mov     x4, #13
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpfr_inv
    ldr     x1, [sp, #64]
    mov     x0, x19
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_eng_parse_payload_status)
    cbnz    x0, .Lpfr_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_eng_s_k_pid))
    ADD_PAGEOFF(x3, SYM(mako_eng_s_k_pid))
    mov     x4, #9
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lpfr_ok
    cbnz    x0, .Lpfr_inv
    ldp     x23, x24, [sp, #64]
    add     x0, x19, x23
    mov     x1, x24
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lpfr_ok
    add     x0, x19, x23
    mov     x1, x24
    add     x2, x22, #ENGF_PAYLOAD_ID
    bl      SYM(mako_eng_parse_b64_quoted)
    cbnz    x0, .Lpfr_inv
    mov     x1, #1
    str     x1, [x22, #ENGF_HAS_PAYLOAD_ID]
.Lpfr_ok:
    mov     x0, #MAKO_OK
    b       .Lpfr_ret
.Lpfr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpfr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lpfr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_parse_fcu_resp

/* i64 mako_eng_unwrap_rpc_result(const u8 *buf, u64 buf_len, u64 *res_off_out, u64 *res_len_out)
 *   -> MAKO_OK (0), MAKO_ERR_INVALID (-1), or MAKO_ERR_NOT_FOUND (-13).
 * Unwraps JSON-RPC 2.0 response envelope, rejecting non-null "error" or missing/null "result". */
FN_BEGIN mako_eng_unwrap_rpc_result
    cbz     x1, .Lurr_inv_fast
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* val_off=[sp,#64], val_len=[sp,#72] */
    mov     x19, x0                         /* buf */
    mov     x20, x1                         /* buf_len */
    mov     x21, x2                         /* res_off_out */
    mov     x22, x3                         /* res_len_out */
    mov     x1, #0
    mov     x2, x20
    bl      SYM(mako_json_skip_ws)
    mov     x23, x0                         /* obj_off */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    ADR_PAGE(x3, SYM(mako_eng_s_k_err))
    ADD_PAGEOFF(x3, SYM(mako_eng_s_k_err))
    mov     x4, #5
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lurr_get_res
    cbnz    x0, .Lurr_inv
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    bl      SYM(mako_eng_is_null)
    cbz     x0, .Lurr_inv                   /* non-null JSON-RPC error */
.Lurr_get_res:
    mov     x0, x19
    mov     x1, x23
    mov     x2, x20
    ADR_PAGE(x3, SYM(mako_eng_s_k_res))
    ADD_PAGEOFF(x3, SYM(mako_eng_s_k_res))
    mov     x4, #6
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lurr_nf
    cbnz    x0, .Lurr_inv
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lurr_nf
    ldp     x1, x2, [sp, #64]
    mov     x3, x21
    mov     x4, x22
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    str     x1, [x3]
    str     x2, [x4]
    mov     x0, #MAKO_OK
    ret
.Lurr_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    b       .Lurr_ret
.Lurr_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lurr_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lurr_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eng_unwrap_rpc_result
