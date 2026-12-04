/* Ethereum JSON-RPC parameter decoders & response formatters in pure AArch64 assembly.
 * Zero .rodata (literals in rpc_strings.S), zero heap allocation, TigerStyle bounded loops. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc.inc"

.text

/* 1. u8 *mako_ethrpc_jw_reserve(MakoJsonWriter *w, u64 need) -> dst ptr or 0 (BOUNDS).
 * Atomically checks w->len <= w->cap && (w->cap - w->len) >= need and advances w->len. */
FN_BEGIN mako_ethrpc_jw_reserve
    ldp     x2, x3, [x0, #JSON_W_BUF]       /* x2=buf, x3=cap */
    ldr     x4, [x0, #JSON_W_LEN]           /* x4=len */
    cmp     x4, x3
    b.hi    .Ljr_oob
    sub     x5, x3, x4                      /* avail = cap - len */
    cmp     x5, x1
    b.lo    .Ljr_oob
    add     x6, x4, x1
    str     x6, [x0, #JSON_W_LEN]
    add     x0, x2, x4
    ret
.Ljr_oob:
    mov     x0, #0
    ret
FN_END mako_ethrpc_jw_reserve

/* 1b. u64 mako_ethrpc_slice_eq(const u8 *a, u64 alen, const u8 *b, u64 blen) -> 1 or 0. */
FN_BEGIN mako_ethrpc_slice_eq
    cmp     x1, x3
    b.ne    .Lse_no
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, x2
    mov     x2, x3
    bl      SYM(mako_json_bytes_eq)
    ldp     x29, x30, [sp], #16
    ret
.Lse_no:
    mov     x0, #0
    ret
FN_END mako_ethrpc_slice_eq

/* 1c. i64 mako_ethrpc_obj_get(const u8 *buf, u64 len, const u8 *key, u64 klen,
 *                             u64 *voff_out, u64 *vlen_out) -> MAKO_OK or error. */
FN_BEGIN mako_ethrpc_obj_get
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x6, x5
    mov     x5, x4
    mov     x4, x3
    mov     x3, x2
    mov     x2, x1
    mov     x1, #0
    bl      SYM(mako_json_obj_get)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_ethrpc_obj_get

/* 2. u64 mako_ethrpc_route_read(const u8 *name, u64 len) -> ETH_MID_* (1..8) or 0. */
FN_BEGIN mako_ethrpc_route_read
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_chain_id))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_chain_id))
    mov     x3, #11
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrr_1
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_block_num))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_block_num))
    mov     x3, #15
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrr_2
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_blk_by_num))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_blk_by_num))
    mov     x3, #20
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrr_3
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_blk_by_hash))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_blk_by_hash))
    mov     x3, #18
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrr_4
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_balance))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_balance))
    mov     x3, #14
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrr_5
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_tx_count))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_tx_count))
    mov     x3, #23
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrr_6
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_code))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_code))
    mov     x3, #11
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrr_7
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_storage))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_storage))
    mov     x3, #16
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lrr_8
    mov     x0, #0
    b       .Lrr_ret
.Lrr_1:
    mov     x0, #ETH_MID_CHAIN_ID
    b       .Lrr_ret
.Lrr_2:
    mov     x0, #ETH_MID_BLOCK_NUMBER
    b       .Lrr_ret
.Lrr_3:
    mov     x0, #ETH_MID_GET_BLK_BY_NUM
    b       .Lrr_ret
.Lrr_4:
    mov     x0, #ETH_MID_GET_BLK_BY_HASH
    b       .Lrr_ret
.Lrr_5:
    mov     x0, #ETH_MID_GET_BALANCE
    b       .Lrr_ret
.Lrr_6:
    mov     x0, #ETH_MID_GET_TX_COUNT
    b       .Lrr_ret
.Lrr_7:
    mov     x0, #ETH_MID_GET_CODE
    b       .Lrr_ret
.Lrr_8:
    mov     x0, #ETH_MID_GET_STORAGE_AT
.Lrr_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_route_read

/* 3. u64 mako_ethrpc_route_exec(const u8 *name, u64 len) -> ETH_MID_* (9..16) or 0. */
FN_BEGIN mako_ethrpc_route_exec
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_call))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_call))
    mov     x3, #8
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lre_9
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_est_gas))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_est_gas))
    mov     x3, #15
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lre_10
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_send_raw))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_send_raw))
    mov     x3, #22
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lre_11
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_receipt))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_receipt))
    mov     x3, #25
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lre_12
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_gas_price))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_gas_price))
    mov     x3, #12
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lre_13
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_max_prio))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_max_prio))
    mov     x3, #24
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lre_14
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_client_ver))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_client_ver))
    mov     x3, #18
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lre_15
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_m_net_ver))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_m_net_ver))
    mov     x3, #11
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lre_16
    mov     x0, #0
    b       .Lre_ret
.Lre_9:
    mov     x0, #ETH_MID_CALL
    b       .Lre_ret
.Lre_10:
    mov     x0, #ETH_MID_ESTIMATE_GAS
    b       .Lre_ret
.Lre_11:
    mov     x0, #ETH_MID_SEND_RAW_TX
    b       .Lre_ret
.Lre_12:
    mov     x0, #ETH_MID_GET_TX_RECEIPT
    b       .Lre_ret
.Lre_13:
    mov     x0, #ETH_MID_GAS_PRICE
    b       .Lre_ret
.Lre_14:
    mov     x0, #ETH_MID_MAX_PRIO_FEE
    b       .Lre_ret
.Lre_15:
    mov     x0, #ETH_MID_WEB3_CLIENT_VER
    b       .Lre_ret
.Lre_16:
    mov     x0, #ETH_MID_NET_VERSION
.Lre_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_route_exec

/* 4. u64 mako_ethrpc_route_method(const u8 *name, u64 len) -> ETH_MID_* (1..28) or 0. */
FN_BEGIN mako_ethrpc_route_method
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_ethrpc_route_read)
    cbnz    x0, .Lrm_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_route_exec)
    cbnz    x0, .Lrm_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_route_ext)
    cbnz    x0, .Lrm_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_route_ext2)
.Lrm_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_route_method

/* 5. i64 mako_ethrpc_parse_u256_q(const u8 *tok, u64 len, U256 *out) -> MAKO_OK or -1.
 * Strict parser for JSON-quoted Ethereum hex QUANTITY into 256-bit LE U256. */
FN_BEGIN mako_ethrpc_parse_u256_q
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_eng_check_quoted)
    cbnz    x0, .Lpu2_ret
    add     x0, x19, #1
    sub     x1, x20, #2
    mov     x2, x21
    bl      SYM(mako_hex_qty_to_u256)
.Lpu2_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_parse_u256_q

/* 6. i64 mako_ethrpc_parse_b256_q(const u8 *tok, u64 len, u8 out[32]) -> MAKO_OK or -1.
 * Strict parser for JSON-quoted 32-byte hex hash ("0x" + 64 hex chars, len == 68). */
FN_BEGIN mako_ethrpc_parse_b256_q
    cmp     x1, #68
    b.ne    .Lpb2_inv
    ldrb    w3, [x0, #0]
    cmp     w3, #34
    b.ne    .Lpb2_inv
    ldrb    w3, [x0, #67]
    cmp     w3, #34
    b.ne    .Lpb2_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #1
    mov     x1, #66
    bl      SYM(mako_fmt_parse_b256_0x)
    ldp     x29, x30, [sp], #16
    ret
.Lpb2_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_ethrpc_parse_b256_q

/* 7. i64 mako_ethrpc_parse_block_tag(const u8 *tok, u64 len, MakoEthBlockTag *out)
 *      -> MAKO_OK or MAKO_ERR_INVALID.
 * Supports "latest", "earliest", "pending", "safe", "finalized", and "0x<hex>" block numbers. */
FN_BEGIN mako_ethrpc_parse_block_tag
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* tok */
    mov     x20, x1                         /* len */
    mov     x21, x2                         /* out */
    bl      SYM(mako_eng_check_quoted)
    cbnz    x0, .Lpbt_ret
    add     x22, x19, #1                    /* inner ptr */
    sub     x20, x20, #2                    /* inner len */
    mov     x0, x22
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_latest))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_latest))
    mov     x3, #6
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lpbt_latest
    mov     x0, x22
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_earliest))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_earliest))
    mov     x3, #8
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lpbt_earliest
    mov     x0, x22
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_pending))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_pending))
    mov     x3, #7
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lpbt_pending
    mov     x0, x22
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_safe))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_safe))
    mov     x3, #4
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lpbt_safe
    mov     x0, x22
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_finalized))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_finalized))
    mov     x3, #9
    bl      SYM(mako_ethrpc_slice_eq)
    cbnz    x0, .Lpbt_final
    /* Otherwise parse hex block number quantity. */
    cmp     x20, #3
    b.ls    .Lpbt_hex_go
    ldrb    w0, [x22, #2]
    cmp     w0, #'0'
    b.ne    .Lpbt_hex_go
    mov     x0, #MAKO_ERR_INVALID
    b       .Lpbt_ret
.Lpbt_hex_go:
    mov     x0, x22
    mov     x1, x20
    add     x2, x21, #ETH_BTAG_NUMBER
    bl      SYM(mako_oprpc_parse_hex_u64)
    cbnz    x0, .Lpbt_ret
    str     xzr, [x21, #ETH_BTAG_KIND]
    mov     x0, #MAKO_OK
    b       .Lpbt_ret
.Lpbt_latest:
    mov     x1, #ETH_BTAG_LATEST
    b       .Lpbt_set_tag
.Lpbt_earliest:
    mov     x1, #ETH_BTAG_EARLIEST
    b       .Lpbt_set_tag
.Lpbt_pending:
    mov     x1, #ETH_BTAG_PENDING
    b       .Lpbt_set_tag
.Lpbt_safe:
    mov     x1, #ETH_BTAG_SAFE
    b       .Lpbt_set_tag
.Lpbt_final:
    mov     x1, #ETH_BTAG_FINALIZED
.Lpbt_set_tag:
    stp     x1, xzr, [x21, #ETH_BTAG_KIND]
    mov     x0, #MAKO_OK
.Lpbt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_parse_block_tag

/* 8. i64 mako_ethrpc_parse_call_addrs(const u8 *obj, u64 len, MakoEthCallReq *out) -> i64.
 * Parses optional "from" and "to" address fields into out. */
FN_BEGIN mako_ethrpc_parse_call_addrs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48]=voff, [sp,#56]=vlen */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x2, SYM(mako_ethrpc_s_from))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_from))
    mov     x3, #4
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_ethrpc_obj_get)
    cbnz    x0, .Lpca_to
    ldp     x3, x1, [sp, #48]
    add     x0, x19, x3
    add     x2, x21, #ETH_CALL_FROM
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lpca_ret
    ldr     x3, [x21, #ETH_CALL_FLAGS]
    orr     x3, x3, #ETH_CALL_F_FROM
    str     x3, [x21, #ETH_CALL_FLAGS]
.Lpca_to:
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_to))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_to))
    mov     x3, #2
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_ethrpc_obj_get)
    cbnz    x0, .Lpca_ok
    ldp     x3, x1, [sp, #48]
    add     x0, x19, x3
    add     x2, x21, #ETH_CALL_TO
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lpca_ret
    ldr     x3, [x21, #ETH_CALL_FLAGS]
    orr     x3, x3, #ETH_CALL_F_TO
    str     x3, [x21, #ETH_CALL_FLAGS]
.Lpca_ok:
    mov     x0, #MAKO_OK
.Lpca_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_parse_call_addrs

/* 9. i64 mako_ethrpc_parse_call_fees(const u8 *obj, u64 len, MakoEthCallReq *out) -> i64.
 * Parses optional "gas", "gasPrice" (or "maxFeePerGas"), and "value" fields into out. */
FN_BEGIN mako_ethrpc_parse_call_fees
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48]=voff, [sp,#56]=vlen */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    ADR_PAGE(x2, SYM(mako_ethrpc_s_gas))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_gas))
    mov     x3, #3
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_ethrpc_obj_get)
    cbnz    x0, .Lpcf_gp
    ldp     x3, x1, [sp, #48]
    add     x0, x19, x3
    add     x2, x21, #ETH_CALL_GAS
    bl      SYM(mako_exec_eng_parse_hex_u64_q)
    cbnz    x0, .Lpcf_ret
    ldr     x3, [x21, #ETH_CALL_FLAGS]
    orr     x3, x3, #ETH_CALL_F_GAS
    str     x3, [x21, #ETH_CALL_FLAGS]
.Lpcf_gp:
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_gas_price))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_gas_price))
    mov     x3, #8
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_ethrpc_obj_get)
    cbz     x0, .Lpcf_gp_parse
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_max_fee))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_max_fee))
    mov     x3, #12
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_ethrpc_obj_get)
    cbnz    x0, .Lpcf_val
.Lpcf_gp_parse:
    ldp     x3, x1, [sp, #48]
    add     x0, x19, x3
    add     x2, x21, #ETH_CALL_GAS_PRICE
    bl      SYM(mako_exec_eng_parse_hex_u64_q)
    cbnz    x0, .Lpcf_ret
    ldr     x3, [x21, #ETH_CALL_FLAGS]
    orr     x3, x3, #ETH_CALL_F_GAS_PRICE
    str     x3, [x21, #ETH_CALL_FLAGS]
.Lpcf_val:
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_value))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_value))
    mov     x3, #5
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_ethrpc_obj_get)
    cbnz    x0, .Lpcf_ok
    ldp     x3, x1, [sp, #48]
    add     x0, x19, x3
    add     x2, x21, #ETH_CALL_VALUE
    bl      SYM(mako_ethrpc_parse_u256_q)
    cbnz    x0, .Lpcf_ret
    ldr     x3, [x21, #ETH_CALL_FLAGS]
    orr     x3, x3, #ETH_CALL_F_VALUE
    str     x3, [x21, #ETH_CALL_FLAGS]
.Lpcf_ok:
    mov     x0, #MAKO_OK
.Lpcf_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_parse_call_fees

/* 10. i64 mako_ethrpc_parse_call_data(const u8 *obj, u64 len, u8 *dst, u64 cap,
 *                                     MakoEthCallReq *out) -> MAKO_OK or error.
 * Parses optional "input" (preferred) or "data" hex bytes into dst[0..cap]. */
FN_BEGIN mako_ethrpc_parse_call_data
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64]=voff, [sp,#72]=vlen */
    mov     x19, x0                         /* obj */
    mov     x20, x1                         /* len */
    mov     x21, x2                         /* dst */
    mov     x22, x3                         /* cap */
    mov     x23, x4                         /* out */
    ADR_PAGE(x2, SYM(mako_ethrpc_s_input))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_input))
    mov     x3, #5
    add     x4, sp, #64
    add     x5, sp, #72
    bl      SYM(mako_ethrpc_obj_get)
    cbz     x0, .Lpcd_dec
    mov     x0, x19
    mov     x1, x20
    ADR_PAGE(x2, SYM(mako_ethrpc_s_data))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_data))
    mov     x3, #4
    add     x4, sp, #64
    add     x5, sp, #72
    bl      SYM(mako_ethrpc_obj_get)
    cbnz    x0, .Lpcd_ok
.Lpcd_dec:
    ldp     x3, x1, [sp, #64]
    add     x0, x19, x3
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_exec_eng_parse_hex_bytes_q)
    tbnz    x0, #63, .Lpcd_ret
    stp     x0, x21, [x23, #ETH_CALL_DATA_LEN]
    ldr     x3, [x23, #ETH_CALL_FLAGS]
    orr     x3, x3, #ETH_CALL_F_DATA
    str     x3, [x23, #ETH_CALL_FLAGS]
.Lpcd_ok:
    mov     x0, #MAKO_OK
.Lpcd_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_ethrpc_parse_call_data

/* 11. i64 mako_ethrpc_parse_call_obj(const u8 *obj, u64 len, u8 *dst, u64 cap,
 *                                    MakoEthCallReq *out) -> MAKO_OK or error.
 * Zeroes out (128B) and decodes Ethereum eth_call / eth_estimateGas transaction object. */
FN_BEGIN mako_ethrpc_parse_call_obj
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, x23
    mov     x1, #ETH_CALL_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_ethrpc_parse_call_addrs)
    cbnz    x0, .Lpco_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      SYM(mako_ethrpc_parse_call_fees)
    cbnz    x0, .Lpco_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_ethrpc_parse_call_data)
.Lpco_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_parse_call_obj

/* 12. i64 mako_ethrpc_write_hex_bytes(MakoJsonWriter *w, const u8 *src, u64 len) -> i64.
 * Writes JSON-quoted lowercase hex byte string "\"0x<2*len hex>\"". */
FN_BEGIN mako_ethrpc_write_hex_bytes
    movz    x3, #0x10, lsl #16              /* ETH_RPC_MAX_HEX_BYTES = 1 MiB */
    cmp     x2, x3
    b.hi    .Lwhb_bnd
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x1                         /* src */
    mov     x20, x2                         /* len */
    lsl     x1, x2, #1
    add     x1, x1, #4                      /* need = 4 + 2*len */
    bl      SYM(mako_ethrpc_jw_reserve)
    cbz     x0, .Lwhb_bnd_sp
    mov     x21, x0                         /* dst */
    mov     w3, #34                         /* '"' */
    strb    w3, [x21, #0]
    mov     w3, #48                         /* '0' */
    strb    w3, [x21, #1]
    mov     w3, #120                        /* 'x' */
    strb    w3, [x21, #2]
    add     x0, x21, #3
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_hex_encode)
    add     x3, x20, x20
    add     x3, x3, #3
    mov     w4, #34                         /* '"' */
    strb    w4, [x21, x3]
    mov     x0, #MAKO_OK
    b       .Lwhb_ret
.Lwhb_bnd_sp:
    mov     x0, #MAKO_ERR_BOUNDS
.Lwhb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lwhb_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ethrpc_write_hex_bytes

/* 13. i64 mako_ethrpc_write_qraw(MakoJsonWriter *w, const u8 *src, u64 len) -> i64.
 * Writes '"' + src[0..len] + '"' directly into w (caller guarantees ASCII without quotes). */
FN_BEGIN mako_ethrpc_write_qraw
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #34
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwqr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwqr_ret
    mov     x0, x19
    mov     x1, #34
    bl      SYM(mako_json_w_byte)
.Lwqr_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_write_qraw

/* 14. i64 mako_ethrpc_write_hex_u256(MakoJsonWriter *w, const U256 *u) -> i64.
 * Writes JSON-quoted Ethereum U256 QUANTITY ("\"0x0\"" or "\"0x<minimal hex>\""). */
FN_BEGIN mako_ethrpc_write_hex_u256
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..103] = 72-byte hex scratch (max 66B from mako_u256_to_hex_qty) */
    mov     x19, x0
    mov     x0, x1
    add     x1, sp, #32
    mov     x2, #66
    bl      SYM(mako_u256_to_hex_qty)
    tbnz    x0, #63, .Lwhu_ret
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_write_qraw)
.Lwhu_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_ethrpc_write_hex_u256

/* 15. i64 mako_ethrpc_write_dec_str(MakoJsonWriter *w, u64 val) -> i64.
 * Writes JSON-quoted unsigned decimal string (e.g. "\"8453\"" for net_version). */
FN_BEGIN mako_ethrpc_write_dec_str
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    /* [sp,#32..55] = 24-byte decimal scratch */
    mov     x19, x0
    mov     x0, x1
    add     x1, sp, #32
    bl      SYM(mako_u64_to_dec)
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_write_qraw)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_write_dec_str

/* 16. i64 mako_ethrpc_write_key(MakoJsonWriter *w, const u8 *key, u64 klen, u64 comma) -> i64.
 * Writes optional ',' + '"' + key[0..klen] + "\":". */
FN_BEGIN mako_ethrpc_write_key
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cbz     x3, .Lwk_q
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwk_ret
.Lwk_q:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ethrpc_write_qraw)
    cbnz    x0, .Lwk_ret
    mov     x0, x19
    mov     x1, #58                         /* ':' */
    bl      SYM(mako_json_w_byte)
.Lwk_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_write_key

/* 17. i64 mako_ethrpc_write_kv_u64(MakoJsonWriter *w, const u8 *k, u64 kl, u64 val, u64 comma). */
FN_BEGIN mako_ethrpc_write_kv_u64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x3                         /* val */
    mov     x3, x4                          /* comma */
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwku_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
.Lwku_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_kv_u64

/* 18. i64 mako_ethrpc_write_kv_bytes(MakoJsonWriter *w, const u8 *k, u64 kl,
 *                                    const u8 *src, u64 slen, u64 comma). */
FN_BEGIN mako_ethrpc_write_kv_bytes
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3                         /* src */
    mov     x21, x4                         /* slen */
    mov     x3, x5                          /* comma */
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwkb_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_ethrpc_write_hex_bytes)
.Lwkb_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_write_kv_bytes

/* 19. i64 mako_ethrpc_write_blk_p1(MakoJsonWriter *w, const MakoEthBlockRec *blk) -> i64.
 * Writes '{' + number, hash, parentHash, nonce (8B BE), sha3Uncles, logsBloom. */
FN_BEGIN mako_ethrpc_write_blk_p1
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..39] = 8-byte BE nonce scratch */
    mov     x19, x0
    mov     x20, x1
    mov     x1, #123                        /* '{' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwb1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_number))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_number))
    mov     x2, #6
    ldr     x3, [x20, #HDR_NUMBER]
    mov     x4, #0
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwb1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_hash))
    mov     x2, #4
    add     x3, x20, #ETH_BLK_HASH
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_parent_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_parent_hash))
    mov     x2, #10
    add     x3, x20, #HDR_PARENT_HASH
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb1_ret
    ldr     x3, [x20, #HDR_NONCE]
    rev     x3, x3
    str     x3, [sp, #32]
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_nonce))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_nonce))
    mov     x2, #5
    add     x3, sp, #32
    mov     x4, #8
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_sha3_uncles))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_sha3_uncles))
    mov     x2, #10
    add     x3, x20, #HDR_OMMERS_HASH
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_logs_bloom))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_logs_bloom))
    mov     x2, #9
    add     x3, x20, #HDR_BLOOM
    mov     x4, #BLOOM_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
.Lwb1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_ethrpc_write_blk_p1

/* 20. i64 mako_ethrpc_write_blk_p2(MakoJsonWriter *w, const MakoEthBlockRec *blk) -> i64.
 * Writes transactionsRoot, stateRoot, receiptsRoot, miner, difficulty, extraData, size. */
FN_BEGIN mako_ethrpc_write_blk_p2
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, SYM(mako_ethrpc_s_txs_root))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_txs_root))
    mov     x2, #16
    add     x3, x20, #HDR_TXS_ROOT
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_state_root))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_state_root))
    mov     x2, #9
    add     x3, x20, #HDR_STATE_ROOT
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_rcpts_root))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_rcpts_root))
    mov     x2, #12
    add     x3, x20, #HDR_RECEIPTS_ROOT
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_miner))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_miner))
    mov     x2, #5
    add     x3, x20, #HDR_BENEFICIARY
    mov     x4, #ADDR_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_difficulty))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_difficulty))
    mov     x2, #10
    mov     x3, #1
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwb2_ret
    mov     x0, x19
    add     x1, x20, #HDR_DIFFICULTY
    bl      SYM(mako_ethrpc_write_hex_u256)
    cbnz    x0, .Lwb2_ret
    ldr     x4, [x20, #ETH_BLK_EXTRA_LEN]
    cmp     x4, #32
    mov     x5, #32
    csel    x4, x4, x5, ls
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_extra_data))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_extra_data))
    mov     x2, #9
    add     x3, x20, #ETH_BLK_EXTRA
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_size))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_size))
    mov     x2, #4
    ldr     x3, [x20, #ETH_BLK_SIZE_BYTES]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
.Lwb2_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_blk_p2

/* 21. i64 mako_ethrpc_write_blk_p3(MakoJsonWriter *w, const MakoEthBlockRec *blk) -> i64.
 * Writes gasLimit, gasUsed, timestamp, baseFeePerGas, withdrawalsRoot, blobGasUsed,
 * excessBlobGas, parentBeaconBlockRoot, mixHash. */
FN_BEGIN mako_ethrpc_write_blk_p3
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, SYM(mako_ethrpc_s_gas_limit))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_gas_limit))
    mov     x2, #8
    ldr     x3, [x20, #HDR_GAS_LIMIT]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwb3_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_gas_used))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_gas_used))
    mov     x2, #7
    ldr     x3, [x20, #HDR_GAS_USED]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwb3_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_timestamp))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_timestamp))
    mov     x2, #9
    ldr     x3, [x20, #HDR_TIMESTAMP]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwb3_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_base_fee))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_base_fee))
    mov     x2, #13
    ldr     x3, [x20, #HDR_BASE_FEE]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwb3_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_wd_root))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_wd_root))
    mov     x2, #15
    add     x3, x20, #HDR_WITHDRAWALS_ROOT
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb3_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_blob_gas))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_blob_gas))
    mov     x2, #11
    ldr     x3, [x20, #HDR_BLOB_GAS_USED]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwb3_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_excess_blob))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_excess_blob))
    mov     x2, #13
    ldr     x3, [x20, #HDR_EXCESS_BLOB_GAS]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwb3_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_beacon_root))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_beacon_root))
    mov     x2, #21
    add     x3, x20, #HDR_BEACON_ROOT
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwb3_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_mix_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_mix_hash))
    mov     x2, #7
    add     x3, x20, #HDR_MIX_HASH
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
.Lwb3_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_blk_p3

/* 22. i64 mako_ethrpc_write_blk_txs(MakoJsonWriter *w, const u8 *tx_hashes, u64 tx_count).
 * Writes ,"uncles":[],"withdrawals":[],"transactions":["0x...",...]}.
 * TigerStyle bound: rejects tx_count > ETH_RPC_MAX_BLOCK_TXS with MAKO_ERR_BOUNDS. */
FN_BEGIN mako_ethrpc_write_blk_txs
    cmp     x2, #ETH_RPC_MAX_BLOCK_TXS
    b.hi    .Lwbt_bnd
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* tx_hashes */
    mov     x21, x2                         /* tx_count */
    ADR_PAGE(x1, SYM(mako_ethrpc_s_blk_tail))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_blk_tail))
    mov     x2, #46
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwbt_ret
    mov     x22, #0                         /* i = 0 */
.Lwbt_loop:
    cmp     x22, x21
    b.hs    .Lwbt_close
    cbz     x22, .Lwbt_item
    mov     x0, x19
    mov     x1, #44                         /* ',' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwbt_ret
.Lwbt_item:
    mov     x0, x19
    add     x1, x20, x22, lsl #5            /* tx_hashes + i * 32 */
    mov     x2, #B256_SIZE
    bl      SYM(mako_ethrpc_write_hex_bytes)
    cbnz    x0, .Lwbt_ret
    add     x22, x22, #1
    b       .Lwbt_loop
.Lwbt_close:
    mov     x0, x19
    mov     x1, #93                         /* ']' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwbt_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lwbt_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lwbt_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_ethrpc_write_blk_txs

/* 23. i64 mako_ethrpc_write_block(MakoJsonWriter *w, const MakoEthBlockRec *blk,
 *                                 const u8 *tx_hashes_base) -> MAKO_OK or error.
 * Serializes a complete Ethereum JSON-RPC block object. */
FN_BEGIN mako_ethrpc_write_block
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_ethrpc_write_blk_p1)
    cbnz    x0, .Lwbl_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_write_blk_p2)
    cbnz    x0, .Lwbl_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_write_blk_p3)
    cbnz    x0, .Lwbl_ret
    ldr     x3, [x20, #ETH_BLK_TX_OFF]
    ldr     x2, [x20, #ETH_BLK_TX_COUNT]
    add     x1, x21, x3, lsl #5
    mov     x0, x19
    bl      SYM(mako_ethrpc_write_blk_txs)
.Lwbl_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_write_block

/* 24. i64 mako_ethrpc_write_opt_addr(MakoJsonWriter *w, const u8 *key, u64 klen,
 *                                    const u8 addr[20], u64 present) -> i64.
 * Writes ,"key":"0x<40>" when present != 0, else ,"key":null. */
FN_BEGIN mako_ethrpc_write_opt_addr
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x3                         /* addr */
    mov     x21, x4                         /* present */
    mov     x3, #1                          /* comma = 1 */
    bl      SYM(mako_ethrpc_write_key)
    cbnz    x0, .Lwoa_ret
    cbz     x21, .Lwoa_null
    mov     x0, x19
    mov     x1, x20
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_ethrpc_write_hex_bytes)
    b       .Lwoa_ret
.Lwoa_null:
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_null))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
.Lwoa_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_ethrpc_write_opt_addr

/* 25. i64 mako_ethrpc_write_rcpt_p1(MakoJsonWriter *w, const MakoEthReceiptRec *r) -> i64.
 * Writes '{' + transactionHash, transactionIndex, blockHash, blockNumber, from, to,
 * contractAddress. */
FN_BEGIN mako_ethrpc_write_rcpt_p1
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    mov     x1, #123                        /* '{' */
    bl      SYM(mako_json_w_byte)
    cbnz    x0, .Lwr1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_tx_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_tx_hash))
    mov     x2, #15
    add     x3, x20, #ETH_RCPT_TX_HASH
    mov     x4, #B256_SIZE
    mov     x5, #0
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwr1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_tx_index))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_tx_index))
    mov     x2, #16
    ldr     x3, [x20, #ETH_RCPT_TX_INDEX]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwr1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_blk_hash))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_blk_hash))
    mov     x2, #9
    add     x3, x20, #ETH_RCPT_BLK_HASH
    mov     x4, #B256_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwr1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_blk_num))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_blk_num))
    mov     x2, #11
    ldr     x3, [x20, #ETH_RCPT_BLK_NUM]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwr1_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_from))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_from))
    mov     x2, #4
    add     x3, x20, #ETH_RCPT_FROM
    mov     x4, #ADDR_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwr1_ret
    ldr     x4, [x20, #ETH_RCPT_FLAGS]
    and     x4, x4, #ETH_RCPT_F_HAS_TO
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_to))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_to))
    mov     x2, #2
    add     x3, x20, #ETH_RCPT_TO
    bl      SYM(mako_ethrpc_write_opt_addr)
    cbnz    x0, .Lwr1_ret
    ldr     x4, [x20, #ETH_RCPT_FLAGS]
    and     x4, x4, #ETH_RCPT_F_HAS_CONTRACT
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_contract))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_contract))
    mov     x2, #15
    add     x3, x20, #ETH_RCPT_CONTRACT
    bl      SYM(mako_ethrpc_write_opt_addr)
.Lwr1_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_rcpt_p1

/* 26. i64 mako_ethrpc_write_rcpt_p2(MakoJsonWriter *w, const MakoEthReceiptRec *r) -> i64.
 * Writes cumulativeGasUsed, effectiveGasPrice, gasUsed, logs:[], logsBloom, type, status, '}'. */
FN_BEGIN mako_ethrpc_write_rcpt_p2
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    ADR_PAGE(x1, SYM(mako_ethrpc_s_cum_gas))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_cum_gas))
    mov     x2, #17
    ldr     x3, [x20, #ETH_RCPT_CUM_GAS]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwr2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_eff_gas))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_eff_gas))
    mov     x2, #17
    ldr     x3, [x20, #ETH_RCPT_EFF_GAS_PRICE]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwr2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_gas_used))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_gas_used))
    mov     x2, #7
    ldr     x3, [x20, #ETH_RCPT_GAS_USED]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwr2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_logs_empty))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_logs_empty))
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwr2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_logs_bloom))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_logs_bloom))
    mov     x2, #9
    add     x3, x20, #ETH_RCPT_BLOOM
    mov     x4, #BLOOM_SIZE
    mov     x5, #1
    bl      SYM(mako_ethrpc_write_kv_bytes)
    cbnz    x0, .Lwr2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_type))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_type))
    mov     x2, #4
    ldr     x3, [x20, #ETH_RCPT_TX_TYPE]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwr2_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_ethrpc_s_status))
    ADD_PAGEOFF(x1, SYM(mako_ethrpc_s_status))
    mov     x2, #6
    ldr     x3, [x20, #ETH_RCPT_STATUS]
    mov     x4, #1
    bl      SYM(mako_ethrpc_write_kv_u64)
    cbnz    x0, .Lwr2_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lwr2_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_rcpt_p2

/* 27. i64 mako_ethrpc_write_receipt(MakoJsonWriter *w, const MakoEthReceiptRec *r) -> i64. */
FN_BEGIN mako_ethrpc_write_receipt
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_ethrpc_write_rcpt_p1)
    cbnz    x0, .Lwrc_ret
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_ethrpc_write_rcpt_p2)
.Lwrc_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_ethrpc_write_receipt
