/* Unit, Ethereum JSON-RPC spec vector, and deterministic fuzz tests for
 * src/execution/rpc/codec.S (all 27 codec functions). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "rpc.inc"

.section __TEXT,__const

L_rt_bad:      .ascii "eth_unknownMethod"
L_rt_short:    .ascii "eth_callX"
L_tag_lat:     .ascii "\"latest\""
L_tag_ear:     .ascii "\"earliest\""
L_tag_pen:     .ascii "\"pending\""
L_tag_saf:     .ascii "\"safe\""
L_tag_fin:     .ascii "\"finalized\""
L_tag_num:     .ascii "\"0x12a05f2\""
L_tag_zero:    .ascii "\"0x0\""
L_tag_bad1:    .ascii "\"0x01\""
L_tag_bad2:    .ascii "latest"
L_u256_ok:     .ascii "\"0x10000000000000001\""
L_b256_ok:     .ascii "\"0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\""
L_b256_bad:    .ascii "\"0x0123\""
L_call_full:
    .ascii "{\"from\":\"0x1111111111111111111111111111111111111111\","
    .ascii "\"to\":\"0x2222222222222222222222222222222222222222\","
    .ascii "\"gas\":\"0x5208\",\"gasPrice\":\"0x3b9aca00\","
    .ascii "\"value\":\"0xde0b6b3a7640000\",\"input\":\"0xdeadbeef\"}"
L_call_full_end:
L_call_alt:
    .ascii "{\"maxFeePerGas\":\"0x77359400\",\"data\":\"0xaabbcc\"}"
L_call_alt_end:
L_exp_dec:     .ascii "\"8453\""
L_exp_u256:    .ascii "\"0x10000000000000001\""
L_exp_bytes:   .ascii "\"0xdeadbeef\""
L_exp_empty:   .ascii "\"0x\""
L_exp_blk_num: .ascii "\"0x2a\""
L_exp_nonce:   .ascii "\"0x0000000000000007\""
L_exp_null:    .ascii "null"
L_exp_stat1:   .ascii "\"0x1\""
L_exp_type2:   .ascii "\"0x2\""
L_exp_addr2:   .ascii "\"0x2222222222222222222222222222222222222222\""
L_exp_extra:   .ascii "\"0x6d616b6f\""

.text

/* Helper: parse JSON field from json_buf[0..json_len] and check exact match to exp[0..elen]. */
.L_chk_json_field:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48]=voff, [sp,#56]=vlen */
    mov     x19, x0                         /* json_buf */
    mov     x20, x4                         /* exp_ptr */
    mov     x21, x5                         /* exp_len */
    add     x4, sp, #48
    add     x5, sp, #56
    bl      SYM(mako_ethrpc_obj_get)
    cbnz    x0, .Lcjf_fail
    ldp     x22, x1, [sp, #48]
    add     x0, x19, x22
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_ethrpc_slice_eq)
    cmp     x0, #1
    b.ne    .Lcjf_fail
    mov     x0, #0
    b       .Lcjf_ret
.Lcjf_fail:
    mov     x0, #1
.Lcjf_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret

/* Test 1: method routing for all 16 Ethereum JSON-RPC methods + negative cases,
 * plus block tag, U256, B256, and CallObject parsing vectors. */
FN_BEGIN mako_test_ethrpc_codec_parse
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..63]=MakoEthBlockTag(16), [sp,#64..95]=U256/B256(32),
     * [sp,#96..223]=MakoEthCallReq(128), [sp,#224..287]=calldata scratch(64) */

    /* Route all 16 methods and verify exact ETH_MID_* IDs. */
    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_chain_id))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_chain_id))
    mov     x1, #11
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_CHAIN_ID
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_block_num))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_block_num))
    mov     x1, #15
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_BLOCK_NUMBER
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_blk_by_num))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_blk_by_num))
    mov     x1, #20
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_GET_BLK_BY_NUM
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_blk_by_hash))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_blk_by_hash))
    mov     x1, #18
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_GET_BLK_BY_HASH
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_balance))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_balance))
    mov     x1, #14
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_GET_BALANCE
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_tx_count))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_tx_count))
    mov     x1, #23
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_GET_TX_COUNT
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_code))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_code))
    mov     x1, #11
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_GET_CODE
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_storage))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_storage))
    mov     x1, #16
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_GET_STORAGE_AT
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_call))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_call))
    mov     x1, #8
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_CALL
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_est_gas))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_est_gas))
    mov     x1, #15
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_ESTIMATE_GAS
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_send_raw))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_send_raw))
    mov     x1, #22
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_SEND_RAW_TX
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_receipt))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_receipt))
    mov     x1, #25
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_GET_TX_RECEIPT
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_gas_price))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_gas_price))
    mov     x1, #12
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_GAS_PRICE
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_max_prio))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_max_prio))
    mov     x1, #24
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_MAX_PRIO_FEE
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_client_ver))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_client_ver))
    mov     x1, #18
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_WEB3_CLIENT_VER
    b.ne    .Ltp_fail

    ADR_PAGE(x0, SYM(mako_ethrpc_s_m_net_ver))
    ADD_PAGEOFF(x0, SYM(mako_ethrpc_s_m_net_ver))
    mov     x1, #11
    bl      SYM(mako_ethrpc_route_method)
    cmp     x0, #ETH_MID_NET_VERSION
    b.ne    .Ltp_fail

    /* Unknown methods return 0. */
    ADR_PAGE(x0, L_rt_bad)
    ADD_PAGEOFF(x0, L_rt_bad)
    mov     x1, #17
    bl      SYM(mako_ethrpc_route_method)
    cbnz    x0, .Ltp_fail

    ADR_PAGE(x0, L_rt_short)
    ADD_PAGEOFF(x0, L_rt_short)
    mov     x1, #9
    bl      SYM(mako_ethrpc_route_method)
    cbnz    x0, .Ltp_fail

    /* Block tags: latest, earliest, pending, safe, finalized, hex number, 0x0, bad. */
    ADR_PAGE(x0, L_tag_lat)
    ADD_PAGEOFF(x0, L_tag_lat)
    mov     x1, #8
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Ltp_fail
    ldr     x0, [sp, #48]
    cmp     x0, #ETH_BTAG_LATEST
    b.ne    .Ltp_fail

    ADR_PAGE(x0, L_tag_ear)
    ADD_PAGEOFF(x0, L_tag_ear)
    mov     x1, #10
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Ltp_fail
    ldr     x0, [sp, #48]
    cmp     x0, #ETH_BTAG_EARLIEST
    b.ne    .Ltp_fail

    ADR_PAGE(x0, L_tag_pen)
    ADD_PAGEOFF(x0, L_tag_pen)
    mov     x1, #9
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Ltp_fail
    ldr     x0, [sp, #48]
    cmp     x0, #ETH_BTAG_PENDING
    b.ne    .Ltp_fail

    ADR_PAGE(x0, L_tag_saf)
    ADD_PAGEOFF(x0, L_tag_saf)
    mov     x1, #6
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Ltp_fail
    ldr     x0, [sp, #48]
    cmp     x0, #ETH_BTAG_SAFE
    b.ne    .Ltp_fail

    ADR_PAGE(x0, L_tag_fin)
    ADD_PAGEOFF(x0, L_tag_fin)
    mov     x1, #11
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Ltp_fail
    ldr     x0, [sp, #48]
    cmp     x0, #ETH_BTAG_FINALIZED
    b.ne    .Ltp_fail

    ADR_PAGE(x0, L_tag_num)
    ADD_PAGEOFF(x0, L_tag_num)
    mov     x1, #11
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Ltp_fail
    ldp     x0, x1, [sp, #48]
    cbnz    x0, .Ltp_fail
    movz    x2, #0x05f2
    movk    x2, #0x012a, lsl #16
    cmp     x1, x2
    b.ne    .Ltp_fail

    ADR_PAGE(x0, L_tag_zero)
    ADD_PAGEOFF(x0, L_tag_zero)
    mov     x1, #5
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Ltp_fail
    ldp     x0, x1, [sp, #48]
    orr     x0, x0, x1
    cbnz    x0, .Ltp_fail

    ADR_PAGE(x0, L_tag_bad1)
    ADD_PAGEOFF(x0, L_tag_bad1)
    mov     x1, #6
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbz     x0, .Ltp_fail

    ADR_PAGE(x0, L_tag_bad2)
    ADD_PAGEOFF(x0, L_tag_bad2)
    mov     x1, #6
    add     x2, sp, #48
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbz     x0, .Ltp_fail

    /* U256 & B256 quoted parsers. */
    ADR_PAGE(x0, L_u256_ok)
    ADD_PAGEOFF(x0, L_u256_ok)
    mov     x1, #21
    add     x2, sp, #64
    bl      SYM(mako_ethrpc_parse_u256_q)
    cbnz    x0, .Ltp_fail
    ldp     x0, x1, [sp, #64]
    cmp     x0, #1
    b.ne    .Ltp_fail
    cmp     x1, #1
    b.ne    .Ltp_fail

    ADR_PAGE(x0, L_b256_ok)
    ADD_PAGEOFF(x0, L_b256_ok)
    mov     x1, #68
    add     x2, sp, #64
    bl      SYM(mako_ethrpc_parse_b256_q)
    cbnz    x0, .Ltp_fail
    ldrb    w0, [sp, #64]
    cmp     w0, #0x01
    b.ne    .Ltp_fail
    ldrb    w0, [sp, #95]
    cmp     w0, #0xef
    b.ne    .Ltp_fail

    ADR_PAGE(x0, L_b256_bad)
    ADD_PAGEOFF(x0, L_b256_bad)
    mov     x1, #8
    add     x2, sp, #64
    bl      SYM(mako_ethrpc_parse_b256_q)
    cbz     x0, .Ltp_fail

    /* CallObject full parse. */
    ADR_PAGE(x0, L_call_full)
    ADD_PAGEOFF(x0, L_call_full)
    ADR_PAGE(x1, L_call_full_end)
    ADD_PAGEOFF(x1, L_call_full_end)
    sub     x1, x1, x0
    add     x2, sp, #224
    mov     x3, #64
    add     x4, sp, #96
    bl      SYM(mako_ethrpc_parse_call_obj)
    cbnz    x0, .Ltp_fail
    ldr     x0, [sp, #(96 + ETH_CALL_FLAGS)]
    cmp     x0, #63                         /* all 6 flags set */
    b.ne    .Ltp_fail
    ldr     x0, [sp, #(96 + ETH_CALL_GAS)]
    movz    x1, #0x5208
    cmp     x0, x1
    b.ne    .Ltp_fail
    ldr     x0, [sp, #(96 + ETH_CALL_DATA_LEN)]
    cmp     x0, #4
    b.ne    .Ltp_fail
    ldrb    w0, [sp, #224]
    cmp     w0, #0xde
    b.ne    .Ltp_fail
    ldrb    w0, [sp, #(96 + ETH_CALL_FROM)]
    cmp     w0, #0x11
    b.ne    .Ltp_fail
    ldrb    w0, [sp, #(96 + ETH_CALL_TO)]
    cmp     w0, #0x22
    b.ne    .Ltp_fail

    /* CallObject alternate keys (maxFeePerGas + data). */
    ADR_PAGE(x0, L_call_alt)
    ADD_PAGEOFF(x0, L_call_alt)
    ADR_PAGE(x1, L_call_alt_end)
    ADD_PAGEOFF(x1, L_call_alt_end)
    sub     x1, x1, x0
    add     x2, sp, #224
    mov     x3, #64
    add     x4, sp, #96
    bl      SYM(mako_ethrpc_parse_call_obj)
    cbnz    x0, .Ltp_fail
    ldr     x0, [sp, #(96 + ETH_CALL_FLAGS)]
    cmp     x0, #(ETH_CALL_F_GAS_PRICE | ETH_CALL_F_DATA)
    b.ne    .Ltp_fail
    ldr     x0, [sp, #(96 + ETH_CALL_DATA_LEN)]
    cmp     x0, #3
    b.ne    .Ltp_fail
    ldrb    w0, [sp, #226]
    cmp     w0, #0xcc
    b.ne    .Ltp_fail

    mov     x0, #0
    b       .Ltp_ret
.Ltp_fail:
    mov     x0, #1
.Ltp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_test_ethrpc_codec_parse

/* Test 2: Ethereum block & receipt JSON formatters + scalar/hex writers + bounds checks. */
FN_BEGIN mako_test_ethrpc_codec_format
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* Allocate 6144B stack workspace:
     *   +0..23:    MakoJsonWriter (24B)
     *   +32..63:   U256 / raw scratch (32B)
     *   +64..127:  tx_hashes (2 x 32B)
     *   +128..959: MakoEthBlockRec (832B)
     *   +960..1439: MakoEthReceiptRec (480B)
     *   +1536..5631: JSON output buffer (4096B) */
    sub     sp, sp, #4096
    sub     sp, sp, #2048
    mov     x19, sp                         /* w */
    add     x20, sp, #1536                  /* out_buf */

    /* 1) mako_ethrpc_write_dec_str(8453) == "\"8453\"" */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    movz    x1, #8453
    bl      SYM(mako_ethrpc_write_dec_str)
    cbnz    x0, .Ltf_fail
    mov     x0, x20
    ldr     x1, [x19, #JSON_W_LEN]
    ADR_PAGE(x2, L_exp_dec)
    ADD_PAGEOFF(x2, L_exp_dec)
    mov     x3, #6
    bl      SYM(mako_ethrpc_slice_eq)
    cmp     x0, #1
    b.ne    .Ltf_fail

    /* 2) mako_ethrpc_write_hex_u256(2^64 + 1) == "\"0x10000000000000001\"" */
    mov     x0, #1
    stp     x0, x0, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    add     x1, sp, #32
    bl      SYM(mako_ethrpc_write_hex_u256)
    cbnz    x0, .Ltf_fail
    mov     x0, x20
    ldr     x1, [x19, #JSON_W_LEN]
    ADR_PAGE(x2, L_exp_u256)
    ADD_PAGEOFF(x2, L_exp_u256)
    mov     x3, #21
    bl      SYM(mako_ethrpc_slice_eq)
    cmp     x0, #1
    b.ne    .Ltf_fail

    /* 3) mako_ethrpc_write_hex_bytes(0xdeadbeef, 4) and empty (0 bytes) */
    movz    w0, #0xadde
    movk    w0, #0xefbe, lsl #16
    str     w0, [sp, #32]
    mov     x0, x19
    mov     x1, x20
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #4
    bl      SYM(mako_ethrpc_write_hex_bytes)
    cbnz    x0, .Ltf_fail
    mov     x0, x20
    ldr     x1, [x19, #JSON_W_LEN]
    ADR_PAGE(x2, L_exp_bytes)
    ADD_PAGEOFF(x2, L_exp_bytes)
    mov     x3, #12
    bl      SYM(mako_ethrpc_slice_eq)
    cmp     x0, #1
    b.ne    .Ltf_fail

    mov     x0, x19
    mov     x1, x20
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #0
    bl      SYM(mako_ethrpc_write_hex_bytes)
    cbnz    x0, .Ltf_fail
    mov     x0, x20
    ldr     x1, [x19, #JSON_W_LEN]
    ADR_PAGE(x2, L_exp_empty)
    ADD_PAGEOFF(x2, L_exp_empty)
    mov     x3, #4
    bl      SYM(mako_ethrpc_slice_eq)
    cmp     x0, #1
    b.ne    .Ltf_fail

    /* Bounds check on tiny buffer. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, #3
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    add     x1, sp, #32
    mov     x2, #0
    bl      SYM(mako_ethrpc_write_hex_bytes)
    cmp     x0, #MAKO_ERR_BOUNDS
    b.ne    .Ltf_fail

    /* 4) Full block JSON serialization and round-trip JSON field verification. */
    add     x21, sp, #128                   /* blk */
    mov     x0, x21
    mov     x1, #ETH_BLK_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #42
    str     x0, [x21, #HDR_NUMBER]
    mov     x0, #7
    str     x0, [x21, #HDR_NONCE]
    movz    x0, #0x4240
    movk    x0, #0x000f, lsl #16
    str     x0, [x21, #HDR_GAS_LIMIT]
    mov     x0, #1000
    str     x0, [x21, #HDR_BASE_FEE]
    mov     x0, #2
    str     x0, [x21, #ETH_BLK_TX_COUNT]
    mov     x0, #4
    str     x0, [x21, #ETH_BLK_EXTRA_LEN]
    movz    w0, #0x616d                     /* "ma" */
    movk    w0, #0x6f6b, lsl #16            /* "ko" */
    str     w0, [x21, #ETH_BLK_EXTRA]
    add     x0, sp, #64
    mov     x1, #64
    bl      SYM(mako_bytes_zero)
    mov     w0, #0xaa
    strb    w0, [sp, #64]
    mov     w0, #0xbb
    strb    w0, [sp, #96]

    mov     x0, x19
    mov     x1, x20
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    mov     x1, x21
    add     x2, sp, #64
    bl      SYM(mako_ethrpc_write_block)
    cbnz    x0, .Ltf_fail
    ldr     x23, [x19, #JSON_W_LEN]

    mov     x0, x20
    mov     x1, x23
    ADR_PAGE(x2, SYM(mako_ethrpc_s_number))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_number))
    mov     x3, #6
    ADR_PAGE(x4, L_exp_blk_num)
    ADD_PAGEOFF(x4, L_exp_blk_num)
    mov     x5, #6
    bl      .L_chk_json_field
    cbnz    x0, .Ltf_fail

    mov     x0, x20
    mov     x1, x23
    ADR_PAGE(x2, SYM(mako_ethrpc_s_nonce))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_nonce))
    mov     x3, #5
    ADR_PAGE(x4, L_exp_nonce)
    ADD_PAGEOFF(x4, L_exp_nonce)
    mov     x5, #20
    bl      .L_chk_json_field
    cbnz    x0, .Ltf_fail

    mov     x0, x20
    mov     x1, x23
    ADR_PAGE(x2, SYM(mako_ethrpc_s_extra_data))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_extra_data))
    mov     x3, #9
    ADR_PAGE(x4, L_exp_extra)
    ADD_PAGEOFF(x4, L_exp_extra)
    mov     x5, #12
    bl      .L_chk_json_field
    cbnz    x0, .Ltf_fail

    /* 5) Full receipt JSON serialization (call tx: to present, contractAddress null). */
    add     x22, sp, #960                   /* rcpt */
    mov     x0, x22
    mov     x1, #ETH_RCPT_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #(ETH_RCPT_F_VALID | ETH_RCPT_F_HAS_TO)
    str     x0, [x22, #ETH_RCPT_FLAGS]
    mov     x0, #1
    str     x0, [x22, #ETH_RCPT_STATUS]
    mov     x0, #2
    str     x0, [x22, #ETH_RCPT_TX_TYPE]
    mov     x24, #0
.Ltf_fill_to:
    cmp     x24, #20
    b.hs    .Ltf_rcpt_go
    mov     w0, #0x22
    add     x1, x22, #ETH_RCPT_TO
    strb    w0, [x1, x24]
    add     x24, x24, #1
    b       .Ltf_fill_to
.Ltf_rcpt_go:
    mov     x0, x19
    mov     x1, x20
    mov     x2, #4096
    bl      SYM(mako_json_w_init)
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_ethrpc_write_receipt)
    cbnz    x0, .Ltf_fail
    ldr     x23, [x19, #JSON_W_LEN]

    mov     x0, x20
    mov     x1, x23
    ADR_PAGE(x2, SYM(mako_ethrpc_s_to))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_to))
    mov     x3, #2
    ADR_PAGE(x4, L_exp_addr2)
    ADD_PAGEOFF(x4, L_exp_addr2)
    mov     x5, #44
    bl      .L_chk_json_field
    cbnz    x0, .Ltf_fail

    mov     x0, x20
    mov     x1, x23
    ADR_PAGE(x2, SYM(mako_ethrpc_s_contract))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_contract))
    mov     x3, #15
    ADR_PAGE(x4, L_exp_null)
    ADD_PAGEOFF(x4, L_exp_null)
    mov     x5, #4
    bl      .L_chk_json_field
    cbnz    x0, .Ltf_fail

    mov     x0, x20
    mov     x1, x23
    ADR_PAGE(x2, SYM(mako_ethrpc_s_status))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_status))
    mov     x3, #6
    ADR_PAGE(x4, L_exp_stat1)
    ADD_PAGEOFF(x4, L_exp_stat1)
    mov     x5, #5
    bl      .L_chk_json_field
    cbnz    x0, .Ltf_fail

    mov     x0, x20
    mov     x1, x23
    ADR_PAGE(x2, SYM(mako_ethrpc_s_type))
    ADD_PAGEOFF(x2, SYM(mako_ethrpc_s_type))
    mov     x3, #4
    ADR_PAGE(x4, L_exp_type2)
    ADD_PAGEOFF(x4, L_exp_type2)
    mov     x5, #5
    bl      .L_chk_json_field
    cbnz    x0, .Ltf_fail

    mov     x0, #0
    b       .Ltf_ret
.Ltf_fail:
    mov     x0, #1
.Ltf_ret:
    add     sp, sp, #2048
    add     sp, sp, #4096
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_ethrpc_codec_format

/* Test 3: deterministic PRNG fuzzing of hex bytes, U256, block tag, and B256 round-trips. */
FN_BEGIN mako_test_ethrpc_codec_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    sub     sp, sp, #512
    /* +0..31: PRNG, +32..55: JsonWriter, +64..95: U256_in, +96..127: U256_out,
     * +128..143: BlockTag, +144..175: B256_out, +192..447: json buf (256B) */
    mov     x0, sp
    movz    x1, #0x7c1d
    movk    x1, #0xbeef, lsl #16
    bl      SYM(mako_prng_seed)
    mov     x19, #0                         /* iter = 0..127 */
.Lfz_loop:
    cmp     x19, #128
    b.hs    .Lfz_ok
    /* Fuzz U256 format -> parse roundtrip. */
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #64]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #72]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #80]
    mov     x0, sp
    bl      SYM(mako_prng_next)
    str     x0, [sp, #88]
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    add     x1, sp, #64
    bl      SYM(mako_ethrpc_write_hex_u256)
    cbnz    x0, .Lfz_fail
    add     x0, sp, #192
    ldr     x1, [sp, #(32 + JSON_W_LEN)]
    add     x2, sp, #96
    bl      SYM(mako_ethrpc_parse_u256_q)
    cbnz    x0, .Lfz_fail
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #96]
    cmp     x0, x2
    b.ne    .Lfz_fail
    cmp     x1, x3
    b.ne    .Lfz_fail
    ldp     x0, x1, [sp, #80]
    ldp     x2, x3, [sp, #112]
    cmp     x0, x2
    b.ne    .Lfz_fail
    cmp     x1, x3
    b.ne    .Lfz_fail

    /* Fuzz B256 format -> parse roundtrip (reusing random 32 bytes at sp+64). */
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    add     x1, sp, #64
    mov     x2, #32
    bl      SYM(mako_ethrpc_write_hex_bytes)
    cbnz    x0, .Lfz_fail
    ldr     x1, [sp, #(32 + JSON_W_LEN)]
    cmp     x1, #68
    b.ne    .Lfz_fail
    add     x0, sp, #192
    add     x2, sp, #144
    bl      SYM(mako_ethrpc_parse_b256_q)
    cbnz    x0, .Lfz_fail
    ldp     x0, x1, [sp, #64]
    ldp     x2, x3, [sp, #144]
    cmp     x0, x2
    b.ne    .Lfz_fail
    cmp     x1, x3
    b.ne    .Lfz_fail

    /* Fuzz block number hex quantity -> parse_block_tag roundtrip. */
    ldr     x20, [sp, #64]
    add     x0, sp, #32
    add     x1, sp, #192
    mov     x2, #256
    bl      SYM(mako_json_w_init)
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_json_w_hex_u64)
    cbnz    x0, .Lfz_fail
    add     x0, sp, #192
    ldr     x1, [sp, #(32 + JSON_W_LEN)]
    add     x2, sp, #128
    bl      SYM(mako_ethrpc_parse_block_tag)
    cbnz    x0, .Lfz_fail
    ldp     x0, x1, [sp, #128]
    cbnz    x0, .Lfz_fail
    cmp     x1, x20
    b.ne    .Lfz_fail

    add     x19, x19, #1
    b       .Lfz_loop
.Lfz_ok:
    mov     x0, #0
    b       .Lfz_ret
.Lfz_fail:
    mov     x0, #1
.Lfz_ret:
    add     sp, sp, #512
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_ethrpc_codec_fuzz
