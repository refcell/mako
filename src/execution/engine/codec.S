/* Engine API V3/V4 JSON-RPC parameter decoders & response encoders in pure AArch64 assembly.
 * Zero .rodata (literals in engine_strings.S), zero heap allocation, TigerStyle bounded loops. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "engine.inc"

.text

/* 1. i64 mako_exec_eng_parse_hex_u64_q(const u8 *tok, u64 len, u64 *out)
 *      -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_exec_eng_parse_hex_u64_q
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      SYM(mako_eng_check_quoted)
    cbnz    x0, .Lphu_ret
    add     x0, x19, #1
    sub     x1, x20, #2
    mov     x2, x21
    bl      SYM(mako_oprpc_parse_hex_u64)
.Lphu_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_exec_eng_parse_hex_u64_q

/* 2. i64 mako_exec_eng_parse_u64_flex(const u8 *tok, u64 len, u64 *out)
 *      -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW.
 * Accepts quoted Ethereum hex quantity ("0x...") or unquoted decimal u64 (e.g. minBaseFee). */
FN_BEGIN mako_exec_eng_parse_u64_flex
    cbz     x1, .Lpuf_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldrb    w3, [x0, #0]
    cmp     w3, #34                         /* '"' */
    b.eq    .Lpuf_hex
    bl      SYM(mako_dec_to_u64)
    b       .Lpuf_ret
.Lpuf_hex:
    bl      SYM(mako_exec_eng_parse_hex_u64_q)
.Lpuf_ret:
    ldp     x29, x30, [sp], #16
    ret
.Lpuf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_exec_eng_parse_u64_flex

/* 3. i64 mako_exec_eng_parse_addr_q(const u8 *tok, u64 len, u8 out[20]) -> MAKO_OK or -1.
 * Strict parser for quoted 20-byte Ethereum address ("0x" + 40 hex digits, length 44). */
FN_BEGIN mako_exec_eng_parse_addr_q
    cmp     x1, #44
    b.ne    .Lpaq_inv
    ldrb    w3, [x0, #0]
    cmp     w3, #34
    b.ne    .Lpaq_inv
    ldrb    w3, [x0, #43]
    cmp     w3, #34
    b.ne    .Lpaq_inv
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x0, #1
    mov     x1, #42
    bl      SYM(mako_fmt_parse_addr_0x)
    ldp     x29, x30, [sp], #16
    ret
.Lpaq_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_exec_eng_parse_addr_q

/* 4. i64 mako_exec_eng_parse_hex_bytes_q(const u8 *tok, u64 len, u8 *dst, u64 cap)
 *      -> decoded byte count (>= 0), MAKO_ERR_INVALID (-1), or MAKO_ERR_BOUNDS (-4). */
FN_BEGIN mako_exec_eng_parse_hex_bytes_q
    cmp     x1, #4
    b.lo    .Lphb_inv
    ldrb    w4, [x0, #0]
    cmp     w4, #34
    b.ne    .Lphb_inv
    sub     x5, x1, #1
    ldrb    w4, [x0, x5]
    cmp     w4, #34
    b.ne    .Lphb_inv
    ldrb    w4, [x0, #1]
    cmp     w4, #48                         /* '0' */
    b.ne    .Lphb_inv
    ldrb    w4, [x0, #2]
    orr     w4, w4, #0x20
    cmp     w4, #120                        /* 'x' | 'X' */
    b.ne    .Lphb_inv
    sub     x5, x1, #4                      /* hex_len */
    tbnz    x5, #0, .Lphb_inv               /* must be even */
    lsr     x6, x5, #1                      /* byte_len */
    cmp     x6, x3
    b.hi    .Lphb_bnd
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x1, x0, #3                      /* src = tok + 3 */
    mov     x0, x2                          /* dst */
    mov     x2, x5                          /* hex_len */
    bl      SYM(mako_hex_decode)
    ldp     x29, x30, [sp], #16
    ret
.Lphb_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
.Lphb_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_exec_eng_parse_hex_bytes_q

/* 5. i64 mako_exec_eng_check_empty_arr(const u8 *buf, u64 arr_off, u64 buf_len)
 *      -> MAKO_OK iff JSON value at arr_off is an empty array "[]", else MAKO_ERR_INVALID. */
FN_BEGIN mako_exec_eng_check_empty_arr
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* cur=[sp,#32], eoff=[sp,#40], elen=[sp,#48] */
    mov     x19, x0
    mov     x20, x2
    add     x3, sp, #32
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lcea_inv
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #32
    add     x3, sp, #40
    add     x4, sp, #48
    bl      SYM(mako_json_arr_next)
    cbz     x0, .Lcea_ok
.Lcea_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lcea_ret
.Lcea_ok:
    mov     x0, #MAKO_OK
.Lcea_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_check_empty_arr

/* 6. i64 mako_exec_eng_parse_tx_array(const u8 *buf, u64 arr_off, u64 buf_len,
 *                                     Slice *slices, u64 slice_cap, u8 *arena,
 *                                     u64 arena_cap, u64 *cnt_out)
 *      -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS. Bounded by ENG_MAX_TXS (256). */
FN_BEGIN mako_exec_eng_parse_tx_array
    stp     x29, x30, [sp, #-128]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* cur=[sp,#96], eoff=[sp,#104], elen=[sp,#112] */
    mov     x19, x0                         /* buf */
    mov     x20, x2                         /* buf_len */
    mov     x21, x3                         /* slices */
    mov     x9, #ENG_MAX_TXS
    cmp     x4, x9
    csel    x22, x4, x9, lo                 /* eff_cap = min(slice_cap, 256) */
    mov     x23, x5                         /* arena */
    mov     x24, x6                         /* arena_cap */
    mov     x25, x7                         /* cnt_out */
    mov     x26, #0                         /* cnt = 0 */
    mov     x27, #0                         /* used = 0 */
    add     x3, sp, #96
    bl      SYM(mako_json_arr_init)
    cbnz    x0, .Lpta_inv
.Lpta_loop:
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #96
    add     x3, sp, #104
    add     x4, sp, #112
    bl      SYM(mako_json_arr_next)
    ldr     x28, [sp, #112]                 /* elen */
    tbnz    x0, #63, .Lpta_inv
    cbz     x0, .Lpta_ok
    cmp     x26, x22
    b.hs    .Lpta_bnd
    ldr     x1, [sp, #104]                  /* eoff */
    add     x0, x19, x1                     /* tok */
    mov     x1, x28                         /* elen */
    add     x2, x23, x27                    /* dst = arena + used */
    sub     x3, x24, x27                    /* rem = arena_cap - used */
    bl      SYM(mako_exec_eng_parse_hex_bytes_q)
    tbnz    x0, #63, .Lpta_ret
    mov     x28, x0                         /* decoded len */
    mov     x0, x21
    mov     x1, x26
    add     x2, x23, x27
    mov     x3, x28
    bl      SYM(mako_payload_write_slice)
    add     x27, x27, x28
    add     x26, x26, #1
    b       .Lpta_loop
.Lpta_ok:
    mov     x1, x25
    mov     x2, x26
    mov     x0, #MAKO_OK
    b       .Lpta_epil
.Lpta_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lpta_ret
.Lpta_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpta_ret:
    mov     x1, #0
.Lpta_epil:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #128
    cbz     x1, .Lpta_done
    str     x2, [x1]
.Lpta_done:
    ret
FN_END mako_exec_eng_parse_tx_array

/* 7. i64 mako_exec_eng_get_b256_field(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                     const u8 *key, u64 key_len, u8 out[32])
 *      -> MAKO_OK, MAKO_ERR_NOT_FOUND (-13), or MAKO_ERR_INVALID (-1). */
FN_BEGIN mako_exec_eng_get_b256_field
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* voff=[sp,#32], vlen=[sp,#40] */
    mov     x19, x0
    mov     x20, x5                         /* out */
    add     x5, sp, #32
    add     x6, sp, #40
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lgbf_ret
    cbnz    x0, .Lgbf_inv
    ldp     x1, x2, [sp, #32]               /* voff, vlen */
    add     x0, x19, x1
    mov     x1, x2
    mov     x2, x20
    bl      SYM(mako_eng_parse_b256_quoted)
    b       .Lgbf_ret
.Lgbf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lgbf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_get_b256_field

/* 8. i64 mako_exec_eng_get_u64_field(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                    const u8 *key, u64 key_len, u64 *out)
 *      -> MAKO_OK, MAKO_ERR_NOT_FOUND (-13), or MAKO_ERR_INVALID (-1). */
FN_BEGIN mako_exec_eng_get_u64_field
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x5                         /* out */
    add     x5, sp, #32
    add     x6, sp, #40
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lguf_ret
    cbnz    x0, .Lguf_inv
    ldp     x1, x2, [sp, #32]
    add     x0, x19, x1
    mov     x1, x2
    mov     x2, x20
    bl      SYM(mako_exec_eng_parse_hex_u64_q)
    cbz     x0, .Lguf_ret
.Lguf_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lguf_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_get_u64_field

/* 9. i64 mako_exec_eng_parse_fcu_state(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                      ForkchoiceState *fcu) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_exec_eng_parse_fcu_state
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    ADR_PAGE(x3, SYM(mako_xeng_s_k_head))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_head))
    mov     x4, #13
    add     x5, x22, #FCU_HEAD_HASH
    bl      SYM(mako_exec_eng_get_b256_field)
    cbnz    x0, .Lpfs_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_safe))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_safe))
    mov     x4, #13
    add     x5, x22, #FCU_SAFE_HASH
    bl      SYM(mako_exec_eng_get_b256_field)
    cbnz    x0, .Lpfs_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_fin))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_fin))
    mov     x4, #18
    add     x5, x22, #FCU_FINALIZED_HASH
    bl      SYM(mako_exec_eng_get_b256_field)
    cbz     x0, .Lpfs_ret
.Lpfs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpfs_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_exec_eng_parse_fcu_state

/* 10. i64 mako_exec_eng_parse_attrs_core(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                        MakoPayloadAttrs *pa) -> MAKO_OK or MAKO_ERR_INVALID.
 * Zeroes pa and parses required V3 fields: timestamp, prevRandao, suggestedFeeRecipient,
 * empty withdrawals[], and parentBeaconBlockRoot. */
FN_BEGIN mako_exec_eng_parse_attrs_core
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* voff=[sp,#48], vlen=[sp,#56] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x22
    mov     x1, #PATTR_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_ts))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_ts))
    mov     x4, #9
    add     x5, x22, #PATTR_TIMESTAMP
    bl      SYM(mako_exec_eng_get_u64_field)
    cbnz    x0, .Lpac_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_rand))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_rand))
    mov     x4, #10
    add     x5, x22, #PATTR_PREV_RANDAO
    bl      SYM(mako_exec_eng_get_b256_field)
    cbnz    x0, .Lpac_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_sfr))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_sfr))
    mov     x4, #21
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpac_inv
    ldp     x1, x2, [sp, #48]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #PATTR_FEE_RECIPIENT
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lpac_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_wd))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_wd))
    mov     x4, #11
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lpac_inv
    mov     x0, x19
    ldr     x1, [sp, #48]
    mov     x2, x21
    bl      SYM(mako_exec_eng_check_empty_arr)
    cbnz    x0, .Lpac_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_pbr))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_pbr))
    mov     x4, #21
    add     x5, x22, #PATTR_BEACON_ROOT
    bl      SYM(mako_exec_eng_get_b256_field)
    cbz     x0, .Lpac_ret
.Lpac_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpac_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_parse_attrs_core

/* 11. i64 mako_exec_eng_parse_bool_tok(const u8 *tok, u64 len, u64 *out) -> MAKO_OK or -1. */
FN_BEGIN mako_exec_eng_parse_bool_tok
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2
    cmp     x1, #4
    b.eq    .Lpbt_t
    cmp     x1, #5
    b.ne    .Lpbt_inv
    ADR_PAGE(x1, SYM(mako_eng_s_false))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_false))
    mov     x2, #5
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lpbt_inv
    mov     x20, #0
    b       .Lpbt_ok
.Lpbt_t:
    ADR_PAGE(x1, SYM(mako_eng_s_true))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_true))
    mov     x2, #4
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lpbt_inv
    mov     x20, #1
.Lpbt_ok:
    mov     x1, x19
    mov     x2, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x2, [x1]
    mov     x0, #MAKO_OK
    ret
.Lpbt_inv:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_exec_eng_parse_bool_tok

/* 12. i64 mako_exec_eng_parse_attrs_op(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                      MakoPayloadAttrs *pa, MakoEngineServer *srv)
 *       -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Parses optional OP Stack attributes: gasLimit, noTxPool, eip1559Params, minBaseFee, txs. */
FN_BEGIN mako_exec_eng_parse_attrs_op
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* voff=[sp,#64], vlen=[sp,#72] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3                         /* pa */
    mov     x23, x4                         /* srv */
    ADR_PAGE(x3, SYM(mako_xeng_s_k_glim))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_glim))
    mov     x4, #8
    add     x5, x22, #PATTR_GAS_LIMIT
    bl      SYM(mako_exec_eng_get_u64_field)
    cmn     x0, #13
    b.eq    .Lpao_ntp
    cbnz    x0, .Lpao_inv
    ldr     x1, [x22, #PATTR_GAS_LIMIT]
    cbz     x1, .Lpao_inv
.Lpao_ntp:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_ntp))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_ntp))
    mov     x4, #8
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lpao_1559
    cbnz    x0, .Lpao_inv
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #PATTR_NO_TX_POOL
    bl      SYM(mako_exec_eng_parse_bool_tok)
    cbnz    x0, .Lpao_inv
.Lpao_1559:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_1559))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_1559))
    mov     x4, #13
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lpao_txs
    cbnz    x0, .Lpao_inv
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lpao_txs
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x23, #(ENGS_WORK_EXTRA + 1)
    mov     x3, #8
    bl      SYM(mako_exec_eng_parse_hex_bytes_q)
    cmp     x0, #8
    b.ne    .Lpao_inv
    strb    wzr, [x23, #ENGS_WORK_EXTRA]
    add     x1, x23, #ENGS_WORK_EXTRA
    mov     x2, #9
    stp     x1, x2, [x22, #PATTR_EXTRA_PTR]
.Lpao_txs:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      SYM(mako_exec_eng_parse_attrs_txs)
    b       .Lpao_ret
.Lpao_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpao_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_parse_attrs_op

/* 13. i64 mako_exec_eng_parse_attrs_txs(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                       MakoPayloadAttrs *pa, MakoEngineServer *srv)
 *       -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_BOUNDS.
 * Parses optional minBaseFee (Jovian extraData v1) and optional transactions[] deposits. */
FN_BEGIN mako_exec_eng_parse_attrs_txs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* voff=[sp,#64], vlen=[sp,#72] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3                         /* pa */
    mov     x23, x4                         /* srv */
    ADR_PAGE(x3, SYM(mako_xeng_s_k_mbf))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_mbf))
    mov     x4, #10
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lpat_txs
    cbnz    x0, .Lpat_inv
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lpat_txs
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, sp, #64                     /* reuse [sp,#64] for min_bf u64 */
    bl      SYM(mako_exec_eng_parse_u64_flex)
    cbnz    x0, .Lpat_inv
    ldr     x1, [sp, #64]
    rev     x1, x1
    mov     w2, #1
    strb    w2, [x23, #ENGS_WORK_EXTRA]
    add     x8, x23, #(ENGS_WORK_EXTRA + 9)
    str     x1, [x8]
    add     x1, x23, #ENGS_WORK_EXTRA
    mov     x2, #17
    stp     x1, x2, [x22, #PATTR_EXTRA_PTR]
.Lpat_txs:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_txs))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_txs))
    mov     x4, #12
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cmn     x0, #13
    b.eq    .Lpat_ok
    cbnz    x0, .Lpat_inv
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    bl      SYM(mako_eng_is_null)
    cbnz    x0, .Lpat_ok
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x21
    ldp     x3, x4, [x23, #ENGS_WORK_TX_SLICES]
    ldp     x5, x6, [x23, #ENGS_WORK_TX_ARENA]
    add     x7, x22, #PATTR_DEP_COUNT
    bl      SYM(mako_exec_eng_parse_tx_array)
    cbnz    x0, .Lpat_ret
    ldr     x1, [x23, #ENGS_WORK_TX_SLICES]
    str     x1, [x22, #PATTR_DEP_TXS]
.Lpat_ok:
    mov     x0, #MAKO_OK
    b       .Lpat_ret
.Lpat_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpat_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_parse_attrs_txs

/* 14a. void mako_exec_eng_init_pos_hdr(Header *hdr).
 * Zeroes hdr and populates canonical PoS empty ommers/withdrawals/requests roots. */
FN_BEGIN mako_exec_eng_init_pos_hdr
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x1, #HDR_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, x19, #HDR_OMMERS_HASH
    bl      SYM(mako_empty_ommers_hash)
    add     x0, x19, #HDR_WITHDRAWALS_ROOT
    bl      SYM(mako_empty_root_hash)
    add     x0, x19, #HDR_REQUESTS_HASH
    bl      SYM(mako_empty_requests_hash)
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_exec_eng_init_pos_hdr

/* 14b. i64 mako_exec_eng_parse_payload_hdr1(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                           Header *hdr) -> MAKO_OK or MAKO_ERR_INVALID.
 * Initializes hdr and parses parentHash..prevRandao. */
FN_BEGIN mako_exec_eng_parse_payload_hdr1
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* voff=[sp,#48], vlen=[sp,#56] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x22
    bl      SYM(mako_exec_eng_init_pos_hdr)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_ph))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_ph))
    mov     x4, #10
    add     x5, x22, #HDR_PARENT_HASH
    bl      SYM(mako_exec_eng_get_b256_field)
    cbnz    x0, .Lph1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_fr))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_fr))
    mov     x4, #12
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lph1_inv
    ldp     x1, x2, [sp, #48]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #HDR_BENEFICIARY
    bl      SYM(mako_exec_eng_parse_addr_q)
    cbnz    x0, .Lph1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_sr))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_sr))
    mov     x4, #9
    add     x5, x22, #HDR_STATE_ROOT
    bl      SYM(mako_exec_eng_get_b256_field)
    cbnz    x0, .Lph1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_rr))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_rr))
    mov     x4, #12
    add     x5, x22, #HDR_RECEIPTS_ROOT
    bl      SYM(mako_exec_eng_get_b256_field)
    cbnz    x0, .Lph1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_lb))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_lb))
    mov     x4, #9
    add     x5, sp, #48
    add     x6, sp, #56
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lph1_inv
    ldp     x1, x2, [sp, #48]
    add     x0, x19, x1
    mov     x1, x2
    add     x2, x22, #HDR_BLOOM
    mov     x3, #BLOOM_SIZE
    bl      SYM(mako_exec_eng_parse_hex_bytes_q)
    cmp     x0, #BLOOM_SIZE
    b.ne    .Lph1_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_rand))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_rand))
    mov     x4, #10
    add     x5, x22, #HDR_MIX_HASH
    bl      SYM(mako_exec_eng_get_b256_field)
    cbz     x0, .Lph1_ret
.Lph1_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lph1_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_exec_eng_parse_payload_hdr1

/* 15. i64 mako_exec_eng_parse_payload_hdr2(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                          Header *hdr, u8 extra_buf[32]) -> MAKO_OK or -1.
 * Parses blockNumber, gasLimit, gasUsed, timestamp, extraData (<=32B), baseFeePerGas. */
FN_BEGIN mako_exec_eng_parse_payload_hdr2
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* voff=[sp,#64], vlen=[sp,#72] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3                         /* hdr */
    mov     x23, x4                         /* extra_buf */
    ADR_PAGE(x3, SYM(mako_xeng_s_k_bn))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_bn))
    mov     x4, #11
    add     x5, x22, #HDR_NUMBER
    bl      SYM(mako_exec_eng_get_u64_field)
    cbnz    x0, .Lph2_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_glim))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_glim))
    mov     x4, #8
    add     x5, x22, #HDR_GAS_LIMIT
    bl      SYM(mako_exec_eng_get_u64_field)
    cbnz    x0, .Lph2_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_gu))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_gu))
    mov     x4, #7
    add     x5, x22, #HDR_GAS_USED
    bl      SYM(mako_exec_eng_get_u64_field)
    cbnz    x0, .Lph2_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_ts))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_ts))
    mov     x4, #9
    add     x5, x22, #HDR_TIMESTAMP
    bl      SYM(mako_exec_eng_get_u64_field)
    cbnz    x0, .Lph2_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_ed))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_ed))
    mov     x4, #9
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lph2_inv
    ldp     x1, x2, [sp, #64]
    add     x0, x19, x1
    mov     x1, x2
    mov     x2, x23
    mov     x3, #ENG_MAX_EXTRA_DATA
    bl      SYM(mako_exec_eng_parse_hex_bytes_q)
    tbnz    x0, #63, .Lph2_inv
    stp     x23, x0, [x22, #HDR_EXTRA_DATA]
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_bf))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_bf))
    mov     x4, #13
    add     x5, x22, #HDR_BASE_FEE
    bl      SYM(mako_exec_eng_get_u64_field)
    cbz     x0, .Lph2_ret
.Lph2_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lph2_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_parse_payload_hdr2

/* 16. i64 mako_exec_eng_parse_payload_ext(const u8 *buf, u64 obj_off, u64 buf_len,
 *                                         Header *hdr, u64 ver) -> MAKO_OK or -1.
 * Parses blobGasUsed, excessBlobGas, blockHash, withdrawals[], V4 withdrawalsRoot, HDR_FLAGS. */
FN_BEGIN mako_exec_eng_parse_payload_ext
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* voff=[sp,#64], vlen=[sp,#72] */
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3                         /* hdr */
    mov     x23, x4                         /* ver (3 or 4) */
    ADR_PAGE(x3, SYM(mako_xeng_s_k_bgu))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_bgu))
    mov     x4, #11
    add     x5, x22, #HDR_BLOB_GAS_USED
    bl      SYM(mako_exec_eng_get_u64_field)
    cbnz    x0, .Lphe_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_ebg))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_ebg))
    mov     x4, #13
    add     x5, x22, #HDR_EXCESS_BLOB_GAS
    bl      SYM(mako_exec_eng_get_u64_field)
    cbnz    x0, .Lphe_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_bh))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_bh))
    mov     x4, #9
    add     x5, x22, #HDR_HASH
    bl      SYM(mako_exec_eng_get_b256_field)
    cbnz    x0, .Lphe_inv
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_wd))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_wd))
    mov     x4, #11
    add     x5, sp, #64
    add     x6, sp, #72
    bl      SYM(mako_json_obj_get)
    cbnz    x0, .Lphe_inv
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x21
    bl      SYM(mako_exec_eng_check_empty_arr)
    cbnz    x0, .Lphe_inv
    mov     x1, #31                         /* V3 HDR_FLAGS: base_fee|wd|blob|excess|beacon */
    cmp     x23, #MAKO_ENG_API_V4
    b.ne    .Lphe_done_flags
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ADR_PAGE(x3, SYM(mako_xeng_s_k_wr))
    ADD_PAGEOFF(x3, SYM(mako_xeng_s_k_wr))
    mov     x4, #15
    add     x5, x22, #HDR_WITHDRAWALS_ROOT
    bl      SYM(mako_exec_eng_get_b256_field)
    cbnz    x0, .Lphe_inv
    mov     x1, #63                         /* V4 HDR_FLAGS: V3 | requests_hash */
.Lphe_done_flags:
    str     x1, [x22, #HDR_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lphe_ret
.Lphe_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lphe_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_parse_payload_ext

/* 17a. u64 mako_exec_eng_status_str(u64 status, const u8 **ptr_out) -> len. */
FN_BEGIN mako_exec_eng_status_str
    cmp     x0, #MAKO_ENG_STATUS_VALID
    b.eq    .Less_val
    cmp     x0, #MAKO_ENG_STATUS_SYNCING
    b.eq    .Less_sync
    cmp     x0, #MAKO_ENG_STATUS_ACCEPTED
    b.eq    .Less_acc
    ADR_PAGE(x2, SYM(mako_eng_s_st_inv))
    ADD_PAGEOFF(x2, SYM(mako_eng_s_st_inv))
    str     x2, [x1]
    mov     x0, #9
    ret
.Less_val:
    ADR_PAGE(x2, SYM(mako_eng_s_st_val))
    ADD_PAGEOFF(x2, SYM(mako_eng_s_st_val))
    str     x2, [x1]
    mov     x0, #7
    ret
.Less_sync:
    ADR_PAGE(x2, SYM(mako_eng_s_st_sync))
    ADD_PAGEOFF(x2, SYM(mako_eng_s_st_sync))
    str     x2, [x1]
    mov     x0, #9
    ret
.Less_acc:
    ADR_PAGE(x2, SYM(mako_eng_s_st_acc))
    ADD_PAGEOFF(x2, SYM(mako_eng_s_st_acc))
    str     x2, [x1]
    mov     x0, #10
    ret
FN_END mako_exec_eng_status_str

/* 17b. i64 mako_exec_eng_write_payload_status(MakoJsonWriter *w, u64 status,
 *                                             const u8 *lvh_opt, const u8 *verr_opt,
 *                                             u64 verr_len) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_exec_eng_write_payload_status
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* st_ptr=[sp,#64] */
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* status (0..4) */
    mov     x21, x2                         /* lvh_opt */
    mov     x22, x3                         /* verr_opt */
    mov     x23, x4                         /* verr_len */
    ADR_PAGE(x1, SYM(mako_xeng_s_ps_open))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_ps_open))
    mov     x2, #10
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwps_ret
    mov     x0, x20
    add     x1, sp, #64
    bl      SYM(mako_exec_eng_status_str)
    mov     x2, x0
    mov     x0, x19
    ldr     x1, [sp, #64]
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_ps_lvh))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_ps_lvh))
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    cbz     x21, .Lwps_lvh_null
    mov     x1, x21
    bl      SYM(mako_oprpc_write_b256)
    b       .Lwps_ve
.Lwps_lvh_null:
    ADR_PAGE(x1, SYM(mako_eng_s_null))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
.Lwps_ve:
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_ps_ve))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_ps_ve))
    mov     x2, #19
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    cbz     x22, .Lwps_ve_null
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_json_w_str)
    b       .Lwps_end
.Lwps_ve_null:
    ADR_PAGE(x1, SYM(mako_eng_s_null))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
.Lwps_end:
    cbnz    x0, .Lwps_ret
    mov     x0, x19
    mov     x1, #125                        /* '}' */
    bl      SYM(mako_json_w_byte)
.Lwps_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_write_payload_status

/* 18. i64 mako_exec_eng_write_fcu_result(MakoJsonWriter *w, u64 status,
 *                                        const u8 *lvh_opt, const u8 *verr_opt,
 *                                        u64 verr_len, u64 has_pid, u64 pid)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_exec_eng_write_fcu_result
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* status */
    mov     x21, x2                         /* lvh_opt */
    mov     x22, x3                         /* verr_opt */
    mov     x23, x5                         /* has_pid */
    mov     x24, x6                         /* pid */
    str     x4, [sp, #64]                   /* verr_len */
    ADR_PAGE(x1, SYM(mako_xeng_s_fcu_open))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_fcu_open))
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    ldr     x4, [sp, #64]
    cbnz    x0, .Lwfr_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_exec_eng_write_payload_status)
    cbnz    x0, .Lwfr_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_fcu_pid))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_fcu_pid))
    mov     x2, #13
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwfr_ret
    mov     x0, x19
    cbz     x23, .Lwfr_null
    mov     x1, x24
    bl      SYM(mako_eng_w_b64)
    b       .Lwfr_close
.Lwfr_null:
    ADR_PAGE(x1, SYM(mako_eng_s_null))
    ADD_PAGEOFF(x1, SYM(mako_eng_s_null))
    mov     x2, #4
    bl      SYM(mako_json_w_raw)
.Lwfr_close:
    cbnz    x0, .Lwfr_ret
    mov     x0, x19
    mov     x1, #125
    bl      SYM(mako_json_w_byte)
.Lwfr_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_exec_eng_write_fcu_result

/* 19. void mako_exec_eng_job_to_ep(EngineExecPayload *ep, const MakoEngineJob *job,
 *                                  const Slice *slices_base).
 * Converts a cached MakoEngineJob into EngineExecPayload for mako_eng_w_exec_payload. */
FN_BEGIN mako_exec_eng_job_to_ep
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                         /* ep */
    mov     x20, x1                         /* job */
    mov     x21, x2                         /* slices_base */
    mov     x1, #ENGP_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, x19, #ENGP_PARENT_HASH
    add     x1, x20, #(ENGJOB_HDR + HDR_PARENT_HASH)
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGP_FEE_RECIPIENT
    add     x1, x20, #(ENGJOB_HDR + HDR_BENEFICIARY)
    bl      SYM(mako_db_copy20)
    add     x0, x19, #ENGP_STATE_ROOT
    add     x1, x20, #(ENGJOB_HDR + HDR_STATE_ROOT)
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGP_RECEIPTS_ROOT
    add     x1, x20, #(ENGJOB_HDR + HDR_RECEIPTS_ROOT)
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGP_LOGS_BLOOM
    add     x1, x20, #(ENGJOB_HDR + HDR_BLOOM)
    mov     x2, #BLOOM_SIZE
    bl      SYM(mako_http_copy_bytes)
    add     x0, x19, #ENGP_PREV_RANDAO
    add     x1, x20, #(ENGJOB_HDR + HDR_MIX_HASH)
    bl      SYM(mako_db_copy32)
    ldr     x1, [x20, #(ENGJOB_HDR + HDR_BASE_FEE)]
    str     x1, [x19, #ENGP_BASE_FEE]
    add     x0, x19, #ENGP_BLOCK_HASH
    add     x1, x20, #ENGJOB_BLOCK_HASH
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGP_WITHDRAWALS_ROOT
    add     x1, x20, #(ENGJOB_HDR + HDR_WITHDRAWALS_ROOT)
    bl      SYM(mako_db_copy32)
    add     x0, x19, #ENGP_BEACON_ROOT
    add     x1, x20, #(ENGJOB_HDR + HDR_BEACON_ROOT)
    bl      SYM(mako_db_copy32)
    ldr     x1, [x20, #(ENGJOB_HDR + HDR_NUMBER)]
    ldr     x2, [x20, #(ENGJOB_HDR + HDR_GAS_LIMIT)]
    str     x1, [x19, #ENGP_BLOCK_NUMBER]
    str     x2, [x19, #ENGP_GAS_LIMIT]
    ldr     x1, [x20, #(ENGJOB_HDR + HDR_GAS_USED)]
    ldr     x2, [x20, #(ENGJOB_HDR + HDR_TIMESTAMP)]
    str     x1, [x19, #ENGP_GAS_USED]
    str     x2, [x19, #ENGP_TIMESTAMP]
    ldr     x1, [x20, #(ENGJOB_HDR + HDR_BLOB_GAS_USED)]
    ldr     x2, [x20, #(ENGJOB_HDR + HDR_EXCESS_BLOB_GAS)]
    str     x1, [x19, #ENGP_BLOB_GAS_USED]
    str     x2, [x19, #ENGP_EXCESS_BLOB_GAS]
    ldr     x1, [x20, #(ENGJOB_HDR + HDR_EXTRA_DATA)]
    ldr     x2, [x20, #(ENGJOB_HDR + HDR_EXTRA_DATA + 8)]
    str     x1, [x19, #ENGP_EXTRA_PTR]
    str     x2, [x19, #ENGP_EXTRA_LEN]
    ldr     x1, [x20, #ENGJOB_TX_OFF]
    ldr     x2, [x20, #ENGJOB_TX_COUNT]
    lsl     x1, x1, #4
    add     x1, x21, x1
    str     x1, [x19, #ENGP_TXS_PTR]
    str     x2, [x19, #ENGP_TX_COUNT]
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_exec_eng_job_to_ep

/* 20. i64 mako_exec_eng_write_get_payload(MakoJsonWriter *w, u64 ver,
 *                                         const MakoEngineJob *job,
 *                                         const Slice *slices_base)
 *       -> MAKO_OK or MAKO_ERR_BOUNDS. Emits GetPayloadV3/V4 JSON result object. */
FN_BEGIN mako_exec_eng_write_get_payload
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #656                    /* [sp,#0..623]=ep, [sp,#624..655]=bv_u256 */
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* ver (3 or 4) */
    mov     x21, x2                         /* job */
    mov     x22, x3                         /* slices_base */
    mov     x0, sp
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_exec_eng_job_to_ep)
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_gp_open))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_gp_open))
    mov     x2, #20
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwgp_ret
    mov     x0, x19
    mov     x1, x20
    mov     x2, sp
    bl      SYM(mako_eng_w_exec_payload)
    cbnz    x0, .Lwgp_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_gp_bv))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_gp_bv))
    mov     x2, #14
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwgp_ret
    ldr     x1, [x21, #ENGJOB_BLOCK_VALUE]
    add     x8, sp, #624
    stp     x1, xzr, [x8]
    stp     xzr, xzr, [x8, #16]
    mov     x0, x19
    add     x1, sp, #624
    bl      SYM(mako_eng_w_u256_qty)
    cbnz    x0, .Lwgp_ret
    mov     x0, x19
    cmp     x20, #MAKO_ENG_API_V4
    b.eq    .Lwgp_v4
    ADR_PAGE(x1, SYM(mako_xeng_s_gp_tail3))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_gp_tail3))
    mov     x2, #87
    b       .Lwgp_tail
.Lwgp_v4:
    ADR_PAGE(x1, SYM(mako_xeng_s_gp_tail4))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_gp_tail4))
    mov     x2, #110
.Lwgp_tail:
    bl      SYM(mako_json_w_raw)
.Lwgp_ret:
    add     sp, sp, #656
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_exec_eng_write_get_payload

/* 21. u64 mako_exec_eng_err_msg(i64 code, const u8 **ptr_out) -> msg_len (0 if non-Engine). */
FN_BEGIN mako_exec_eng_err_msg
    movz    x3, #38001
    neg     x3, x3
    cmp     x0, x3
    b.eq    .Leem_unk
    sub     x3, x3, #1                      /* -38002 */
    cmp     x0, x3
    b.eq    .Leem_fcu
    sub     x3, x3, #1                      /* -38003 */
    cmp     x0, x3
    b.eq    .Leem_att
    sub     x3, x3, #1                      /* -38004 */
    cmp     x0, x3
    b.eq    .Leem_big
    sub     x3, x3, #1                      /* -38005 */
    cmp     x0, x3
    b.eq    .Leem_frk
    mov     x0, #0
    ret
.Leem_unk:
    ADR_PAGE(x2, SYM(mako_xeng_s_em_unk))
    ADD_PAGEOFF(x2, SYM(mako_xeng_s_em_unk))
    str     x2, [x1]
    mov     x0, #15
    ret
.Leem_fcu:
    ADR_PAGE(x2, SYM(mako_xeng_s_em_fcu))
    ADD_PAGEOFF(x2, SYM(mako_xeng_s_em_fcu))
    str     x2, [x1]
    mov     x0, #24
    ret
.Leem_att:
    ADR_PAGE(x2, SYM(mako_xeng_s_em_att))
    ADD_PAGEOFF(x2, SYM(mako_xeng_s_em_att))
    str     x2, [x1]
    mov     x0, #26
    ret
.Leem_big:
    ADR_PAGE(x2, SYM(mako_xeng_s_em_big))
    ADD_PAGEOFF(x2, SYM(mako_xeng_s_em_big))
    str     x2, [x1]
    mov     x0, #17
    ret
.Leem_frk:
    ADR_PAGE(x2, SYM(mako_xeng_s_em_frk))
    ADD_PAGEOFF(x2, SYM(mako_xeng_s_em_frk))
    str     x2, [x1]
    mov     x0, #16
    ret
FN_END mako_exec_eng_err_msg

/* 22. i64 mako_exec_eng_write_rpc_err(MakoJsonWriter *w, const u8 *id_raw, u64 id_len,
 *                                     i64 code) -> MAKO_OK or MAKO_ERR_BOUNDS.
 * Emits Engine API error codes (-38001..-38005) or delegates standard codes to rpc.S. */
FN_BEGIN mako_exec_eng_write_rpc_err
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* msg_ptr=[sp,#64], dec_buf=[sp,#72..103] (32B) */
    mov     x19, x0                         /* w */
    mov     x20, x1                         /* id_raw */
    mov     x21, x2                         /* id_len */
    mov     x22, x3                         /* code */
    mov     x0, x22
    add     x1, sp, #64
    bl      SYM(mako_exec_eng_err_msg)
    cbnz    x0, .Lwre_eng
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_rpc_write_error)
    b       .Lwre_ret
.Lwre_eng:
    mov     x23, x0                         /* msg_len */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_rpc_write_id_pfx)
    cbnz    x0, .Lwre_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_err_mid))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_err_mid))
    mov     x2, #17
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwre_ret
    mov     x0, x22
    add     x1, sp, #72
    mov     x2, #32
    bl      SYM(mako_i64_to_dec)
    tbnz    x0, #63, .Lwre_ret
    mov     x2, x0
    mov     x0, x19
    add     x1, sp, #72
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwre_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_err_msg))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_err_msg))
    mov     x2, #11
    bl      SYM(mako_json_w_raw)
    cbnz    x0, .Lwre_ret
    mov     x0, x19
    ldr     x1, [sp, #64]
    mov     x2, x23
    bl      SYM(mako_json_w_str)
    cbnz    x0, .Lwre_ret
    mov     x0, x19
    ADR_PAGE(x1, SYM(mako_xeng_s_err_end))
    ADD_PAGEOFF(x1, SYM(mako_xeng_s_err_end))
    mov     x2, #2
    bl      SYM(mako_json_w_raw)
.Lwre_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_exec_eng_write_rpc_err
