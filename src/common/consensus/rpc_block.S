/* Base RPC Block, Log, Transaction, GenesisInfo & Engine Payload V1..V5 / Envelope codecs.
 * Pure AArch64 assembly matching base/base rpc-types & rpc-types-engine specifications. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.balign 8
.Lrpcb_top_keys:
    .quad 0x426b636f72646562        /* [0]  "bedrockB" (bedrockBlock, len 12) */
    .quad 0x6874696c6f676572        /* [8]  "regolith" (regolithTime, len 12) */
    .quad 0x69546e6f796e6163        /* [16] "canyonTi" (canyonTime,   len 10) */
    .quad 0x54656e6f746f6365        /* [24] "ecotoneT" (ecotoneTime,  len 11) */
    .quad 0x6d695464726f6a66        /* [32] "fjordTim" (fjordTime,    len  9) */
    .quad 0x546574696e617267        /* [40] "graniteT" (graniteTime,  len 11) */
    .quad 0x656e65636f6c6f68        /* [48] "holocene" (holoceneTime, len 12) */
    .quad 0x5473756d68747369        /* [56] "isthmusT" (isthmusTime,  len 11) */
    .quad 0x69546e6169766f6a        /* [64] "jovianTi" (jovianTime,   len 10) */
.Lrpcb_alias_w:
    .word 0x6c757a61                /* [0]  "azul" */
    .word 0x79726562                /* [4]  "bery" */
    .word 0x696e6564                /* [8]  "deni" */
    .word 0x61626f63                /* [12] "coba" */
    .word 0x696e657a                /* [16] "zeni" */
    .word 0x75747566                /* [20] "futu" */
    .word 0x72657665                /* [24] "ever" */
    .word 0x74736572                /* [28] "rest" */

.text

/* 1. i64 mako_rpcb_ts_ms_consistent(u64 ts_sec, u64 ts_ms, u64 has_ts_ms)
 * Validates sub-second millisecond RPC timestamp matches seconds field: ts_ms / 1000 == ts_sec. */
FN_BEGIN mako_rpcb_ts_ms_consistent
    cbz     x2, .Ltmc_ok
    mov     x3, #1000
    udiv    x4, x1, x3
    cmp     x4, x0
    b.ne    .Ltmc_inv
.Ltmc_ok:
    mov     x0, #MAKO_OK
    ret
.Ltmc_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rpcb_ts_ms_consistent

/* 2. i64 mako_rpcb_header_meta_from_hdr(MakoRpcHeaderMeta *out, const MakoHeader *hdr,
 *                                       u64 ts_ms, u64 has_ts_ms)
 * Extracts BaseHeaderResponse metadata from MakoHeader and validates optional timestampMs. */
FN_BEGIN mako_rpcb_header_meta_from_hdr
    ldr     x4, [x1, #HDR_TIMESTAMP]
    cbz     x3, .Lhmf_store
    mov     x5, #1000
    udiv    x6, x2, x5
    cmp     x6, x4
    b.ne    .Lhmf_inv
.Lhmf_store:
    ldr     x5, [x1, #HDR_NUMBER]
    ldr     x6, [x1, #HDR_GAS_LIMIT]
    ldr     x7, [x1, #HDR_GAS_USED]
    ldr     x8, [x1, #HDR_FLAGS]
    mov     x9, #0
    cbz     x3, .Lhmf_no_ms
    mov     x9, #MAKO_RPCB_HM_HAS_TS_MS
    b       .Lhmf_ms_set
.Lhmf_no_ms:
    mov     x2, #0
.Lhmf_ms_set:
    tst     x8, #HDR_FLAG_BASE_FEE
    b.eq    .Lhmf_f_wd
    orr     x9, x9, #MAKO_RPCB_HM_HAS_BASE_FEE
.Lhmf_f_wd:
    tst     x8, #HDR_FLAG_WITHDRAWALS
    b.eq    .Lhmf_f_bc
    orr     x9, x9, #MAKO_RPCB_HM_HAS_WD_ROOT
.Lhmf_f_bc:
    tst     x8, #HDR_FLAG_BEACON_ROOT
    b.eq    .Lhmf_f_rq
    orr     x9, x9, #MAKO_RPCB_HM_HAS_BEACON
.Lhmf_f_rq:
    tst     x8, #HDR_FLAG_REQUESTS_HASH
    b.eq    .Lhmf_write
    orr     x9, x9, #MAKO_RPCB_HM_HAS_REQS
.Lhmf_write:
    str     x5, [x0, #RPCB_HM_NUMBER]
    str     x4, [x0, #RPCB_HM_TIMESTAMP]
    str     x2, [x0, #RPCB_HM_TIMESTAMP_MS]
    str     x6, [x0, #RPCB_HM_GAS_LIMIT]
    str     x7, [x0, #RPCB_HM_GAS_USED]
    str     x9, [x0, #RPCB_HM_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lhmf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rpcb_header_meta_from_hdr

/* 3. i64 mako_rpcb_log_meta_init(MakoRpcLogMeta *out, u64 blk_num, u64 tx_idx, u64 log_idx,
 *                                u64 ts_sec, u64 ts_ms, u64 flags)
 * Initializes BaseLogResponse metadata; rejects unknown flag bits or inconsistent ts_ms. */
FN_BEGIN mako_rpcb_log_meta_init
    tst     x6, #~0x3f
    b.ne    .Llmi_inv
    tst     x6, #MAKO_RPCB_LM_HAS_TS_MS
    b.eq    .Llmi_norm
    tst     x6, #MAKO_RPCB_LM_HAS_TS
    b.eq    .Llmi_inv
    mov     x7, #1000
    udiv    x8, x5, x7
    cmp     x8, x4
    b.ne    .Llmi_inv
.Llmi_norm:
    tst     x6, #MAKO_RPCB_LM_HAS_BLOCK_NUM
    csel    x1, x1, xzr, ne
    tst     x6, #MAKO_RPCB_LM_HAS_TX_IDX
    csel    x2, x2, xzr, ne
    tst     x6, #MAKO_RPCB_LM_HAS_LOG_IDX
    csel    x3, x3, xzr, ne
    tst     x6, #MAKO_RPCB_LM_HAS_TS
    csel    x4, x4, xzr, ne
    tst     x6, #MAKO_RPCB_LM_HAS_TS_MS
    csel    x5, x5, xzr, ne
    str     x1, [x0, #RPCB_LM_BLOCK_NUM]
    str     x2, [x0, #RPCB_LM_TX_IDX]
    str     x3, [x0, #RPCB_LM_LOG_IDX]
    str     x4, [x0, #RPCB_LM_BLOCK_TS]
    str     x5, [x0, #RPCB_LM_BLOCK_TS_MS]
    str     x6, [x0, #RPCB_LM_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Llmi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rpcb_log_meta_init

/* 4. u64 mako_rpcb_tx_effective_gas_price(u64 tx_type, u64 max_fee, u64 max_prio,
 *                                         u64 base_fee, u64 has_base_fee)
 * Exact Base RPC Transaction::from_transaction effective_gas_price rule:
 * Deposit -> 0; no base_fee -> max_fee; max_fee < base_fee -> base_fee;
 * else base_fee + min(max_prio, max_fee - base_fee). */
FN_BEGIN mako_rpcb_tx_effective_gas_price
    cmp     x0, #MAKO_TX_DEPOSIT
    b.eq    .Ltegp_zero
    cbz     x4, .Ltegp_max
    cmp     x1, x3
    b.lo    .Ltegp_base
    sub     x5, x1, x3
    cmp     x2, x5
    csel    x5, x2, x5, lo
    add     x0, x3, x5
    ret
.Ltegp_zero:
    mov     x0, #0
    ret
.Ltegp_max:
    mov     x0, x1
    ret
.Ltegp_base:
    mov     x0, x3
    ret
FN_END mako_rpcb_tx_effective_gas_price

/* 5. u64 mako_rpcb_tx_serde_flags(u64 tx_type, u64 tx_flags)
 * Computes TransactionSerdeHelper emission bitmask (MAKO_RPCB_SER_*):
 * EMIT_FROM (!deposit), EMIT_HASH (0x79 BaseTx), EMIT_GAS_PRICE (eff && !inner_gp),
 * EMIT_DEP_NONCE/DEP_VER (deposit only), EMIT_TS_MS. */
FN_BEGIN mako_rpcb_tx_serde_flags
    mov     x2, #0
    cmp     x0, #MAKO_TX_DEPOSIT
    b.eq    .Ltsf_is_dep
    orr     x2, x2, #MAKO_RPCB_SER_EMIT_FROM
    cmp     x0, #MAKO_TX_BASE_AA
    b.ne    .Ltsf_gp
    orr     x2, x2, #MAKO_RPCB_SER_EMIT_HASH
    b       .Ltsf_gp
.Ltsf_is_dep:
    tst     x1, #MAKO_RPCB_TX_HAS_DEP_NONCE
    b.eq    .Ltsf_dep_ver
    orr     x2, x2, #MAKO_RPCB_SER_EMIT_DEP_NONCE
.Ltsf_dep_ver:
    tst     x1, #MAKO_RPCB_TX_HAS_DEP_VER
    b.eq    .Ltsf_gp
    orr     x2, x2, #MAKO_RPCB_SER_EMIT_DEP_VER
.Ltsf_gp:
    tst     x1, #MAKO_RPCB_TX_HAS_EFF_PRICE
    b.eq    .Ltsf_tsms
    tst     x1, #MAKO_RPCB_TX_INNER_GAS_PRICE
    b.ne    .Ltsf_tsms
    orr     x2, x2, #MAKO_RPCB_SER_EMIT_GAS_PRICE
.Ltsf_tsms:
    tst     x1, #MAKO_RPCB_TX_HAS_TS_MS
    b.eq    .Ltsf_done
    orr     x2, x2, #MAKO_RPCB_SER_EMIT_TS_MS
.Ltsf_done:
    mov     x0, x2
    ret
FN_END mako_rpcb_tx_serde_flags

/* 6. i64 mako_rpcb_tx_validate_serde(const MakoRpcTxMeta *meta)
 * Validates TransactionSerdeHelper invariants: valid Base tx_type, non-deposit has from,
 * deposit effective_gas_price == 0, optional blockTimestampMs consistent with blockTimestamp. */
FN_BEGIN mako_rpcb_tx_validate_serde
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0

    ldr     x0, [x19, #RPCB_TX_TYPE]
    bl      SYM(mako_sc_tx_type_is_base_valid)
    cbz     x0, .Ltvs_inv

    ldr     x1, [x19, #RPCB_TX_TYPE]
    ldr     x2, [x19, #RPCB_TX_FLAGS]
    cmp     x1, #MAKO_TX_DEPOSIT
    b.eq    .Ltvs_dep
    tst     x2, #MAKO_RPCB_TX_HAS_FROM
    b.eq    .Ltvs_inv
    b       .Ltvs_ts
.Ltvs_dep:
    ldr     x3, [x19, #RPCB_TX_EFF_GAS_PRICE]
    cbnz    x3, .Ltvs_inv
.Ltvs_ts:
    tst     x2, #MAKO_RPCB_TX_HAS_TS_MS
    b.eq    .Ltvs_ok
    tst     x2, #MAKO_RPCB_TX_HAS_TS
    b.eq    .Ltvs_inv
    ldr     x3, [x19, #RPCB_TX_BLOCK_TS]
    ldr     x4, [x19, #RPCB_TX_BLOCK_TS_MS]
    mov     x5, #1000
    udiv    x6, x4, x5
    cmp     x6, x3
    b.ne    .Ltvs_inv
.Ltvs_ok:
    mov     x0, #MAKO_OK
    b       .Ltvs_ret
.Ltvs_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ltvs_ret:
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_rpcb_tx_validate_serde

/* 7. i64 mako_rpcb_gen_top_key_idx(const u8 *key, u64 len)
 * Maps GenesisInfo camelCase top-level keys (bedrockBlock..jovianTime) -> 0..8 or NOT_FOUND. */
FN_BEGIN mako_rpcb_gen_top_key_idx
    cmp     x1, #9
    b.lo    .Lgtk_nf
    cmp     x1, #12
    b.hi    .Lgtk_nf
    ADR_PAGE(x4, .Lrpcb_top_keys)
    ADD_PAGEOFF(x4, .Lrpcb_top_keys)
    ldr     x2, [x0, #0]
    movz    w5, #0x6954
    movk    w5, #0x656d, lsl #16    /* "Time" = 0x656d6954 */
    cmp     x1, #9
    b.eq    .Lgtk_9
    cmp     x1, #10
    b.eq    .Lgtk_10
    cmp     x1, #11
    b.eq    .Lgtk_11
    /* len == 12 */
    ldr     w3, [x0, #8]
    cmp     w3, w5
    b.eq    .Lgtk_12_time
    movz    w6, #0x6f6c
    movk    w6, #0x6b63, lsl #16    /* "lock" = 0x6b636f6c */
    cmp     w3, w6
    b.ne    .Lgtk_nf
    ldr     x6, [x4, #0]            /* bedrockBlock */
    cmp     x2, x6
    b.ne    .Lgtk_nf
    mov     x0, #0
    ret
.Lgtk_12_time:
    ldr     x6, [x4, #8]            /* regolithTime */
    cmp     x2, x6
    b.ne    .Lgtk_12_hol
    mov     x0, #1
    ret
.Lgtk_12_hol:
    ldr     x6, [x4, #48]           /* holoceneTime */
    cmp     x2, x6
    b.ne    .Lgtk_nf
    mov     x0, #6
    ret
.Lgtk_9:
    ldrb    w3, [x0, #8]
    cmp     w3, #0x65               /* 'e' */
    b.ne    .Lgtk_nf
    ldr     x6, [x4, #32]           /* fjordTime */
    cmp     x2, x6
    b.ne    .Lgtk_nf
    mov     x0, #4
    ret
.Lgtk_10:
    ldrh    w3, [x0, #8]
    movz    w6, #0x656d             /* "me" */
    cmp     w3, w6
    b.ne    .Lgtk_nf
    ldr     x6, [x4, #16]           /* canyonTime */
    cmp     x2, x6
    b.ne    .Lgtk_10_jov
    mov     x0, #2
    ret
.Lgtk_10_jov:
    ldr     x6, [x4, #64]           /* jovianTime */
    cmp     x2, x6
    b.ne    .Lgtk_nf
    mov     x0, #8
    ret
.Lgtk_11:
    ldr     w3, [x0, #7]
    cmp     w3, w5
    b.ne    .Lgtk_nf
    ldr     x6, [x4, #24]           /* ecotoneTime */
    cmp     x2, x6
    b.ne    .Lgtk_11_gr
    mov     x0, #3
    ret
.Lgtk_11_gr:
    ldr     x6, [x4, #40]           /* graniteTime */
    cmp     x2, x6
    b.ne    .Lgtk_11_is
    mov     x0, #5
    ret
.Lgtk_11_is:
    ldr     x6, [x4, #56]           /* isthmusTime */
    cmp     x2, x6
    b.ne    .Lgtk_nf
    mov     x0, #7
    ret
.Lgtk_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_rpcb_gen_top_key_idx

/* 8. i64 mako_rpcb_gen_upgrade_alias_idx(const u8 *key, u64 len)
 * Maps Base UpgradeInfo strict keys/aliases: azul|v1->9, beryl|v2->10, cobalt|v3->11,
 * denim->12, everest->13, zenith|future->14; unknown -> MAKO_ERR_NOT_FOUND. */
FN_BEGIN mako_rpcb_gen_upgrade_alias_idx
    ADR_PAGE(x5, .Lrpcb_alias_w)
    ADD_PAGEOFF(x5, .Lrpcb_alias_w)
    cmp     x1, #2
    b.eq    .Lgua_2
    cmp     x1, #4
    b.eq    .Lgua_4
    cmp     x1, #5
    b.eq    .Lgua_5
    cmp     x1, #6
    b.eq    .Lgua_6
    cmp     x1, #7
    b.eq    .Lgua_7
.Lgua_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
.Lgua_2:
    ldrb    w2, [x0, #0]
    cmp     w2, #0x76               /* 'v' */
    b.ne    .Lgua_nf
    ldrb    w3, [x0, #1]
    sub     w3, w3, #0x31           /* '1' -> 0, '2' -> 1, '3' -> 2 */
    cmp     w3, #2
    b.hi    .Lgua_nf
    add     x0, x3, #9
    ret
.Lgua_4:
    ldr     w2, [x0, #0]
    ldr     w3, [x5, #0]            /* "azul" */
    cmp     w2, w3
    b.ne    .Lgua_nf
    mov     x0, #9
    ret
.Lgua_5:
    ldr     w2, [x0, #0]
    ldrb    w4, [x0, #4]
    ldr     w3, [x5, #4]            /* "bery" */
    cmp     w2, w3
    b.ne    .Lgua_5_den
    cmp     w4, #0x6c               /* 'l' */
    b.ne    .Lgua_nf
    mov     x0, #10
    ret
.Lgua_5_den:
    ldr     w3, [x5, #8]            /* "deni" */
    cmp     w2, w3
    b.ne    .Lgua_nf
    cmp     w4, #0x6d               /* 'm' */
    b.ne    .Lgua_nf
    mov     x0, #12
    ret
.Lgua_6:
    ldr     w2, [x0, #0]
    ldrh    w4, [x0, #4]
    ldr     w3, [x5, #12]           /* "coba" */
    cmp     w2, w3
    b.ne    .Lgua_6_zen
    movz    w6, #0x746c             /* "lt" */
    cmp     w4, w6
    b.ne    .Lgua_nf
    mov     x0, #11
    ret
.Lgua_6_zen:
    ldr     w3, [x5, #16]           /* "zeni" */
    cmp     w2, w3
    b.ne    .Lgua_6_fut
    movz    w6, #0x6874             /* "th" */
    cmp     w4, w6
    b.eq    .Lgua_r14
    b       .Lgua_nf
.Lgua_6_fut:
    ldr     w3, [x5, #20]           /* "futu" */
    cmp     w2, w3
    b.ne    .Lgua_nf
    movz    w6, #0x6572             /* "re" */
    cmp     w4, w6
    b.ne    .Lgua_nf
.Lgua_r14:
    mov     x0, #14
    ret
.Lgua_7:
    ldr     w2, [x0, #0]
    ldr     w4, [x0, #3]
    ldr     w3, [x5, #24]           /* "ever" */
    cmp     w2, w3
    b.ne    .Lgua_nf
    ldr     w6, [x5, #28]           /* "rest" */
    cmp     w4, w6
    b.ne    .Lgua_nf
    mov     x0, #13
    ret
FN_END mako_rpcb_gen_upgrade_alias_idx

/* 9. i64 mako_rpcb_gen_info_init(MakoRpcGenInfo *gi)
 * Zero-initializes a MakoRpcGenInfo container (168 bytes). */
FN_BEGIN mako_rpcb_gen_info_init
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x1, #RPCB_GI_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_rpcb_gen_info_init

/* 10. i64 mako_rpcb_gen_info_set_time(MakoRpcGenInfo *gi, u64 idx, u64 val)
 * Records genesis upgrade timestamp/block at slot idx (0..14) and sets presence bit. */
FN_BEGIN mako_rpcb_gen_info_set_time
    cmp     x1, #MAKO_RPCB_GI_COUNT
    b.hs    .Lgst_inv
    add     x3, x0, #RPCB_GI_TIMES
    str     x2, [x3, x1, lsl #3]
    ldr     x4, [x0, #RPCB_GI_PRESENT]
    mov     x5, #1
    lsl     x5, x5, x1
    orr     x4, x4, x5
    str     x4, [x0, #RPCB_GI_PRESENT]
    mov     x0, #MAKO_OK
    ret
.Lgst_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rpcb_gen_info_set_time

/* 11. i64 mako_rpcb_gen_info_set_fee(MakoRpcGenInfo *gi, u64 elast, u64 denom,
 *                                    u64 canyon_denom, u64 fee_flags)
 * Stores optimism genesis FeeInfo fields; rejects unknown flags or values > u32::MAX. */
FN_BEGIN mako_rpcb_gen_info_set_fee
    tst     x4, #~0x0f
    b.ne    .Lgsf_inv
    lsr     x5, x1, #32
    lsr     x6, x2, #32
    lsr     x7, x3, #32
    orr     x5, x5, x6
    orr     x5, x5, x7
    cbnz    x5, .Lgsf_inv
    tst     x4, #MAKO_RPCB_GI_FEE_HAS_ELAST
    csel    x1, x1, xzr, ne
    tst     x4, #MAKO_RPCB_GI_FEE_HAS_DENOM
    csel    x2, x2, xzr, ne
    tst     x4, #MAKO_RPCB_GI_FEE_HAS_CANYON
    csel    x3, x3, xzr, ne
    orr     x4, x4, #MAKO_RPCB_GI_FEE_PRESENT
    str     w1, [x0, #RPCB_GI_FEE_ELAST]
    str     w2, [x0, #RPCB_GI_FEE_DENOM]
    str     w3, [x0, #RPCB_GI_FEE_CANYON]
    str     w4, [x0, #RPCB_GI_FEE_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lgsf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rpcb_gen_info_set_fee

/* 12. i64 mako_rpcb_gen_info_to_fee_params(MakoFeeParams *out, const MakoRpcGenInfo *gi)
 * Converts GenesisInfo's optimism FeeInfo block into canonical MakoFeeParams (32B).
 * Returns MAKO_ERR_NOT_FOUND when the optimism fee block is absent. */
FN_BEGIN mako_rpcb_gen_info_to_fee_params
    ldr     w2, [x1, #RPCB_GI_FEE_FLAGS]
    tst     w2, #MAKO_RPCB_GI_FEE_PRESENT
    b.eq    .Lgtf_nf
    ldr     w3, [x1, #RPCB_GI_FEE_ELAST]
    ldr     w4, [x1, #RPCB_GI_FEE_DENOM]
    ldr     w5, [x1, #RPCB_GI_FEE_CANYON]
    lsr     w6, w2, #1
    and     w6, w6, #7
    str     x4, [x0, #CCFG_FP_DENOM]
    str     x3, [x0, #CCFG_FP_ELAST]
    str     x5, [x0, #CCFG_FP_DENOM_CANYON]
    str     x6, [x0, #CCFG_FP_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lgtf_nf:
    mov     x0, #MAKO_ERR_NOT_FOUND
    ret
FN_END mako_rpcb_gen_info_to_fee_params

/* 13. i64 mako_rpcb_classify_payload_fields(u64 field_mask)
 * Exact BaseExecutionPayload JSON visitor version discriminator (V2..V4 or INVALID):
 * requires CORE+WITHDRAWALS, blobGasUsed <-> excessBlobGas paired, WD_ROOT only on V4. */
FN_BEGIN mako_rpcb_classify_payload_fields
    cmp     x0, #3                  /* CORE | WITHDRAWALS */
    b.eq    .Lcpf_v2
    cmp     x0, #15                 /* CORE | WITHDRAWALS | BLOB_GAS | EXCESS_BLOB */
    b.eq    .Lcpf_v3
    cmp     x0, #31                 /* V3 | WD_ROOT */
    b.eq    .Lcpf_v4
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lcpf_v2:
    mov     x0, #MAKO_RPCB_PV_V2
    ret
.Lcpf_v3:
    mov     x0, #MAKO_RPCB_PV_V3
    ret
.Lcpf_v4:
    mov     x0, #MAKO_RPCB_PV_V4
    ret
FN_END mako_rpcb_classify_payload_fields

/* 14. u64 mako_rpcb_payload_ver_from_hdr(u64 hdr_flags)
 * Exact BaseExecutionPayload::from_block_unchecked version selector (1..4). */
FN_BEGIN mako_rpcb_payload_ver_from_hdr
    tst     x0, #HDR_FLAG_WITHDRAWALS
    b.eq    .Lpvh_v1
    tst     x0, #HDR_FLAG_BEACON_ROOT
    b.eq    .Lpvh_v2
    tst     x0, #HDR_FLAG_REQUESTS_HASH
    b.eq    .Lpvh_v3
    mov     x0, #MAKO_RPCB_PV_V4
    ret
.Lpvh_v1:
    mov     x0, #MAKO_RPCB_PV_V1
    ret
.Lpvh_v2:
    mov     x0, #MAKO_RPCB_PV_V2
    ret
.Lpvh_v3:
    mov     x0, #MAKO_RPCB_PV_V3
    ret
FN_END mako_rpcb_payload_ver_from_hdr

/* 15. u64 mako_rpcb_validate_payload_with_sidecar(u64 version, u64 wd_count, u64 has_blob_tx,
 *                                                 const MakoPayloadSidecar *sidecar,
 *                                                 u64 blob_hash_cnt)
 * Exact BaseExecutionPayload::try_into_block_with_sidecar validator -> MAKO_RPCB_PERR_*. */
FN_BEGIN mako_rpcb_validate_payload_with_sidecar
    cmp     x0, #MAKO_RPCB_PV_V1
    b.lo    .Lvps_badv
    cmp     x0, #MAKO_RPCB_PV_V4
    b.hi    .Lvps_badv
    cmp     x0, #MAKO_RPCB_PV_V2
    b.lo    .Lvps_sc
    cbnz    x1, .Lvps_wd
    cmp     x0, #MAKO_RPCB_PV_V3
    b.lo    .Lvps_sc
    cbnz    x2, .Lvps_btx
.Lvps_sc:
    ldr     x5, [x3, #SC_KIND]
    cmp     x5, #MAKO_SC_SIDECAR_V4
    b.hi    .Lvps_badv
    cbz     x5, .Lvps_ok
    cbnz    x4, .Lvps_bh
    cmp     x5, #MAKO_SC_SIDECAR_V4
    b.ne    .Lvps_ok
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    add     x0, x3, #SC_REQUESTS_HASH
    bl      SYM(mako_is_empty_requests_hash)
    ldp     x29, x30, [sp], #16
    cbz     x0, .Lvps_badreq
.Lvps_ok:
    mov     x0, #MAKO_RPCB_PERR_OK
    ret
.Lvps_badv:
    mov     x0, #MAKO_RPCB_PERR_BAD_VERSION
    ret
.Lvps_wd:
    mov     x0, #MAKO_RPCB_PERR_NONEMPTY_WD
    ret
.Lvps_btx:
    mov     x0, #MAKO_RPCB_PERR_BLOB_TX
    ret
.Lvps_bh:
    mov     x0, #MAKO_RPCB_PERR_NONEMPTY_BLOBS
    ret
.Lvps_badreq:
    mov     x0, #MAKO_RPCB_PERR_BAD_REQ_HASH
    ret
FN_END mako_rpcb_validate_payload_with_sidecar

/* 16. i64 mako_rpcb_payload_ssz_env_len(u64 version, u64 payload_ssz_len)
 * Computes BaseExecutionPayloadEnvelope::ssz_append byte length:
 * V1/V2 -> payload_ssz_len; V3/V4 -> 32 + payload_ssz_len. Rejects invalid version/bounds. */
FN_BEGIN mako_rpcb_payload_ssz_env_len
    cmp     x0, #MAKO_RPCB_PV_V1
    b.lo    .Lsel_inv
    cmp     x0, #MAKO_RPCB_PV_V4
    b.hi    .Lsel_inv
    movz    x2, #0x00a0, lsl #16    /* MAKO_SC_MAX_DECOMP_ENV = 10 MiB */
    cmp     x1, x2
    b.hi    .Lsel_bnd
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_sc_version_fixed_len)
    cmp     x20, x0
    b.lo    .Lsel_bnd_pop
    cmp     x19, #MAKO_RPCB_PV_V2
    b.ls    .Lsel_v12
    add     x0, x20, #32
    b       .Lsel_ret
.Lsel_v12:
    mov     x0, x20
.Lsel_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lsel_bnd_pop:
    mov     x0, #MAKO_ERR_BOUNDS
    b       .Lsel_ret
.Lsel_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lsel_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rpcb_payload_ssz_env_len

/* 17. i64 mako_rpcb_payload_env_decode_ssz(MakoRpcEnvSummary *out, const u8 *buf, u64 len)
 * Exact BaseExecutionPayloadEnvelope::from_ssz_bytes: splits 32B beacon root (None if zero)
 * + payload SSZ slice and computes PayloadHash = SHA-256(buf[0..len]). */
FN_BEGIN mako_rpcb_payload_env_decode_ssz
    cmp     x2, #32
    b.lo    .Lped_bnd
    movz    x3, #0x00a0, lsl #16    /* 10 MiB cap */
    cmp     x2, x3
    b.hi    .Lped_bnd
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

    mov     x0, x19
    mov     x1, #RPCB_ENV_SIZE
    bl      SYM(mako_bytes_zero)

    ldp     x3, x4, [x20, #0]
    ldp     x5, x6, [x20, #16]
    orr     x7, x3, x4
    orr     x8, x5, x6
    orr     x7, x7, x8
    mov     x9, #MAKO_RPCB_ENV_HAS_PHASH
    cbz     x7, .Lped_zero_root
    stp     x3, x4, [x19, #RPCB_ENV_BEACON_ROOT]
    stp     x5, x6, [x19, #(RPCB_ENV_BEACON_ROOT + 16)]
    orr     x9, x9, #MAKO_RPCB_ENV_HAS_BEACON
.Lped_zero_root:
    str     x9, [x19, #RPCB_ENV_FLAGS]
    mov     x3, #32
    sub     x4, x21, #32
    str     x3, [x19, #RPCB_ENV_SSZ_OFF]
    str     x4, [x19, #RPCB_ENV_SSZ_LEN]

    add     x0, x19, #RPCB_ENV_PAYLOAD_HASH
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_payload_hash_from_ssz)

    mov     x0, #MAKO_OK
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lped_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rpcb_payload_env_decode_ssz

/* 18. i64 mako_rpcb_net_env_decode(MakoRpcEnvSummary *out, u64 version,
 *                                  const u8 *decomp_buf, u64 decomp_len)
 * Exact NetworkPayloadEnvelope::decode_v1..v4 over decompressed bytes:
 * validates version, 10 MiB cap, prefix+fixed_len, sig v byte, extracts beacon root (V3/V4),
 * and computes PayloadHash = SHA-256(decomp_buf[65..]). */
FN_BEGIN mako_rpcb_net_env_decode
    cmp     x1, #MAKO_RPCB_PV_V1
    b.lo    .Lned_inv_leaf
    cmp     x1, #MAKO_RPCB_PV_V4
    b.hi    .Lned_inv_leaf
    movz    x4, #0x00a0, lsl #16    /* 10 MiB cap */
    cmp     x3, x4
    b.hi    .Lned_bnd_leaf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3

    mov     x0, x20
    bl      SYM(mako_sc_version_fixed_len)
    mov     x23, x0
    mov     x24, #MAKO_SC_V1_PREFIX
    cmp     x20, #MAKO_RPCB_PV_V2
    b.ls    .Lned_chk_len
    mov     x24, #MAKO_SC_V3_PREFIX
.Lned_chk_len:
    add     x4, x24, x23
    cmp     x22, x4
    b.lo    .Lned_bnd

    ldrb    w0, [x21, #64]
    bl      SYM(mako_sig_normalize_v)
    tbnz    x0, #63, .Lned_inv

    mov     x0, x19
    mov     x1, #RPCB_ENV_SIZE
    bl      SYM(mako_bytes_zero)

    str     x20, [x19, #RPCB_ENV_VERSION]
    str     x24, [x19, #RPCB_ENV_SSZ_OFF]
    sub     x4, x22, x24
    str     x4, [x19, #RPCB_ENV_SSZ_LEN]
    mov     x5, #(MAKO_RPCB_ENV_HAS_SIG | MAKO_RPCB_ENV_HAS_PHASH)
    cmp     x20, #MAKO_RPCB_PV_V2
    b.ls    .Lned_store_fl
    orr     x5, x5, #MAKO_RPCB_ENV_HAS_BEACON
    add     x0, x19, #RPCB_ENV_BEACON_ROOT
    add     x1, x21, #65
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    mov     x5, #(MAKO_RPCB_ENV_HAS_BEACON | MAKO_RPCB_ENV_HAS_SIG | MAKO_RPCB_ENV_HAS_PHASH)
.Lned_store_fl:
    str     x5, [x19, #RPCB_ENV_FLAGS]

    add     x0, x19, #RPCB_ENV_PAYLOAD_HASH
    add     x1, x21, #65
    sub     x2, x22, #65
    bl      SYM(mako_payload_hash_from_ssz)
    mov     x0, #MAKO_OK
    b       .Lned_ret
.Lned_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lned_ret
.Lned_bnd:
    mov     x0, #MAKO_ERR_BOUNDS
.Lned_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lned_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lned_bnd_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rpcb_net_env_decode

/* 19. i64 mako_rpcb_net_env_encode_hdr(u8 *out, u64 cap, u64 version, const u8 *sig65,
 *                                      const u8 *beacon_root, u64 has_beacon)
 * Exact NetworkPayloadEnvelope::encode_v1..v4 wire prefix writer:
 * writes 65B sig (with normalized parity byte) + optional 32B beacon_root (V3/V4). */
FN_BEGIN mako_rpcb_net_env_encode_hdr
    cmp     x2, #MAKO_RPCB_PV_V1
    b.lo    .Lneh_inv_leaf
    cmp     x2, #MAKO_RPCB_PV_V4
    b.hi    .Lneh_inv_leaf
    mov     x6, #MAKO_SC_V1_PREFIX
    cmp     x2, #MAKO_RPCB_PV_V2
    b.ls    .Lneh_chk_cap
    cbz     x5, .Lneh_inv_leaf
    mov     x6, #MAKO_SC_V3_PREFIX
.Lneh_chk_cap:
    cmp     x1, x6
    b.lo    .Lneh_bnd_leaf
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x6

    ldrb    w0, [x21, #64]
    bl      SYM(mako_sig_normalize_v)
    tbnz    x0, #63, .Lneh_inv
    mov     x24, x0

    mov     x0, x19
    mov     x1, x21
    mov     x2, #64
    bl      SYM(mako_bytes_copy)
    strb    w24, [x19, #64]

    cmp     x20, #MAKO_RPCB_PV_V2
    b.ls    .Lneh_ok
    add     x0, x19, #65
    mov     x1, x22
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
.Lneh_ok:
    mov     x0, x23
    b       .Lneh_ret
.Lneh_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lneh_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lneh_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lneh_bnd_leaf:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_rpcb_net_env_encode_hdr

/* 20. u64 mako_rpcb_env_v5_validate(const MakoRpcEnvSummary *env)
 * Validates BaseExecutionPayloadEnvelopeV5 Base invariants: wraps V4 payload, IS_V5 flag set,
 * empty BlobsBundleV2 (blob_count == 0), empty executionRequests (req_count == 0). */
FN_BEGIN mako_rpcb_env_v5_validate
    ldr     x1, [x0, #RPCB_ENV_VERSION]
    cmp     x1, #MAKO_RPCB_PV_V4
    b.ne    .Lev5_badv
    ldr     x2, [x0, #RPCB_ENV_FLAGS]
    tst     x2, #MAKO_RPCB_ENV_IS_V5
    b.eq    .Lev5_bade
    ldr     x3, [x0, #RPCB_ENV_BLOB_COUNT]
    cbnz    x3, .Lev5_blobs
    ldr     x4, [x0, #RPCB_ENV_REQ_COUNT]
    cbnz    x4, .Lev5_reqs
    mov     x0, #MAKO_RPCB_PERR_OK
    ret
.Lev5_badv:
    mov     x0, #MAKO_RPCB_PERR_BAD_VERSION
    ret
.Lev5_bade:
    mov     x0, #MAKO_RPCB_PERR_BAD_ENVELOPE
    ret
.Lev5_blobs:
    mov     x0, #MAKO_RPCB_PERR_NONEMPTY_BLOBS
    ret
.Lev5_reqs:
    mov     x0, #MAKO_RPCB_PERR_NONEMPTY_REQS
    ret
FN_END mako_rpcb_env_v5_validate

/* 21. u64 mako_rpcb_hdr_base_fee_sat_u64(const U256 *base_fee)
 * Exact BaseExecutionPayload::saturated_base_fee_per_gas: U256.saturating_to::<u64>(). */
FN_BEGIN mako_rpcb_hdr_base_fee_sat_u64
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    orr     x2, x2, x3
    orr     x2, x2, x4
    cmp     x2, #0
    csinv   x0, x1, xzr, eq
    ret
FN_END mako_rpcb_hdr_base_fee_sat_u64

/* 22. i64 mako_rpcb_payload_apply_sidecar_hdr(MakoHeader *hdr, const MakoPayloadSidecar *sc)
 * Exact into_block_with_sidecar_raw header enrichment: sets/clears parent_beacon_block_root
 * and requests_hash (requiring EMPTY_REQUESTS_HASH on V4). */
FN_BEGIN mako_rpcb_payload_apply_sidecar_hdr
    ldr     x2, [x1, #SC_KIND]
    cmp     x2, #MAKO_SC_SIDECAR_V4
    b.hi    .Lpash_inv_leaf
    cbnz    x2, .Lpash_nonempty
    ldr     x3, [x0, #HDR_FLAGS]
    and     x3, x3, #~(HDR_FLAG_BEACON_ROOT | HDR_FLAG_REQUESTS_HASH)
    str     x3, [x0, #HDR_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lpash_nonempty:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cmp     x21, #MAKO_SC_SIDECAR_V4
    b.ne    .Lpash_v3
    add     x0, x20, #SC_REQUESTS_HASH
    bl      SYM(mako_is_empty_requests_hash)
    cbz     x0, .Lpash_inv
    add     x0, x19, #HDR_BEACON_ROOT
    add     x1, x20, #SC_BEACON_ROOT
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    add     x0, x19, #HDR_REQUESTS_HASH
    add     x1, x20, #SC_REQUESTS_HASH
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    ldr     x3, [x19, #HDR_FLAGS]
    orr     x3, x3, #(HDR_FLAG_BEACON_ROOT | HDR_FLAG_REQUESTS_HASH)
    str     x3, [x19, #HDR_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lpash_ret
.Lpash_v3:
    add     x0, x19, #HDR_BEACON_ROOT
    add     x1, x20, #SC_BEACON_ROOT
    mov     x2, #32
    bl      SYM(mako_bytes_copy)
    ldr     x3, [x19, #HDR_FLAGS]
    orr     x3, x3, #HDR_FLAG_BEACON_ROOT
    and     x3, x3, #~HDR_FLAG_REQUESTS_HASH
    str     x3, [x19, #HDR_FLAGS]
    mov     x0, #MAKO_OK
    b       .Lpash_ret
.Lpash_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lpash_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lpash_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rpcb_payload_apply_sidecar_hdr

/* 23. i64 mako_rpcb_payload_v4_set_wd_root(MakoHeader *hdr, const u8 wd_root[32])
 * Exact BaseExecutionPayloadV4::into_block_raw withdrawals_root override. */
FN_BEGIN mako_rpcb_payload_v4_set_wd_root
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    stp     x2, x3, [x0, #HDR_WITHDRAWALS_ROOT]
    stp     x4, x5, [x0, #(HDR_WITHDRAWALS_ROOT + 16)]
    ldr     x6, [x0, #HDR_FLAGS]
    orr     x6, x6, #HDR_FLAG_WITHDRAWALS
    str     x6, [x0, #HDR_FLAGS]
    mov     x0, #MAKO_OK
    ret
FN_END mako_rpcb_payload_v4_set_wd_root

/* 24. i64 mako_rpcb_pattr_extra_mode(u64 has_eip1559_params, u64 has_min_base_fee)
 * Exact BasePayloadAttributes Holocene/Jovian extraData mode & error guard:
 * (0,0)->PRE_HOLOCENE, (1,0)->HOLOCENE, (1,1)->JOVIAN, (0,1)->INVALID (NoEIP1559Params). */
FN_BEGIN mako_rpcb_pattr_extra_mode
    cbz     x0, .Lpem_no_1559
    cbz     x1, .Lpem_hol
    mov     x0, #MAKO_RPCB_PATTR_JOVIAN
    ret
.Lpem_hol:
    mov     x0, #MAKO_RPCB_PATTR_HOLOCENE
    ret
.Lpem_no_1559:
    cbnz    x1, .Lpem_inv
    mov     x0, #MAKO_RPCB_PATTR_PRE_HOLOCENE
    ret
.Lpem_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_rpcb_pattr_extra_mode
