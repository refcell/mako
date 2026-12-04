/* OP Stack safe/unsafe PayloadAttributes consolidation comparator (Bedrock..Jovian).
 * Mirrors base-ref/crates/consensus/engine/src/attributes.rs with zero heap allocation
 * and zero .rodata so all Z3 machine-code proofs execute cleanly in QF_BV/AUFBV. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* u64 mako_eng_is_empty_root(const u8 h[32]) -> 1 iff h == EMPTY_ROOT_HASH, else 0.
 * EMPTY_ROOT_HASH = 56e81f171bcc55a6 ff8345e692c0f86e 5b48e01b996cadc0 01622fb5e363b421. */
FN_BEGIN mako_eng_is_empty_root
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    movz    x5, #0xe856
    movk    x5, #0x171f, lsl #16
    movk    x5, #0xcc1b, lsl #32
    movk    x5, #0xa655, lsl #48
    eor     x1, x1, x5
    movz    x6, #0x83ff
    movk    x6, #0xe645, lsl #16
    movk    x6, #0xc092, lsl #32
    movk    x6, #0x6ef8, lsl #48
    eor     x2, x2, x6
    orr     x1, x1, x2
    movz    x5, #0x485b
    movk    x5, #0x1be0, lsl #16
    movk    x5, #0x6c99, lsl #32
    movk    x5, #0xc0ad, lsl #48
    eor     x3, x3, x5
    orr     x1, x1, x3
    movz    x6, #0x6201
    movk    x6, #0xb52f, lsl #16
    movk    x6, #0x63e3, lsl #32
    movk    x6, #0x21b4, lsl #48
    eor     x4, x4, x6
    orr     x1, x1, x4
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_eng_is_empty_root

/* u64 mako_eng_check_txs(const EngineTxSlice *atxs, u64 acnt,
 *                        const EngineTxSlice *btxs, u64 bcnt)
 *   -> MAKO_ATTR_MATCH_OK (0), MISMATCH_TX_LEN (4), or MISMATCH_TX_CONTENT (5). */
FN_BEGIN mako_eng_check_txs
    cmp     x1, x3
    b.ne    .Lect_len
    cmp     x1, #MAKO_ENG_MAX_TXS
    b.hi    .Lect_len
    cbz     x1, .Lect_zero
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* atxs */
    mov     x20, x1                         /* count */
    mov     x21, x2                         /* btxs */
    mov     x22, #0                         /* i */
.Lect_loop:
    cmp     x22, x20
    b.hs    .Lect_ok
    add     x4, x19, x22, lsl #4
    add     x5, x21, x22, lsl #4
    ldp     x0, x2, [x4, #0]                /* a_ptr, a_len */
    ldp     x1, x3, [x5, #0]                /* b_ptr, b_len */
    cmp     x2, x3
    b.ne    .Lect_bad
    mov     x23, #MAKO_ENG_MAX_DATA_LEN
    cmp     x2, x23
    b.hi    .Lect_bad
    bl      SYM(mako_json_bytes_eq)
    cbz     x0, .Lect_bad
    add     x22, x22, #1
    b       .Lect_loop
.Lect_ok:
    mov     x0, #MAKO_ATTR_MATCH_OK
    b       .Lect_ret
.Lect_bad:
    mov     x0, #MAKO_ATTR_MISMATCH_TX_CONTENT
.Lect_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lect_zero:
    mov     x0, #MAKO_ATTR_MATCH_OK
    ret
.Lect_len:
    mov     x0, #MAKO_ATTR_MISMATCH_TX_LEN
    ret
FN_END mako_eng_check_txs

/* u64 mako_eng_check_withdrawals(const RollupConfig *cfg, const EnginePayloadAttrs *attrs,
 *                                const MakoHeader *hdr, u64 blk_w_state)
 *   -> MAKO_ATTR_MATCH_OK or MAKO_ATTR_MISMATCH_WITHDRAWALS_*.
 * blk_w_state: 0 = None, 1 = Some([]), 2 = Some(non-empty). */
FN_BEGIN mako_eng_check_withdrawals
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* attrs */
    mov     x21, x2                         /* hdr */
    mov     x22, x3                         /* blk_w_state */
    mov     x1, #MAKO_FORK_CANYON
    ldr     x2, [x21, #HDR_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lecw_canyon
    ldr     x1, [x20, #ENGATTR_FLAGS]
    tst     x1, #MAKO_ATTR_HAS_WITHDRAWALS
    b.ne    .Lecw_bedrock
    mov     x0, #MAKO_ATTR_MATCH_OK
    b       .Lecw_ret
.Lecw_canyon:
    ldr     x1, [x20, #ENGATTR_FLAGS]
    tst     x1, #MAKO_ATTR_HAS_WITHDRAWALS
    b.eq    .Lecw_bad_canyon
    cmp     x22, #1                         /* must be Some([]) */
    b.ne    .Lecw_bad_canyon
    mov     x0, x19
    mov     x1, #MAKO_FORK_ISTHMUS
    ldr     x2, [x21, #HDR_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lecw_isthmus
    ldr     x1, [x21, #HDR_FLAGS]
    tst     x1, #HDR_FLAG_WITHDRAWALS
    b.eq    .Lecw_bad_hash
    add     x0, x21, #HDR_WITHDRAWALS_ROOT
    bl      SYM(mako_eng_is_empty_root)
    cbz     x0, .Lecw_bad_hash
    mov     x0, #MAKO_ATTR_MATCH_OK
    b       .Lecw_ret
.Lecw_isthmus:
    ldr     x1, [x21, #HDR_FLAGS]
    tst     x1, #HDR_FLAG_WITHDRAWALS
    b.eq    .Lecw_bad_isthmus
    mov     x0, #MAKO_ATTR_MATCH_OK
    b       .Lecw_ret
.Lecw_bedrock:
    mov     x0, #MAKO_ATTR_MISMATCH_WITHDRAWALS_BEDROCK
    b       .Lecw_ret
.Lecw_bad_canyon:
    mov     x0, #MAKO_ATTR_MISMATCH_WITHDRAWALS_CANYON
    b       .Lecw_ret
.Lecw_bad_hash:
    mov     x0, #MAKO_ATTR_MISMATCH_WITHDRAWALS_EMPTY_HASH
    b       .Lecw_ret
.Lecw_bad_isthmus:
    mov     x0, #MAKO_ATTR_MISMATCH_WITHDRAWALS_ISTHMUS
.Lecw_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_eng_check_withdrawals

/* (u64 status, u64 denom, u64 elastic) mako_eng_decode_attr_eip1559(
 *     const RollupConfig *cfg, u64 packed_params).
 * Unpacks denom=hi32, elastic=lo32; (0,0) substitutes Canyon defaults; one-zero is invalid. */
FN_BEGIN mako_eng_decode_attr_eip1559
    lsr     x3, x1, #32                     /* ad = denom */
    and     x4, x1, #0xffffffff             /* ae = elastic */
    orr     x5, x3, x4
    cbz     x5, .Ldae_def
    cbz     x3, .Ldae_bad
    cbz     x4, .Ldae_bad
    mov     x0, #MAKO_ATTR_MATCH_OK
    mov     x1, x3
    mov     x2, x4
    ret
.Ldae_def:
    ldr     w1, [x0, #RCFG_EIP1559_DENOM_CANYON]
    ldr     w2, [x0, #RCFG_EIP1559_ELASTIC]
    mov     x0, #MAKO_ATTR_MATCH_OK
    ret
.Ldae_bad:
    mov     x0, #MAKO_ATTR_MISMATCH_INVALID_EIP1559_COMBO
    mov     x1, #0
    mov     x2, #0
    ret
FN_END mako_eng_decode_attr_eip1559

/* u64 mako_eng_check_eip1559(const RollupConfig *cfg, const EnginePayloadAttrs *attrs,
 *                            const MakoHeader *hdr)
 *   -> MAKO_ATTR_MATCH_OK or MAKO_ATTR_MISMATCH_*. */
FN_BEGIN mako_eng_check_eip1559
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    /* [sp,#64]=bd (u32), [sp,#68]=be (u32), [sp,#72]=bmbf (u64). */
    mov     x19, x0                         /* cfg */
    mov     x20, x1                         /* attrs */
    mov     x21, x2                         /* hdr */
    ldr     x3, [x20, #ENGATTR_FLAGS]
    tst     x3, #MAKO_ATTR_HAS_EIP1559
    b.ne    .Lece_has_attr
    mov     x1, #MAKO_FORK_HOLOCENE
    ldr     x2, [x21, #HDR_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lece_miss_attr
    mov     x0, #MAKO_ATTR_MATCH_OK
    b       .Lece_ret
.Lece_has_attr:
    mov     x0, x19
    ldr     x1, [x20, #ENGATTR_EIP1559_PARAMS]
    bl      SYM(mako_eng_decode_attr_eip1559)
    cbnz    x0, .Lece_ret
    mov     x22, x1                         /* ad */
    mov     x23, x2                         /* ae */
    mov     x0, x19
    mov     x1, #MAKO_FORK_JOVIAN
    ldr     x2, [x21, #HDR_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    mov     x24, x0                         /* is_jovian */
    cbnz    x24, .Lece_jovian
    mov     x0, x19
    mov     x1, #MAKO_FORK_HOLOCENE
    ldr     x2, [x21, #HDR_TIMESTAMP]
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lece_miss_blk
    add     x0, sp, #64
    add     x1, sp, #68
    ldp     x2, x3, [x21, #HDR_EXTRA_DATA]
    bl      SYM(mako_holocene_extra_decode)
    b       .Lece_chk_dec
.Lece_jovian:
    add     x0, sp, #64
    add     x1, sp, #68
    add     x2, sp, #72
    ldp     x3, x4, [x21, #HDR_EXTRA_DATA]
    bl      SYM(mako_jovian_extra_decode)
.Lece_chk_dec:
    cbz     x0, .Lece_cmp_params
    cmp     x0, #MAKO_ERR_BOUNDS
    b.eq    .Lece_miss_blk
    mov     x0, #MAKO_ATTR_MISMATCH_EXTRA_DATA_VER
    b       .Lece_ret
.Lece_cmp_params:
    ldr     w1, [sp, #64]                   /* bd */
    ldr     w2, [sp, #68]                   /* be */
    cmp     x22, x1
    b.ne    .Lece_bad_params
    cmp     x23, x2
    b.ne    .Lece_bad_params
    cbz     x24, .Lece_ok
    ldr     x3, [x20, #ENGATTR_FLAGS]
    tst     x3, #MAKO_ATTR_HAS_MIN_BASE_FEE
    b.eq    .Lece_miss_mbf
    ldr     x4, [x20, #ENGATTR_MIN_BASE_FEE]
    ldr     x5, [sp, #72]
    cmp     x4, x5
    b.ne    .Lece_bad_mbf
.Lece_ok:
    mov     x0, #MAKO_ATTR_MATCH_OK
    b       .Lece_ret
.Lece_miss_attr:
    mov     x0, #MAKO_ATTR_MISMATCH_MISSING_ATTR_EIP1559
    b       .Lece_ret
.Lece_miss_blk:
    mov     x0, #MAKO_ATTR_MISMATCH_MISSING_BLK_EIP1559
    b       .Lece_ret
.Lece_bad_params:
    mov     x0, #MAKO_ATTR_MISMATCH_EIP1559_PARAMS
    b       .Lece_ret
.Lece_miss_mbf:
    mov     x0, #MAKO_ATTR_MISMATCH_MISSING_ATTR_MIN_BF
    b       .Lece_ret
.Lece_bad_mbf:
    mov     x0, #MAKO_ATTR_MISMATCH_MIN_BASE_FEE
.Lece_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_eng_check_eip1559

/* u64 mako_engine_consolidate_attrs(const RollupConfig *cfg, const u8 parent_hash[32],
 *                                   const EnginePayloadAttrs *attrs, const MakoHeader *hdr,
 *                                   const EngineTxSlice *blk_txs, u64 blk_tx_count,
 *                                   u64 blk_w_state)
 *   -> MAKO_ATTR_MATCH_OK (0) or MAKO_ATTR_MISMATCH_* (1..19).
 * Full AttributesMatch::check comparing derived attributes against candidate unsafe L2 block. */
FN_BEGIN mako_engine_consolidate_attrs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, xzr, [sp, #64]
    mov     x19, x0                         /* cfg */
    mov     x20, x2                         /* attrs */
    mov     x21, x3                         /* hdr */
    mov     x22, x4                         /* blk_txs */
    mov     x23, x5                         /* blk_tx_count */
    mov     x24, x6                         /* blk_w_state */
    /* 1. Parent hash. */
    mov     x0, x1
    add     x1, x21, #HDR_PARENT_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Leca_parent
    /* 2. Timestamp. */
    ldr     x0, [x20, #ENGATTR_TIMESTAMP]
    ldr     x1, [x21, #HDR_TIMESTAMP]
    cmp     x0, x1
    b.ne    .Leca_ts
    /* 3. PrevRandao == mix_hash. */
    add     x0, x20, #ENGATTR_PREV_RANDAO
    add     x1, x21, #HDR_MIX_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Leca_randao
    /* 4. Transactions list exact equality. */
    ldp     x0, x1, [x20, #ENGATTR_TXS_PTR]
    mov     x2, x22
    mov     x3, x23
    bl      SYM(mako_eng_check_txs)
    cbnz    x0, .Leca_ret
    /* 5. Gas limit. */
    ldr     x0, [x20, #ENGATTR_GAS_LIMIT]
    ldr     x1, [x21, #HDR_GAS_LIMIT]
    cmp     x0, x1
    b.ne    .Leca_gas
    /* 6. Withdrawals (Bedrock / Canyon / Isthmus). */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x24
    bl      SYM(mako_eng_check_withdrawals)
    cbnz    x0, .Leca_ret
    /* 7. Parent beacon block root option equality. */
    ldr     x0, [x20, #ENGATTR_FLAGS]
    ubfx    x0, x0, #7, #1                  /* bit 7 = MAKO_ATTR_HAS_BEACON_ROOT (128) */
    ldr     x1, [x21, #HDR_FLAGS]
    ubfx    x1, x1, #4, #1                  /* bit 4 = HDR_FLAG_BEACON_ROOT (16) */
    cmp     x0, x1
    b.ne    .Leca_beacon
    cbz     x0, .Leca_fee
    add     x0, x20, #ENGATTR_BEACON_ROOT
    add     x1, x21, #HDR_BEACON_ROOT
    bl      SYM(mako_u256_eq)
    cbz     x0, .Leca_beacon
.Leca_fee:
    /* 8. Fee recipient == beneficiary. */
    add     x0, x20, #ENGATTR_FEE_RECIPIENT
    add     x1, x21, #HDR_BENEFICIARY
    bl      SYM(mako_attrb_addr20_eq)
    cbz     x0, .Leca_bad_fee
    /* 9. Holocene / Jovian EIP-1559 extra_data & min_base_fee. */
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_eng_check_eip1559)
    b       .Leca_ret
.Leca_parent:
    mov     x0, #MAKO_ATTR_MISMATCH_PARENT_HASH
    b       .Leca_ret
.Leca_ts:
    mov     x0, #MAKO_ATTR_MISMATCH_TIMESTAMP
    b       .Leca_ret
.Leca_randao:
    mov     x0, #MAKO_ATTR_MISMATCH_PREV_RANDAO
    b       .Leca_ret
.Leca_gas:
    mov     x0, #MAKO_ATTR_MISMATCH_GAS_LIMIT
    b       .Leca_ret
.Leca_beacon:
    mov     x0, #MAKO_ATTR_MISMATCH_BEACON_ROOT
    b       .Leca_ret
.Leca_bad_fee:
    mov     x0, #MAKO_ATTR_MISMATCH_FEE_RECIPIENT
.Leca_ret:
    ldp     x25, xzr, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_engine_consolidate_attrs

/* i64 mako_engine_consolidate_step(EngineDriver *eng, const L2BlockInfo *cand,
 *                                  u64 match_rc, u64 is_last_in_span)
 *   -> MAKO_CONSOL_ACT_TRANSIENT (0), MAKO_CONSOL_ACT_SEND_FCU (1),
 *      MAKO_CONSOL_ACT_BUILD (2), or MAKO_ERR_INVALID.
 * Promotes safe head on match and defers FCU until last block in span; falls back on mismatch. */
FN_BEGIN mako_engine_consolidate_step
    cbnz    x2, .Lecs_build
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x3                         /* is_last_in_span */
    bl      SYM(mako_engine_promote_safe)
    tbnz    x0, #63, .Lecs_ret
    cmp     x19, #0
    cset    x0, ne                          /* 1 = SEND_FCU if last, 0 = TRANSIENT */
.Lecs_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lecs_build:
    mov     x0, #MAKO_CONSOL_ACT_BUILD
    ret
FN_END mako_engine_consolidate_step
