/* OP Stack & Base StatefulAttributesBuilder: L1 epoch validation, SystemConfig receipt updates,
 * Denim scaling & BaseTimeUpdateTx, L1BlockInfo, user deposits, hardfork upgrades, and batch tx
 * assembly into EnginePayloadAttrs in pure AArch64 assembly (zero heap, zero .rodata). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "../consensus.inc"

.text

/* void mako_attrb_copy_syscfg(SystemConfig *dst, const SystemConfig *src). */
FN_BEGIN mako_attrb_copy_syscfg
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_l1info_copy64)
    add     x0, x19, #64
    add     x1, x20, #64
    bl      SYM(mako_l1info_copy64)
    ldp     x2, x3, [x20, #128]
    ldp     x4, x5, [x20, #144]
    mov     x6, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    stp     x2, x3, [x6, #128]
    stp     x4, x5, [x6, #144]
    ret
FN_END mako_attrb_copy_syscfg

/* void mako_attrb_copy_l2info(L2BlockInfo *dst, const L2BlockInfo *src). */
FN_BEGIN mako_attrb_copy_l2info
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_l1info_copy64)
    add     x0, x19, #64
    add     x1, x20, #64
    bl      SYM(mako_l1info_copy64)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_attrb_copy_l2info

/* void mako_attrb_init(AttrBuilder *b, const RollupConfig *cfg, const SystemConfig *genesis_sc,
 *                      u64 prague_time, u64 osaka_time). */
FN_BEGIN mako_attrb_init
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x3
    mov     x22, x4
    add     x0, x19, #ATTRB_SYSCFG
    mov     x1, x2
    bl      SYM(mako_attrb_copy_syscfg)
    mov     x0, x19
    mov     x1, x20
    mov     x3, x21
    mov     x4, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    str     x1, [x0, #ATTRB_CFG]
    str     xzr, [x0, #ATTRB_HAS_CACHE]
    stp     x3, x4, [x0, #ATTRB_PRAGUE_TIME]
    ret
FN_END mako_attrb_init

/* void mako_attrb_set_state(AttrBuilder *b, const SystemConfig *sc, const L2BlockInfo *parent). */
FN_BEGIN mako_attrb_set_state
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x2
    add     x0, x19, #ATTRB_SYSCFG
    bl      SYM(mako_attrb_copy_syscfg)
    add     x0, x19, #ATTRB_PARENT
    mov     x1, x20
    bl      SYM(mako_attrb_copy_l2info)
    mov     x2, #1
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    str     x2, [x0, #ATTRB_HAS_CACHE]
    ret
FN_END mako_attrb_set_state

/* void mako_attrb_arena_init(AttrArena *a, EngineTxSlice *txs, u64 tx_cap, u8 *buf, u64 cap). */
FN_BEGIN mako_attrb_arena_init
    stp     x1, xzr, [x0, #ATRA_TXS]
    stp     x2, x3, [x0, #ATRA_TX_CAP]
    stp     xzr, x4, [x0, #ATRA_USED]
    ret
FN_END mako_attrb_arena_init

/* i64 mako_attrb_arena_push_slice(AttrArena *a, const u8 *tx_ptr, u64 tx_len) -> 0 or -14. */
FN_BEGIN mako_attrb_arena_push_slice
    ldp     x3, x4, [x0, #ATRA_TXS]         /* txs, tx_count */
    ldr     x5, [x0, #ATRA_TX_CAP]
    cmp     x4, x5
    b.hs    .Laps_full
    cmp     x4, #MAKO_ENG_MAX_TXS
    b.hs    .Laps_full
    lsl     x6, x4, #4
    add     x7, x3, x6
    stp     x1, x2, [x7, #ENGTX_PTR]
    add     x4, x4, #1
    str     x4, [x0, #ATRA_TX_COUNT]
    mov     x0, #MAKO_OK
    ret
.Laps_full:
    mov     x0, #MAKO_ERR_FULL
    ret
FN_END mako_attrb_arena_push_slice

/* i64 mako_attrb_arena_commit(AttrArena *a, u64 written_len) -> MAKO_OK, -14, or -4. */
FN_BEGIN mako_attrb_arena_commit
    ldp     x2, x3, [x0, #ATRA_TXS]         /* txs, tx_count */
    ldp     x4, x5, [x0, #ATRA_TX_CAP]      /* tx_cap, buf */
    ldp     x6, x7, [x0, #ATRA_USED]        /* used, cap */
    cmp     x3, x4
    b.hs    .Lac_full
    cmp     x3, #MAKO_ENG_MAX_TXS
    b.hs    .Lac_full
    cmp     x6, x7
    b.hi    .Lac_bounds
    sub     x8, x7, x6
    cmp     x1, x8
    b.hi    .Lac_bounds
    add     x9, x5, x6                      /* tx_ptr = buf + used */
    lsl     x10, x3, #4
    add     x11, x2, x10
    stp     x9, x1, [x11, #ENGTX_PTR]
    add     x3, x3, #1
    add     x6, x6, x1
    str     x3, [x0, #ATRA_TX_COUNT]
    str     x6, [x0, #ATRA_USED]
    mov     x0, #MAKO_OK
    ret
.Lac_full:
    mov     x0, #MAKO_ERR_FULL
    ret
.Lac_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_attrb_arena_commit

/* (u64 scaled_gas, u64 scaled_denom) mako_attrb_denim_scale(u64 gas_limit, u64 denom_u32).
 * Pure register-to-register QF_BV leaf: gas /= 10, denom = sat_mul_u32(denom, 10). */
FN_BEGIN mako_attrb_denim_scale
    mov     x2, #MAKO_DENIM_GAS_SCALE
    udiv    x0, x0, x2
    mov     x3, #0xffffffff
    and     x1, x1, x3
    mul     x1, x1, x2
    cmp     x1, x3
    csel    x1, x3, x1, hi
    ret
FN_END mako_attrb_denim_scale

/* u64 mako_attrb_blob_sched_id(u64 l1_ts, u64 prague_time, u64 osaka_time) -> 0|1|2.
 * Selects Osaka (2), Prague (1), or Cancun (0) EIP-4844 blob schedule; -1 means unscheduled. */
FN_BEGIN mako_attrb_blob_sched_id
    cmn     x2, #1
    b.eq    .Lbsi_prague
    cmp     x0, x2
    b.lo    .Lbsi_prague
    mov     x0, #MAKO_BLOB_SCHED_OSAKA
    ret
.Lbsi_prague:
    cmn     x1, #1
    b.eq    .Lbsi_cancun
    cmp     x0, x1
    b.lo    .Lbsi_cancun
    mov     x0, #MAKO_BLOB_SCHED_PRAGUE
    ret
.Lbsi_cancun:
    mov     x0, #MAKO_BLOB_SCHED_CANCUN
    ret
FN_END mako_attrb_blob_sched_id

/* u64 mako_attrb_select_l1info_variant(const RollupConfig *cfg, u64 parent_ts, u64 target_ts).
 * Bedrock until post-Ecotone-activation, then Ecotone / Isthmus / Jovian (post-activation). */
FN_BEGIN mako_attrb_select_l1info_variant
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x1, #MAKO_FORK_ECOTONE
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lslv_bedrock
    mov     x0, x19
    mov     x1, #MAKO_FORK_ECOTONE
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lslv_bedrock
    mov     x0, x19
    mov     x1, #MAKO_FORK_JOVIAN
    mov     x2, x21
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lslv_chk_ist
    mov     x0, x19
    mov     x1, #MAKO_FORK_JOVIAN
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lslv_jovian
.Lslv_chk_ist:
    mov     x0, x19
    mov     x1, #MAKO_FORK_ISTHMUS
    mov     x2, x21
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lslv_ecotone
    mov     x0, x19
    mov     x1, #MAKO_FORK_ISTHMUS
    mov     x2, x20
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lslv_isthmus
.Lslv_ecotone:
    mov     x0, #MAKO_L1INFO_ECOTONE
    b       .Lslv_ret
.Lslv_isthmus:
    mov     x0, #MAKO_L1INFO_ISTHMUS
    b       .Lslv_ret
.Lslv_jovian:
    mov     x0, #MAKO_L1INFO_JOVIAN
    b       .Lslv_ret
.Lslv_bedrock:
    mov     x0, #MAKO_L1INFO_BEDROCK
.Lslv_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_attrb_select_l1info_variant

/* i64 mako_attrb_fill_l1info_ecotone(L1BlockInfoData *out, const AttrBuilder *b,
 *                                    const SystemConfig *sc, const MakoHeader *l1_hdr,
 *                                    u64 variant) -> MAKO_OK or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_attrb_fill_l1info_ecotone
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64..#95] = U256 blob_fee scratch (32B). */
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* b */
    mov     x21, x2                         /* sc */
    mov     x22, x3                         /* l1_hdr */
    mov     x23, x4                         /* variant */

    ldr     x5, [x22, #HDR_FLAGS]
    tst     x5, #HDR_FLAG_EXCESS_BLOB
    b.eq    .Lfie_def_fee
    ldr     x0, [x22, #HDR_TIMESTAMP]
    ldp     x1, x2, [x20, #ATTRB_PRAGUE_TIME]
    bl      SYM(mako_attrb_blob_sched_id)
    bl      SYM(mako_eip4844_blob_params)
    mov     x1, x0
    add     x0, sp, #64
    ldr     x2, [x22, #HDR_EXCESS_BLOB_GAS]
    bl      SYM(mako_eip4844_calc_blob_fee)
    cbnz    x0, .Lfie_ovf
    ldp     x4, x5, [sp, #64]               /* w0=lo, w1=hi */
    ldp     x6, x7, [sp, #80]               /* w2, w3 */
    orr     x6, x6, x7
    cbnz    x6, .Lfie_ovf
    b       .Lfie_store
.Lfie_def_fee:
    mov     x4, #1
    mov     x5, #0
.Lfie_store:
    /* Hoist sc reads and restore stack BEFORE writing out. */
    ldrb    w6, [x21, #SYSCFG_SCALAR]
    ldr     w7, [x21, #(SYSCFG_SCALAR + 24)]
    ldr     w8, [x21, #(SYSCFG_SCALAR + 28)]
    rev     x7, x7
    lsr     x7, x7, #32
    rev     x8, x8
    lsr     x8, x8, #32
    cmp     w6, #1
    csel    w7, w7, wzr, eq
    ldr     w9, [x21, #SYSCFG_FLAGS]
    ldr     w10, [x21, #SYSCFG_OP_FEE_SCALAR]
    ldr     x11, [x21, #SYSCFG_OP_FEE_CONST]
    ldrh    w12, [x21, #SYSCFG_DA_FOOTPRINT_SCALAR]
    tst     w9, #SYSCFG_FLAG_OP_FEE
    csel    w10, w10, wzr, ne
    csel    x11, x11, xzr, ne
    mov     w13, #MAKO_DA_FOOTPRINT_DEFAULT
    tst     w9, #SYSCFG_FLAG_DA_FOOTPRINT
    csel    w12, w12, wzr, ne
    cmp     w12, #0
    csel    w12, w13, w12, eq
    mov     x14, x19
    mov     x15, x23
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x5, x4, [x14, #L1INFO_BLOB_BASE_FEE_HI]
    str     w8, [x14, #L1INFO_BASE_FEE_SCALAR]
    str     w7, [x14, #L1INFO_BLOB_BASE_FEE_SCALAR]
    cmp     x15, #MAKO_L1INFO_ISTHMUS
    csel    w10, w10, wzr, hs
    csel    x11, x11, xzr, hs
    str     w10, [x14, #L1INFO_OP_FEE_SCALAR]
    str     x11, [x14, #L1INFO_OP_FEE_CONST]
    cmp     x15, #MAKO_L1INFO_JOVIAN
    csel    w12, w12, wzr, eq
    strh    w12, [x14, #L1INFO_DA_FOOTPRINT_SCALAR]
    mov     x0, #MAKO_OK
    ret
.Lfie_ovf:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_attrb_fill_l1info_ecotone

/* i64 mako_attrb_build_l1info(L1BlockInfoData *out, const AttrBuilder *b, const SystemConfig *sc,
 *                             const MakoHeader *l1_hdr, u64 seq_num, u64 parent_ts,
 *                             u64 target_ts) -> MAKO_OK or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_attrb_build_l1info
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* b */
    mov     x21, x2                         /* sc */
    mov     x22, x3                         /* l1_hdr */
    mov     x23, x4                         /* seq_num */
    ldr     x0, [x20, #ATTRB_CFG]
    mov     x1, x5
    mov     x2, x6
    bl      SYM(mako_attrb_select_l1info_variant)
    mov     x24, x0                         /* variant */

    add     x0, x19, #L1INFO_OVERHEAD
    add     x1, x21, #SYSCFG_OVERHEAD
    bl      SYM(mako_l1info_copy64)         /* overhead[32] + scalar[32] contiguous */

    /* Copy block_hash(32), batcher_addr(20), number, time, base_fee, seq_num, variant. */
    add     x14, x22, #HDR_HASH
    ldp     x2, x3, [x14, #0]
    ldp     x4, x5, [x14, #16]
    stp     x2, x3, [x19, #L1INFO_BLOCK_HASH]
    stp     x4, x5, [x19, #(L1INFO_BLOCK_HASH + 16)]
    ldp     x6, x7, [x21, #SYSCFG_BATCHER_ADDR]
    ldr     w8, [x21, #(SYSCFG_BATCHER_ADDR + 16)]
    stp     x6, x7, [x19, #L1INFO_BATCHER_ADDR]
    str     w8, [x19, #(L1INFO_BATCHER_ADDR + 16)]
    ldr     x9, [x22, #HDR_NUMBER]
    ldr     x10, [x22, #HDR_TIMESTAMP]
    ldr     x11, [x22, #HDR_FLAGS]
    ldr     x12, [x22, #HDR_BASE_FEE]
    tst     x11, #HDR_FLAG_BASE_FEE
    csel    x12, x12, xzr, ne
    stp     x9, x10, [x19, #L1INFO_NUMBER]
    stp     x12, x23, [x19, #L1INFO_BASE_FEE]
    strb    w24, [x19, #L1INFO_VARIANT]

    cbnz    x24, .Lbli_eco
    stp     xzr, xzr, [x19, #L1INFO_BLOB_BASE_FEE_HI]
    str     xzr, [x19, #L1INFO_OP_FEE_CONST]
    str     wzr, [x19, #L1INFO_BASE_FEE_SCALAR]
    str     wzr, [x19, #L1INFO_BLOB_BASE_FEE_SCALAR]
    str     wzr, [x19, #L1INFO_OP_FEE_SCALAR]
    strh    wzr, [x19, #L1INFO_DA_FOOTPRINT_SCALAR]
    mov     x0, #MAKO_OK
    b       .Lbli_ret
.Lbli_eco:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x24
    bl      SYM(mako_attrb_fill_l1info_ecotone)
.Lbli_ret:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_attrb_build_l1info

/* i64 mako_attrb_encode_basetime_tx(u8 *dst, u64 cap, u64 l2_block_num, u64 ms_part) -> 122 | <0.
 * Encodes canonical 122-byte Denim BaseTimeUpdateTx (0x7e deposit, domain 3, gas=1_000_000). */
FN_BEGIN mako_attrb_encode_basetime_tx
    cmp     x1, #MAKO_BASETIME_TX_LEN
    b.lo    .Lebt_bounds
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#63]=src_hash(32B), [sp,#64..#99]=cd(36B). */
    mov     x19, x0
    mov     x20, x2
    add     x0, sp, #64
    mov     x1, x3
    bl      SYM(mako_basetime_encode_calldata)
    tbnz    x0, #63, .Lebt_err
    add     x0, sp, #32
    mov     x1, x20
    bl      SYM(mako_source_hash_base_time)

    /* Hoist src_hash(32B) and cd(36B) and restore stack BEFORE writing dst. */
    ldp     x2, x3, [sp, #32]
    ldp     x4, x5, [sp, #48]
    ldp     x6, x7, [sp, #64]
    ldp     x8, x9, [sp, #80]
    ldr     w10, [sp, #96]
    mov     x0, x19
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112

    /* 0x7e, 0xf8, 0x77, 0xa0 || src_hash[32] */
    movz    w11, #0xf87e
    movk    w11, #0xa077, lsl #16
    str     w11, [x0, #0]
    add     x15, x0, #4
    stp     x2, x3, [x15, #0]
    stp     x4, x5, [x15, #16]
    /* 0x94 || DEPOSITOR_ACCOUNT (0xdead...0001) at +36..+56 */
    mov     w11, #0x94
    strb    w11, [x0, #36]
    movz    x12, #0xadde
    movk    x12, #0xadde, lsl #16
    movk    x12, #0xadde, lsl #32
    movk    x12, #0xadde, lsl #48
    add     x15, x0, #37
    stp     x12, x12, [x15, #0]
    movz    w13, #0xadde
    movk    w13, #0x0100, lsl #16
    str     w13, [x15, #16]
    /* 0x94 || BASE_TIME (0x4200...0030) at +57..+77 */
    strb    w11, [x0, #57]
    add     x15, x0, #58
    stp     xzr, xzr, [x15, #0]
    str     wzr, [x15, #16]
    mov     w12, #0x42
    strb    w12, [x15, #0]
    mov     w12, #0x30
    strb    w12, [x15, #19]
    /* mint(0x80), value(0x80), gas=1_000_000(0x83,0x0f,0x42,0x40), is_sys(0x80), 0xa4 */
    movz    x14, #0x8080
    movk    x14, #0x0f83, lsl #16
    movk    x14, #0x4042, lsl #32
    movk    x14, #0xa480, lsl #48
    add     x15, x0, #78
    str     x14, [x15, #0]
    /* calldata[36] at +86..+121 */
    stp     x6, x7, [x15, #8]
    stp     x8, x9, [x15, #24]
    str     w10, [x15, #40]
    mov     x0, #MAKO_BASETIME_TX_LEN
    ret
.Lebt_err:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
.Lebt_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_attrb_encode_basetime_tx

/* void mako_attrb_be32_to_u256(U256 *out, const u8 be32[32]).
 * Load-hoisted leaf converting 32-byte big-endian integer to LE 4-limb U256. */
FN_BEGIN mako_attrb_be32_to_u256
    ldp     x2, x3, [x1, #0]
    ldp     x4, x5, [x1, #16]
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    rev     x5, x5
    stp     x5, x4, [x0, #U256_W0]
    stp     x3, x2, [x0, #U256_W2]
    ret
FN_END mako_attrb_be32_to_u256

/* i64 mako_attrb_user_deposit_measure(const DepositLogView *dlog, U256 *out_mint,
 *                                     U256 *out_val) -> RLP list body_len or < 0.
 * Validates mint fits in u128 and data_len <= MAKO_ENG_MAX_DATA_LEN. */
FN_BEGIN mako_attrb_user_deposit_measure
    ldr     x3, [x0, #DLOG_DATA_LEN]
    movz    x4, #(MAKO_ENG_MAX_DATA_LEN & 0xffff)
    movk    x4, #(MAKO_ENG_MAX_DATA_LEN >> 16), lsl #16
    cmp     x3, x4
    b.hi    .Ludm_bounds
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* dlog */
    mov     x20, x1                         /* out_mint */
    mov     x21, x2                         /* out_val */
    mov     x0, x20
    add     x1, x19, #DLOG_MINT
    bl      SYM(mako_attrb_be32_to_u256)
    ldp     x3, x4, [x20, #U256_W2]
    orr     x3, x3, x4
    cbnz    x3, .Ludm_inv
    mov     x0, x21
    add     x1, x19, #DLOG_VALUE
    bl      SYM(mako_attrb_be32_to_u256)

    /* fixed: source_hash(33) + from(21) + to(1 or 21) + is_sys(1) = 56 or 76. */
    ldr     x3, [x19, #DLOG_IS_CREATION]
    mov     x22, #56
    mov     x4, #76
    cmp     x3, #0
    csel    x22, x4, x22, eq
    mov     x0, x20
    bl      SYM(mako_rlp_u256_len)
    add     x22, x22, x0
    mov     x0, x21
    bl      SYM(mako_rlp_u256_len)
    add     x22, x22, x0
    ldr     x0, [x19, #DLOG_GAS_LIMIT]
    bl      SYM(mako_rlp_u64_len)
    add     x22, x22, x0
    ldp     x0, x1, [x19, #DLOG_DATA_PTR]
    bl      SYM(mako_rlp_bytes_len)
    add     x0, x22, x0
    b       .Ludm_ret
.Ludm_inv:
    mov     x0, #MAKO_ERR_INVALID
.Ludm_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Ludm_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_attrb_user_deposit_measure

/* u64 mako_attrb_write_dep_addrs(u8 *dst, const u8 src_hash[32], const DepositLogView *dlog).
 * Load-hoisted leaf writing RLP source_hash(33) + from(21) + to(1|21) -> returns 55 or 75. */
FN_BEGIN mako_attrb_write_dep_addrs
    ldp     x3, x4, [x1, #0]
    ldp     x5, x6, [x1, #16]
    ldp     x7, x8, [x2, #DLOG_FROM]
    ldr     w9, [x2, #(DLOG_FROM + 16)]
    add     x10, x2, #DLOG_TO
    ldp     x11, x12, [x10, #0]
    ldr     w13, [x10, #16]
    ldr     x14, [x2, #DLOG_IS_CREATION]
    mov     w15, #0xa0
    strb    w15, [x0, #0]
    add     x16, x0, #1
    stp     x3, x4, [x16, #0]
    stp     x5, x6, [x16, #16]
    mov     w15, #0x94
    strb    w15, [x0, #33]
    add     x16, x0, #34
    stp     x7, x8, [x16, #0]
    str     w9, [x16, #16]
    cbnz    x14, .Lwda_create
    strb    w15, [x0, #54]
    add     x16, x0, #55
    stp     x11, x12, [x16, #0]
    str     w13, [x16, #16]
    mov     x0, #75
    ret
.Lwda_create:
    mov     w15, #0x80
    strb    w15, [x0, #54]
    mov     x0, #55
    ret
FN_END mako_attrb_write_dep_addrs

/* i64 mako_attrb_encode_user_deposit(u8 *dst, u64 cap, const u8 src_hash[32],
 *                                    const DepositLogView *dlog) -> total bytes or < 0. */
FN_BEGIN mako_attrb_encode_user_deposit
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    /* [sp,#80..#111]=mint(U256), [sp,#112..#143]=val(U256). */
    mov     x19, x0                         /* dst */
    mov     x20, x1                         /* cap */
    mov     x21, x2                         /* src_hash */
    mov     x22, x3                         /* dlog */
    mov     x0, x22
    add     x1, sp, #80
    add     x2, sp, #112
    bl      SYM(mako_attrb_user_deposit_measure)
    tbnz    x0, #63, .Leud_ret
    mov     x25, x0                         /* body_len */
    bl      SYM(mako_rlp_header_len)
    add     x26, x25, x0
    add     x26, x26, #1                    /* total = 1 + hdr_len + body_len */
    cmp     x20, x26
    b.lo    .Leud_bounds

    mov     w4, #MAKO_DEPOSIT_TX_TYPE
    strb    w4, [x19, #0]
    add     x23, x19, #1                    /* cursor ptr */
    sub     x24, x20, #1                    /* cursor rem */
    mov     x0, x23
    mov     x1, x24
    mov     x2, x25
    bl      SYM(mako_rlp_encode_list_header)
    tbnz    x0, #63, .Leud_ret
    add     x23, x23, x0
    sub     x24, x24, x0
    mov     x0, x23
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_attrb_write_dep_addrs)
    add     x23, x23, x0
    sub     x24, x24, x0
    mov     x0, x23
    mov     x1, x24
    add     x2, sp, #80
    bl      SYM(mako_rlp_encode_u256)
    tbnz    x0, #63, .Leud_ret
    add     x23, x23, x0
    sub     x24, x24, x0
    mov     x0, x23
    mov     x1, x24
    add     x2, sp, #112
    bl      SYM(mako_rlp_encode_u256)
    tbnz    x0, #63, .Leud_ret
    add     x23, x23, x0
    sub     x24, x24, x0
    mov     x0, x23
    mov     x1, x24
    ldr     x2, [x22, #DLOG_GAS_LIMIT]
    bl      SYM(mako_rlp_encode_u64)
    tbnz    x0, #63, .Leud_ret
    add     x23, x23, x0
    sub     x24, x24, x0
    mov     w4, #0x80
    strb    w4, [x23, #0]
    add     x23, x23, #1
    sub     x24, x24, #1
    mov     x0, x23
    mov     x1, x24
    ldp     x2, x3, [x22, #DLOG_DATA_PTR]
    bl      SYM(mako_rlp_encode_bytes)
    tbnz    x0, #63, .Leud_ret
    mov     x0, x26
    b       .Leud_ret
.Leud_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Leud_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_attrb_encode_user_deposit

/* u64 mako_attrb_addr20_eq(const u8 a[20], const u8 b[20]) -> 1 iff equal, else 0. */
FN_BEGIN mako_attrb_addr20_eq
    ldp     x2, x3, [x0, #0]
    ldr     w4, [x0, #16]
    ldp     x5, x6, [x1, #0]
    ldr     w7, [x1, #16]
    eor     x2, x2, x5
    eor     x3, x3, x6
    eor     w4, w4, w7
    orr     x2, x2, x3
    orr     x2, x2, x4
    cmp     x2, #0
    cset    x0, eq
    ret
FN_END mako_attrb_addr20_eq

/* u64 mako_attrb_is_deposit_topic0(const u8 t0[32]) -> 1 iff TransactionDeposited topic0. */
FN_BEGIN mako_attrb_is_deposit_topic0
    ldp     x1, x2, [x0, #0]
    ldp     x3, x4, [x0, #16]
    movz    x5, #0x81b3
    movk    x5, #0x6835, lsl #16
    movk    x5, #0x99d9, lsl #32
    movk    x5, #0xc91f, lsl #48
    movz    x6, #0x9651
    movk    x6, #0xcb1f, lsl #16
    movk    x6, #0x784c, lsl #32
    movk    x6, #0x9348, lsl #48
    movz    x7, #0x4257
    movk    x7, #0xa240, lsl #16
    movk    x7, #0x2589, lsl #32
    movk    x7, #0x4d60, lsl #48
    movz    x8, #0xfc09
    movk    x8, #0x7c57, lsl #16
    movk    x8, #0xbb55, lsl #32
    movk    x8, #0x327c, lsl #48
    eor     x1, x1, x5
    eor     x2, x2, x6
    eor     x3, x3, x7
    eor     x4, x4, x8
    orr     x1, x1, x2
    orr     x3, x3, x4
    orr     x1, x1, x3
    cmp     x1, #0
    cset    x0, eq
    ret
FN_END mako_attrb_is_deposit_topic0

/* i64 mako_attrb_update_syscfg_logs(SystemConfig *sc, const RollupConfig *cfg,
 *                                   const MakoLog *logs, u64 log_count, u64 ecotone_active).
 * Applies valid L1 ConfigUpdate logs to sc; malformed logs are skipped per OP Stack spec. */
FN_BEGIN mako_attrb_update_syscfg_logs
    cmp     x3, #MAKO_ATTRB_MAX_LOGS
    b.hi    .Lusl_bounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* sc */
    add     x20, x1, #RCFG_L1_SYS_CONFIG_ADDR
    mov     x21, x2                         /* log ptr */
    mov     x22, x3                         /* rem */
    mov     x23, x4                         /* ecotone_active */
.Lusl_loop:
    cbz     x22, .Lusl_done
    ldr     x4, [x21, #LOG_NUM_TOPICS]
    cmp     x4, #3
    b.lo    .Lusl_next
    add     x0, x21, #LOG_ADDR
    mov     x1, x20
    bl      SYM(mako_attrb_addr20_eq)
    cbz     x0, .Lusl_next
    mov     x0, x19
    add     x1, x21, #LOG_TOPICS
    ldp     x2, x3, [x21, #LOG_DATA]
    mov     x4, x23
    bl      SYM(mako_syscfg_apply_log)
.Lusl_next:
    add     x21, x21, #LOG_SIZE
    sub     x22, x22, #1
    b       .Lusl_loop
.Lusl_done:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #MAKO_OK
    ret
.Lusl_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_attrb_update_syscfg_logs

/* i64 mako_attrb_update_syscfg_receipts(SystemConfig *sc, const RollupConfig *cfg,
 *                                       const MakoReceipt *receipts, u64 receipt_count,
 *                                       u64 ecotone_active) -> MAKO_OK or MAKO_ERR_BOUNDS. */
FN_BEGIN mako_attrb_update_syscfg_receipts
    cmp     x3, #MAKO_ATTRB_MAX_RECEIPTS
    b.hi    .Lusr_bounds
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    mov     x19, x0                         /* sc */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* receipt ptr */
    mov     x22, x3                         /* rem */
    mov     x23, x4                         /* ecotone_active */
.Lusr_loop:
    cbz     x22, .Lusr_ok
    ldr     x4, [x21, #RECEIPT_FLAGS]
    ldr     x5, [x21, #RECEIPT_STATUS]
    tst     x4, #RECEIPT_FLAG_STATUS
    b.eq    .Lusr_do_logs
    cbz     x5, .Lusr_next
.Lusr_do_logs:
    mov     x0, x19
    mov     x1, x20
    ldp     x2, x3, [x21, #RECEIPT_LOGS]
    mov     x4, x23
    bl      SYM(mako_attrb_update_syscfg_logs)
    tbnz    x0, #63, .Lusr_ret
.Lusr_next:
    add     x21, x21, #RECEIPT_SIZE
    sub     x22, x22, #1
    b       .Lusr_loop
.Lusr_ok:
    mov     x0, #MAKO_OK
.Lusr_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lusr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_attrb_update_syscfg_receipts

/* i64 mako_attrb_emit_deposit_log(AttrArena *arena, const u8 l1_hash[32], u64 log_idx,
 *                                 const MakoLog *log) -> MAKO_OK or < 0. */
FN_BEGIN mako_attrb_emit_deposit_log
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    /* [sp,#48..#191]=DepositLogView(144B), [sp,#192..#223]=src_hash(32B). */
    mov     x19, x0                         /* arena */
    mov     x20, x1                         /* l1_hash */
    mov     x21, x2                         /* log_idx */
    mov     x22, x3                         /* log */
    add     x0, sp, #48
    add     x1, x22, #LOG_TOPICS
    ldp     x2, x3, [x22, #LOG_DATA]
    bl      SYM(mako_deposit_parse_log)
    tbnz    x0, #63, .Ledl_ret
    add     x0, sp, #192
    mov     x1, #MAKO_DEPOSIT_DOMAIN_USER
    mov     x2, x20
    mov     x3, x21
    bl      SYM(mako_deposit_source_hash)
    ldr     x4, [x19, #ATRA_BUF]
    ldp     x5, x6, [x19, #ATRA_USED]       /* used, cap */
    cmp     x5, x6
    b.hi    .Ledl_bounds
    add     x0, x4, x5
    sub     x1, x6, x5
    add     x2, sp, #192
    add     x3, sp, #48
    bl      SYM(mako_attrb_encode_user_deposit)
    tbnz    x0, #63, .Ledl_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_attrb_arena_commit)
    b       .Ledl_ret
.Ledl_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Ledl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_attrb_emit_deposit_log

/* i64 mako_attrb_derive_deposits_logs(AttrArena *arena, const RollupConfig *cfg,
 *                                     const u8 l1_hash[32], const MakoLog *logs,
 *                                     u64 log_count, u64 *io_global_idx) -> MAKO_OK or < 0. */
FN_BEGIN mako_attrb_derive_deposits_logs
    cmp     x4, #MAKO_ATTRB_MAX_LOGS
    b.hi    .Lddl_bounds
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* arena */
    add     x20, x1, #RCFG_DEPOSIT_CONTRACT_ADDR
    mov     x21, x2                         /* l1_hash */
    mov     x22, x3                         /* log ptr */
    mov     x23, x4                         /* rem */
    mov     x24, x5                         /* io_global_idx */
    ldr     x25, [x24, #0]                  /* global_idx */
.Lddl_loop:
    cbz     x23, .Lddl_ok
    mov     x26, x25                        /* curr_idx */
    add     x25, x25, #1
    ldr     x4, [x22, #LOG_NUM_TOPICS]
    cbz     x4, .Lddl_next
    add     x0, x22, #LOG_TOPICS
    bl      SYM(mako_attrb_is_deposit_topic0)
    cbz     x0, .Lddl_next
    add     x0, x22, #LOG_ADDR
    mov     x1, x20
    bl      SYM(mako_attrb_addr20_eq)
    cbz     x0, .Lddl_next
    ldr     x4, [x22, #LOG_NUM_TOPICS]
    cmp     x4, #4
    b.ne    .Lddl_inv
    mov     x0, x19
    mov     x1, x21
    mov     x2, x26
    mov     x3, x22
    bl      SYM(mako_attrb_emit_deposit_log)
    tbnz    x0, #63, .Lddl_ret
.Lddl_next:
    add     x22, x22, #LOG_SIZE
    sub     x23, x23, #1
    b       .Lddl_loop
.Lddl_ok:
    str     x25, [x24, #0]
    mov     x0, #MAKO_OK
    b       .Lddl_ret
.Lddl_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lddl_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lddl_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_attrb_derive_deposits_logs

/* i64 mako_attrb_derive_deposits_receipts(AttrArena *arena, const RollupConfig *cfg,
 *                                         const u8 l1_hash[32], const MakoReceipt *receipts,
 *                                         u64 receipt_count) -> MAKO_OK or < 0. */
FN_BEGIN mako_attrb_derive_deposits_receipts
    cmp     x4, #MAKO_ATTRB_MAX_RECEIPTS
    b.hi    .Lddr_bounds
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, xzr, [sp, #48]
    /* [sp,#64]=global_idx */
    mov     x19, x0                         /* arena */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* l1_hash */
    mov     x22, x3                         /* receipt ptr */
    mov     x23, x4                         /* rem */
    str     xzr, [sp, #64]
.Lddr_loop:
    cbz     x23, .Lddr_ok
    ldr     x4, [x22, #RECEIPT_FLAGS]
    ldr     x5, [x22, #RECEIPT_STATUS]
    tst     x4, #RECEIPT_FLAG_STATUS
    b.eq    .Lddr_do_logs
    cbz     x5, .Lddr_next
.Lddr_do_logs:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    ldp     x3, x4, [x22, #RECEIPT_LOGS]
    add     x5, sp, #64
    bl      SYM(mako_attrb_derive_deposits_logs)
    tbnz    x0, #63, .Lddr_ret
.Lddr_next:
    add     x22, x22, #RECEIPT_SIZE
    sub     x23, x23, #1
    b       .Lddr_loop
.Lddr_ok:
    mov     x0, #MAKO_OK
.Lddr_ret:
    ldp     x23, xzr, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
.Lddr_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_attrb_derive_deposits_receipts

/* i64 mako_attrb_append_one_upgrade(AttrArena *arena, u64 upg_id) -> MAKO_OK or < 0. */
FN_BEGIN mako_attrb_append_one_upgrade
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* arena */
    mov     x20, x1                         /* upg_id */
    mov     x0, x20
    bl      SYM(mako_upgrade_fork_tx_count)
    mov     x21, x0                         /* count */
    mov     x22, #0                         /* idx */
.Laou_loop:
    cmp     x22, x21
    b.hs    .Laou_ok
    ldr     x4, [x19, #ATRA_BUF]
    ldp     x5, x6, [x19, #ATRA_USED]
    cmp     x5, x6
    b.hi    .Laou_bounds
    add     x0, x4, x5
    sub     x1, x6, x5
    mov     x2, x20
    mov     x3, x22
    bl      SYM(mako_upgrade_build_fork_tx)
    tbnz    x0, #63, .Laou_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_attrb_arena_commit)
    tbnz    x0, #63, .Laou_ret
    add     x22, x22, #1
    b       .Laou_loop
.Laou_ok:
    mov     x0, #MAKO_OK
    b       .Laou_ret
.Laou_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Laou_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_attrb_append_one_upgrade

/* i64 mako_attrb_append_upgrades(AttrArena *arena, const RollupConfig *cfg,
 *                                u64 parent_ts, u64 target_ts) -> MAKO_OK or < 0. */
FN_BEGIN mako_attrb_append_upgrades
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                         /* arena */
    mov     x0, x1
    mov     x1, x3                          /* target_ts */
    bl      SYM(mako_upgrade_activation_mask)
    mov     x20, x0                         /* mask */
    tst     x20, #MAKO_UPGRADE_BIT_ECOTONE
    b.eq    .Lau_fjord
    mov     x0, x19
    mov     x1, #MAKO_UPGRADE_ECOTONE
    bl      SYM(mako_attrb_append_one_upgrade)
    tbnz    x0, #63, .Lau_ret
.Lau_fjord:
    tst     x20, #MAKO_UPGRADE_BIT_FJORD
    b.eq    .Lau_isthmus
    mov     x0, x19
    mov     x1, #MAKO_UPGRADE_FJORD
    bl      SYM(mako_attrb_append_one_upgrade)
    tbnz    x0, #63, .Lau_ret
.Lau_isthmus:
    tst     x20, #MAKO_UPGRADE_BIT_ISTHMUS
    b.eq    .Lau_jovian
    mov     x0, x19
    mov     x1, #MAKO_UPGRADE_ISTHMUS
    bl      SYM(mako_attrb_append_one_upgrade)
    tbnz    x0, #63, .Lau_ret
.Lau_jovian:
    tst     x20, #MAKO_UPGRADE_BIT_JOVIAN
    b.eq    .Lau_ok
    mov     x0, x19
    mov     x1, #MAKO_UPGRADE_JOVIAN
    bl      SYM(mako_attrb_append_one_upgrade)
    tbnz    x0, #63, .Lau_ret
.Lau_ok:
    mov     x0, #MAKO_OK
.Lau_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_attrb_append_upgrades

/* i64 mako_attrb_append_batch_txs(EnginePayloadAttrs *out, AttrArena *arena,
 *                                 const u8 *rlp_txs, u64 rlp_len) -> MAKO_OK or < 0.
 * Decodes RLP byte strings from SingleBatchView.txs, rejects empty or 0x7e deposit txs. */
FN_BEGIN mako_attrb_append_batch_txs
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* [sp,#32..#47]=cur(Slice), [sp,#48..#63]=item(Slice). */
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* arena */
    stp     x2, x3, [sp, #32]
.Labt_loop:
    ldr     x4, [sp, #40]                   /* cur.len */
    cbz     x4, .Labt_ok
    add     x0, sp, #48
    add     x1, sp, #32
    bl      SYM(mako_rlp_decode_bytes)
    tbnz    x0, #63, .Labt_ret
    ldp     x1, x2, [sp, #48]               /* item.ptr, item.len */
    cbz     x2, .Labt_inv
    ldrb    w3, [x1, #0]
    cmp     w3, #MAKO_DEPOSIT_TX_TYPE
    b.eq    .Labt_inv
    mov     x0, x20
    bl      SYM(mako_attrb_arena_push_slice)
    tbnz    x0, #63, .Labt_ret
    b       .Labt_loop
.Labt_ok:
    ldr     x4, [x20, #ATRA_TX_COUNT]
    str     x4, [x19, #ENGATTR_TX_COUNT]
    mov     x0, #MAKO_OK
    b       .Labt_ret
.Labt_inv:
    mov     x0, #MAKO_ERR_INVALID
.Labt_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_attrb_append_batch_txs

/* void mako_attrb_populate_attrs(EnginePayloadAttrs *out, const RollupConfig *cfg,
 *                                const SystemConfig *sc, const MakoHeader *l1_hdr,
 *                                u64 parent_ts, u64 target_ts, const AttrArena *arena). */
FN_BEGIN mako_attrb_populate_attrs
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* sc */
    mov     x22, x3                         /* l1_hdr */
    mov     x23, x4                         /* parent_ts */
    mov     x24, x5                         /* target_ts */
    mov     x25, x6                         /* arena */

    /* Fixed metadata: timestamp, prev_randao, fee_recipient, txs, gas_limit. */
    str     x24, [x19, #ENGATTR_TIMESTAMP]
    ldp     x2, x3, [x22, #HDR_MIX_HASH]
    ldp     x4, x5, [x22, #(HDR_MIX_HASH + 16)]
    stp     x2, x3, [x19, #ENGATTR_PREV_RANDAO]
    stp     x4, x5, [x19, #(ENGATTR_PREV_RANDAO + 16)]
    str     wzr, [x19, #(ENGATTR_FEE_RECIPIENT + 20)]
    add     x0, x19, #ENGATTR_FEE_RECIPIENT
    mov     x1, #MAKO_PREDEPLOY_SEQUENCER_FEE_VAULT
    bl      SYM(mako_predeploy_addr)
    ldp     x2, x3, [x25, #ATRA_TXS]        /* txs, tx_count */
    stp     x2, x3, [x19, #ENGATTR_TXS_PTR]
    ldr     x4, [x21, #SYSCFG_GAS_LIMIT]
    str     x4, [x19, #ENGATTR_GAS_LIMIT]
    mov     x26, #MAKO_ATTR_BASE_FLAGS

    /* Canyon: empty withdrawals present. */
    mov     x0, x20
    mov     x1, #MAKO_FORK_CANYON
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lpa_ecotone
    orr     x26, x26, #MAKO_ATTR_HAS_WITHDRAWALS
.Lpa_ecotone:
    stp     xzr, xzr, [x19, #ENGATTR_BEACON_ROOT]
    stp     xzr, xzr, [x19, #(ENGATTR_BEACON_ROOT + 16)]
    mov     x0, x20
    mov     x1, #MAKO_FORK_ECOTONE
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lpa_holocene
    orr     x26, x26, #MAKO_ATTR_HAS_BEACON_ROOT
    ldr     x3, [x22, #HDR_FLAGS]
    tst     x3, #HDR_FLAG_BEACON_ROOT
    b.eq    .Lpa_holocene
    ldp     x4, x5, [x22, #HDR_BEACON_ROOT]
    ldp     x6, x7, [x22, #(HDR_BEACON_ROOT + 16)]
    stp     x4, x5, [x19, #ENGATTR_BEACON_ROOT]
    stp     x6, x7, [x19, #(ENGATTR_BEACON_ROOT + 16)]
.Lpa_holocene:
    str     xzr, [x19, #ENGATTR_EIP1559_PARAMS]
    mov     x0, x20
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lpa_jovian
    orr     x26, x26, #MAKO_ATTR_HAS_EIP1559
    mov     x0, x20
    mov     x1, #MAKO_FORK_HOLOCENE
    mov     x2, x23
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lpa_jovian                 /* Holocene activation block -> params = 0 */
    ldr     w3, [x21, #SYSCFG_EIP1559_DENOM]
    ldr     w4, [x21, #SYSCFG_EIP1559_ELASTIC]
    orr     x3, x4, x3, lsl #32
    str     x3, [x19, #ENGATTR_EIP1559_PARAMS]
.Lpa_jovian:
    str     xzr, [x19, #ENGATTR_MIN_BASE_FEE]
    mov     x0, x20
    mov     x1, #MAKO_FORK_JOVIAN
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    cbz     x0, .Lpa_done
    orr     x26, x26, #MAKO_ATTR_HAS_MIN_BASE_FEE
    ldr     w3, [x21, #SYSCFG_FLAGS]
    ldr     x4, [x21, #SYSCFG_MIN_BASE_FEE]
    tst     w3, #SYSCFG_FLAG_MIN_BASE_FEE
    csel    x4, x4, xzr, ne
    str     x4, [x19, #ENGATTR_MIN_BASE_FEE]
.Lpa_done:
    str     x26, [x19, #ENGATTR_FLAGS]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_attrb_populate_attrs

/* (i64 err_or_is_new, u64 seq_num, u64 target_ts, u64 target_num)
 * mako_attrb_check_epoch(const RollupConfig *cfg, const L2BlockInfo *parent,
 *                        const MakoHeader *l1_hdr).
 * Returns (0, seq+1, target_ts, num+1) same epoch, (1, 0, target_ts, num+1) new epoch, or <0. */
FN_BEGIN mako_attrb_check_epoch
    ldr     x3, [x1, #L2BINFO_TIMESTAMP]
    ldr     x4, [x0, #RCFG_BLOCK_TIME]
    adds    x5, x3, x4                      /* target_ts */
    b.cs    .Lce_ovf_leaf
    ldr     x6, [x1, #L2BINFO_NUMBER]
    adds    x7, x6, #1                      /* target_num */
    b.cs    .Lce_ovf_leaf
    ldr     x8, [x2, #HDR_TIMESTAMP]
    cmp     x5, x8
    b.lo    .Lce_inv_leaf
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1                         /* parent */
    mov     x20, x2                         /* l1_hdr */
    mov     x21, x5                         /* target_ts */
    mov     x22, x7                         /* target_num */
    ldr     x4, [x19, #L2BINFO_L1_NUMBER]
    ldr     x5, [x20, #HDR_NUMBER]
    cmp     x4, x5
    b.eq    .Lce_same
    adds    x6, x4, #1
    b.cs    .Lce_inv
    cmp     x5, x6
    b.ne    .Lce_inv
    add     x0, x20, #HDR_PARENT_HASH
    add     x1, x19, #L2BINFO_L1_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lce_inv
    mov     x0, #1
    mov     x1, #0
    mov     x2, x21
    mov     x3, x22
    b       .Lce_ret
.Lce_same:
    add     x0, x20, #HDR_HASH
    add     x1, x19, #L2BINFO_L1_HASH
    bl      SYM(mako_u256_eq)
    cbz     x0, .Lce_inv
    ldr     x1, [x19, #L2BINFO_SEQ_NUM]
    adds    x1, x1, #1
    b.cs    .Lce_ovf
    mov     x0, #0
    mov     x2, x21
    mov     x3, x22
    b       .Lce_ret
.Lce_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Lce_err_zero
.Lce_inv:
    mov     x0, #MAKO_ERR_INVALID
.Lce_err_zero:
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
.Lce_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lce_ovf_leaf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Lce_leaf_zero
.Lce_inv_leaf:
    mov     x0, #MAKO_ERR_INVALID
.Lce_leaf_zero:
    mov     x1, #0
    mov     x2, #0
    mov     x3, #0
    ret
FN_END mako_attrb_check_epoch

/* i64 mako_attrb_emit_l1info_tx(AttrArena *arena, const AttrBuilder *b, const SystemConfig *sc,
 *                               const MakoHeader *l1_hdr, u64 seq_num, u64 parent_ts,
 *                               u64 target_ts) -> MAKO_OK or < 0. */
FN_BEGIN mako_attrb_emit_l1info_tx
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    /* [sp,#48..#239]=L1BlockInfoData(192B). */
    mov     x19, x0                         /* arena */
    mov     x20, x1                         /* b */
    mov     x21, x6                         /* target_ts */
    add     x0, sp, #48
    bl      SYM(mako_attrb_build_l1info)
    tbnz    x0, #63, .Lelt_ret
    ldr     x0, [x20, #ATTRB_CFG]
    mov     x1, #MAKO_FORK_REGOLITH
    mov     x2, x21
    bl      SYM(mako_rollup_fork_active)
    mov     x3, x0                          /* is_regolith */
    ldr     x4, [x19, #ATRA_BUF]
    ldp     x5, x6, [x19, #ATRA_USED]
    cmp     x5, x6
    b.hi    .Lelt_bounds
    add     x0, x4, x5
    sub     x1, x6, x5
    add     x2, sp, #48
    bl      SYM(mako_l1info_build_deposit_tx)
    tbnz    x0, #63, .Lelt_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_attrb_arena_commit)
    b       .Lelt_ret
.Lelt_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
.Lelt_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
FN_END mako_attrb_emit_l1info_tx

/* i64 mako_attrb_emit_basetime_tx(AttrArena *arena, u64 target_num, u64 target_ms) -> 0 or <0. */
FN_BEGIN mako_attrb_emit_basetime_tx
    ldr     x3, [x0, #ATRA_BUF]
    ldp     x4, x5, [x0, #ATRA_USED]
    cmp     x4, x5
    b.hi    .Lebtx_bounds
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    add     x0, x3, x4
    sub     x3, x5, x4
    mov     x4, x2
    mov     x2, x1
    mov     x1, x3
    mov     x3, x4
    bl      SYM(mako_attrb_encode_basetime_tx)
    tbnz    x0, #63, .Lebtx_ret
    mov     x1, x0
    mov     x0, x19
    bl      SYM(mako_attrb_arena_commit)
.Lebtx_ret:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lebtx_bounds:
    mov     x0, #MAKO_ERR_BOUNDS
    ret
FN_END mako_attrb_emit_basetime_tx

/* i64 mako_attrb_update_epoch_sc(SystemConfig *sc, const RollupConfig *cfg,
 *                                const MakoReceipt *receipts, u64 receipt_count, u64 l1_ts,
 *                                u64 parent_ts, u64 target_ts, u64 is_new_epoch).
 * Applies L1 ConfigUpdate logs on new epoch and Denim activation scaling; returns denim (0|1). */
FN_BEGIN mako_attrb_update_epoch_sc
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                         /* sc */
    mov     x20, x1                         /* cfg */
    mov     x21, x2                         /* receipts */
    mov     x22, x3                         /* receipt_count */
    mov     x23, x5                         /* parent_ts */
    mov     x24, x6                         /* target_ts */
    cbz     x7, .Lues_denim
    mov     x0, x20
    mov     x1, #MAKO_FORK_ECOTONE
    mov     x2, x4                          /* l1_ts */
    bl      SYM(mako_rollup_fork_active)
    mov     x4, x0
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_attrb_update_syscfg_receipts)
    tbnz    x0, #63, .Lues_ret
.Lues_denim:
    mov     x0, x20
    mov     x1, #MAKO_FORK_DENIM
    mov     x2, x24
    bl      SYM(mako_rollup_fork_active)
    mov     x25, x0                         /* denim_active */
    cbz     x25, .Lues_ok
    mov     x0, x20
    mov     x1, #MAKO_FORK_DENIM
    mov     x2, x23
    bl      SYM(mako_rollup_fork_active)
    cbnz    x0, .Lues_ok
    ldr     x0, [x19, #SYSCFG_GAS_LIMIT]
    ldr     w1, [x19, #SYSCFG_EIP1559_DENOM]
    bl      SYM(mako_attrb_denim_scale)
    str     x0, [x19, #SYSCFG_GAS_LIMIT]
    ldr     w2, [x19, #SYSCFG_FLAGS]
    tst     w2, #SYSCFG_FLAG_EIP1559
    b.eq    .Lues_ok
    str     w1, [x19, #SYSCFG_EIP1559_DENOM]
.Lues_ok:
    mov     x0, x25
.Lues_ret:
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_attrb_update_epoch_sc

/* i64 mako_attrb_emit_post_txs(AttrArena *arena, const RollupConfig *cfg,
 *                              const MakoHeader *l1_hdr, const MakoReceipt *receipts,
 *                              u64 receipt_count, u64 parent_ts, u64 target_ts,
 *                              u64 is_new_epoch) -> MAKO_OK or < 0. */
FN_BEGIN mako_attrb_emit_post_txs
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                         /* arena */
    mov     x20, x1                         /* cfg */
    mov     x21, x5                         /* parent_ts */
    mov     x22, x6                         /* target_ts */
    cbz     x7, .Lept_upgs
    add     x2, x2, #HDR_HASH
    bl      SYM(mako_attrb_derive_deposits_receipts)
    tbnz    x0, #63, .Lept_ret
.Lept_upgs:
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_attrb_append_upgrades)
.Lept_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_attrb_emit_post_txs

/* void mako_attrb_finalize(EnginePayloadAttrs *out, AttrBuilder *b, const SystemConfig *sc,
 *                          const L2BlockInfo *parent, const MakoHeader *l1_hdr, u64 target_ts,
 *                          const AttrArena *arena). */
FN_BEGIN mako_attrb_finalize
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x1                         /* b */
    mov     x20, x2                         /* sc */
    mov     x21, x3                         /* parent */
    ldr     x1, [x19, #ATTRB_CFG]
    mov     x3, x4                          /* l1_hdr */
    ldr     x4, [x21, #L2BINFO_TIMESTAMP]
    bl      SYM(mako_attrb_populate_attrs)
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      SYM(mako_attrb_set_state)
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_attrb_finalize

/* i64 mako_attrb_prepare(EnginePayloadAttrs *out, AttrBuilder *b, AttrArena *arena,
 *                        const L2BlockInfo *parent, const MakoHeader *l1_hdr,
 *                        const MakoReceipt *receipts, u64 receipt_count, u64 target_ms).
 * Complete StatefulAttributesBuilder::prepare_payload_attributes; atomic on error. */
FN_BEGIN mako_attrb_prepare
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    /* [sp,#96]=receipt_count, [sp,#104]=target_ms, [sp,#112]=target_num, [sp,#120]=seq_num,
     * [sp,#128..#287]=local SystemConfig copy (160B). */
    mov     x19, x0                         /* out */
    mov     x20, x1                         /* b */
    mov     x21, x2                         /* arena */
    mov     x22, x3                         /* parent */
    mov     x23, x4                         /* l1_hdr */
    mov     x24, x5                         /* receipts */
    ldr     x25, [x20, #ATTRB_CFG]          /* cfg */
    stp     x6, x7, [sp, #96]

    mov     x0, x25
    mov     x1, x22
    mov     x2, x23
    bl      SYM(mako_attrb_check_epoch)
    tbnz    x0, #63, .Lap_ret
    mov     x27, x0                         /* is_new_epoch */
    mov     x26, x2                         /* target_ts */
    stp     x3, x1, [sp, #112]              /* target_num, seq_num */

    str     xzr, [x21, #ATRA_TX_COUNT]
    str     xzr, [x21, #ATRA_USED]
    add     x0, sp, #128
    add     x1, x20, #ATTRB_SYSCFG
    bl      SYM(mako_attrb_copy_syscfg)

    add     x0, sp, #128
    mov     x1, x25
    mov     x2, x24
    ldr     x3, [sp, #96]
    ldr     x4, [x23, #HDR_TIMESTAMP]
    ldr     x5, [x22, #L2BINFO_TIMESTAMP]
    mov     x6, x26
    mov     x7, x27
    bl      SYM(mako_attrb_update_epoch_sc)
    tbnz    x0, #63, .Lap_ret
    mov     x28, x0                         /* denim_active */
    mov     x0, x21
    mov     x1, x20
    add     x2, sp, #128
    mov     x3, x23
    ldr     x4, [sp, #120]
    ldr     x5, [x22, #L2BINFO_TIMESTAMP]
    mov     x6, x26
    bl      SYM(mako_attrb_emit_l1info_tx)
    tbnz    x0, #63, .Lap_ret
    cbz     x28, .Lap_deps
    mov     x0, x21
    ldr     x1, [sp, #112]
    ldr     x2, [sp, #104]
    bl      SYM(mako_attrb_emit_basetime_tx)
    tbnz    x0, #63, .Lap_ret
.Lap_deps:
    mov     x0, x21
    mov     x1, x25
    mov     x2, x23
    mov     x3, x24
    ldr     x4, [sp, #96]
    ldr     x5, [x22, #L2BINFO_TIMESTAMP]
    mov     x6, x26
    mov     x7, x27
    bl      SYM(mako_attrb_emit_post_txs)
    tbnz    x0, #63, .Lap_ret
    mov     x0, x19
    mov     x1, x20
    add     x2, sp, #128
    mov     x3, x22
    mov     x4, x23
    mov     x5, x26
    mov     x6, x21
    bl      SYM(mako_attrb_finalize)
    mov     x0, #MAKO_OK
.Lap_ret:
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    ret
FN_END mako_attrb_prepare
