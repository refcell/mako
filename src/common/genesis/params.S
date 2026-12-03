/* Base Genesis FeeConfig, SystemConfig initial defaults, Holocene EIP-1559 extraData,
 * Ecotone versioned scalar unpacking, and verified MakoSysCfgUpdate state-transition
 * applicator in pure AArch64 assembly.
 *
 * Matches public base/base crates/common/genesis/src/{params.rs,system/config.rs,
 * system/update.rs,updates}. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* void mako_fee_cfg_base_default(MakoFeeConfig *out)
 * Writes canonical Base FeeConfig::BASE_MAINNET (elasticity=6, denom=50, denom_canyon=250). */
FN_BEGIN mako_fee_cfg_base_default
    mov     x1, #6
    mov     x2, #50
    mov     x3, #250
    stp     x1, x2, [x0, #FEECFG_ELASTICITY]
    str     x3, [x0, #FEECFG_DENOM_CANYON]
    ret
FN_END mako_fee_cfg_base_default

/* u64 mako_fee_cfg_denom_at(const MakoFeeConfig *cfg, u64 is_canyon)
 * Returns cfg->denom_canyon if is_canyon != 0 else cfg->denom (branchless). */
FN_BEGIN mako_fee_cfg_denom_at
    ldr     x2, [x0, #FEECFG_DENOM]
    ldr     x3, [x0, #FEECFG_DENOM_CANYON]
    cmp     x1, #0
    csel    x0, x3, x2, ne
    ret
FN_END mako_fee_cfg_denom_at

/* i64 mako_gen_syscfg_init_chain(MakoGenSysConfig *out, u64 chain_id) -> OK|INVALID.
 * Populates MakoGenSysConfig from canonical genesis anchors (8453/84532/901/84538453). */
FN_BEGIN mako_gen_syscfg_init_chain
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    bl      SYM(mako_genesis_by_chain_id)
    mov     x1, x19
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    cbz     x0, .Lgsic_inv
    /* Zero 160B output buffer (10 x 16B pairs). */
    stp     xzr, xzr, [x1, #0]
    stp     xzr, xzr, [x1, #16]
    stp     xzr, xzr, [x1, #32]
    stp     xzr, xzr, [x1, #48]
    stp     xzr, xzr, [x1, #64]
    stp     xzr, xzr, [x1, #80]
    stp     xzr, xzr, [x1, #96]
    stp     xzr, xzr, [x1, #112]
    stp     xzr, xzr, [x1, #128]
    stp     xzr, xzr, [x1, #144]
    /* Populate overhead (BE32), scalar (BE32), gas_limit, batcher_addr (20B). */
    ldr     x2, [x0, #GEN_OVERHEAD]
    rev     x2, x2
    str     x2, [x1, #(GSYSCFG_OVERHEAD + 24)]
    ldr     x3, [x0, #GEN_SCALAR]
    rev     x3, x3
    str     x3, [x1, #(GSYSCFG_SCALAR + 24)]
    ldr     x4, [x0, #GEN_GAS_LIMIT]
    str     x4, [x1, #GSYSCFG_GAS_LIMIT]
    ldr     x5, [x0, #GEN_BATCHER_ADDR]
    ldr     x6, [x0, #(GEN_BATCHER_ADDR + 8)]
    ldr     w7, [x0, #(GEN_BATCHER_ADDR + 16)]
    str     x5, [x1, #GSYSCFG_BATCHER_ADDR]
    str     x6, [x1, #(GSYSCFG_BATCHER_ADDR + 8)]
    str     w7, [x1, #(GSYSCFG_BATCHER_ADDR + 16)]
    mov     x0, #MAKO_OK
    ret
.Lgsic_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_gen_syscfg_init_chain

/* u64 mako_gen_syscfg_min_base_fee(const MakoGenSysConfig *cfg)
 * Effective Jovian min_base_fee: stored value when HAS_MIN_BASE_FEE set, else 0. */
FN_BEGIN mako_gen_syscfg_min_base_fee
    ldr     w1, [x0, #GSYSCFG_FLAGS]
    ldr     x2, [x0, #GSYSCFG_MIN_BASE_FEE]
    tst     w1, #MAKO_GSYSCFG_HAS_MIN_BASE_FEE
    csel    x0, x2, xzr, ne
    ret
FN_END mako_gen_syscfg_min_base_fee

/* u64 mako_gen_syscfg_da_footprint(const MakoGenSysConfig *cfg)
 * Effective Jovian DA footprint gas scalar: 400 when unset or zero, else stored u16. */
FN_BEGIN mako_gen_syscfg_da_footprint
    ldr     w1, [x0, #GSYSCFG_FLAGS]
    ldrh    w2, [x0, #GSYSCFG_DA_FOOTPRINT]
    tst     w1, #MAKO_GSYSCFG_HAS_DA_FOOTPRINT
    csel    x2, x2, xzr, ne
    mov     x3, #MAKO_DA_FOOTPRINT_DEFAULT
    cmp     x2, #0
    csel    x0, x3, x2, eq
    ret
FN_END mako_gen_syscfg_da_footprint

/* void mako_gen_syscfg_unpack_ecotone_scalars(
 *     const MakoGenSysConfig *cfg, u64 *out_base_scalar, u64 *out_blob_scalar)
 * Extracts Ecotone versioned scalars from cfg->scalar[0..32]:
 *   version 0 -> base = be32(scalar[28..32]), blob = 0
 *   version 1 -> blob = be32(scalar[24..28]), base = be32(scalar[28..32])
 *   other     -> base = 0, blob = 0. */
FN_BEGIN mako_gen_syscfg_unpack_ecotone_scalars
    ldrb    w3, [x0, #GSYSCFG_SCALAR]
    cbz     w3, .Lues_v0
    cmp     w3, #1
    b.ne    .Lues_zero
    ldr     w4, [x0, #(GSYSCFG_SCALAR + 28)]
    rev     x4, x4
    lsr     x4, x4, #32
    ldr     w5, [x0, #(GSYSCFG_SCALAR + 24)]
    rev     x5, x5
    lsr     x5, x5, #32
    str     x4, [x1, #0]
    str     x5, [x2, #0]
    ret
.Lues_v0:
    ldr     w4, [x0, #(GSYSCFG_SCALAR + 28)]
    rev     x4, x4
    lsr     x4, x4, #32
    str     x4, [x1, #0]
    str     xzr, [x2, #0]
    ret
.Lues_zero:
    str     xzr, [x1, #0]
    str     xzr, [x2, #0]
    ret
FN_END mako_gen_syscfg_unpack_ecotone_scalars

/* u64 mako_gen_syscfg_eip1559_b64(const MakoGenSysConfig *cfg, const MakoChainSpec *spec,
 *                                 u64 parent_ts, u64 next_ts, u8 out8[8]) -> 1 if Some else 0.
 * Exact port of SystemConfig::eip_1559_params:
 *   pre-Holocene at next_ts -> 0 (out8 untouched)
 *   first Holocene block (parent pre-Holocene, next Holocene+) -> writes B64::ZERO, returns 1
 *   subsequent Holocene+ blocks -> writes be32(denom) || be32(elastic) (0 if unset), returns 1. */
FN_BEGIN mako_gen_syscfg_eip1559_b64
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* cfg */
    mov     x20, x1                 /* spec */
    mov     x21, x2                 /* parent_ts */
    mov     x22, x4                 /* out8 */

    mov     x0, x20
    mov     x1, #MAKO_FEAT_DYN_BASE_FEE
    mov     x2, x3                  /* next_ts */
    bl      SYM(mako_feature_is_active_at_time)
    cbz     x0, .Le1559_none

    mov     x0, x20
    mov     x1, #MAKO_FEAT_DYN_BASE_FEE
    mov     x2, x21                 /* parent_ts */
    bl      SYM(mako_feature_is_active_at_time)
    mov     x8, x19                 /* cfg */
    mov     x9, x22                 /* out8 */
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    cbz     x0, .Le1559_first

    ldr     w3, [x8, #GSYSCFG_FLAGS]
    tst     w3, #MAKO_GSYSCFG_HAS_EIP1559
    b.eq    .Le1559_first
    ldr     w4, [x8, #GSYSCFG_EIP1559_DENOM]
    rev     x4, x4
    lsr     x4, x4, #32
    ldr     w5, [x8, #GSYSCFG_EIP1559_ELASTIC]
    rev     x5, x5
    lsr     x5, x5, #32
    str     w4, [x9, #0]
    str     w5, [x9, #4]
    mov     x0, #1
    ret
.Le1559_first:
    str     xzr, [x9, #0]
    mov     x0, #1
    ret
.Le1559_none:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    mov     x0, #0
    ret
FN_END mako_gen_syscfg_eip1559_b64

/* void mako_gen_syscfg_encode_holocene_extra(const MakoGenSysConfig *cfg,
 *     const MakoChainSpec *spec, u64 parent_ts, u64 next_ts, u8 out9[9], u64 *out_len)
 * Encodes Holocene 9-byte header extraData (0x00 || eip1559_b64) or *out_len=0 pre-Holocene. */
FN_BEGIN mako_gen_syscfg_encode_holocene_extra
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x4                 /* out9 */
    mov     x20, x5                 /* out_len */
    add     x4, x4, #1              /* out9 + 1 */
    bl      SYM(mako_gen_syscfg_eip1559_b64)
    mov     x8, x19
    mov     x9, x20
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    cbz     x0, .Lehe_empty
    strb    wzr, [x8, #0]
    mov     x1, #9
    str     x1, [x9, #0]
    ret
.Lehe_empty:
    str     xzr, [x9, #0]
    ret
FN_END mako_gen_syscfg_encode_holocene_extra

/* i64 mako_gen_syscfg_apply_update(MakoGenSysConfig *cfg, const MakoSysCfgUpdate *upd)
 * Applies decoded MakoSysCfgUpdate (kinds 0..7) to MakoGenSysConfig.
 * Returns MAKO_OK (0) on valid kind 0..7, MAKO_ERR_INVALID (-1) otherwise (cfg unchanged). */
FN_BEGIN mako_gen_syscfg_apply_update
    ldr     x2, [x1, #SYSUPD_KIND]
    cmp     x2, #MAKO_SYSUPD_BATCHER
    b.eq    .Lau_batcher
    cmp     x2, #MAKO_SYSUPD_GAS_CONFIG
    b.eq    .Lau_gascfg
    cmp     x2, #MAKO_SYSUPD_GAS_LIMIT
    b.eq    .Lau_gaslim
    cmp     x2, #MAKO_SYSUPD_SIGNER
    b.eq    .Lau_ok
    cmp     x2, #MAKO_SYSUPD_EIP1559
    b.eq    .Lau_eip1559
    cmp     x2, #MAKO_SYSUPD_OP_FEE
    b.eq    .Lau_opfee
    cmp     x2, #MAKO_SYSUPD_MIN_BASE_FEE
    b.eq    .Lau_minbf
    cmp     x2, #MAKO_SYSUPD_DA_FOOTPRINT
    b.eq    .Lau_da
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lau_batcher:
    ldr     x3, [x1, #SYSUPD_ADDR]
    ldr     x4, [x1, #(SYSUPD_ADDR + 8)]
    ldr     w5, [x1, #(SYSUPD_ADDR + 16)]
    str     x3, [x0, #GSYSCFG_BATCHER_ADDR]
    str     x4, [x0, #(GSYSCFG_BATCHER_ADDR + 8)]
    str     w5, [x0, #(GSYSCFG_BATCHER_ADDR + 16)]
    mov     x0, #MAKO_OK
    ret
.Lau_gascfg:
    ldr     x3, [x1, #SYSUPD_FLAGS]
    tst     x3, #MAKO_SYSUPD_FLAG_IGNORED
    b.ne    .Lau_ok
    ldp     x4, x5, [x1, #SYSUPD_OVERHEAD]
    ldp     x6, x7, [x1, #(SYSUPD_OVERHEAD + 16)]
    stp     x4, x5, [x0, #GSYSCFG_OVERHEAD]
    stp     x6, x7, [x0, #(GSYSCFG_OVERHEAD + 16)]
    ldp     x4, x5, [x1, #SYSUPD_SCALAR]
    ldp     x6, x7, [x1, #(SYSUPD_SCALAR + 16)]
    stp     x4, x5, [x0, #GSYSCFG_SCALAR]
    stp     x6, x7, [x0, #(GSYSCFG_SCALAR + 16)]
    mov     x0, #MAKO_OK
    ret
.Lau_gaslim:
    ldr     x3, [x1, #SYSUPD_VAL0]
    str     x3, [x0, #GSYSCFG_GAS_LIMIT]
    mov     x0, #MAKO_OK
    ret
.Lau_eip1559:
    ldr     x3, [x1, #SYSUPD_VAL0]
    ldr     x4, [x1, #SYSUPD_VAL1]
    str     w3, [x0, #GSYSCFG_EIP1559_DENOM]
    str     w4, [x0, #GSYSCFG_EIP1559_ELASTIC]
    ldr     w5, [x0, #GSYSCFG_FLAGS]
    orr     w5, w5, #MAKO_GSYSCFG_HAS_EIP1559
    str     w5, [x0, #GSYSCFG_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lau_opfee:
    ldr     x3, [x1, #SYSUPD_VAL0]
    ldr     x4, [x1, #SYSUPD_VAL1]
    str     w3, [x0, #GSYSCFG_OP_FEE_SCALAR]
    str     x4, [x0, #GSYSCFG_OP_FEE_CONST]
    ldr     w5, [x0, #GSYSCFG_FLAGS]
    orr     w5, w5, #MAKO_GSYSCFG_HAS_OP_FEE
    str     w5, [x0, #GSYSCFG_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lau_minbf:
    ldr     x3, [x1, #SYSUPD_VAL0]
    str     x3, [x0, #GSYSCFG_MIN_BASE_FEE]
    ldr     w5, [x0, #GSYSCFG_FLAGS]
    orr     w5, w5, #MAKO_GSYSCFG_HAS_MIN_BASE_FEE
    str     w5, [x0, #GSYSCFG_FLAGS]
    mov     x0, #MAKO_OK
    ret
.Lau_da:
    ldr     x3, [x1, #SYSUPD_VAL0]
    mov     x4, #MAKO_DA_FOOTPRINT_DEFAULT
    cmp     x3, #0
    csel    x3, x4, x3, eq
    strh    w3, [x0, #GSYSCFG_DA_FOOTPRINT]
    ldr     w5, [x0, #GSYSCFG_FLAGS]
    orr     w5, w5, #MAKO_GSYSCFG_HAS_DA_FOOTPRINT
    str     w5, [x0, #GSYSCFG_FLAGS]
.Lau_ok:
    mov     x0, #MAKO_OK
    ret
FN_END mako_gen_syscfg_apply_update

/* i64 mako_gen_syscfg_process_log(MakoGenSysConfig *cfg, const MakoLog *log,
 *                                 const u8 sys_addr[20], u64 ecotone_active)
 * Filters log->addr == sys_addr, decodes ConfigUpdate log, applies it to cfg, and returns
 * applied kind (0..7) or MAKO_ERR_INVALID (-1) without mutating cfg. */
FN_BEGIN mako_gen_syscfg_process_log
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                 /* cfg */
    mov     x20, x1                 /* log */
    mov     x21, x3                 /* ecotone_active */
    /* upd[96] at [sp,#48..#143] */
    add     x0, x1, #LOG_ADDR
    mov     x1, x2                  /* sys_addr */
    bl      SYM(mako_addr_eq)
    cbz     x0, .Lpl_err

    add     x0, sp, #48
    mov     x1, x20                 /* log */
    mov     x2, x21                 /* ecotone_active */
    bl      SYM(mako_gen_sysupd_decode_log)
    tbnz    x0, #63, .Lpl_err

    mov     x0, x19                 /* cfg */
    add     x1, sp, #48
    bl      SYM(mako_gen_syscfg_apply_update)
    tbnz    x0, #63, .Lpl_err

    ldr     x0, [sp, #(48 + SYSUPD_KIND)]
    b       .Lpl_ret
.Lpl_err:
    mov     x0, #MAKO_ERR_INVALID
.Lpl_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_gen_syscfg_process_log
