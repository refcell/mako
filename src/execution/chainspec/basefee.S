/* EIP-1559 Base fee calculator (Bedrock, Canyon, Holocene, Jovian) in pure AArch64 assembly.
 * Exact 128-bit intermediate arithmetic, big-endian extra_data decoding, and Jovian min_base_fee.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "chainspec.inc"

/* (x0=r', x1=lo', x2=q') mako_u128_div_step(x0=r, x1=lo, x2=q, x3=d).
 * Executes one bit of restoring 128-by-64 unsigned division.
 * Preconditions: d > 0, r < d, (q >> 63) == 0. */
FN_BEGIN mako_u128_div_step
    adds    x1, x1, x1
    adcs    x0, x0, x0
    b.cs    .Ldivstep_sub
    cmp     x0, x3
    b.lo    .Ldivstep_nosub
.Ldivstep_sub:
    sub     x0, x0, x3
    add     x2, x2, x2
    add     x2, x2, #1
    ret
.Ldivstep_nosub:
    add     x2, x2, x2
    ret
FN_END mako_u128_div_step

/* (x0=q, x1=rem) mako_u128_div_u64(x0=hi, x1=lo, x2=d).
 * Exact 128-by-64 unsigned division for hi < d and d > 0. */
FN_BEGIN mako_u128_div_u64
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x2
    mov     x20, #64
    mov     x2, #0
.Ldiv128_loop:
    cbz     x20, .Ldiv128_done
    mov     x3, x19
    bl      SYM(mako_u128_div_step)
    sub     x20, x20, #1
    b       .Ldiv128_loop
.Ldiv128_done:
    mov     x1, x0
    mov     x0, x2
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_u128_div_u64

/* (x0=q_lo, x1=q_hi) mako_u128_div_u64_quot(x0=hi, x1=lo, x2=d).
 * Full 128-bit quotient of ((hi << 64) | lo) / d for any hi, lo and d > 0. */
FN_BEGIN mako_u128_div_u64_quot
    cbnz    x0, .Ldivq_wide
    udiv    x0, x1, x2
    mov     x1, #0
    ret
.Ldivq_wide:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    cmp     x0, x2
    b.hs    .Ldivq_two
    bl      SYM(mako_u128_div_u64)
    mov     x1, #0
    b       .Ldivq_ret
.Ldivq_two:
    mov     x19, x1
    mov     x20, x2
    mov     x1, x0
    mov     x0, #0
    bl      SYM(mako_u128_div_u64)
    mov     x21, x0
    mov     x0, x1
    mov     x1, x19
    mov     x2, x20
    bl      SYM(mako_u128_div_u64)
    mov     x1, x21
.Ldivq_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_u128_div_u64_quot

/* (x0=d_lo, x1=d_hi) mako_eip1559_fee_delta(x0=base_fee, x1=delta_gas,
 *     x2=gas_target, x3=denom).
 * Computes exact 128-bit floor(floor(base_fee * delta_gas / gas_target) / denom).
 * Preconditions: gas_target > 0, denom > 0. */
FN_BEGIN mako_eip1559_fee_delta
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x3
    umulh   x4, x0, x1
    mul     x1, x0, x1
    mov     x0, x4
    bl      SYM(mako_u128_div_u64_quot)
    mov     x2, x19
    mov     x4, x0
    mov     x0, x1
    mov     x1, x4
    bl      SYM(mako_u128_div_u64_quot)
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_eip1559_fee_delta

/* i64 mako_eip1559_calc_base_fee(x0=gas_used, x1=gas_limit, x2=base_fee,
 *     x3=elasticity, x4=denom, x5=u64 *out_fee) -> MAKO_OK or MAKO_ERR_INVALID. */
FN_BEGIN mako_eip1559_calc_base_fee
    cbz     x3, .Lbf_err
    cbz     x4, .Lbf_err
    cmp     x1, x3
    b.lo    .Lbf_err
    udiv    x6, x1, x3
    cmp     x0, x6
    b.eq    .Lbf_same
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x2
    mov     x20, x5
    cset    x21, hi
    sub     x7, x0, x6
    sub     x8, x6, x0
    csel    x1, x7, x8, hi
    mov     x0, x19
    mov     x2, x6
    mov     x3, x4
    bl      SYM(mako_eip1559_fee_delta)
    cbz     x21, .Lbf_dec
    orr     x7, x0, x1
    mov     x8, #1
    cmp     x7, #0
    csel    x0, x8, x0, eq
    adds    x7, x19, x0
    mov     x8, #-1
    csel    x7, x8, x7, cs
    cmp     x1, #0
    csel    x7, x8, x7, ne
    b       .Lbf_store
.Lbf_dec:
    subs    x7, x19, x0
    csel    x7, xzr, x7, lo
    cmp     x1, #0
    csel    x7, xzr, x7, ne
.Lbf_store:
    str     x7, [x20]
    mov     x0, #MAKO_OK
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
.Lbf_same:
    str     x2, [x5]
    mov     x0, #MAKO_OK
    ret
.Lbf_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eip1559_calc_base_fee

/* i64 mako_eip1559_decode_holocene_extra(x0=const u8 *extra, x1=extra_len,
 *     x2=u64 *out_elasticity, x3=u64 *out_denom) -> MAKO_OK or MAKO_ERR_INVALID.
 * Format (9 bytes): [ver=0 (1B)][denom BE u32 (4B)][elasticity BE u32 (4B)]. */
FN_BEGIN mako_eip1559_decode_holocene_extra
    cmp     x1, #MAKO_HOLOCENE_EXTRA_LEN
    b.ne    .Lholo_err
    ldrb    w4, [x0]
    cmp     w4, #MAKO_HOLOCENE_VERSION
    b.ne    .Lholo_err
    ldr     w4, [x0, #1]
    rev     x4, x4
    lsr     x4, x4, #32
    ldr     w5, [x0, #5]
    rev     x5, x5
    lsr     x5, x5, #32
    str     x5, [x2]
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Lholo_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eip1559_decode_holocene_extra

/* i64 mako_eip1559_decode_jovian_extra(x0=const u8 *extra, x1=extra_len,
 *     x2=u64 out[3]: {elasticity, denom, min_base_fee}) -> MAKO_OK or MAKO_ERR_INVALID.
 * Format (17 bytes): [ver=1 (1B)][denom BE u32 (4B)][elast BE u32 (4B)][min_fee BE u64 (8B)]. */
FN_BEGIN mako_eip1559_decode_jovian_extra
    cmp     x1, #MAKO_JOVIAN_EXTRA_LEN
    b.ne    .Ljov_err
    ldrb    w3, [x0]
    cmp     w3, #MAKO_JOVIAN_VERSION
    b.ne    .Ljov_err
    ldr     w4, [x0, #1]
    rev     x4, x4
    lsr     x4, x4, #32
    ldr     w5, [x0, #5]
    rev     x5, x5
    lsr     x5, x5, #32
    ldr     x6, [x0, #9]
    rev     x6, x6
    str     x5, [x2, #JOVIAN_OUT_ELASTICITY]
    str     x4, [x2, #JOVIAN_OUT_DENOM]
    str     x6, [x2, #JOVIAN_OUT_MIN_BASE_FEE]
    mov     x0, #MAKO_OK
    ret
.Ljov_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eip1559_decode_jovian_extra

/* i64 mako_eip1559_resolve_params(x0=extra_elast, x1=extra_denom, x2=def_elast,
 *     x3=def_denom, x4=u64 *out_elast, x5=u64 *out_denom) -> MAKO_OK or MAKO_ERR_INVALID.
 * Matches base_fee_params_from_extra_data: (0,0) -> defaults; mixed zero -> error. */
FN_BEGIN mako_eip1559_resolve_params
    orr     x6, x0, x1
    cbz     x6, .Lres_use_def
    cbz     x0, .Lres_err
    cbz     x1, .Lres_err
    str     x0, [x4]
    str     x1, [x5]
    mov     x0, #MAKO_OK
    ret
.Lres_use_def:
    cbz     x2, .Lres_err
    cbz     x3, .Lres_err
    str     x2, [x4]
    str     x3, [x5]
    mov     x0, #MAKO_OK
    ret
.Lres_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_eip1559_resolve_params

/* i64 mako_chainspec_default_basefee_params(x0=chain_id, x1=timestamp,
 *     x2=u64 *out_elast, x3=u64 *out_denom) -> MAKO_OK or MAKO_ERR_UNSUPPORTED. */
FN_BEGIN mako_chainspec_default_basefee_params
    movz    x4, #MAKO_CHAIN_BASE_MAINNET
    cmp     x0, x4
    b.eq    .Ldef_mainnet
    movz    x4, #(MAKO_CHAIN_BASE_SEPOLIA & 0xffff)
    movk    x4, #((MAKO_CHAIN_BASE_SEPOLIA >> 16) & 0xffff), lsl #16
    cmp     x0, x4
    b.eq    .Ldef_sepolia
    movz    x4, #(MAKO_CHAIN_BASE_DEVNET & 0xffff)
    movk    x4, #((MAKO_CHAIN_BASE_DEVNET >> 16) & 0xffff), lsl #16
    cmp     x0, x4
    b.eq    .Ldef_devnet
    mov     x0, #MAKO_ERR_UNSUPPORTED
    ret
.Ldef_mainnet:
    mov     x5, #MAKO_MAINNET_ELASTICITY
    movz    x6, #(MAKO_MAINNET_CANYON_TS & 0xffff)
    movk    x6, #((MAKO_MAINNET_CANYON_TS >> 16) & 0xffff), lsl #16
    b       .Ldef_pick_denom
.Ldef_sepolia:
    mov     x5, #MAKO_SEPOLIA_ELASTICITY
    movz    x6, #(MAKO_SEPOLIA_CANYON_TS & 0xffff)
    movk    x6, #((MAKO_SEPOLIA_CANYON_TS >> 16) & 0xffff), lsl #16
.Ldef_pick_denom:
    mov     x7, #MAKO_CANYON_DENOMINATOR
    mov     x8, #MAKO_BEDROCK_DENOMINATOR
    cmp     x1, x6
    csel    x7, x7, x8, hs
    str     x5, [x2]
    str     x7, [x3]
    mov     x0, #MAKO_OK
    ret
.Ldef_devnet:
    mov     x5, #MAKO_DEVNET_ELASTICITY
    mov     x7, #MAKO_CANYON_DENOMINATOR
    str     x5, [x2]
    str     x7, [x3]
    mov     x0, #MAKO_OK
    ret
FN_END mako_chainspec_default_basefee_params

/* i64 mako_chainspec_resolve_fork_params(x0=chain_id, x1=mode, x2=timestamp,
 *     x3=const u8 *extra, x4=u64 extra_len, x5=u64 out[3]: {elast, denom, min_fee})
 * -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_UNSUPPORTED. */
FN_BEGIN mako_chainspec_resolve_fork_params
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x1
    mov     x20, x3
    mov     x21, x4
    mov     x22, x5
    /* Stack locals: [sp,#48..71]=decoded[3], [sp,#72]=elast, [sp,#80]=denom, [sp,#88]=min_fee. */
    mov     x1, x2
    add     x2, sp, #72
    add     x3, sp, #80
    bl      SYM(mako_chainspec_default_basefee_params)
    cbnz    x0, .Lrfp_ret
    cmp     x19, #MAKO_BF_MODE_JOVIAN
    b.hi    .Lrfp_unsup
    str     xzr, [sp, #88]
    cmp     x19, #MAKO_BF_MODE_HOLOCENE
    b.lo    .Lrfp_store_ok
    b.eq    .Lrfp_holo
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #48
    bl      SYM(mako_eip1559_decode_jovian_extra)
    cbnz    x0, .Lrfp_ret
    ldr     x6, [sp, #(48 + JOVIAN_OUT_MIN_BASE_FEE)]
    str     x6, [sp, #88]
    b       .Lrfp_res
.Lrfp_holo:
    mov     x0, x20
    mov     x1, x21
    add     x2, sp, #48
    add     x3, sp, #56
    bl      SYM(mako_eip1559_decode_holocene_extra)
    cbnz    x0, .Lrfp_ret
.Lrfp_res:
    ldr     x0, [sp, #48]
    ldr     x1, [sp, #56]
    ldr     x2, [sp, #72]
    ldr     x3, [sp, #80]
    add     x4, sp, #72
    add     x5, sp, #80
    bl      SYM(mako_eip1559_resolve_params)
    cbnz    x0, .Lrfp_ret
.Lrfp_store_ok:
    ldr     x6, [sp, #72]
    ldr     x7, [sp, #80]
    ldr     x8, [sp, #88]
    str     x6, [x22, #JOVIAN_OUT_ELASTICITY]
    str     x7, [x22, #JOVIAN_OUT_DENOM]
    str     x8, [x22, #JOVIAN_OUT_MIN_BASE_FEE]
    mov     x0, #MAKO_OK
    b       .Lrfp_ret
.Lrfp_unsup:
    mov     x0, #MAKO_ERR_UNSUPPORTED
.Lrfp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_chainspec_resolve_fork_params

/* i64 mako_chainspec_next_base_fee(x0=const MakoBaseFeeCtx *ctx, x1=const u8 *extra,
 *     x2=u64 extra_len, x3=u64 *out_fee) -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_UNSUPPORTED.
 * Unified Bedrock / Canyon / Holocene / Jovian next-block base fee calculator. */
FN_BEGIN mako_chainspec_next_base_fee
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    /* Stack locals: [sp,#48..71] = params[3] {elast, denom, min_fee}. */
    ldr     x0, [x19, #BF_CTX_CHAIN_ID]
    ldr     x21, [x19, #BF_CTX_MODE]
    mov     x3, x1
    mov     x4, x2
    mov     x1, x21
    ldr     x2, [x19, #BF_CTX_TIMESTAMP]
    add     x5, sp, #48
    bl      SYM(mako_chainspec_resolve_fork_params)
    cbnz    x0, .Lnext_ret
    ldr     x0, [x19, #BF_CTX_GAS_USED]
    cmp     x21, #MAKO_BF_MODE_JOVIAN
    b.ne    .Lnext_do_calc
    ldr     x6, [x19, #BF_CTX_BLOB_GAS_USED]
    cmp     x0, x6
    csel    x0, x0, x6, hs
.Lnext_do_calc:
    ldr     x1, [x19, #BF_CTX_GAS_LIMIT]
    ldr     x2, [x19, #BF_CTX_BASE_FEE]
    ldr     x3, [sp, #(48 + JOVIAN_OUT_ELASTICITY)]
    ldr     x4, [sp, #(48 + JOVIAN_OUT_DENOM)]
    mov     x5, x20
    bl      SYM(mako_eip1559_calc_base_fee)
    cbnz    x0, .Lnext_ret
    ldr     x6, [x20]
    ldr     x7, [sp, #(48 + JOVIAN_OUT_MIN_BASE_FEE)]
    cmp     x6, x7
    csel    x6, x7, x6, lo
    str     x6, [x20]
    mov     x0, #MAKO_OK
.Lnext_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_chainspec_next_base_fee
