/* EIP-1559 & EIP-4844 saturating fee calculation and bumping (base/base tx-manager/fees.rs). */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "txmgr_defs.inc"

.text

/* 1. u64 mako_txm_div10(u64 x) -> x / 10. Pure leaf helper for compositional Z3 proofs. */
FN_BEGIN mako_txm_div10
    mov     x8, #10
    udiv    x0, x0, x8
    ret
FN_END mako_txm_div10

/* 2. u64 mako_txm_calc_gas_fee_cap(u64 base_fee, u64 tip) -> sat_add(tip, sat_mul2(base_fee)). */
FN_BEGIN mako_txm_calc_gas_fee_cap
    adds    x8, x0, x0
    csinv   x8, x8, xzr, cc             /* sat_mul2(base_fee) */
    adds    x0, x1, x8
    csinv   x0, x0, xzr, cc             /* sat_add(tip, 2*base_fee) */
    ret
FN_END mako_txm_calc_gas_fee_cap

/* 3. u64 mako_txm_base_fee_from_caps(u64 fee_cap, u64 tip_cap) -> sat_sub(fee_cap, tip_cap)/2. */
FN_BEGIN mako_txm_base_fee_from_caps
    subs    x8, x0, x1
    csel    x8, x8, xzr, hs             /* sat_sub */
    lsr     x0, x8, #1
    ret
FN_END mako_txm_base_fee_from_caps

/* 4. u64 mako_txm_calc_blob_fee_cap(u64 blob_base_fee) -> sat_mul2(blob_base_fee). */
FN_BEGIN mako_txm_calc_blob_fee_cap
    adds    x0, x0, x0
    csinv   x0, x0, xzr, cc
    ret
FN_END mako_txm_calc_blob_fee_cap

/* 5. u64 mako_txm_calc_threshold(u64 x, u64 is_blob) -> geth replacement floor.
 * Regular (is_blob == 0): 10% bump (x + max(x/10, 1)).
 * Blob    (is_blob != 0): 100% bump (x + max(x, 1)). Saturates at UINT64_MAX. */
FN_BEGIN mako_txm_calc_threshold
    cbnz    x1, .Ltct_blob
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    bl      SYM(mako_txm_div10)         /* x0 = x / 10 */
    cmp     x0, #0
    mov     x8, #1
    csel    x8, x0, x8, ne              /* bump = max(x/10, 1) */
    adds    x0, x19, x8
    csinv   x0, x0, xzr, cc
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ltct_blob:
    cmp     x0, #0
    mov     x8, #1
    csel    x8, x0, x8, ne              /* bump = max(x, 1) */
    adds    x0, x0, x8
    csinv   x0, x0, xzr, cc
    ret
FN_END mako_txm_calc_threshold

/* 6. void mako_txm_update_fees(u64 old_tip, u64 old_cap, u64 new_tip, u64 new_base_fee,
 *                              u64 is_blob, u64 *out_pair)
 * Exact FeeCalculator::update_fees: stores out_pair[0] = tip, out_pair[1] = fee_cap >= tip. */
FN_BEGIN mako_txm_update_fees
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x1                     /* old_cap */
    mov     x20, x2                     /* new_tip */
    mov     x21, x3                     /* new_base_fee */
    mov     x22, x4                     /* is_blob */
    mov     x23, x5                     /* out_pair */
    mov     x1, x22
    bl      SYM(mako_txm_calc_threshold)
    mov     x24, x0                     /* threshold_tip */
    mov     x0, x19
    mov     x1, x22
    bl      SYM(mako_txm_calc_threshold)
    mov     x25, x0                     /* threshold_cap */
    mov     x0, x21
    mov     x1, x20
    bl      SYM(mako_txm_calc_gas_fee_cap)
    mov     x26, x0                     /* new_fee_cap */
    /* tip = max(new_tip, threshold_tip) */
    cmp     x20, x24
    csel    x19, x20, x24, hs           /* x19 = chosen tip */
    /* if new_fee_cap >= threshold_cap: recalc from chosen tip; else max(threshold_cap, tip) */
    cmp     x26, x25
    b.lo    .Ltuf_fb
    mov     x0, x21
    mov     x1, x19
    bl      SYM(mako_txm_calc_gas_fee_cap)
    b       .Ltuf_store
.Ltuf_fb:
    cmp     x25, x19
    csel    x0, x25, x19, hi
.Ltuf_store:
    stp     x19, x0, [x23, #0]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_txm_update_fees

/* 7. i64 mako_txm_check_limits(u64 fee, u64 suggested, u64 multiplier, u64 threshold)
 *      -> MAKO_OK or MAKO_ERR_OVERFLOW (FeeLimitExceeded).
 * Skips check when suggested < threshold; otherwise ceiling = sat_mul(multiplier, suggested). */
FN_BEGIN mako_txm_check_limits
    cmp     x1, x3
    b.lo    .Ltcl_ok
    umulh   x8, x2, x1                  /* high 64 bits of multiplier * suggested */
    mul     x9, x2, x1                  /* low 64 bits */
    cmp     x8, #0
    csinv   x9, x9, xzr, eq             /* ceiling = sat_mul(multiplier, suggested) */
    cmp     x0, x9
    b.hi    .Ltcl_ovf
.Ltcl_ok:
    mov     x0, #MAKO_OK
    ret
.Ltcl_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_txm_check_limits
