/* EIP-4844 BlobFeePolicy mirroring base/base/crates/utilities/tx-manager/src/blob_fee_policy.rs. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "txmgr_defs.inc"

.text

/* 1. u64 mako_txm_sat_mul(u64 a, u64 b) -> min(a * b, UINT64_MAX). Pure leaf. */
FN_BEGIN mako_txm_sat_mul
    umulh   x8, x0, x1
    mul     x9, x0, x1
    cmp     x8, #0
    csinv   x0, x9, xzr, eq
    ret
FN_END mako_txm_sat_mul

/* 2. u64 mako_txm_div_u64(u64 num, u64 den) -> num / den (0 if den == 0). Pure leaf. */
FN_BEGIN mako_txm_div_u64
    cbz     x1, .Ltdu_zero
    udiv    x0, x0, x1
    ret
.Ltdu_zero:
    mov     x0, #0
    ret
FN_END mako_txm_div_u64

/* 3. i64 mako_txm_bfp_init(MakoBlobFeePolicy *p, u64 lower, u64 upper, u64 decay_pct)
 *      -> MAKO_OK or MAKO_ERR_INVALID (if lower > upper or decay_pct > 100). Pure leaf. */
FN_BEGIN mako_txm_bfp_init
    cmp     x1, x2
    b.hi    .Lbfi_inv
    cmp     x3, #100
    b.hi    .Lbfi_inv
    stp     x1, x2, [x0, #TXM_BFP_LOWER_BOUND]
    stp     x3, x1, [x0, #TXM_BFP_DECAY_PCT]
    mov     x0, #MAKO_OK
    ret
.Lbfi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txm_bfp_init

/* 4. u64 mako_txm_bfp_cur(const MakoBlobFeePolicy *p) -> current p (wei/blob). Pure leaf. */
FN_BEGIN mako_txm_bfp_cur
    ldr     x0, [x0, #TXM_BFP_CUR_PER_BLOB]
    ret
FN_END mako_txm_bfp_cur

/* 5. i64 mako_txm_bfp_check_upper(const MakoBlobFeePolicy *p, u64 tip_cap, u64 blob_count)
 *      -> MAKO_OK or MAKO_ERR_OVERFLOW (FeeLimitExceeded when tip_cap > upper * blob_count). */
FN_BEGIN mako_txm_bfp_check_upper
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1                     /* tip_cap */
    ldr     x0, [x0, #TXM_BFP_UPPER_BOUND]
    mov     x1, x2                      /* blob_count */
    bl      SYM(mako_txm_sat_mul)       /* ceiling = upper_bound.saturating_mul(blob_count) */
    cmp     x19, x0
    mov     x8, #MAKO_ERR_OVERFLOW
    csel    x0, x8, xzr, hi
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_txm_bfp_check_upper

/* 6. i64 mako_txm_bfp_fees(const MakoBlobFeePolicy *p, u64 blob_count, u64 base_fee,
 *                          u64 blob_base_fee, const MakoBlobFees *floor_or_null,
 *                          MakoBlobFees *out) -> MAKO_OK or MAKO_ERR_OVERFLOW. */
FN_BEGIN mako_txm_bfp_fees
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    str     x25, [sp, #64]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* blob_count */
    mov     x21, x2                     /* base_fee */
    mov     x22, x3                     /* blob_base_fee */
    mov     x23, x4                     /* floor_or_null */
    mov     x24, x5                     /* out */
    ldr     x0, [x19, #TXM_BFP_CUR_PER_BLOB]
    mov     x1, x20
    bl      SYM(mako_txm_sat_mul)       /* p * blob_count */
    cbz     x23, .Lbff_chk
    ldr     x8, [x23, #TXM_BF_TIP_CAP]
    cmp     x0, x8
    csel    x0, x0, x8, hs              /* max(p * n, floor.tip) */
.Lbff_chk:
    mov     x25, x0                     /* tip */
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    bl      SYM(mako_txm_bfp_check_upper)
    cbnz    x0, .Lbff_ret
    mov     x0, x21
    mov     x1, x25
    bl      SYM(mako_txm_calc_gas_fee_cap)
    cbz     x23, .Lbff_st_fee
    ldr     x8, [x23, #TXM_BF_FEE_CAP]
    cmp     x0, x8
    csel    x0, x0, x8, hs
.Lbff_st_fee:
    mov     x21, x0
    mov     x0, x22
    bl      SYM(mako_txm_calc_blob_fee_cap)
    cbz     x23, .Lbff_st_blob
    ldr     x8, [x23, #TXM_BF_BLOB_CAP]
    cmp     x0, x8
    csel    x0, x0, x8, hs
.Lbff_st_blob:
    stp     x25, x21, [x24, #TXM_BF_TIP_CAP]
    str     x0, [x24, #TXM_BF_BLOB_CAP]
    mov     x0, #MAKO_OK
.Lbff_ret:
    ldr     x25, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_txm_bfp_fees

/* 7. i64 mako_txm_bfp_replacement(const MakoBlobFeePolicy *p, const MakoBlobFees *old,
 *                                 u64 blob_count, MakoBlobFees *out)
 *      -> MAKO_OK or MAKO_ERR_OVERFLOW. Doubles all three fields within upper_bound * n. */
FN_BEGIN mako_txm_bfp_replacement
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    str     x23, [sp, #48]
    mov     x19, x0                     /* p */
    mov     x20, x1                     /* old */
    mov     x21, x2                     /* blob_count */
    mov     x22, x3                     /* out */
    ldr     x0, [x20, #TXM_BF_TIP_CAP]
    mov     x1, #1                      /* is_blob = true (+100%) */
    bl      SYM(mako_txm_calc_threshold)
    mov     x23, x0                     /* doubled tip */
    mov     x0, x19
    mov     x1, x23
    mov     x2, x21
    bl      SYM(mako_txm_bfp_check_upper)
    cbnz    x0, .Lbfr_ret
    ldr     x0, [x20, #TXM_BF_FEE_CAP]
    mov     x1, #1
    bl      SYM(mako_txm_calc_threshold)
    stp     x23, x0, [x22, #TXM_BF_TIP_CAP]
    ldr     x0, [x20, #TXM_BF_BLOB_CAP]
    mov     x1, #1
    bl      SYM(mako_txm_calc_threshold)
    str     x0, [x22, #TXM_BF_BLOB_CAP]
    mov     x0, #MAKO_OK
.Lbfr_ret:
    ldr     x23, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_txm_bfp_replacement

/* 8. i64 mako_txm_bfp_record_replacement(MakoBlobFeePolicy *p, u64 tip_cap, u64 blob_count)
 *      -> MAKO_OK or MAKO_ERR_INVALID (blob_count == 0). Raises cur to max(cur, tip / n). */
FN_BEGIN mako_txm_bfp_record_replacement
    cbz     x2, .Lbrr_inv
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x0
    mov     x0, x1
    mov     x1, x2
    bl      SYM(mako_txm_div_u64)       /* per_blob = tip_cap / blob_count */
    ldr     x8, [x19, #TXM_BFP_CUR_PER_BLOB]
    cmp     x8, x0
    csel    x8, x8, x0, hs
    str     x8, [x19, #TXM_BFP_CUR_PER_BLOB]
    mov     x0, #MAKO_OK
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbrr_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txm_bfp_record_replacement

/* 9. i64 mako_txm_bfp_record_landed(MakoBlobFeePolicy *p, u64 tip_cap, u64 blob_count)
 *      -> MAKO_OK or MAKO_ERR_INVALID (blob_count == 0).
 * Sets cur = max((tip_cap * decay_pct) / 100 / blob_count, lower_bound). */
FN_BEGIN mako_txm_bfp_record_landed
    cbz     x2, .Lbrl_inv
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* p */
    mov     x20, x2                     /* blob_count */
    mov     x0, x1                      /* tip_cap */
    ldr     x1, [x19, #TXM_BFP_DECAY_PCT]
    bl      SYM(mako_txm_sat_mul)       /* tip_cap.saturating_mul(decay_pct) */
    mov     x1, #100
    bl      SYM(mako_txm_div_u64)       /* / 100 */
    mov     x1, x20
    bl      SYM(mako_txm_div_u64)       /* / blob_count */
    ldr     x8, [x19, #TXM_BFP_LOWER_BOUND]
    cmp     x0, x8
    csel    x0, x0, x8, hs
    str     x0, [x19, #TXM_BFP_CUR_PER_BLOB]
    mov     x0, #MAKO_OK
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lbrl_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_txm_bfp_record_landed
