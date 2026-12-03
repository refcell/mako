/* EIP-4844 fake_exponential & Base BlobFeePolicy (tx-manager) in pure AArch64 assembly.
 *
 * Matches:
 *   - Ethereum EIP-4844 fake_exponential(factor, numerator, denominator) (overflow-safe)
 *   - base/base crates/utilities/tx-manager/src/blob_fee_policy.rs (BlobFeePolicy)
 *
 * BlobFeePolicy struct (32 bytes, 8-byte aligned):
 *   offset  0: lower_bound (u64, wei per blob)
 *   offset  8: upper_bound (u64, wei per blob, >= lower_bound)
 *   offset 16: decay_pct   (u64, 0..=100, default 90)
 *   offset 24: current_p   (u64, current max_priority_fee_per_gas per blob)
 *
 * Exports:
 *   u64 mako_bfp_sat_mul(u64 a, u64 b) -> saturating a * b
 *   u64 mako_bfp_sat_add(u64 a, u64 b) -> saturating a + b
 *   u64 mako_bfp_resync_nonce(u64 local_nonce, u64 l1_nonce) -> max(local, l1)
 *   u64 mako_bfp_fake_exp(u64 factor, u64 numerator, u64 denominator) -> EIP-4844 fee
 *   i64 mako_bfp_init(policy, lower, upper, decay_pct) -> 0 | MAKO_ERR_INVALID
 *   i64 mako_bfp_replacement_floor(policy, old_tip, old_fee, old_blob, nblobs, out3) -> 0|err
 *   i64 mako_bfp_calc_fees(policy, nblobs, base_fee, blob_fee, floor3, out3) -> 0 | err
 *   u64 mako_bfp_record_replacement(policy, paid_tip, nblobs) -> new_p
 *   u64 mako_bfp_record_landed(policy, paid_tip, nblobs) -> new_p
 */
#include "mako/abi.inc"
#include "mako/errno.inc"

#define BFP_LOWER       0
#define BFP_UPPER       8
#define BFP_DECAY_PCT   16
#define BFP_CURRENT_P   24
#define BFP_SIZE        32
#define BFP_MAX_ITERS   64

/* u64 mako_bfp_sat_mul(u64 a, u64 b) -> saturating 64-bit unsigned product. */
FN_BEGIN mako_bfp_sat_mul
    mul     x2, x0, x1
    umulh   x3, x0, x1
    mov     x4, #-1
    cmp     x3, #0
    csel    x0, x4, x2, ne
    ret
FN_END mako_bfp_sat_mul

/* u64 mako_bfp_sat_add(u64 a, u64 b) -> saturating 64-bit unsigned sum. */
FN_BEGIN mako_bfp_sat_add
    adds    x2, x0, x1
    mov     x3, #-1
    csel    x0, x3, x2, cs
    ret
FN_END mako_bfp_sat_add

/* u64 mako_bfp_resync_nonce(u64 local_nonce, u64 l1_nonce) -> max(local, l1). */
FN_BEGIN mako_bfp_resync_nonce
    cmp     x0, x1
    csel    x0, x0, x1, hs
    ret
FN_END mako_bfp_resync_nonce

/* u64 mako_bfp_fake_exp(u64 factor, u64 numerator, u64 denominator) -> blob base fee.
 * Exact EIP-4844 integer Taylor series using overflow-free q*N + (rem*N)/D decomposition.
 * Returns 0 if denominator == 0; saturates cleanly on overflow. */
FN_BEGIN mako_bfp_fake_exp
    cbz     x2, .Lbfe_zero
    mul     x3, x0, x2                  /* accum = factor * den */
    umulh   x4, x0, x2
    cbnz    x4, .Lbfe_sat
    mov     x5, #0                      /* output = 0 */
    mov     x6, #1                      /* i = 1 */
.Lbfe_loop:
    cbz     x3, .Lbfe_done
    cmp     x6, #BFP_MAX_ITERS
    b.hi    .Lbfe_done
    adds    x5, x5, x3                  /* output += accum */
    b.cs    .Lbfe_sat
    mul     x7, x2, x6                  /* d = den * i */
    umulh   x8, x2, x6
    cbnz    x8, .Lbfe_done
    udiv    x8, x3, x7                  /* q = accum / d */
    msub    x9, x8, x7, x3              /* rem = accum - q * d */
    mul     x10, x8, x1                 /* q * num */
    umulh   x11, x8, x1
    cbnz    x11, .Lbfe_sat
    mul     x12, x9, x1                 /* rem * num */
    umulh   x13, x9, x1
    cbnz    x13, .Lbfe_sat
    udiv    x12, x12, x7                /* (rem * num) / d */
    adds    x3, x10, x12                /* next accum */
    b.cs    .Lbfe_sat
    add     x6, x6, #1
    b       .Lbfe_loop
.Lbfe_done:
    udiv    x0, x5, x2
    ret
.Lbfe_sat:
    mov     x0, #-1
    ret
.Lbfe_zero:
    mov     x0, #0
    ret
FN_END mako_bfp_fake_exp

/* i64 mako_bfp_init(BlobFeePolicy *p, u64 lower, u64 upper, u64 decay_pct) -> 0 | -1. */
FN_BEGIN mako_bfp_init
    cmp     x1, x2
    b.hi    .Lbi_inv
    cmp     x3, #100
    b.hi    .Lbi_inv
    stp     x1, x2, [x0, #BFP_LOWER]
    stp     x3, x1, [x0, #BFP_DECAY_PCT] /* decay_pct, current_p = lower */
    mov     x0, #MAKO_OK
    ret
.Lbi_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bfp_init

/* i64 mako_bfp_replacement_floor(policy, old_tip, old_fee, old_blob, nblobs, out3) -> 0|err.
 * Doubles all 3 fields (EIP-4844 100% replacement threshold); rejects if 2*old_tip > upper*n. */
FN_BEGIN mako_bfp_replacement_floor
    cbz     x4, .Lbrf_inv
    ldr     x6, [x0, #BFP_UPPER]
    /* ceiling = sat_mul(upper, nblobs) */
    mul     x7, x6, x4
    umulh   x8, x6, x4
    mov     x9, #-1
    cmp     x8, #0
    csel    x7, x9, x7, ne
    /* new_tip = sat_add(old_tip, old_tip) */
    adds    x10, x1, x1
    csel    x10, x9, x10, cs
    cmp     x10, x7
    b.hi    .Lbrf_ovf
    adds    x11, x2, x2
    csel    x11, x9, x11, cs
    adds    x12, x3, x3
    csel    x12, x9, x12, cs
    stp     x10, x11, [x5, #0]
    str     x12, [x5, #16]
    mov     x0, #MAKO_OK
    ret
.Lbrf_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lbrf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bfp_replacement_floor

/* i64 mako_bfp_calc_fees(policy, nblobs, base_fee, blob_fee, floor3, out3) -> 0 | err.
 * Computes (tip, max_fee, max_blob) >= floor3 with tip <= upper * nblobs. */
FN_BEGIN mako_bfp_calc_fees
    cbz     x1, .Lbcf_inv
    ldr     x6, [x0, #BFP_UPPER]
    ldr     x7, [x0, #BFP_CURRENT_P]
    ldp     x8, x9, [x4, #0]            /* floor_tip, floor_fee */
    ldr     x10, [x4, #16]              /* floor_blob */
    mov     x11, #-1
    /* ceiling = sat_mul(upper, nblobs) */
    mul     x12, x6, x1
    umulh   x13, x6, x1
    cmp     x13, #0
    csel    x12, x11, x12, ne
    /* tip = max(sat_mul(p, nblobs), floor_tip) */
    mul     x13, x7, x1
    umulh   x14, x7, x1
    cmp     x14, #0
    csel    x13, x11, x13, ne
    cmp     x13, x8
    csel    x13, x13, x8, hs
    cmp     x13, x12
    b.hi    .Lbcf_ovf
    /* max_fee = max(sat_add(sat_add(base_fee, base_fee), tip), floor_fee) */
    adds    x14, x2, x2
    csel    x14, x11, x14, cs
    adds    x14, x14, x13
    csel    x14, x11, x14, cs
    cmp     x14, x9
    csel    x14, x14, x9, hs
    /* max_blob = max(sat_add(blob_fee, blob_fee), floor_blob) */
    adds    x15, x3, x3
    csel    x15, x11, x15, cs
    cmp     x15, x10
    csel    x15, x15, x10, hs
    stp     x13, x14, [x5, #0]
    str     x15, [x5, #16]
    mov     x0, #MAKO_OK
    ret
.Lbcf_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
.Lbcf_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_bfp_calc_fees

/* u64 mako_bfp_record_replacement(policy, paid_tip, nblobs) -> new_p in [lower, upper]. */
FN_BEGIN mako_bfp_record_replacement
    ldp     x3, x4, [x0, #BFP_LOWER]    /* lower, upper */
    ldr     x5, [x0, #BFP_CURRENT_P]
    cbz     x2, .Lbrr_done
    udiv    x6, x1, x2                  /* per_blob = paid_tip / nblobs */
    cmp     x6, x5
    csel    x5, x6, x5, hi              /* max(p, per_blob) */
    cmp     x5, x4
    csel    x5, x4, x5, hi              /* clamp <= upper */
    cmp     x5, x3
    csel    x5, x3, x5, lo              /* clamp >= lower */
    str     x5, [x0, #BFP_CURRENT_P]
.Lbrr_done:
    mov     x0, x5
    ret
FN_END mako_bfp_record_replacement

/* u64 mako_bfp_record_landed(policy, paid_tip, nblobs) -> new_p in [lower, upper].
 * Computes clamp(lower, upper, (paid_tip * decay_pct) / (100 * nblobs)). */
FN_BEGIN mako_bfp_record_landed
    ldp     x3, x4, [x0, #BFP_LOWER]    /* lower, upper */
    ldp     x5, x6, [x0, #BFP_DECAY_PCT] /* decay_pct, current_p */
    cbz     x2, .Lbrl_done
    mov     x7, #100
    mul     x8, x2, x7                  /* denom = 100 * nblobs */
    umulh   x9, x2, x7
    cbnz    x9, .Lbrl_lo
    /* Overflow-safe (paid_tip * decay_pct) / denom via q*decay + (rem*decay)/denom */
    udiv    x9, x1, x8
    msub    x10, x9, x8, x1
    mul     x9, x9, x5
    mul     x10, x10, x5
    udiv    x10, x10, x8
    adds    x6, x9, x10
    csel    x6, x4, x6, cs
    cmp     x6, x4
    csel    x6, x4, x6, hi
    cmp     x6, x3
    csel    x6, x3, x6, lo
    b       .Lbrl_store
.Lbrl_lo:
    mov     x6, x3
.Lbrl_store:
    str     x6, [x0, #BFP_CURRENT_P]
.Lbrl_done:
    mov     x0, x6
    ret
FN_END mako_bfp_record_landed
