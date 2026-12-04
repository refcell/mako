/* Transaction Bundle eligibility, reverting/dropping hash matching, Fjord DA
 * estimation, metering aggregation & deterministic RFC-4122 BundleId derivation.
 * Matches base/base crates/common/{bundles,flz} and crates/execution/metering. */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

SECTION_RODATA
.align 3
.Lbundle_id_dom:
    .ascii  "mako.bundle.id.v1"

.text

/* u64 mako_bundle_flz_est_scaled(u64 fastlz_size) -> scaled bytes (x 1e6).
 * Exact base-common-flz:
 *   max(100_000_000, fastlz_size.saturating_mul(836_500).saturating_sub(42_585_600)). */
FN_BEGIN mako_bundle_flz_est_scaled
    movz    x1, #0xC394
    movk    x1, #0x000C, lsl #16        /* 836_500 */
    mul     x2, x0, x1
    umulh   x3, x0, x1
    cmp     x3, #0
    csinv   x2, x2, xzr, eq             /* saturating_mul */
    movz    x4, #0xCE00
    movk    x4, #0x0289, lsl #16        /* 42_585_600 */
    subs    x2, x2, x4
    csel    x2, x2, xzr, hs             /* saturating_sub */
    movz    x5, #0xE100
    movk    x5, #0x05F5, lsl #16        /* 100_000_000 */
    cmp     x2, x5
    csel    x0, x2, x5, hs              /* max(_, MIN_TX_SIZE_SCALED) */
    ret
FN_END mako_bundle_flz_est_scaled

/* u64 mako_bundle_tx_da_size(const u8 *raw_tx, u64 len, u32 htab[8192]) -> Fjord DA bytes.
 * Exact tx_estimated_size_fjord_bytes(raw_tx) = est_scaled(flz_compress_len(raw_tx)) / 1e6. */
FN_BEGIN mako_bundle_tx_da_size
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      SYM(mako_flz_compress_len)
    bl      SYM(mako_bundle_flz_est_scaled)
    movz    x1, #0x4240
    movk    x1, #0x000F, lsl #16        /* 1_000_000 */
    udiv    x0, x0, x1
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_bundle_tx_da_size

/* u64 mako_bundle_da_size_sum(const MakoSlice *txs, u64 count, u32 htab[8192]) -> sat sum.
 * Exact BundleExtensions::da_size() with saturating u64 accumulation. */
FN_BEGIN mako_bundle_da_size_sum
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                     /* txs cursor */
    mov     x20, x1                     /* remaining */
    mov     x21, x2                     /* htab */
    mov     x22, #0                     /* acc */
.Lbda_loop:
    cbz     x20, .Lbda_done
    ldp     x0, x1, [x19], #SLICE_SIZE
    mov     x2, x21
    bl      SYM(mako_bundle_tx_da_size)
    adds    x22, x22, x0
    csinv   x22, x22, xzr, cc           /* saturating_add */
    sub     x20, x20, #1
    b       .Lbda_loop
.Lbda_done:
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bundle_da_size_sum

/* i64 mako_bundle_hash_from_hashes(u8 out32[32], const u8 *hashes32, u64 count) -> MAKO_OK|err.
 * Exact BundleExtensions::bundle_hash() = keccak256(hashes[0] || ... || hashes[count-1]). */
FN_BEGIN mako_bundle_hash_from_hashes
    lsr     x3, x2, #58
    cbnz    x3, .Lbhh_ovf
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    lsl     x2, x2, #5
    bl      SYM(mako_keccak256)
    mov     x0, #MAKO_OK
    ldp     x29, x30, [sp], #16
    ret
.Lbhh_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    ret
FN_END mako_bundle_hash_from_hashes

/* void mako_bundle_hash_from_raw(u8 out32[32], const MakoSlice *txs, u64 count).
 * Zero-alloc streaming keccak256(keccak256(tx[0]) || ... || keccak256(tx[count-1])). */
FN_BEGIN mako_bundle_hash_from_raw
    stp     x29, x30, [sp, #-288]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* out32 */
    mov     x20, x1                     /* txs cursor */
    mov     x21, x2                     /* remaining */
    add     x0, sp, #48                 /* KeccakCtx (208B: 48..255) */
    bl      SYM(mako_keccak_init)
.Lbhr_loop:
    cbz     x21, .Lbhr_fin
    add     x0, sp, #256                /* txh (32B: 256..287) */
    ldp     x1, x2, [x20], #SLICE_SIZE
    bl      SYM(mako_keccak256)
    add     x0, sp, #48
    add     x1, sp, #256
    mov     x2, #B256_SIZE
    bl      SYM(mako_keccak_update)
    sub     x21, x21, #1
    b       .Lbhr_loop
.Lbhr_fin:
    add     x0, sp, #48
    add     x1, sp, #256                /* finalize into stack scratch txh[32] */
    bl      SYM(mako_keccak_final)
    mov     x0, x19                     /* out32 */
    ldp     x2, x3, [sp, #256]
    ldp     x4, x5, [sp, #272]
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #288
    stp     x2, x3, [x0, #0]
    stp     x4, x5, [x0, #16]
    ret
FN_END mako_bundle_hash_from_raw

/* void mako_bundle_id_derive(u8 out16[16], const u8 bundle_hash[32],
 *                            u64 target_block, u64 min_ts, u64 max_ts).
 * Deterministic RFC-4122 v8 UUID:
 *   dig = keccak256("mako.bundle.id.v1" || bundle_hash || be64(blk) || be64(min) || be64(max))
 *   out16 = dig[0..16]; sets version nibble (byte 6 = 0x8?) and RFC-4122 variant (byte 8). */
FN_BEGIN mako_bundle_id_derive
    stp     x29, x30, [sp, #-320]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* out16 */
    mov     x20, x1                     /* bundle_hash */
    rev     x2, x2
    rev     x3, x3
    rev     x4, x4
    stp     x2, x3, [sp, #288]          /* be24 at 288..311 */
    str     x4, [sp, #304]
    add     x0, sp, #48                 /* KeccakCtx (208B: 48..255) */
    bl      SYM(mako_keccak_init)
    add     x0, sp, #48
    ADR_PAGE(x1, .Lbundle_id_dom)
    ADD_PAGEOFF(x1, .Lbundle_id_dom)
    mov     x2, #17
    bl      SYM(mako_keccak_update)
    add     x0, sp, #48
    mov     x1, x20
    mov     x2, #B256_SIZE
    bl      SYM(mako_keccak_update)
    add     x0, sp, #48
    add     x1, sp, #288
    mov     x2, #24
    bl      SYM(mako_keccak_update)
    add     x0, sp, #48
    add     x1, sp, #256                /* dig32 at 256..287 */
    bl      SYM(mako_keccak_final)
    ldp     x2, x3, [sp, #256]
    stp     x2, x3, [x19, #0]
    ldrb    w4, [x19, #6]
    and     w4, w4, #0x0f
    orr     w4, w4, #0x80
    strb    w4, [x19, #6]
    ldrb    w5, [x19, #8]
    and     w5, w5, #0x3f
    orr     w5, w5, #0x80
    strb    w5, [x19, #8]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #320
    ret
FN_END mako_bundle_id_derive

/* u64 mako_bundle_check_eligibility(const MakoBundleSpec *spec, u64 cur_block, u64 cur_ts)
 * -> MAKO_BUNDLE_ELIG_* (0..5). */
FN_BEGIN mako_bundle_check_eligibility
    ldr     x3, [x0, #(BSPEC_TXS + SLICE_LEN)]
    cbz     x3, .Lbel_empty
    ldr     x4, [x0, #BSPEC_MIN_TS]
    ldr     x5, [x0, #BSPEC_MAX_TS]
    cbz     x4, .Lbel_blk
    cbz     x5, .Lbel_blk
    cmp     x4, x5
    b.hi    .Lbel_window
.Lbel_blk:
    ldr     x6, [x0, #BSPEC_BLOCK_NUM]
    cbz     x6, .Lbel_min
    cmp     x6, x1
    b.ne    .Lbel_wblk
.Lbel_min:
    cbz     x4, .Lbel_max
    cmp     x2, x4
    b.lo    .Lbel_early
.Lbel_max:
    cbz     x5, .Lbel_ok
    cmp     x2, x5
    b.hi    .Lbel_exp
.Lbel_ok:
    mov     x0, #MAKO_BUNDLE_ELIG_OK
    ret
.Lbel_empty:
    mov     x0, #MAKO_BUNDLE_ELIG_EMPTY
    ret
.Lbel_window:
    mov     x0, #MAKO_BUNDLE_ELIG_BAD_WINDOW
    ret
.Lbel_wblk:
    mov     x0, #MAKO_BUNDLE_ELIG_WRONG_BLOCK
    ret
.Lbel_early:
    mov     x0, #MAKO_BUNDLE_ELIG_TOO_EARLY
    ret
.Lbel_exp:
    mov     x0, #MAKO_BUNDLE_ELIG_EXPIRED
    ret
FN_END mako_bundle_check_eligibility

/* u64 mako_bundle_hash_in_list(const u8 target[32], const u8 *list32, u64 count) -> 1 | 0.
 * Constant-time per-element B256 equality search. */
FN_BEGIN mako_bundle_hash_in_list
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, xzr, [sp, #32]
    mov     x19, x0                     /* target */
    mov     x20, x1                     /* cursor */
    mov     x21, x2                     /* remaining */
.Lbhil_loop:
    cbz     x21, .Lbhil_no
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_b256_eq)
    cbnz    x0, .Lbhil_yes
    add     x20, x20, #B256_SIZE
    sub     x21, x21, #1
    b       .Lbhil_loop
.Lbhil_yes:
    mov     x0, #1
    b       .Lbhil_ret
.Lbhil_no:
    mov     x0, #0
.Lbhil_ret:
    ldp     x21, xzr, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_bundle_hash_in_list

/* u64 mako_bundle_tx_failure_action(const MakoBundleSpec *spec, const u8 tx_hash[32])
 * -> MAKO_BUNDLE_ONFAIL_{DROP_OK=2, REVERT_OK=1, REJECT=0}. */
FN_BEGIN mako_bundle_tx_failure_action
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                     /* spec */
    mov     x20, x1                     /* tx_hash */
    mov     x0, x20
    ldp     x1, x2, [x19, #BSPEC_DROPPING]
    bl      SYM(mako_bundle_hash_in_list)
    cbnz    x0, .Lbfa_drop
    mov     x0, x20
    ldp     x1, x2, [x19, #BSPEC_REVERTING]
    bl      SYM(mako_bundle_hash_in_list)
    cbnz    x0, .Lbfa_rev
    mov     x0, #MAKO_BUNDLE_ONFAIL_REJECT
    b       .Lbfa_ret
.Lbfa_drop:
    mov     x0, #MAKO_BUNDLE_ONFAIL_DROP_OK
    b       .Lbfa_ret
.Lbfa_rev:
    mov     x0, #MAKO_BUNDLE_ONFAIL_REVERT_OK
.Lbfa_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_bundle_tx_failure_action

/* void mako_bundle_tx_gas_fee(U256 *out_fee, u64 gas_used, u64 gas_price).
 * Exact U256::from(gas_used) * U256::from(gas_price). */
FN_BEGIN mako_bundle_tx_gas_fee
    mul     x3, x1, x2
    umulh   x4, x1, x2
    stp     x3, x4, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    ret
FN_END mako_bundle_tx_gas_fee

/* void mako_bundle_effective_gas_price(U256 *out_price, const U256 *total_fees,
 *                                      u64 total_gas_used).
 * Exact base-ref metering RPC: total_gas_used > 0 ? total_fees / U256(gas) : 0. */
FN_BEGIN mako_bundle_effective_gas_price
    cbz     x2, .Lbegp_zero
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x2, xzr, [sp, #16]          /* divisor U256 at 16..47 */
    stp     xzr, xzr, [sp, #32]
    mov     x2, x1                      /* a = total_fees */
    add     x1, sp, #48                 /* r_dst at 48..79 */
    add     x3, sp, #16                 /* b = U256(total_gas_used) */
    bl      SYM(mako_u256_udivmod)
    ldp     x29, x30, [sp], #80
    ret
.Lbegp_zero:
    stp     xzr, xzr, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    ret
FN_END mako_bundle_effective_gas_price

/* void mako_bundle_u256_sat_add(U256 *acc, const U256 *rhs).
 * Branchless alias-safe saturating 256-bit addition: *acc = acc.saturating_add(rhs). */
FN_BEGIN mako_bundle_u256_sat_add
    ldp     x2, x3, [x0, #U256_W0]
    ldp     x4, x5, [x0, #U256_W2]
    ldp     x6, x7, [x1, #U256_W0]
    ldp     x8, x9, [x1, #U256_W2]
    adds    x2, x2, x6
    adcs    x3, x3, x7
    adcs    x4, x4, x8
    adcs    x5, x5, x9
    csinv   x2, x2, xzr, cc
    csinv   x3, x3, xzr, cc
    csinv   x4, x4, xzr, cc
    csinv   x5, x5, xzr, cc
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_bundle_u256_sat_add

/* void mako_bundle_meter_aggregate(MakoBundleMeter *out, const MakoBundleTxMeter *items,
 *                                  u64 count).
 * Aggregates bundle_hash, saturating U256 fees/coinbase_diff/eth_to_coinbase,
 * saturating u64 total_gas_used & total_da_size, saturating u128 total_exec_us,
 * and average bundle_gas_price = total_gas_fees / total_gas_used. */
FN_BEGIN mako_bundle_meter_aggregate
    stp     x29, x30, [sp, #-352]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                     /* out */
    mov     x20, x1                     /* items cursor */
    mov     x21, x2                     /* remaining */
    mov     x22, #0                     /* total_gas_used */
    mov     x23, #0                     /* total_exec_lo */
    mov     x24, #0                     /* total_exec_hi */
    mov     x25, #0                     /* total_da_size */
    mov     x1, #BMTR_SIZE
    bl      SYM(mako_bytes_zero)
    add     x0, sp, #80                 /* KeccakCtx (208B: 80..287) */
    bl      SYM(mako_keccak_init)
.Lbma_loop:
    cbz     x21, .Lbma_fin
    add     x0, sp, #80
    mov     x1, x20                     /* item->tx_hash (offset 0) */
    mov     x2, #B256_SIZE
    bl      SYM(mako_keccak_update)
    add     x0, x19, #BMTR_TOTAL_GAS_FEES
    add     x1, x20, #BTXM_GAS_FEES
    bl      SYM(mako_bundle_u256_sat_add)
    add     x0, x19, #BMTR_COINBASE_DIFF
    add     x1, x20, #BTXM_COINBASE_DIFF
    bl      SYM(mako_bundle_u256_sat_add)
    add     x0, x19, #BMTR_ETH_TO_COINBASE
    add     x1, x20, #BTXM_ETH_TO_COINBASE
    bl      SYM(mako_bundle_u256_sat_add)
    ldr     x3, [x20, #BTXM_GAS_USED]
    adds    x22, x22, x3
    csinv   x22, x22, xzr, cc
    ldp     x4, x5, [x20, #BTXM_EXEC_US_LO]
    adds    x23, x23, x4
    adcs    x24, x24, x5
    csinv   x23, x23, xzr, cc
    csinv   x24, x24, xzr, cc
    ldr     x6, [x20, #BTXM_DA_SIZE]
    adds    x25, x25, x6
    csinv   x25, x25, xzr, cc
    add     x20, x20, #BTXM_SIZE
    sub     x21, x21, #1
    b       .Lbma_loop
.Lbma_fin:
    add     x0, sp, #80
    add     x1, sp, #288                /* stack bundle_hash (32B: 288..319) */
    bl      SYM(mako_keccak_final)
    add     x0, sp, #320                /* stack bundle_gas_price (32B: 320..351) */
    add     x1, x19, #BMTR_TOTAL_GAS_FEES
    mov     x2, x22
    bl      SYM(mako_bundle_effective_gas_price)
    mov     x0, x19
    mov     x1, x22
    mov     x2, x23
    mov     x3, x24
    mov     x4, x25
    ldp     x5, x6, [sp, #288]
    ldp     x7, x8, [sp, #304]
    ldp     x9, x10, [sp, #320]
    ldp     x11, x12, [sp, #336]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #352
    stp     x5, x6, [x0, #BMTR_BUNDLE_HASH]
    stp     x7, x8, [x0, #BMTR_BUNDLE_HASH + 16]
    stp     x9, x10, [x0, #BMTR_BUNDLE_GAS_PRICE]
    stp     x11, x12, [x0, #BMTR_BUNDLE_GAS_PRICE + 16]
    str     x1, [x0, #BMTR_TOTAL_GAS_USED]
    stp     x2, x3, [x0, #BMTR_TOTAL_EXEC_LO]
    str     x4, [x0, #BMTR_TOTAL_DA_SIZE]
    ret
FN_END mako_bundle_meter_aggregate
