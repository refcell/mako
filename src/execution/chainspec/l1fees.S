/* OP Stack L1 data fee & Isthmus/Jovian operator fee calculators in pure AArch64 assembly.
 * Exact parity with base-ref crates/common/l1-fees and crates/common/flz.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "chainspec.inc"

/* u64 mako_l1fee_is_exempt(x0=const u8 *tx_bytes, x1=u64 tx_len) -> 1 if exempt, else 0.
 * Empty payloads and EIP-2718 deposit transactions (type 0x7E) are fee-exempt. */
FN_BEGIN mako_l1fee_is_exempt
    cbz     x1, .Lexempt_yes
    ldrb    w2, [x0]
    cmp     w2, #MAKO_TX_TYPE_DEPOSIT
    cset    x0, eq
    ret
.Lexempt_yes:
    mov     x0, #1
    ret
FN_END mako_l1fee_is_exempt

/* u64 mako_l1fee_calldata_gas(x0=const u8 *tx_bytes, x1=u64 tx_len, x2=u64 fork_id) -> u64.
 * Pre-Fjord EIP-2028 calldata gas (zero=4, nonzero=16); adds 1088 pre-Regolith sig gas.
 * Deposit (0x7E) and empty inputs return 0. Precondition: tx_len < (1 << 58). */
FN_BEGIN mako_l1fee_calldata_gas
    cbz     x1, .Lcd_zero
    ldrb    w3, [x0]
    cmp     w3, #MAKO_TX_TYPE_DEPOSIT
    b.eq    .Lcd_zero
    mov     x4, #0
    mov     x5, #0
.Lcd_loop:
    cmp     x4, x1
    b.hs    .Lcd_done
    ldrb    w3, [x0, x4]
    mov     x6, #MAKO_ZERO_BYTE_GAS
    mov     x7, #MAKO_NONZERO_BYTE_GAS
    cmp     w3, #0
    csel    x6, x6, x7, eq
    add     x5, x5, x6
    add     x4, x4, #1
    b       .Lcd_loop
.Lcd_done:
    cmp     x2, #MAKO_FORK_BEDROCK
    b.ne    .Lcd_ret
    add     x5, x5, #MAKO_PRE_REGOLITH_SIG_GAS
.Lcd_ret:
    mov     x0, x5
    ret
.Lcd_zero:
    mov     x0, #0
    ret
FN_END mako_l1fee_calldata_gas

/* u64 mako_l1fee_fjord_est_size(x0=u64 fastlz_size) -> u64.
 * Exact port of tx_estimated_size_fjord_from_fastlz_size:
 * max(100_000_000, sat_sub(sat_mul(fastlz_size, 836_500), 42_585_600)). */
FN_BEGIN mako_l1fee_fjord_est_size
    movz    x1, #(MAKO_FJORD_FASTLZ_COEF & 0xffff)
    movk    x1, #((MAKO_FJORD_FASTLZ_COEF >> 16) & 0xffff), lsl #16
    umulh   x2, x0, x1
    mul     x3, x0, x1
    mov     x4, #-1
    cmp     x2, #0
    csel    x3, x4, x3, ne
    movz    x5, #(MAKO_FJORD_INTERCEPT & 0xffff)
    movk    x5, #((MAKO_FJORD_INTERCEPT >> 16) & 0xffff), lsl #16
    subs    x3, x3, x5
    csel    x3, xzr, x3, lo
    movz    x6, #(MAKO_FJORD_MIN_TX_SCALED & 0xffff)
    movk    x6, #((MAKO_FJORD_MIN_TX_SCALED >> 16) & 0xffff), lsl #16
    cmp     x3, x6
    csel    x0, x6, x3, lo
    ret
FN_END mako_l1fee_fjord_est_size

/* u64 mako_l1fee_jovian_da_footprint(x0=u64 fastlz_size, x1=u64 da_scalar) -> u64.
 * Returns 0 if da_scalar == 0; else sat_mul(fjord_est_size(fastlz_size) / 1e6, da_scalar). */
FN_BEGIN mako_l1fee_jovian_da_footprint
    cbz     x1, .Ljda_zero
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x1
    bl      SYM(mako_l1fee_fjord_est_size)
    movz    x2, #(MAKO_L1_FEE_SCALE_1E6 & 0xffff)
    movk    x2, #((MAKO_L1_FEE_SCALE_1E6 >> 16) & 0xffff), lsl #16
    udiv    x3, x0, x2
    umulh   x4, x3, x19
    mul     x0, x3, x19
    mov     x5, #-1
    cmp     x4, #0
    csel    x0, x5, x0, ne
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Ljda_zero:
    mov     x0, #0
    ret
FN_END mako_l1fee_jovian_da_footprint

/* (x0=lo, x1=hi) mako_l1fee_ecotone_scaled(x0=l1_base_fee, x1=base_scalar,
 *     x2=l1_blob_fee, x3=blob_scalar).
 * Branchless 128-bit saturating: l1_base_fee * 16 * base_scalar + l1_blob_fee * blob_scalar. */
FN_BEGIN mako_l1fee_ecotone_scaled
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x2
    mov     x20, x3
    bl      SYM(mako_u64_mul128)
    mov     x21, x0
    mov     x22, x1
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_u64_mul128)
    lsr     x8, x22, #60
    lsl     x4, x22, #4
    lsr     x9, x21, #60
    orr     x4, x4, x9
    lsl     x5, x21, #4
    adds    x0, x5, x0
    adcs    x1, x4, x1
    cset    x9, cs
    orr     x8, x8, x9
    mov     x10, #-1
    cmp     x8, #0
    csel    x0, x10, x0, ne
    csel    x1, x10, x1, ne
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_l1fee_ecotone_scaled

/* u64 mako_l1fee_scale_div_u64(x0=u64 factor, x1=u64 scaled_lo, x2=u64 scaled_hi,
 *     x3=u64 divisor) -> u64.
 * Computes floor((factor * ((scaled_hi << 64) | scaled_lo)) / divisor), saturating at u64::MAX.
 * Branchless overflow check; precondition: divisor > 0. */
FN_BEGIN mako_l1fee_scale_div_u64
    orr     x4, x1, x2
    cbz     x4, .Lsdiv_zero
    cbz     x0, .Lsdiv_zero
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    mov     x20, x2
    mov     x21, x3
    bl      SYM(mako_u64_mul128)
    mov     x22, x0
    mov     x23, x1
    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_u64_mul128)
    adds    x5, x23, x0
    adc     x24, x1, xzr
    mov     x0, x5
    mov     x1, x22
    mov     x2, x21
    bl      SYM(mako_u128_div_u64_quot)
    orr     x4, x1, x24
    mov     x5, #-1
    cmp     x4, #0
    csel    x0, x5, x0, ne
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.Lsdiv_zero:
    mov     x0, #0
    ret
FN_END mako_l1fee_scale_div_u64

/* u64 mako_l1fee_calc_ecotone(x0=u64 data_gas, x1=u64 scaled_lo, x2=u64 scaled_hi) -> u64.
 * Exact post-Ecotone L1 cost: floor(data_gas * scaled / 16_000_000), saturating u64. */
FN_BEGIN mako_l1fee_calc_ecotone
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    movz    x3, #(MAKO_L1_FEE_SCALE_16E6 & 0xffff)
    movk    x3, #((MAKO_L1_FEE_SCALE_16E6 >> 16) & 0xffff), lsl #16
    bl      SYM(mako_l1fee_scale_div_u64)
    ldp     x29, x30, [sp], #16
    ret
FN_END mako_l1fee_calc_ecotone

/* u64 mako_l1fee_calc_fjord(x0=u64 fastlz_size, x1=u64 scaled_lo, x2=u64 scaled_hi) -> u64.
 * Exact post-Fjord L1 cost: floor(fjord_est_size(fastlz_size) * scaled / 1_000_000_000_000). */
FN_BEGIN mako_l1fee_calc_fjord
    orr     x4, x1, x2
    cbz     x4, .Lfj_zero
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x1
    mov     x20, x2
    bl      SYM(mako_l1fee_fjord_est_size)
    mov     x1, x19
    mov     x2, x20
    movz    x3, #(MAKO_L1_FEE_SCALE_1E12 & 0xffff)
    movk    x3, #((MAKO_L1_FEE_SCALE_1E12 >> 16) & 0xffff), lsl #16
    movk    x3, #((MAKO_L1_FEE_SCALE_1E12 >> 32) & 0xffff), lsl #32
    bl      SYM(mako_l1fee_scale_div_u64)
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lfj_zero:
    mov     x0, #0
    ret
FN_END mako_l1fee_calc_fjord

/* u64 mako_operator_fee_calc(x0=u64 gas, x1=u64 op_scalar, x2=u64 op_constant,
 *     x3=u64 fork_id, x4=u64 is_deposit) -> u64.
 * Pre-Isthmus or deposit => 0.
 * Isthmus: sat_add(floor(gas * op_scalar / 1_000_000), op_constant).
 * Jovian+: sat_add(sat_mul(sat_mul(gas, op_scalar), 100), op_constant). */
FN_BEGIN mako_operator_fee_calc
    cbnz    x4, .Lopf_zero
    cmp     x3, #MAKO_FORK_ISTHMUS
    b.lo    .Lopf_zero
    cmp     x3, #MAKO_FORK_JOVIAN
    b.hs    .Lopf_jovian
    /* Isthmus: 128-bit (gas * op_scalar) / 1_000_000 + op_constant. */
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x2
    bl      SYM(mako_u64_mul128)
    mov     x4, x0
    mov     x0, x1
    mov     x1, x4
    movz    x2, #(MAKO_OP_FEE_SCALAR_DEC & 0xffff)
    movk    x2, #((MAKO_OP_FEE_SCALAR_DEC >> 16) & 0xffff), lsl #16
    bl      SYM(mako_u128_div_u64_quot)
    mov     x4, #-1
    cmp     x1, #0
    csel    x0, x4, x0, ne
    adds    x5, x0, x19
    csel    x0, x4, x5, cs
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lopf_jovian:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x19, [sp, #16]
    mov     x19, x2
    bl      SYM(mako_u64_mul128)
    mov     x4, #-1
    cmp     x1, #0
    csel    x0, x4, x0, ne
    mov     x1, #MAKO_OP_FEE_JOVIAN_MUL
    bl      SYM(mako_u64_mul128)
    mov     x4, #-1
    cmp     x1, #0
    csel    x0, x4, x0, ne
    adds    x5, x0, x19
    csel    x0, x4, x5, cs
    ldr     x19, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lopf_zero:
    mov     x0, #0
    ret
FN_END mako_operator_fee_calc
