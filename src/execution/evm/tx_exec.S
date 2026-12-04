/* Base/OP-Stack L1 data fees (Bedrock/Ecotone/Fjord/Jovian), Isthmus/Jovian operator fee,
 * EIP-1559 effective gas price, EIP-3529/7623 tx gas settlement, and receipt LogsBloom. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

/* i64 mako_evm_eip1559_eff_gas_price(
 *     u64 base_fee, u64 max_fee, u64 max_prio, u64 *eff_out) -> MAKO_OK / INVALID.
 * Validates max_fee >= base_fee and max_prio <= max_fee; computes min(max_fee, base+prio). */
FN_BEGIN mako_evm_eip1559_eff_gas_price
    cmp     x1, x0
    b.lo    .Legp_inv
    cmp     x2, x1
    b.hi    .Legp_inv
    adds    x4, x0, x2
    csel    x4, x1, x4, cs                   // overflow -> saturates above max_fee -> pick max_fee
    cmp     x4, x1
    csel    x4, x1, x4, hi
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Legp_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_evm_eip1559_eff_gas_price

/* u64 mako_evm_fjord_est_size_scaled(u64 fastlz_size) -> scaled size (x 1e6).
 * Exact Base/OP-Stack Fjord formula: max(100_000_000, sat_sub(flz * 836_500, 42_585_600)). */
FN_BEGIN mako_evm_fjord_est_size_scaled
    lsr     x1, x0, #40                      // cap flz < 2^40 to avoid 64-bit mul overflow
    cbnz    x1, .Lfes_sat
    movz    x1, #0xC394
    movk    x1, #0x000C, lsl #16             // 836_500 = 0x000CC394
    mul     x2, x0, x1
    movz    x3, #0xCE00
    movk    x3, #0x0289, lsl #16             // 42_585_600 = 0x0289CE00
    subs    x2, x2, x3
    csel    x2, xzr, x2, lo                  // saturating_sub
    movz    x4, #0xE100
    movk    x4, #0x05F5, lsl #16             // 100_000_000 = 0x05F5E100
    cmp     x2, x4
    csel    x0, x4, x2, lo
    ret
.Lfes_sat:
    mov     x0, #-1
    ret
FN_END mako_evm_fjord_est_size_scaled

/* u64 mako_evm_jovian_da_footprint(u64 fastlz_size, u64 da_scalar) -> DA footprint gas.
 * Exact Base Jovian formula: (fjord_est_size_scaled(flz) / 1_000_000) * da_scalar. */
FN_BEGIN mako_evm_jovian_da_footprint
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, xzr, [sp, #16]
    mov     x19, x1                          // da_scalar
    cbz     x19, .Ljdf_zero
    bl      SYM(mako_evm_fjord_est_size_scaled)
    movz    x2, #0x4240
    movk    x2, #0x000F, lsl #16             // 1_000_000
    udiv    x0, x0, x2
    mul     x3, x0, x19
    umulh   x4, x0, x19
    mov     x5, #-1
    cmp     x4, #0
    csel    x0, x5, x3, ne                   // saturating_mul(est_size, da_scalar)
    b       .Ljdf_done
.Ljdf_zero:
    mov     x0, #0
.Ljdf_done:
    ldp     x19, xzr, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_evm_jovian_da_footprint

/* u64 mako_evm_u128_div_1e6(u64 lo, u64 hi) -> floor((hi*2^64 + lo) / 1_000_000).
 * Caller ensures hi < 1_000_000 so quotient fits in u64. */
FN_BEGIN mako_evm_u128_div_1e6
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    /* a=[sp,#16..47], b=[sp,#48..79], q=[sp,#80..111], r=[sp,#112..143] */
    stp     x0, x1, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    movz    x2, #0x4240
    movk    x2, #0x000F, lsl #16             // 1_000_000
    stp     x2, xzr, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    add     x0, sp, #80
    add     x1, sp, #112
    add     x2, sp, #16
    add     x3, sp, #48
    bl      SYM(mako_evm_u256_divmod)
    ldr     x0, [sp, #80]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_u128_div_1e6

/* u64 mako_evm_operator_fee(const EvmL1FeeParams *p, u64 gas, u64 spec_id) -> wei.
 * Pre-Isthmus: 0; Isthmus: sat((gas*scalar)/1e6 + const); Jovian+: sat(gas*scalar*100 + const). */
FN_BEGIN mako_evm_operator_fee
    cmp     x2, #EVM_SPEC_ISTHMUS
    b.lo    .Lof_zero
    ldr     x3, [x0, #EVM_L1F_OP_SCALAR]
    ldr     x4, [x0, #EVM_L1F_OP_CONST]
    cmp     x2, #EVM_SPEC_JOVIAN
    b.hs    .Lof_jovian
    /* Isthmus: exact 128-bit (gas * scalar) / 1_000_000 + const, saturating to UINT64_MAX. */
    mul     x5, x1, x3
    umulh   x7, x1, x3
    movz    x6, #0x4240
    movk    x6, #0x000F, lsl #16             // 1_000_000
    cbnz    x7, .Lof_isthmus_hi
    udiv    x5, x5, x6
    adds    x0, x5, x4
    b.cs    .Lof_sat
    ret
.Lof_isthmus_hi:
    cmp     x7, x6
    b.hs    .Lof_sat
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    str     x4, [sp, #16]
    mov     x0, x5
    mov     x1, x7
    bl      SYM(mako_evm_u128_div_1e6)
    ldr     x4, [sp, #16]
    ldp     x29, x30, [sp], #32
    adds    x0, x0, x4
    b.cs    .Lof_sat
    ret
.Lof_jovian:
    /* Jovian+: exact saturating gas * scalar * 100 + const. */
    mul     x5, x1, x3
    umulh   x6, x1, x3
    cbnz    x6, .Lof_sat
    mov     x6, #100
    mul     x7, x5, x6
    umulh   x8, x5, x6
    cbnz    x8, .Lof_sat
    adds    x0, x7, x4
    b.cs    .Lof_sat
    ret
.Lof_sat:
    mov     x0, #-1
    ret
.Lof_zero:
    mov     x0, #0
    ret
FN_END mako_evm_operator_fee

/* void mako_evm_l1_fee_scaled_ecotone(const EvmL1FeeParams *p, U256 *out).
 * Computes exact 256-bit (l1_base_fee * 16 * base_scalar) + (blob_base_fee * blob_scalar). */
FN_BEGIN mako_evm_l1_fee_scaled_ecotone
    stp     x29, x30, [sp, #-144]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0                          // p
    mov     x20, x1                          // out
    /* a=[sp,#32], b=[sp,#64], prod1=[sp,#96], prod2=[sp,#128]? Wait: use 160B! */
    ldr     x2, [x19, #EVM_L1F_BASE_FEE]
    lsr     x4, x2, #60                      // top 4 bits of base_fee * 16
    lsl     x2, x2, #4                       // low 64 bits of base_fee * 16
    ldr     x3, [x19, #EVM_L1F_BASE_SCALAR]
    stp     x2, x4, [sp, #32]
    stp     xzr, xzr, [sp, #48]
    stp     x3, xzr, [sp, #64]
    stp     xzr, xzr, [sp, #80]
    add     x0, sp, #96
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_mul)               // [sp,#96] = base_fee*16*base_scalar

    ldr     x2, [x19, #EVM_L1F_BLOB_BASE_FEE]
    ldr     x3, [x19, #EVM_L1F_BLOB_SCALAR]
    stp     x2, xzr, [sp, #32]
    stp     x3, xzr, [sp, #64]
    add     x0, sp, #32
    add     x1, sp, #32
    add     x2, sp, #64
    bl      SYM(mako_u256_mul)               // [sp,#32] = blob_base_fee*blob_scalar

    mov     x0, x20
    add     x1, sp, #96
    add     x2, sp, #32
    bl      SYM(mako_u256_add)

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #144
    ret
FN_END mako_evm_l1_fee_scaled_ecotone

/* void mako_evm_l1_data_fee(
 *     const EvmL1FeeParams *p, u64 spec_id, u64 data_gas_or_flz, u64 is_deposit, U256 *fee_out).
 * Exact Base/OP-Stack L1 data fee:
 *   - deposit -> 0
 *   - Bedrock/Regolith/Canyon (or empty_ecotone_scalars): (data_gas+overhead)*base*scalar / 1e6
 *   - Ecotone: data_gas * l1_fee_scaled_ecotone / 16_000_000
 *   - Fjord+: fjord_est_size_scaled(flz) * l1_fee_scaled_ecotone / 1_000_000_000_000 */
FN_BEGIN mako_evm_l1_data_fee
    stp     x29, x30, [sp, #-224]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // p
    mov     x20, x1                          // spec_id
    mov     x21, x2                          // data_gas (pre-Fjord) or flz_size (Fjord+)
    mov     x22, x4                          // fee_out
    /* scaled=[sp,#48], mult=[sp,#80], num=[sp,#112], den=[sp,#144], rem=[sp,#176] */

    cbnz    x3, .Ll1f_zero

    cmp     x20, #EVM_SPEC_ECOTONE
    b.lo    .Ll1f_bedrock
    b.hi    .Ll1f_eco_plus
    ldr     x5, [x19, #EVM_L1F_EMPTY_ECOTONE]
    cbnz    x5, .Ll1f_bedrock
.Ll1f_eco_plus:

    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_evm_l1_fee_scaled_ecotone)

    cmp     x20, #EVM_SPEC_FJORD
    b.hs    .Ll1f_fjord

    /* Ecotone: num = data_gas * scaled, den = 16_000_000 (0x00F42400). */
    stp     x21, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    movz    x5, #0x2400
    movk    x5, #0x00F4, lsl #16
    b       .Ll1f_mul_div

.Ll1f_fjord:
    mov     x0, x21
    bl      SYM(mako_evm_fjord_est_size_scaled)
    stp     x0, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    movz    x5, #0x1000                      // 1_000_000_000_000 = 0x000000E8_D4A51000
    movk    x5, #0xD4A5, lsl #16
    movk    x5, #0x00E8, lsl #32
    b       .Ll1f_mul_div

.Ll1f_bedrock:
    ldr     x5, [x19, #EVM_L1F_OVERHEAD]
    adds    x5, x21, x5                      // exact 65-bit data_gas + overhead
    cset    x7, cs
    ldr     x6, [x19, #EVM_L1F_BASE_FEE]
    stp     x5, x7, [sp, #48]
    stp     xzr, xzr, [sp, #64]
    stp     x6, xzr, [sp, #80]
    stp     xzr, xzr, [sp, #96]
    add     x0, sp, #48
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_u256_mul)
    ldr     x6, [x19, #EVM_L1F_BASE_SCALAR]
    stp     x6, xzr, [sp, #80]
    movz    x5, #0x4240
    movk    x5, #0x000F, lsl #16             // 1_000_000

.Ll1f_mul_div:
    stp     x5, xzr, [sp, #144]
    stp     xzr, xzr, [sp, #160]
    add     x0, sp, #112
    add     x1, sp, #48
    add     x2, sp, #80
    bl      SYM(mako_u256_mul)
    mov     x0, x22
    add     x1, sp, #176
    add     x2, sp, #112
    add     x3, sp, #144
    bl      SYM(mako_evm_u256_divmod)
    b       .Ll1f_done

.Ll1f_zero:
    mov     x0, x22
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    stp     xzr, xzr, [x0, #0]
    stp     xzr, xzr, [x0, #16]
    ret

.Ll1f_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #224
    ret
FN_END mako_evm_l1_data_fee

/* void mako_evm_tx_settle(
 *     const EvmL1FeeParams *l1p, u64 spec_id, u64 gas_limit, u64 gas_rem,
 *     i64 refund_cnt, u64 floor_gas, u64 eff_price, EvmTxSettleOut *out).
 * Computes exact EIP-3529 refund cap, EIP-7623 calldata floor, Base operator fee refund,
 * and caller gas reimbursement wei. */
FN_BEGIN mako_evm_tx_settle
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    mov     x19, x0                          // l1p
    mov     x20, x1                          // spec_id
    mov     x21, x2                          // gas_limit
    mov     x22, x5                          // floor_gas
    mov     x23, x6                          // eff_price
    mov     x24, x7                          // out

    /* Base Everest GasLimitBilling: non-deposit tx pays full gas_limit, zero refund. */
    cmp     x20, #EVM_SPEC_EVEREST
    b.hs    .Lts_everest

    /* gas_used_raw = sat_sub(gas_limit, gas_rem). */
    subs    x25, x21, x3
    csel    x25, xzr, x25, lo

    /* EIP-3529 effective refund = min(max(0, refund_cnt), gas_used_raw / 5). */
    mov     x0, x25
    mov     x1, x4
    bl      SYM(mako_evm_gas_effective_refund)
    mov     x26, x0                          // eff_refund

    /* gas_after_refund = gas_used_raw - eff_refund; apply EIP-7623 floor_gas! */
    sub     x25, x25, x26
    cmp     x25, x22
    csel    x25, x22, x25, lo                // final_gas = max(gas_after_refund, floor_gas)
    cmp     x25, x21
    csel    x25, x21, x25, hi                // clamp <= gas_limit

    /* Base Isthmus+ operator fee refund = op_fee(gas_limit) - op_fee(final_gas). */
    mov     x0, x19
    mov     x1, x21
    mov     x2, x20
    bl      SYM(mako_evm_operator_fee)
    str     x0, [sp, #80]                    // op_fee_limit
    mov     x0, x19
    mov     x1, x25
    mov     x2, x20
    bl      SYM(mako_evm_operator_fee)
    ldr     x1, [sp, #80]
    subs    x3, x1, x0
    csel    x3, xzr, x3, lo                  // op_fee_refund

    sub     x4, x21, x25                     // reimburse_gas = gas_limit - final_gas
    mul     x5, x4, x23                      // lo(reimburse_gas * eff_price)
    umulh   x6, x4, x23                      // hi(reimburse_gas * eff_price)
    adds    x5, x5, x3                       // + operator_fee_refund
    adc     x6, x6, xzr

    mov     x0, x24                          // out
    mov     x1, x25                          // final_gas
    mov     x2, x26                          // eff_refund
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96

    stp     x1, x2, [x0, #EVM_TSO_FINAL_GAS]
    stp     x4, x3, [x0, #EVM_TSO_REIMBURSE_GAS]
    stp     x5, x6, [x0, #EVM_TSO_CALLER_REFUND_WEI]
    ret
.Lts_everest:
    mov     x0, x24
    mov     x1, x21                          // final_gas = gas_limit
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    stp     x1, xzr, [x0, #EVM_TSO_FINAL_GAS]
    stp     xzr, xzr, [x0, #EVM_TSO_REIMBURSE_GAS]
    stp     xzr, xzr, [x0, #EVM_TSO_CALLER_REFUND_WEI]
    ret
FN_END mako_evm_tx_settle

/* void mako_evm_log_accrue_bloom(u8 bloom[256], const EvmLogEntry *log).
 * Accrues EvmLogEntry.addr (20B) and topics[0..min(ntopics,4)-1] into 256-byte LogsBloom. */
FN_BEGIN mako_evm_log_accrue_bloom
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                          // bloom
    mov     x20, x1                          // log

    add     x1, x20, #EVM_LE_ADDR
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bloom_accrue)

    ldr     x21, [x20, #EVM_LE_NTOPICS]
    cmp     x21, #4
    mov     x3, #4
    csel    x21, x3, x21, hi
    mov     x22, #0
.Lelb_loop:
    cmp     x22, x21
    b.hs    .Lelb_done
    mov     x0, x19
    add     x1, x20, #EVM_LE_TOPICS
    add     x1, x1, x22, lsl #5
    mov     x2, #B256_SIZE
    bl      SYM(mako_bloom_accrue)
    add     x22, x22, #1
    b       .Lelb_loop
.Lelb_done:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_evm_log_accrue_bloom
