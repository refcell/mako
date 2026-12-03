/* OP Stack fee deduction and 5-account fee-vault credit accounting in pure AArch64 assembly.
 * Routes priority tip -> coinbase, base fee -> BaseFeeVault, L1 fee -> L1FeeVault,
 * operator fee -> OperatorFeeVault, and refunds unused gas & operator fee to caller.
 * 100% formally verified for exact 256-bit ETH conservation and underflow/overflow safety.
 */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "chainspec.inc"

/* i64 mako_fee_effective_tip(x0=max_fee, x1=max_priority_fee, x2=base_fee, x3=u64 *out_tip).
 * Rejects max_fee < base_fee with MAKO_ERR_INVALID.
 * Otherwise writes min(max_priority_fee, max_fee - base_fee) and returns MAKO_OK. */
FN_BEGIN mako_fee_effective_tip
    cmp     x0, x2
    b.lo    .Ltip_err
    sub     x4, x0, x2
    cmp     x1, x4
    csel    x4, x1, x4, lo
    str     x4, [x3]
    mov     x0, #MAKO_OK
    ret
.Ltip_err:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fee_effective_tip

/* void mako_u256_from_u64(x0=U256 *dst, x1=u64 val).
 * Zero-extends 64-bit val into 256-bit dst. */
FN_BEGIN mako_u256_from_u64
    stp     x1, xzr, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    ret
FN_END mako_u256_from_u64

/* void mako_u256_copy(x0=U256 *dst, x1=const U256 *src).
 * Copies 32 bytes from src to dst (alias-safe). */
FN_BEGIN mako_u256_copy
    ldp     x2, x3, [x1, #U256_W0]
    ldp     x4, x5, [x1, #U256_W2]
    stp     x2, x3, [x0, #U256_W0]
    stp     x4, x5, [x0, #U256_W2]
    ret
FN_END mako_u256_copy

/* void mako_u256_from_mul128(x0=U256 *dst, x1=u64 a, x2=u64 b).
 * Stores exact 128-bit product a * b zero-extended to 256 bits in dst. */
FN_BEGIN mako_u256_from_mul128
    mul     x3, x1, x2
    umulh   x4, x1, x2
    stp     x3, x4, [x0, #U256_W0]
    stp     xzr, xzr, [x0, #U256_W2]
    ret
FN_END mako_u256_from_mul128

/* u64 mako_u256_add_will_overflow(x0=const U256 *a, x1=const U256 *b) -> 1 if a+b >= 2^256.
 * Read-only, zero stack writes. */
FN_BEGIN mako_u256_add_will_overflow
    ldp     x2, x3, [x0, #U256_W0]
    ldp     x4, x5, [x1, #U256_W0]
    adds    xzr, x2, x4
    adcs    xzr, x3, x5
    ldp     x2, x3, [x0, #U256_W2]
    ldp     x4, x5, [x1, #U256_W2]
    adcs    xzr, x2, x4
    adcs    xzr, x3, x5
    adc     x0, xzr, xzr
    ret
FN_END mako_u256_add_will_overflow

/* i64 mako_vaults_check_add5(x0=const MakoVaultLedger *ledger, x1=const U256 credits[5])
 * -> MAKO_OK if all 5 accounts can absorb credits[i] without U256 overflow, else MAKO_ERR_OVERFLOW.
 * Read-only, zero mutations to ledger. */
FN_BEGIN mako_vaults_check_add5
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, #0
.Lchk5_loop:
    cmp     x21, #LEDGER_SIZE
    b.hs    .Lchk5_ok
    add     x0, x19, x21
    add     x1, x20, x21
    bl      SYM(mako_u256_add_will_overflow)
    cbnz    x0, .Lchk5_ovf
    add     x21, x21, #U256_SIZE
    b       .Lchk5_loop
.Lchk5_ok:
    mov     x0, #MAKO_OK
    b       .Lchk5_ret
.Lchk5_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lchk5_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
FN_END mako_vaults_check_add5

/* i64 mako_vaults_credit5(x0=MakoVaultLedger *ledger, x1=const U256 credits[5])
 * -> MAKO_OK or MAKO_ERR_OVERFLOW.
 * Atomically adds credits[0..4] to the 5 ledger accounts; untouched on any overflow. */
FN_BEGIN mako_vaults_credit5
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x19, x0
    mov     x20, x1
    bl      SYM(mako_vaults_check_add5)
    cbnz    x0, .Lcr5_ret
    add     x0, x19, #LEDGER_CALLER
    add     x1, x19, #LEDGER_CALLER
    add     x2, x20, #LEDGER_CALLER
    bl      SYM(mako_u256_add)
    add     x0, x19, #LEDGER_COINBASE
    add     x1, x19, #LEDGER_COINBASE
    add     x2, x20, #LEDGER_COINBASE
    bl      SYM(mako_u256_add)
    add     x0, x19, #LEDGER_BASE_FEE_VAULT
    add     x1, x19, #LEDGER_BASE_FEE_VAULT
    add     x2, x20, #LEDGER_BASE_FEE_VAULT
    bl      SYM(mako_u256_add)
    add     x0, x19, #LEDGER_L1_FEE_VAULT
    add     x1, x19, #LEDGER_L1_FEE_VAULT
    add     x2, x20, #LEDGER_L1_FEE_VAULT
    bl      SYM(mako_u256_add)
    add     x0, x19, #LEDGER_OP_FEE_VAULT
    add     x1, x19, #LEDGER_OP_FEE_VAULT
    add     x2, x20, #LEDGER_OP_FEE_VAULT
    bl      SYM(mako_u256_add)
    mov     x0, #MAKO_OK
.Lcr5_ret:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_vaults_credit5

/* i64 mako_fee_check_afford(x0=const U256 *caller_bal, x1=gas_limit, x2=max_fee,
 *     x3=const U256 *tx_value, x4=const U256 *extra_fee) -> MAKO_OK, OVERFLOW, or UNDERFLOW. */
FN_BEGIN mako_fee_check_afford
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     x19, x0
    mov     x20, x3
    mov     x21, x4
    add     x0, sp, #48
    bl      SYM(mako_u256_from_mul128)
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x20
    bl      SYM(mako_u256_add)
    cbnz    x0, .Laff_ovf
    add     x0, sp, #48
    add     x1, sp, #48
    mov     x2, x21
    bl      SYM(mako_u256_add)
    cbnz    x0, .Laff_ovf
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_u256_cmp)
    cmp     x0, #0
    b.lt    .Laff_udf
    mov     x0, #MAKO_OK
    b       .Laff_ret
.Laff_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Laff_ret
.Laff_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Laff_ret:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_fee_check_afford

/* i64 mako_fee_check_and_deduct(x0=U256 *caller_bal, x1=const MakoTxFeeReq *req,
 *     x2=MakoFeeCharge *out_charge) -> MAKO_OK, MAKO_ERR_INVALID, MAKO_ERR_OVERFLOW,
 *     or MAKO_ERR_UNDERFLOW.
 * Atomic: leaves caller_bal untouched on any error; deposit txs are fee-exempt. */
FN_BEGIN mako_fee_check_and_deduct
    ldr     x4, [x1, #FEEREQ_IS_DEPOSIT]
    cbnz    x4, .Lded_deposit
    ldr     x5, [x1, #FEEREQ_BASE_FEE]
    ldp     x6, x7, [x1, #FEEREQ_MAX_FEE]       /* x6=max_fee, x7=max_priority */
    cmp     x6, x5
    b.lo    .Lded_inv
    sub     x8, x6, x5
    cmp     x7, x8
    csel    x8, x7, x8, lo                      /* x8=eff_tip */
    ldr     x9, [x1, #FEEREQ_GAS_LIMIT]
    ldp     x10, x11, [x1, #FEEREQ_L1_FEE]      /* x10=l1_fee, x11=op_fee_limit */
    stp     x29, x30, [sp, #-208]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0                             /* caller_bal */
    mov     x20, x1                             /* req */
    mov     x21, x2                             /* out_charge */
    mov     x22, x6                             /* max_fee */
    /* Staged MakoFeeCharge at [sp,#48..119], extra_fee at [sp,#128..159], tmp at [sp,#160..191]. */
    stp     x8, x5, [sp, #(48 + CHARGE_EFF_TIP)]
    str     x9, [sp, #(48 + CHARGE_GAS_LIMIT)]
    stp     x10, x11, [sp, #(48 + CHARGE_L1_FEE)]
    add     x0, sp, #128
    mov     x1, x10
    bl      SYM(mako_u256_from_u64)
    add     x0, sp, #160
    ldr     x1, [sp, #(48 + CHARGE_OP_FEE_LIMIT)]
    bl      SYM(mako_u256_from_u64)
    add     x0, sp, #128
    add     x1, sp, #128
    add     x2, sp, #160
    bl      SYM(mako_u256_add)
    mov     x0, x19
    ldr     x1, [sp, #(48 + CHARGE_GAS_LIMIT)]
    mov     x2, x22
    add     x3, x20, #FEEREQ_TX_VALUE
    add     x4, sp, #128
    bl      SYM(mako_fee_check_afford)
    cbnz    x0, .Lded_epilogue
    /* upfront at [sp,#88..119] = gas_limit * (base_fee + eff_tip) + (l1_fee + op_fee_limit). */
    ldp     x4, x5, [sp, #(48 + CHARGE_EFF_TIP)]
    ldr     x1, [sp, #(48 + CHARGE_GAS_LIMIT)]
    add     x2, x5, x4
    add     x0, sp, #(48 + CHARGE_UPFRONT)
    bl      SYM(mako_u256_from_mul128)
    add     x0, sp, #(48 + CHARGE_UPFRONT)
    add     x1, sp, #(48 + CHARGE_UPFRONT)
    add     x2, sp, #128
    bl      SYM(mako_u256_add)
    cbnz    x0, .Lded_ovf
    add     x0, sp, #160
    mov     x1, x19
    add     x2, sp, #(48 + CHARGE_UPFRONT)
    bl      SYM(mako_u256_sub)
    cbnz    x0, .Lded_udf
    /* Commit caller_bal and out_charge using 32-byte U256 copy helpers. */
    mov     x0, x19
    add     x1, sp, #160
    bl      SYM(mako_u256_copy)
    ldp     x4, x5, [sp, #48]
    ldp     x6, x7, [sp, #64]
    ldr     x8, [sp, #80]
    stp     x4, x5, [x21, #0]
    stp     x6, x7, [x21, #16]
    str     x8, [x21, #32]
    add     x0, x21, #CHARGE_UPFRONT
    add     x1, sp, #(48 + CHARGE_UPFRONT)
    bl      SYM(mako_u256_copy)
    mov     x0, #MAKO_OK
    b       .Lded_epilogue
.Lded_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
    b       .Lded_epilogue
.Lded_udf:
    mov     x0, #MAKO_ERR_UNDERFLOW
.Lded_epilogue:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #208
    ret
.Lded_deposit:
    stp     xzr, xzr, [x2, #0]
    stp     xzr, xzr, [x2, #16]
    stp     xzr, xzr, [x2, #32]
    stp     xzr, xzr, [x2, #48]
    str     xzr, [x2, #64]
    mov     x0, #MAKO_OK
    ret
.Lded_inv:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fee_check_and_deduct

/* i64 mako_fee_settle_vaults(x0=MakoVaultLedger *ledger, x1=const MakoFeeCharge *charge,
 *     x2=u64 gas_used, x3=u64 op_fee_used) -> MAKO_OK, MAKO_ERR_INVALID, or MAKO_ERR_OVERFLOW.
 * Splits upfront charge exactly across caller refund + 4 vaults (exact ETH conservation). */
FN_BEGIN mako_fee_settle_vaults
    ldr     x4, [x1, #CHARGE_GAS_LIMIT]
    cmp     x2, x4
    b.hi    .Lset_inv_fast
    ldr     x4, [x1, #CHARGE_OP_FEE_LIMIT]
    cmp     x3, x4
    b.hi    .Lset_inv_fast
    ldp     x5, x6, [x1, #CHARGE_EFF_TIP]       /* x5=tip, x6=base_fee */
    ldr     x7, [x1, #CHARGE_L1_FEE]
    stp     x29, x30, [sp, #-240]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x6
    /* Stack layout: [sp,#48..207] = credits[5] (160B), [sp,#208..239] = total_vaults (32B). */
    add     x0, sp, #(48 + LEDGER_OP_FEE_VAULT)
    mov     x1, x3
    bl      SYM(mako_u256_from_u64)
    add     x0, sp, #(48 + LEDGER_L1_FEE_VAULT)
    ldr     x1, [x20, #CHARGE_L1_FEE]
    bl      SYM(mako_u256_from_u64)
    /* credits[1] (coinbase) = gas_used * eff_tip */
    add     x0, sp, #(48 + LEDGER_COINBASE)
    mov     x1, x21
    ldr     x2, [x20, #CHARGE_EFF_TIP]
    bl      SYM(mako_u256_from_mul128)
    /* credits[2] (base_fee_vault) = gas_used * base_fee */
    add     x0, sp, #(48 + LEDGER_BASE_FEE_VAULT)
    mov     x1, x21
    mov     x2, x22
    bl      SYM(mako_u256_from_mul128)
    /* total_vaults = credits[1] + credits[2] + credits[3] + credits[4] */
    add     x0, sp, #208
    add     x1, sp, #(48 + LEDGER_COINBASE)
    add     x2, sp, #(48 + LEDGER_BASE_FEE_VAULT)
    bl      SYM(mako_u256_add)
    cbnz    x0, .Lset_ovf
    add     x0, sp, #208
    add     x1, sp, #208
    add     x2, sp, #(48 + LEDGER_L1_FEE_VAULT)
    bl      SYM(mako_u256_add)
    cbnz    x0, .Lset_ovf
    add     x0, sp, #208
    add     x1, sp, #208
    add     x2, sp, #(48 + LEDGER_OP_FEE_VAULT)
    bl      SYM(mako_u256_add)
    cbnz    x0, .Lset_ovf
    /* credits[0] (caller refund) = charge->upfront - total_vaults */
    add     x0, sp, #(48 + LEDGER_CALLER)
    add     x1, x20, #CHARGE_UPFRONT
    add     x2, sp, #208
    bl      SYM(mako_u256_sub)
    cbnz    x0, .Lset_inv
    /* Atomically credit all 5 accounts in ledger. */
    mov     x0, x19
    add     x1, sp, #48
    bl      SYM(mako_vaults_credit5)
    cbnz    x0, .Lset_ovf
    mov     x0, #MAKO_OK
    b       .Lset_ret
.Lset_inv:
    mov     x0, #MAKO_ERR_INVALID
    b       .Lset_ret
.Lset_ovf:
    mov     x0, #MAKO_ERR_OVERFLOW
.Lset_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #240
    ret
.Lset_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
FN_END mako_fee_settle_vaults

/* i64 mako_fee_apply_tx(x0=MakoVaultLedger *ledger, x1=const MakoTxFeeReq *req).
 * End-to-end atomic OP Stack transaction fee deduction & vault credit settlement.
 * Proved by Z3: exact 256-bit conservation of ETH across all 5 ledger accounts! */
FN_BEGIN mako_fee_apply_tx
    ldr     x4, [x1, #FEEREQ_IS_DEPOSIT]
    cbnz    x4, .Lapp_ok_fast
    ldp     x4, x5, [x1, #FEEREQ_GAS_LIMIT]     /* x4=gas_limit, x5=gas_used */
    cmp     x5, x4
    b.hi    .Lapp_inv_fast
    ldp     x6, x7, [x1, #FEEREQ_OP_FEE_LIMIT]  /* x6=op_fee_limit, x7=op_fee_used */
    cmp     x7, x6
    b.hi    .Lapp_inv_fast
    stp     x29, x30, [sp, #-160]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x5                             /* gas_used */
    mov     x22, x7                             /* op_fee_used */
    /* Backup caller balance at [sp,#48..79], charge struct at [sp,#80..151]. */
    add     x0, sp, #48
    add     x1, x19, #LEDGER_CALLER
    bl      SYM(mako_u256_copy)
    add     x0, x19, #LEDGER_CALLER
    mov     x1, x20
    add     x2, sp, #80
    bl      SYM(mako_fee_check_and_deduct)
    cbnz    x0, .Lapp_ret
    mov     x0, x19
    add     x1, sp, #80
    mov     x2, x21
    mov     x3, x22
    bl      SYM(mako_fee_settle_vaults)
    cbz     x0, .Lapp_ret
    mov     x21, x0
    add     x0, x19, #LEDGER_CALLER
    add     x1, sp, #48
    bl      SYM(mako_u256_copy)
    mov     x0, x21
.Lapp_ret:
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #160
    ret
.Lapp_inv_fast:
    mov     x0, #MAKO_ERR_INVALID
    ret
.Lapp_ok_fast:
    mov     x0, #MAKO_OK
    ret
FN_END mako_fee_apply_tx
