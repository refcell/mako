/* Native AArch64 tests for Base L1/operator fees, EIP-1559/3529/7623 settlement, LogsBloom. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "evm_layout.inc"

SECTION_BSS
.p2align 4
L_txe_l1p:
    .space EVM_L1F_SIZE
.p2align 4
L_txe_bloom:
    .space 256
.p2align 4
L_txe_log:
    .space EVM_LE_SIZE

/* Test 1: EIP-1559 effective gas price, Fjord estimated size, Jovian DA footprint,
 * Bedrock/Ecotone/Fjord L1 data fees, and Isthmus/Jovian operator fees. */
FN_BEGIN mako_test_evm_base_l1_operator_fees
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* fee_u256=[sp,#32..63], tmp_u64=[sp,#64] */

    ADR_PAGE(x19, L_txe_l1p)
    ADD_PAGEOFF(x19, L_txe_l1p)

    /* EIP-1559: base=100, max_fee=150, max_prio=30 -> 130; max_fee=90 < base -> INVALID. */
    mov     x0, #100
    mov     x1, #150
    mov     x2, #30
    add     x3, sp, #64
    bl      SYM(mako_evm_eip1559_eff_gas_price)
    cbnz    x0, .Lbf_fail
    ldr     x2, [sp, #64]
    cmp     x2, #130
    b.ne    .Lbf_fail

    mov     x0, #100
    mov     x1, #90
    mov     x2, #10
    add     x3, sp, #64
    bl      SYM(mako_evm_eip1559_eff_gas_price)
    cmn     x0, #1
    b.ne    .Lbf_fail

    /* Fjord min tx size floor: small flz=10 -> 100_000_000 (0x05F5E100). */
    mov     x0, #10
    bl      SYM(mako_evm_fjord_est_size_scaled)
    movz    x2, #0xE100
    movk    x2, #0x05F5, lsl #16
    cmp     x0, x2
    b.ne    .Lbf_fail

    /* Fjord linear slope: flz=200 -> 200*836500 - 42585600 = 167300000 - 42585600 = 124714400. */
    mov     x0, #200
    bl      SYM(mako_evm_fjord_est_size_scaled)
    movz    x2, #0xFDA0
    movk    x2, #0x076E, lsl #16             // 124_714_400 = 0x076EFDA0
    cmp     x0, x2
    b.ne    .Lbf_fail

    /* Jovian DA footprint: flz=10 (min 100B), da_scalar=400 -> 100 * 400 = 40000! */
    mov     x0, #10
    mov     x1, #400
    bl      SYM(mako_evm_jovian_da_footprint)
    movz    x2, #40000
    cmp     x0, x2
    b.ne    .Lbf_fail

    /* Populate L1FeeParams for Ecotone/Fjord/Isthmus/Jovian checks. */
    mov     x0, x19
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    mov     x2, #1000                        // l1_base_fee = 1000
    str     x2, [x19, #EVM_L1F_BASE_FEE]
    mov     x2, #2000                        // l1_base_scalar = 2000
    str     x2, [x19, #EVM_L1F_BASE_SCALAR]
    mov     x2, #500                         // l1_blob_base_fee = 500
    str     x2, [x19, #EVM_L1F_BLOB_BASE_FEE]
    mov     x2, #1000                        // l1_blob_scalar = 1000
    str     x2, [x19, #EVM_L1F_BLOB_SCALAR]
    movz    x2, #0x4240
    movk    x2, #0x000F, lsl #16             // op_scalar = 1_000_000
    str     x2, [x19, #EVM_L1F_OP_SCALAR]
    mov     x2, #500                         // op_const = 500
    str     x2, [x19, #EVM_L1F_OP_CONST]

    /* Isthmus operator fee: (21000 * 1_000_000) / 1_000_000 + 500 = 21500. */
    mov     x0, x19
    movz    x1, #21000
    mov     x2, #EVM_SPEC_ISTHMUS
    bl      SYM(mako_evm_operator_fee)
    movz    x3, #21500
    cmp     x0, x3
    b.ne    .Lbf_fail

    /* Jovian operator fee: 100 * 2 * 100 + 500 = 20500 (with op_scalar=2). */
    mov     x2, #2
    str     x2, [x19, #EVM_L1F_OP_SCALAR]
    mov     x0, x19
    mov     x1, #100
    mov     x2, #EVM_SPEC_JOVIAN
    bl      SYM(mako_evm_operator_fee)
    movz    x3, #20500
    cmp     x0, x3
    b.ne    .Lbf_fail

    /* Ecotone L1 data fee:
     * scaled = 1000*16*2000 + 500*1000 = 32_000_000 + 500_000 = 32_500_000.
     * data_gas = 1600 -> 1600 * 32_500_000 / 16_000_000 = 3250! */
    mov     x0, x19
    mov     x1, #EVM_SPEC_ECOTONE
    mov     x2, #1600
    mov     x3, #0                           // not deposit
    add     x4, sp, #32
    bl      SYM(mako_evm_l1_data_fee)
    ldr     x2, [sp, #32]
    mov     x3, #3250
    cmp     x2, x3
    b.ne    .Lbf_fail

    /* Deposit tx L1 data fee MUST be 0! */
    mov     x0, x19
    mov     x1, #EVM_SPEC_FJORD
    mov     x2, #200
    mov     x3, #1                           // deposit!
    add     x4, sp, #32
    bl      SYM(mako_evm_l1_data_fee)
    ldr     x2, [sp, #32]
    cbnz    x2, .Lbf_fail

    mov     x0, #0
    b       .Lbf_done
.Lbf_fail:
    mov     x0, #1
.Lbf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    ret
FN_END mako_test_evm_base_l1_operator_fees

/* Test 2: EIP-3529 + EIP-7623 + Base operator fee refund settlement & LogsBloom accrual. */
FN_BEGIN mako_test_evm_tx_settle_and_bloom
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* settle_out=[sp,#32..79] */

    ADR_PAGE(x19, L_txe_l1p)
    ADD_PAGEOFF(x19, L_txe_l1p)
    mov     x0, x19
    mov     x1, #EVM_L1F_SIZE
    bl      SYM(mako_bytes_zero)
    movz    x2, #0x4240
    movk    x2, #0x000F, lsl #16             // Isthmus op_scalar = 1_000_000 (1 wei / gas)
    str     x2, [x19, #EVM_L1F_OP_SCALAR]

    /* gas_limit=100000, gas_rem=50000 -> used_raw=50000; refund_cnt=20000 -> cap=10000;
     * after_refund=40000; floor_gas=45000 -> final_gas=45000!
     * reimburse_gas = 100000 - 45000 = 55000; eff_price=10 -> 550000 wei
     * op_fee_refund = 100000 - 45000 = 55000 wei -> total caller_refund = 605000 wei! */
    mov     x0, x19
    mov     x1, #EVM_SPEC_ISTHMUS
    movz    x2, #0x86A0
    movk    x2, #0x0001, lsl #16             // 100000
    movz    x3, #50000
    movz    x4, #20000
    movz    x5, #45000                       // EIP-7623 floor kicks in!
    mov     x6, #10                          // eff_price
    add     x7, sp, #32
    bl      SYM(mako_evm_tx_settle)

    ldr     x2, [sp, #(32 + EVM_TSO_FINAL_GAS)]
    movz    x3, #45000
    cmp     x2, x3
    b.ne    .Ltsb_fail
    ldr     x2, [sp, #(32 + EVM_TSO_EFF_REFUND)]
    movz    x3, #10000
    cmp     x2, x3
    b.ne    .Ltsb_fail
    ldr     x2, [sp, #(32 + EVM_TSO_OP_FEE_REFUND)]
    movz    x3, #55000
    cmp     x2, x3
    b.ne    .Ltsb_fail
    ldr     x2, [sp, #(32 + EVM_TSO_CALLER_REFUND_WEI)]
    movz    x3, #0x3B48
    movk    x3, #0x0009, lsl #16             // 605000 = 0x93B48
    cmp     x2, x3
    b.ne    .Ltsb_fail

    /* LogsBloom test: zero bloom, accrue 1-topic log, verify addr and topic0 contained! */
    ADR_PAGE(x19, L_txe_bloom)
    ADD_PAGEOFF(x19, L_txe_bloom)
    ADR_PAGE(x20, L_txe_log)
    ADD_PAGEOFF(x20, L_txe_log)
    mov     x0, x19
    bl      SYM(mako_bloom_zero)
    mov     x0, x20
    mov     x1, #EVM_LE_SIZE
    bl      SYM(mako_bytes_zero)
    mov     w2, #0xAB
    strb    w2, [x20, #(EVM_LE_ADDR + 19)]
    mov     x2, #1
    str     x2, [x20, #EVM_LE_NTOPICS]
    mov     w2, #0xCD
    strb    w2, [x20, #(EVM_LE_TOPICS + 31)]

    mov     x0, x19
    mov     x1, x20
    bl      SYM(mako_evm_log_accrue_bloom)

    mov     x0, x19
    add     x1, x20, #EVM_LE_ADDR
    mov     x2, #ADDR_SIZE
    bl      SYM(mako_bloom_contains)
    cmp     x0, #1
    b.ne    .Ltsb_fail

    mov     x0, x19
    add     x1, x20, #EVM_LE_TOPICS
    mov     x2, #B256_SIZE
    bl      SYM(mako_bloom_contains)
    cmp     x0, #1
    b.ne    .Ltsb_fail

    mov     x0, #0
    b       .Ltsb_done
.Ltsb_fail:
    mov     x0, #1
.Ltsb_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret
FN_END mako_test_evm_tx_settle_and_bloom
