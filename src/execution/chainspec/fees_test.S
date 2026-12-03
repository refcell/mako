/* Native AArch64 unit, base-ref vector, and seeded fuzz tests for OP Stack L1/operator fees
 * and 5-account fee-vault conservation of ETH. */
#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"
#include "chainspec.inc"

.macro MOV64 reg, val
    movz    \reg, #((\val) & 0xffff)
    movk    \reg, #(((\val) >> 16) & 0xffff), lsl #16
    movk    \reg, #(((\val) >> 32) & 0xffff), lsl #32
    movk    \reg, #(((\val) >> 48) & 0xffff), lsl #48
.endm

SECTION_RODATA
/* Exact vectors from base-ref crates/common/l1-fees/src/params.rs */
L_tx_facade:
    .byte 0xFA, 0xCA, 0xDE
L_tx_fa00ca00de:
    .byte 0xFA, 0x00, 0xCA, 0x00, 0xDE
L_tx_deposit:
    .byte 0x7E, 0x01, 0x02

/* Test 1: Exact L1 calldata gas, Fjord size, Jovian DA footprint, and operator fee vectors. */
FN_BEGIN mako_test_l1fees_vectors
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp

    /* Vector 1 (params.rs): data_gas(0xFACADE, Bedrock) == 1136, Regolith == 48. */
    ADR_PAGE(x0, L_tx_facade)
    ADD_PAGEOFF(x0, L_tx_facade)
    mov     x1, #3
    mov     x2, #MAKO_FORK_BEDROCK
    bl      SYM(mako_l1fee_calldata_gas)
    mov     x1, #1136
    cmp     x0, x1
    b.ne    .Ll1v_fail

    ADR_PAGE(x0, L_tx_facade)
    ADD_PAGEOFF(x0, L_tx_facade)
    mov     x1, #3
    mov     x2, #MAKO_FORK_REGOLITH
    bl      SYM(mako_l1fee_calldata_gas)
    cmp     x0, #48
    b.ne    .Ll1v_fail

    /* Vector 2 (params.rs): data_gas(0xFA00CA00DE, Bedrock) == 1144. */
    ADR_PAGE(x0, L_tx_fa00ca00de)
    ADD_PAGEOFF(x0, L_tx_fa00ca00de)
    mov     x1, #5
    mov     x2, #MAKO_FORK_BEDROCK
    bl      SYM(mako_l1fee_calldata_gas)
    mov     x1, #1144
    cmp     x0, x1
    b.ne    .Ll1v_fail

    /* Vector 3 (params.rs): deposit (0x7E...) and empty are fee-exempt (0). */
    ADR_PAGE(x0, L_tx_deposit)
    ADD_PAGEOFF(x0, L_tx_deposit)
    mov     x1, #3
    mov     x2, #MAKO_FORK_ECOTONE
    bl      SYM(mako_l1fee_calldata_gas)
    cbnz    x0, .Ll1v_fail

    /* Vector 4 (params.rs): Fjord est_size(4) -> 100_000_000; Jovian DA footprint(4, 7)=700. */
    mov     x0, #4
    bl      SYM(mako_l1fee_fjord_est_size)
    MOV64   x1, 100000000
    cmp     x0, x1
    b.ne    .Ll1v_fail

    mov     x0, #4
    mov     x1, #7
    bl      SYM(mako_l1fee_jovian_da_footprint)
    mov     x1, #700
    cmp     x0, x1
    b.ne    .Ll1v_fail

    /* Vector 5 (standard_fee.rs): Ecotone L1 cost with l1_base_fee=1e9, scalar=1000, blob=0:
     * scaled = 1e9*16*1000 = 16e12; data_gas = 1920 -> 1920 * 16e12 / 16e6 = 1_920_000_000. */
    MOV64   x0, 1000000000
    mov     x1, #1000
    mov     x2, #0
    mov     x3, #0
    bl      SYM(mako_l1fee_ecotone_scaled)
    mov     x2, x1
    mov     x1, x0
    mov     x0, #1920
    bl      SYM(mako_l1fee_calc_ecotone)
    MOV64   x1, 1920000000
    cmp     x0, x1
    b.ne    .Ll1v_fail

    /* Vector 6 (standard_fee.rs): Operator fee pre-Isthmus=0, Isthmus=(21000*2000)/1e6 + 7 = 49,
     * Jovian=(21000*2000)*100 + 7 = 4_200_000_007, deposit=0. */
    MOV64   x0, 21000
    mov     x1, #2000
    mov     x2, #7
    mov     x3, #MAKO_FORK_FJORD
    mov     x4, #0
    bl      SYM(mako_operator_fee_calc)
    cbnz    x0, .Ll1v_fail

    MOV64   x0, 21000
    mov     x1, #2000
    mov     x2, #7
    mov     x3, #MAKO_FORK_ISTHMUS
    mov     x4, #0
    bl      SYM(mako_operator_fee_calc)
    cmp     x0, #49
    b.ne    .Ll1v_fail

    MOV64   x0, 21000
    mov     x1, #2000
    mov     x2, #7
    mov     x3, #MAKO_FORK_JOVIAN
    mov     x4, #0
    bl      SYM(mako_operator_fee_calc)
    MOV64   x1, 4200000007
    cmp     x0, x1
    b.ne    .Ll1v_fail

    MOV64   x0, 21000
    mov     x1, #2000
    mov     x2, #7
    mov     x3, #MAKO_FORK_JOVIAN
    mov     x4, #1
    bl      SYM(mako_operator_fee_calc)
    cbnz    x0, .Ll1v_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #32
    ret
.Ll1v_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #32
    ret
FN_END mako_test_l1fees_vectors

/* Test 2: Fee vault routing & underfunded rejection (parity with standard_fee.rs). */
FN_BEGIN mako_test_vaults_routing
    stp     x29, x30, [sp, #-304]!
    mov     x29, sp
    /* ledger at [sp, #16..175] (160B), req at [sp, #176..279] (104B). */
    /* Zero ledger and req. */
    add     x0, sp, #16
    mov     x1, #33
.Lvr_zero:
    str     xzr, [x0], #8
    subs    x1, x1, #1
    b.ne    .Lvr_zero

    /* Caller initial = 10^18 wei. */
    MOV64   x4, 1000000000000000000
    str     x4, [sp, #(16 + LEDGER_CALLER)]

    /* req: gas_limit=100_000, gas_used=21_000, base_fee=500, max_fee=1000, max_prio=100,
     * l1_fee=1_920_000_000, op_fee_limit=207, op_fee_used=49. */
    MOV64   x4, 100000
    str     x4, [sp, #(176 + FEEREQ_GAS_LIMIT)]
    MOV64   x4, 21000
    str     x4, [sp, #(176 + FEEREQ_GAS_USED)]
    mov     x4, #500
    str     x4, [sp, #(176 + FEEREQ_BASE_FEE)]
    mov     x4, #1000
    str     x4, [sp, #(176 + FEEREQ_MAX_FEE)]
    mov     x4, #100
    str     x4, [sp, #(176 + FEEREQ_MAX_PRIORITY)]
    MOV64   x4, 1920000000
    str     x4, [sp, #(176 + FEEREQ_L1_FEE)]
    mov     x4, #207
    str     x4, [sp, #(176 + FEEREQ_OP_FEE_LIMIT)]
    mov     x4, #49
    str     x4, [sp, #(176 + FEEREQ_OP_FEE_USED)]

    add     x0, sp, #16
    add     x1, sp, #176
    bl      SYM(mako_fee_apply_tx)
    cbnz    x0, .Lvr_fail

    /* Expected: coinbase=21000*100=2_100_000, base_vault=21000*500=10_500_000,
     * l1_vault=1_920_000_000, op_vault=49, total_debit=1_932_600_049. */
    ldr     x5, [sp, #(16 + LEDGER_COINBASE)]
    MOV64   x6, 2100000
    cmp     x5, x6
    b.ne    .Lvr_fail

    ldr     x5, [sp, #(16 + LEDGER_BASE_FEE_VAULT)]
    MOV64   x6, 10500000
    cmp     x5, x6
    b.ne    .Lvr_fail

    ldr     x5, [sp, #(16 + LEDGER_L1_FEE_VAULT)]
    MOV64   x6, 1920000000
    cmp     x5, x6
    b.ne    .Lvr_fail

    ldr     x5, [sp, #(16 + LEDGER_OP_FEE_VAULT)]
    cmp     x5, #49
    b.ne    .Lvr_fail

    /* Verify exact conservation: caller + 4 vaults == 10^18. */
    ldr     x4, [sp, #(16 + LEDGER_CALLER)]
    ldr     x5, [sp, #(16 + LEDGER_COINBASE)]
    add     x4, x4, x5
    ldr     x5, [sp, #(16 + LEDGER_BASE_FEE_VAULT)]
    add     x4, x4, x5
    ldr     x5, [sp, #(16 + LEDGER_L1_FEE_VAULT)]
    add     x4, x4, x5
    ldr     x5, [sp, #(16 + LEDGER_OP_FEE_VAULT)]
    add     x4, x4, x5
    MOV64   x6, 1000000000000000000
    cmp     x4, x6
    b.ne    .Lvr_fail

    /* Underfunded test (standard_fee.rs): caller has exactly gas_limit*max_fee (100_000*1000),
     * not enough for l1_fee + op_fee_limit => MAKO_ERR_UNDERFLOW and caller untouched! */
    MOV64   x4, 100000000
    str     x4, [sp, #(16 + LEDGER_CALLER)]
    add     x0, sp, #16
    add     x1, sp, #176
    bl      SYM(mako_fee_apply_tx)
    cmn     x0, #3                      /* MAKO_ERR_UNDERFLOW == -3 */
    b.ne    .Lvr_fail
    ldr     x5, [sp, #(16 + LEDGER_CALLER)]
    MOV64   x6, 100000000
    cmp     x5, x6
    b.ne    .Lvr_fail

    mov     x0, #0
    ldp     x29, x30, [sp], #304
    ret
.Lvr_fail:
    mov     x0, #1
    ldp     x29, x30, [sp], #304
    ret
FN_END mako_test_vaults_routing

/* Test 3: Seeded fuzz over 4096 random txs asserting exact U256 conservation of ETH. */
FN_BEGIN mako_test_vaults_conservation_fuzz
    stp     x29, x30, [sp, #-448]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    /* prng=[sp,#32..63], ledger=[sp,#64..223], req=[sp,#224..327],
     * sum_before=[sp,#336..367], sum_after=[sp,#368..399]. */
    add     x0, sp, #32
    movz    x1, #0x4200
    movk    x1, #0x001b, lsl #16
    bl      SYM(mako_prng_seed)

    mov     x19, #4096
.Lvf_loop:
    cbz     x19, .Lvf_ok
    sub     x19, x19, #1

    /* Clear ledger (160B) and req (104B) = 33 quads. */
    add     x0, sp, #64
    mov     x1, #33
.Lvf_clr:
    str     xzr, [x0], #8
    subs    x1, x1, #1
    b.ne    .Lvf_clr

    /* Random initial balances (128-bit in U256, high limbs 0 so sum never overflows 256-bit). */
    mov     x20, #0
.Lvf_init_bal:
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    add     x6, sp, #64
    str     x0, [x6, x20]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    lsr     x0, x0, #8                  /* keep well below 2^256/5 */
    add     x6, sp, #64
    add     x7, x20, #8
    str     x0, [x6, x7]
    add     x20, x20, #32
    cmp     x20, #160
    b.lo    .Lvf_init_bal

    /* Sum 5 balances before -> sum_before at [sp,#336]. */
    stp     xzr, xzr, [sp, #336]
    stp     xzr, xzr, [sp, #352]
    mov     x20, #0
.Lvf_sum_b:
    add     x0, sp, #336
    add     x1, sp, #336
    add     x2, sp, #64
    add     x2, x2, x20
    bl      SYM(mako_u256_add)
    add     x20, x20, #32
    cmp     x20, #160
    b.lo    .Lvf_sum_b

    /* Populate random valid req parameters. */
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x4, x0, #0xFFFFF
    mov     x5, #21000
    add     x4, x4, x5                  /* gas_limit */
    str     x4, [sp, #(224 + FEEREQ_GAS_LIMIT)]
    lsr     x5, x0, #20
    and     x5, x5, #0xFFFF
    cmp     x5, x4
    csel    x5, x4, x5, hi              /* gas_used <= gas_limit */
    str     x5, [sp, #(224 + FEEREQ_GAS_USED)]
    lsr     x6, x0, #40
    and     x6, x6, #0xFFFF             /* base_fee */
    str     x6, [sp, #(224 + FEEREQ_BASE_FEE)]
    add     x0, sp, #32
    bl      SYM(mako_prng_next)
    and     x7, x0, #0xFFFF
    add     x7, x6, x7                  /* max_fee >= base_fee */
    str     x7, [sp, #(224 + FEEREQ_MAX_FEE)]
    lsr     x8, x0, #16
    and     x8, x8, #0xFFFF             /* max_priority */
    str     x8, [sp, #(224 + FEEREQ_MAX_PRIORITY)]
    lsr     x9, x0, #32
    and     x9, x9, #0xFFFFFF           /* l1_fee */
    str     x9, [sp, #(224 + FEEREQ_L1_FEE)]
    lsr     x10, x0, #56
    str     x10, [sp, #(224 + FEEREQ_OP_FEE_USED)]
    add     x10, x10, #100
    str     x10, [sp, #(224 + FEEREQ_OP_FEE_LIMIT)]

    /* Apply tx (may succeed or return MAKO_ERR_UNDERFLOW; EITHER WAY sum must be conserved!). */
    add     x0, sp, #64
    add     x1, sp, #224
    bl      SYM(mako_fee_apply_tx)

    /* Sum 5 balances after -> sum_after at [sp,#368]. */
    stp     xzr, xzr, [sp, #368]
    stp     xzr, xzr, [sp, #384]
    mov     x20, #0
.Lvf_sum_a:
    add     x0, sp, #368
    add     x1, sp, #368
    add     x2, sp, #64
    add     x2, x2, x20
    bl      SYM(mako_u256_add)
    add     x20, x20, #32
    cmp     x20, #160
    b.lo    .Lvf_sum_a

    add     x0, sp, #336
    add     x1, sp, #368
    bl      SYM(mako_u256_eq)
    cmp     x0, #1
    b.ne    .Lvf_fail
    b       .Lvf_loop

.Lvf_ok:
    mov     x0, #0
    b       .Lvf_done
.Lvf_fail:
    mov     x0, #1
.Lvf_done:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #448
    ret
FN_END mako_test_vaults_conservation_fuzz
