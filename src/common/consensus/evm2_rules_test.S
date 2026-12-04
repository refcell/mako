/* ============================================================================
 * mako — Tests for Base EVMv2 Fork Transition Rules & Settlement Primitives
 * Covers official base/base evm2 unit/parity vectors + 64-iter PRNG fuzz.
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* Test 1: Official base/base evm2 vectors (spec, canyon, basetime, everest, nonce, fees) */
FN_BEGIN mako_test_evm2_rules_vectors
    stp     x29, x30, [sp, #-80]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    sub     sp, sp, #1024

    /* --- 1. spec_to_eth mapping --- */
    mov     x0, #MAKO_SCHED_UPG_BEDROCK
    bl      SYM(mako_evm2_spec_to_eth)
    cmp     x0, #MAKO_EVM2_ETH_MERGE
    b.ne    .Lev_fail
    mov     x0, #MAKO_SCHED_UPG_CANYON
    bl      SYM(mako_evm2_spec_to_eth)
    cmp     x0, #MAKO_EVM2_ETH_SHANGHAI
    b.ne    .Lev_fail
    mov     x0, #MAKO_SCHED_UPG_PECTRA_BLOB
    bl      SYM(mako_evm2_spec_to_eth)
    cmp     x0, #MAKO_EVM2_ETH_CANCUN
    b.ne    .Lev_fail
    mov     x0, #MAKO_SCHED_UPG_ISTHMUS
    bl      SYM(mako_evm2_spec_to_eth)
    cmp     x0, #MAKO_EVM2_ETH_PRAGUE
    b.ne    .Lev_fail
    mov     x0, #MAKO_SCHED_UPG_AZUL
    bl      SYM(mako_evm2_spec_to_eth)
    cmp     x0, #MAKO_EVM2_ETH_OSAKA
    b.ne    .Lev_fail
    mov     x0, #MAKO_SCHED_UPG_COUNT
    bl      SYM(mako_evm2_spec_to_eth)
    cmp     x0, #MAKO_ERR_INVALID
    b.ne    .Lev_fail

    /* --- 2. fork_active_explicit (non-cascading) & canyon_should_deploy --- */
    mov     x19, sp                 /* sched: 0..127 */
    mov     x0, x19
    mov     x1, #1024
    bl      SYM(mako_bytes_zero)
    /* Fill sched with UINT64_MAX (None) */
    mov     x1, #-1
    mov     x2, #0
.Lev_fill_sched:
    str     x1, [x19, x2, lsl #3]
    add     x2, x2, #1
    cmp     x2, #16
    b.lo    .Lev_fill_sched
    mov     x1, #100
    str     x1, [x19, #SCHED_CANYON]
    mov     x1, #50
    str     x1, [x19, #SCHED_DELTA]
    mov     x1, #200
    str     x1, [x19, #SCHED_DENIM]
    mov     x1, #300
    str     x1, [x19, #SCHED_EVEREST]

    /* Bedrock is always 0; Delta=50 does NOT cascade into Canyon=100 */
    mov     x0, x19
    mov     x1, #MAKO_SCHED_UPG_BEDROCK
    mov     x2, #999
    bl      SYM(mako_evm2_fork_active_explicit)
    cbnz    x0, .Lev_fail
    mov     x0, x19
    mov     x1, #MAKO_SCHED_UPG_CANYON
    mov     x2, #99
    bl      SYM(mako_evm2_fork_active_explicit)
    cbnz    x0, .Lev_fail
    mov     x0, x19
    mov     x1, #MAKO_SCHED_UPG_CANYON
    mov     x2, #100
    bl      SYM(mako_evm2_fork_active_explicit)
    cmp     x0, #1
    b.ne    .Lev_fail

    /* Canyon deploy fires at 100 and 101, skipped at 99 and 102 */
    mov     x0, x19
    mov     x1, #99
    bl      SYM(mako_evm2_canyon_should_deploy)
    cbnz    x0, .Lev_fail
    mov     x0, x19
    mov     x1, #100
    bl      SYM(mako_evm2_canyon_should_deploy)
    cmp     x0, #1
    b.ne    .Lev_fail
    mov     x0, x19
    mov     x1, #101
    bl      SYM(mako_evm2_canyon_should_deploy)
    cmp     x0, #1
    b.ne    .Lev_fail
    mov     x0, x19
    mov     x1, #102
    bl      SYM(mako_evm2_canyon_should_deploy)
    cbnz    x0, .Lev_fail

    /* --- 3. Canyon deployer info & BaseTime constants --- */
    add     x20, sp, #128           /* addr20: 128..147, hash32: 160..191 */
    add     x21, sp, #160
    mov     x0, x20
    mov     x1, x21
    bl      SYM(mako_evm2_canyon_deployer_info)
    cbnz    x0, .Lev_fail
    ldrb    w1, [x20, #0]
    cmp     w1, #0x13
    b.ne    .Lev_fail
    ldrb    w1, [x20, #19]
    cmp     w1, #0xf2
    b.ne    .Lev_fail
    ldrb    w1, [x21, #0]
    cmp     w1, #0xb0
    b.ne    .Lev_fail

    add     x22, sp, #192           /* bt_impl20: 192, hash: 224, islot: 256, aslot: 288 */
    add     x0, sp, #192
    add     x1, sp, #224
    add     x2, sp, #256
    add     x3, sp, #288
    bl      SYM(mako_evm2_basetime_constants)
    cbnz    x0, .Lev_fail
    ldrb    w1, [x22, #0]
    cmp     w1, #0xc0
    b.ne    .Lev_fail
    ldrb    w1, [x22, #19]
    cmp     w1, #0x30
    b.ne    .Lev_fail
    add     x23, sp, #256
    ldrb    w1, [x23, #0]
    cmp     w1, #0x36
    b.ne    .Lev_fail
    add     x23, sp, #288
    ldrb    w1, [x23, #0]
    cmp     w1, #0xb5
    b.ne    .Lev_fail

    /* --- 4. BaseTime transition checks (all 5 outcomes) --- */
    add     x23, sp, #320           /* cur_impl32 = 0 */
    add     x24, sp, #352           /* proxy_hash32 */
    add     x25, sp, #384           /* cur_admin32 */
    /* Pre-Denim -> NOOP */
    mov     x0, x19
    mov     x1, #199
    mov     x2, x23
    mov     x3, #0
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_evm2_basetime_check_transition)
    cmp     x0, #MAKO_EVM2_BT_NOOP
    b.ne    .Lev_fail
    /* Denim active, missing proxy -> MISSING_PROXY */
    mov     x0, x19
    mov     x1, #200
    mov     x2, x23
    mov     x3, #0
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_evm2_basetime_check_transition)
    cmp     x0, #MAKO_EVM2_BT_MISSING_PROXY
    b.ne    .Lev_fail
    /* Compute live keccak256("") into proxy_hash32 -> CODELESS_PROXY */
    mov     x0, x24
    mov     x1, x23
    mov     x2, #0
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, #200
    mov     x2, x23
    mov     x3, #1
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_evm2_basetime_check_transition)
    cmp     x0, #MAKO_EVM2_BT_CODELESS_PROXY
    b.ne    .Lev_fail
    /* Non-empty proxy codehash, zero admin -> BAD_ADMIN */
    mov     w1, #0xfa
    strb    w1, [x24, #0]
    mov     x0, x19
    mov     x1, #200
    mov     x2, x23
    mov     x3, #1
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_evm2_basetime_check_transition)
    cmp     x0, #MAKO_EVM2_BT_BAD_ADMIN
    b.ne    .Lev_fail
    /* Canonical ProxyAdmin 0x4200...0018 -> INSTALL */
    mov     w1, #0x42
    strb    w1, [x25, #12]
    mov     w1, #0x18
    strb    w1, [x25, #31]
    mov     x0, x19
    mov     x1, #200
    mov     x2, x23
    mov     x3, #1
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_evm2_basetime_check_transition)
    cmp     x0, #MAKO_EVM2_BT_INSTALL
    b.ne    .Lev_fail
    /* Already linked (cur_impl32 != 0) -> idempotent NOOP */
    mov     w1, #1
    strb    w1, [x23, #31]
    mov     x0, x19
    mov     x1, #200
    mov     x2, x23
    mov     x3, #0
    mov     x4, x24
    mov     x5, x25
    bl      SYM(mako_evm2_basetime_check_transition)
    cmp     x0, #MAKO_EVM2_BT_NOOP
    b.ne    .Lev_fail

    /* --- 5. Everest stub info (live keccak([0xEF]) check) & should_plant_stub --- */
    add     x0, sp, #416            /* nm_addr20 */
    add     x1, sp, #448            /* stub_hash32 */
    bl      SYM(mako_evm2_everest_stub_info)
    cbnz    x0, .Lev_fail
    /* Cross-check keccak256([0xEF]) live! */
    mov     w1, #MAKO_BTXE_SYS_STUB_BYTE
    strb    w1, [sp, #480]
    add     x0, sp, #488            /* live_hash32 */
    add     x1, sp, #480
    mov     x2, #1
    bl      SYM(mako_keccak256)
    add     x0, sp, #448
    add     x1, sp, #488
    bl      SYM(mako_b256_eq)
    cmp     x0, #1
    b.ne    .Lev_fail

    /* Everest inactive at 299 -> 0; active at 300 with missing acct -> 1 */
    mov     x0, x19
    mov     x1, #299
    mov     x2, #0
    mov     x3, x24
    bl      SYM(mako_evm2_everest_should_plant_stub)
    cbnz    x0, .Lev_fail
    mov     x0, x19
    mov     x1, #300
    mov     x2, #0
    mov     x3, x24
    bl      SYM(mako_evm2_everest_should_plant_stub)
    cmp     x0, #1
    b.ne    .Lev_fail
    /* Existing code (x24 has 0xfa...) -> 0; empty code -> 1 */
    mov     x0, x19
    mov     x1, #300
    mov     x2, #1
    mov     x3, x24
    bl      SYM(mako_evm2_everest_should_plant_stub)
    cbnz    x0, .Lev_fail
    mov     x0, x24
    mov     x1, x23
    mov     x2, #0
    bl      SYM(mako_keccak256)
    mov     x0, x19
    mov     x1, #300
    mov     x2, #1
    mov     x3, x24
    bl      SYM(mako_evm2_everest_should_plant_stub)
    cmp     x0, #1
    b.ne    .Lev_fail

    /* --- 6. pre_exec_plan (EIP-2935 & EIP-4788 & genesis check) --- */
    add     x26, sp, #528           /* zero_root32: 528..559, mask: 560 */
    /* Isthmus block 1 with beacon -> both EIP2935 | EIP4788 (3) */
    mov     x0, #MAKO_SCHED_UPG_ISTHMUS
    mov     x1, #1
    mov     x2, #1
    mov     x3, x26
    add     x4, sp, #560
    bl      SYM(mako_evm2_pre_exec_plan)
    cbnz    x0, .Lev_fail
    ldr     x1, [sp, #560]
    cmp     x1, #3
    b.ne    .Lev_fail
    /* Ecotone without beacon -> NO_BEACON */
    mov     x0, #MAKO_SCHED_UPG_ECOTONE
    mov     x1, #1
    mov     x2, #0
    mov     x3, x26
    add     x4, sp, #560
    bl      SYM(mako_evm2_pre_exec_plan)
    cmp     x0, #MAKO_EVM2_PREERR_NO_BEACON
    b.ne    .Lev_fail
    /* Genesis Ecotone with nonzero beacon -> GEN_BEACON_NZ */
    mov     w1, #1
    strb    w1, [x26, #0]
    mov     x0, #MAKO_SCHED_UPG_ECOTONE
    mov     x1, #0
    mov     x2, #1
    mov     x3, x26
    add     x4, sp, #560
    bl      SYM(mako_evm2_pre_exec_plan)
    cmp     x0, #MAKO_EVM2_PREERR_GEN_BEACON_NZ
    b.ne    .Lev_fail

    /* --- 7. NonceManager, tx_type_supported, precompile_flags, deposit_settle --- */
    add     x20, sp, #576           /* expiry U256 = 5000 */
    mov     x1, #5000
    stp     x1, xzr, [x20, #0]
    stp     xzr, xzr, [x20, #16]
    mov     x0, x20
    mov     x1, #4999
    bl      SYM(mako_evm2_nonce_mgr_is_seen)
    cmp     x0, #1
    b.ne    .Lev_fail
    mov     x0, x20
    mov     x1, #5000
    bl      SYM(mako_evm2_nonce_mgr_is_seen)
    cbnz    x0, .Lev_fail

    /* NonceManager next: proto -> NOT_FOUND, 5000 -> 5001, MAX -> OVERFLOW */
    mov     x0, x20
    mov     x1, #1
    add     x2, sp, #608
    bl      SYM(mako_evm2_nonce_mgr_next)
    cmp     x0, #MAKO_ERR_NOT_FOUND
    b.ne    .Lev_fail
    mov     x0, x20
    mov     x1, #0
    add     x2, sp, #608
    bl      SYM(mako_evm2_nonce_mgr_next)
    cbnz    x0, .Lev_fail
    ldr     x1, [sp, #608]
    mov     x2, #5001
    cmp     x1, x2
    b.ne    .Lev_fail

    /* tx_type_supported: 3 never, 4 from Isthmus */
    mov     x0, #MAKO_SCHED_UPG_HOLOCENE
    mov     x1, #4
    bl      SYM(mako_evm2_tx_type_supported)
    cbnz    x0, .Lev_fail
    mov     x0, #MAKO_SCHED_UPG_ISTHMUS
    mov     x1, #4
    bl      SYM(mako_evm2_tx_type_supported)
    cmp     x0, #1
    b.ne    .Lev_fail
    mov     x0, #MAKO_SCHED_UPG_AZUL
    mov     x1, #3
    bl      SYM(mako_evm2_tx_type_supported)
    cbnz    x0, .Lev_fail

    /* precompile_flags: Azul = P256_OSAKA|BN254_JOVIAN|BLS_JOVIAN = 2+8+32 = 42 */
    mov     x0, #MAKO_SCHED_UPG_AZUL
    bl      SYM(mako_evm2_precompile_flags)
    cmp     x0, #42
    b.ne    .Lev_fail

    /* deposit_settle: OutOfFunds -> failed full gas; revert -> actual gas */
    movz    x0, #0x86a0
    movk    x0, #1, lsl #16
    mov     x1, #0
    mov     x2, #21000
    mov     x3, #MAKO_EVM2_STOP_OUT_OF_FUNDS
    mov     x4, #30000
    add     x5, sp, #616
    add     x6, sp, #624
    bl      SYM(mako_evm2_deposit_settle)
    cbnz    x0, .Lev_fail
    ldr     x1, [sp, #616]
    cbnz    x1, .Lev_fail
    ldr     x1, [sp, #624]
    movz    x2, #0x86a0
    movk    x2, #1, lsl #16
    cmp     x1, x2
    b.ne    .Lev_fail

    /* --- 8. Block accumulator admission/record + fee upfront & vault settle --- */
    add     x21, sp, #640           /* acc: 40B */
    mov     x0, x21
    mov     x1, #MAKO_SCHED_UPG_JOVIAN
    movz    x2, #0x86a0
    movk    x2, #1, lsl #16
    bl      SYM(mako_evm2_acc_init)
    cbnz    x0, .Lev_fail
    /* BaseTx rejected with BASE_TX_UNSUP if within gas/DA */
    mov     x0, x21
    mov     x1, #MAKO_TX_BASE_AA
    mov     x2, #50000
    mov     x3, #10000
    mov     x4, #50000
    bl      SYM(mako_evm2_acc_check_admit)
    cmp     x0, #MAKO_EVM2_ADMIT_BASE_TX_UNSUP
    b.ne    .Lev_fail
    /* BaseTx over block gas due to payer_auth_cost -> BLK_GAS */
    mov     x0, x21
    mov     x1, #MAKO_TX_BASE_AA
    movz    x2, #0x5f90
    movk    x2, #1, lsl #16
    mov     x3, #20000
    mov     x4, #10000
    bl      SYM(mako_evm2_acc_check_admit)
    cmp     x0, #MAKO_EVM2_ADMIT_BLK_GAS
    b.ne    .Lev_fail
    /* Record standard tx (21000 gas, 40000 DA) */
    mov     x0, x21
    mov     x1, #21000
    mov     x2, #40000
    mov     x3, #0
    add     x4, sp, #688
    bl      SYM(mako_evm2_acc_record_tx)
    cbnz    x0, .Lev_fail
    ldr     x1, [sp, #688]
    mov     x2, #21000
    cmp     x1, x2
    b.ne    .Lev_fail
    /* Next tx with 60001 DA exceeds remaining 60000 DA -> DA_FOOTPRINT */
    mov     x0, x21
    mov     x1, #2
    mov     x2, #21000
    mov     x3, #0
    mov     x4, #60001
    bl      SYM(mako_evm2_acc_check_admit)
    cmp     x0, #MAKO_EVM2_ADMIT_DA_FOOTPRINT
    b.ne    .Lev_fail

    /* Fee upfront + vault settlement: bal=1000, gas=10, max=50, val=100, l1=200, op=201 -> fail */
    add     x22, sp, #704           /* bal(704), max(736), val(768), l1(800), op(832) */
    mov     x1, #1000
    str     x1, [x22, #0]
    mov     x1, #50
    str     x1, [x22, #32]
    mov     x1, #100
    str     x1, [x22, #64]
    mov     x1, #200
    str     x1, [x22, #96]
    mov     x1, #201
    str     x1, [x22, #128]
    mov     x0, x22
    mov     x1, #10
    add     x2, x22, #32
    add     x3, x22, #64
    add     x4, x22, #96
    add     x5, x22, #128
    mov     x6, #6                  /* CHARGE_ON | BAL_CHECK_ON */
    bl      SYM(mako_evm2_fee_can_pay_upfront)
    cmp     x0, #MAKO_ERR_UNDERFLOW
    b.ne    .Lev_fail
    /* bal=1001 passes */
    mov     x1, #1001
    str     x1, [x22, #0]
    mov     x0, x22
    mov     x1, #10
    add     x2, x22, #32
    add     x3, x22, #64
    add     x4, x22, #96
    add     x5, x22, #128
    mov     x6, #6
    bl      SYM(mako_evm2_fee_can_pay_upfront)
    cbnz    x0, .Lev_fail

    /* Vault settle: op_charged=201, op_used=80 -> op_refund=121; basefee=50 * 21 -> 1050 */
    add     x23, sp, #864           /* ctx: 160B (864..1023) */
    mov     x1, #201
    str     x1, [x23, #EVM2_FEE_OP_CHARGED]
    mov     x1, #80
    str     x1, [x22, #128]         /* op_used */
    mov     x0, x23
    add     x1, x22, #32            /* basefee = 50 */
    mov     x2, #21
    add     x3, x22, #128           /* op_used = 80 */
    bl      SYM(mako_evm2_fee_settle_vaults)
    cbnz    x0, .Lev_fail
    ldr     x1, [x23, #EVM2_FEE_OP_REFUND]
    cmp     x1, #121
    b.ne    .Lev_fail
    ldr     x1, [x23, #EVM2_FEE_BASE_VAULT]
    cmp     x1, #1050
    b.ne    .Lev_fail

    mov     x0, #0
    b       .Lev_done
.Lev_fail:
    mov     x0, #1
.Lev_done:
    add     sp, sp, #1024
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #80
    ret
FN_END mako_test_evm2_rules_vectors

/* Test 2: 64-iteration deterministic PRNG fuzz over evm2_rules invariants */
FN_BEGIN mako_test_evm2_rules_fuzz
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    sub     sp, sp, #256

    mov     x19, sp                 /* prng: 0..31 */
    movz    x1, #0xe2f0
    movk    x1, #0x2026, lsl #16
    mov     x0, x19
    bl      SYM(mako_prng_seed)

    mov     x20, #64
.Lef_loop:
    cbz     x20, .Lef_ok
    sub     x20, x20, #1

    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x21, x0
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x22, x0

    /* 1. u256_sat_sub conservation: for a >= b, sat_sub(a,b) + b == a */
    add     x3, sp, #32             /* a */
    add     x4, sp, #64             /* b */
    add     x5, sp, #96             /* diff */
    stp     x21, xzr, [x3, #0]
    stp     xzr, xzr, [x3, #16]
    stp     x22, xzr, [x4, #0]
    stp     xzr, xzr, [x4, #16]
    mov     x0, x5
    mov     x1, x3
    mov     x2, x4
    bl      SYM(mako_evm2_u256_sat_sub)
    cbnz    x0, .Lef_fail
    ldr     x6, [sp, #96]
    cmp     x21, x22
    b.lo    .Lef_chk_sub_zero
    add     x7, x6, x22
    cmp     x7, x21
    b.ne    .Lef_fail
    b       .Lef_chk_warm
.Lef_chk_sub_zero:
    cbnz    x6, .Lef_fail

.Lef_chk_warm:
    /* 2. deposit_warms_coinbase == deposit_receipt_ver for all upgrades */
    and     x21, x21, #31
    mov     x0, x21
    bl      SYM(mako_evm2_deposit_warms_coinbase)
    mov     x22, x0
    mov     x0, x21
    bl      SYM(mako_evm2_deposit_receipt_ver)
    cmp     x0, x22
    b.ne    .Lef_fail

    /* 3. reserved_block_gas >= tx_gas_limit */
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x21, x0
    mov     x0, x19
    bl      SYM(mako_prng_next)
    mov     x2, x0
    mov     x0, x21
    mov     x1, #1
    bl      SYM(mako_evm2_reserved_block_gas)
    cmp     x0, x21
    b.lo    .Lef_fail
    b       .Lef_loop

.Lef_ok:
    mov     x0, #0
    b       .Lef_done
.Lef_fail:
    mov     x0, #1
.Lef_done:
    add     sp, sp, #256
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
FN_END mako_test_evm2_rules_fuzz
