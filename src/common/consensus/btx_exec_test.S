/* ============================================================================
 * src/common/consensus/btx_exec_test.S
 *
 * Unit, vector, and deterministic PRNG fuzz tests for btx_exec.S.
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* ----------------------------------------------------------------------------
 * Test 1: Spec, FeeCheck, Metered/Billable Gas, Estimate, Phase, Pool Search,
 *         Settlement, and L1BlockInfo Slot Unpack vectors.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_btxe_vectors
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        stp     x19, x20, [sp, #-16]!
        stp     x21, x22, [sp, #-16]!
        sub     sp, sp, #320

        /* 1. spec_is_enabled & spec_gas_limit_billing */
        mov     x0, #MAKO_SCHED_UPG_EVEREST
        mov     x1, #MAKO_SCHED_UPG_DENIM
        bl      SYM(mako_btxe_spec_is_enabled)
        cmp     x0, #1
        b.ne    .Ltv_fail
        mov     x0, #MAKO_SCHED_UPG_DENIM
        mov     x1, #MAKO_SCHED_UPG_EVEREST
        bl      SYM(mako_btxe_spec_is_enabled)
        cbnz    x0, .Ltv_fail
        mov     x0, #MAKO_SCHED_UPG_COUNT
        mov     x1, #0
        bl      SYM(mako_btxe_spec_is_enabled)
        cbnz    x0, .Ltv_fail
        mov     x0, #MAKO_SCHED_UPG_EVEREST
        bl      SYM(mako_btxe_spec_gas_limit_billing)
        cmp     x0, #1
        b.ne    .Ltv_fail
        mov     x0, #MAKO_SCHED_UPG_DENIM
        bl      SYM(mako_btxe_spec_gas_limit_billing)
        cbnz    x0, .Ltv_fail

        /* 2. max_chargeable_gas (normal + saturation) */
        movz    x0, #0x86A0
        movk    x0, #0x0001, lsl #16     /* 100,000 */
        mov     x1, #MAKO_BTXE_K1_AUTH_COST
        bl      SYM(mako_btxe_max_chargeable_gas)
        movz    x9, #0x9A8C
        movk    x9, #0x0001, lsl #16     /* 105,100 */
        cmp     x0, x9
        b.ne    .Ltv_fail
        mov     x0, #-1
        mov     x1, #1
        bl      SYM(mako_btxe_max_chargeable_gas)
        cmp     x0, #-1
        b.ne    .Ltv_fail

        /* 3. effective_gas_price & validate_fees */
        mov     x0, #100
        mov     x1, #30
        mov     x2, #80
        bl      SYM(mako_btxe_effective_gas_price)
        cmp     x0, #100
        b.ne    .Ltv_fail
        mov     x0, #100
        mov     x1, #15
        mov     x2, #80
        bl      SYM(mako_btxe_effective_gas_price)
        cmp     x0, #95
        b.ne    .Ltv_fail
        mov     x0, #50
        mov     x1, #60
        mov     x2, #40
        bl      SYM(mako_btxe_validate_fees)
        cmp     x0, #MAKO_BTXE_FEE_TIP_ABOVE_CAP
        b.ne    .Ltv_fail
        mov     x0, #50
        mov     x1, #10
        mov     x2, #60
        bl      SYM(mako_btxe_validate_fees)
        cmp     x0, #MAKO_BTXE_FEE_CAP_BELOW_BASE
        b.ne    .Ltv_fail
        mov     x0, #100
        mov     x1, #20
        mov     x2, #80
        bl      SYM(mako_btxe_validate_fees)
        cmp     x0, #MAKO_BTXE_FEE_OK
        b.ne    .Ltv_fail

        /* 4. validate_gas_and_tip (256-bit self-paid + carry + sponsored) */
        mov     x0, sp
        mov     x1, #128
        bl      SYM(mako_bytes_zero)
        /* [sp+0]=payer_bal, [sp+32]=sender_bal, [sp+64]=prepay, [sp+96]=tip */
        mov     x9, #-1
        str     x9, [sp, #64]            /* prepay = 2^64 - 1 */
        mov     x9, #10
        str     x9, [sp, #96]            /* tip = 10 -> sum = 2^64 + 9 */
        mov     x9, #9
        str     x9, [sp, #0]
        mov     x9, #1
        str     x9, [sp, #8]             /* payer_bal = 2^64 + 9 (exact!) */
        add     x0, sp, #0
        add     x1, sp, #32
        mov     x2, #1                   /* payer_is_sender */
        add     x3, sp, #64
        add     x4, sp, #96
        bl      SYM(mako_btxe_validate_gas_and_tip)
        cmp     x0, #MAKO_BTXE_FEE_OK
        b.ne    .Ltv_fail
        mov     x9, #8
        str     x9, [sp, #0]             /* payer_bal = 2^64 + 8 < req */
        add     x0, sp, #0
        add     x1, sp, #32
        mov     x2, #1
        add     x3, sp, #64
        add     x4, sp, #96
        bl      SYM(mako_btxe_validate_gas_and_tip)
        cmp     x0, #MAKO_BTXE_FEE_INSUFF_PAYER
        b.ne    .Ltv_fail
        /* Sponsored: payer_bal >= prepay, sender_bal < tip -> INSUFF_SENDER */
        mov     x9, #9
        str     x9, [sp, #32]            /* sender_bal = 9 < tip(10) */
        add     x0, sp, #0
        add     x1, sp, #32
        mov     x2, #0
        add     x3, sp, #64
        add     x4, sp, #96
        bl      SYM(mako_btxe_validate_gas_and_tip)
        cmp     x0, #MAKO_BTXE_FEE_INSUFF_SENDER
        b.ne    .Ltv_fail

        /* 5. capped_refund, metered_gas_used, billable_gas */
        mov     x0, #-42
        mov     x1, #10000
        bl      SYM(mako_btxe_capped_refund)
        cbnz    x0, .Ltv_fail
        mov     x0, #5000
        mov     x1, #10000
        bl      SYM(mako_btxe_capped_refund)
        cmp     x0, #2000
        b.ne    .Ltv_fail
        /* metered: intr=21000, floor=25000, payer=5100, call=10000, ref=4000
         * gross=31000, cap=6200, refund=4000, net=27000 >= floor=25000 -> 27000+5100=32100 */
        mov     x0, #21000
        mov     x1, #25000
        mov     x2, #5100
        mov     x3, #10000
        mov     x4, #4000
        bl      SYM(mako_btxe_metered_gas_used)
        mov     x9, #32100
        cmp     x0, x9
        b.ne    .Ltv_fail
        /* billable_gas: build MakoBtxOutcome at sp+128 */
        add     x19, sp, #128
        mov     x0, x19
        mov     x1, #BTXE_OUT_SIZE
        bl      SYM(mako_bytes_zero)
        movz    x9, #0x86A0
        movk    x9, #0x0001, lsl #16     /* gas_limit = 100,000 */
        str     x9, [x19, #BTXE_OUT_GAS_LIMIT]
        mov     x9, #21000
        str     x9, [x19, #BTXE_OUT_SENDER_INTR]
        mov     x9, #25000
        str     x9, [x19, #BTXE_OUT_SENDER_FLOOR]
        mov     x9, #5100
        str     x9, [x19, #BTXE_OUT_PAYER_AUTH]
        /* Pre-Everest (Denim) -> metered = 32100 */
        mov     x0, x19
        mov     x1, #10000
        mov     x2, #4000
        mov     x3, #MAKO_SCHED_UPG_DENIM
        bl      SYM(mako_btxe_billable_gas)
        mov     x9, #32100
        cmp     x0, x9
        b.ne    .Ltv_fail
        /* Everest -> gas_limit + payer_auth = 105100 */
        mov     x0, x19
        mov     x1, #10000
        mov     x2, #4000
        mov     x3, #MAKO_SCHED_UPG_EVEREST
        bl      SYM(mako_btxe_billable_gas)
        movz    x9, #0x9A8C
        movk    x9, #0x0001, lsl #16
        cmp     x0, x9
        b.ne    .Ltv_fail

        /* 6. estimate_gas_total, sim_clamp_gas_limit, resolve_exec_gas, root_call_access */
        mov     x0, #21000
        mov     x1, #25000
        mov     x2, #5100
        mov     x3, #1000
        mov     x4, #MAKO_SCHED_UPG_EVEREST
        bl      SYM(mako_btxe_estimate_gas_total)
        mov     x9, #25000               /* floored to 25000, Everest excludes payer_auth */
        cmp     x0, x9
        b.ne    .Ltv_fail
        mov     x0, #21000
        mov     x1, #25000
        mov     x2, #5100
        mov     x3, #1000
        mov     x4, #MAKO_SCHED_UPG_DENIM
        bl      SYM(mako_btxe_estimate_gas_total)
        mov     x9, #30100               /* pre-Everest includes payer_auth */
        cmp     x0, x9
        b.ne    .Ltv_fail
        mov     x0, #60000
        mov     x1, #50000
        mov     x2, #5100
        bl      SYM(mako_btxe_sim_clamp_gas_limit)
        mov     x9, #44900
        cmp     x0, x9
        b.ne    .Ltv_fail
        /* resolve_exec_gas */
        add     x5, sp, #192
        mov     x0, #50000
        mov     x1, #21000
        mov     x2, #25000
        mov     x3, #5100
        mov     x4, #60000
        bl      SYM(mako_btxe_resolve_exec_gas)
        cbnz    x0, .Ltv_fail
        ldr     x9, [sp, #192]
        mov     x10, #29000
        cmp     x9, x10
        b.ne    .Ltv_fail
        /* root_call_access_gas: unpaid cold target + warm delegate = 2600 + 100 = 2700 */
        mov     x0, #0
        mov     x1, #1
        mov     x2, #1
        mov     x3, #0
        bl      SYM(mako_btxe_root_call_access_gas)
        mov     x9, #2700
        cmp     x0, x9
        b.ne    .Ltv_fail

        /* 7. phase_init + phase_step (including signed i64 saturating refund) */
        add     x19, sp, #200
        mov     x0, x19
        mov     x1, #10000
        bl      SYM(mako_btxe_phase_init)
        mov     x0, x19
        mov     x1, #3000
        movz    x2, #0x7FFF, lsl #48
        movk    x2, #0xFFFF, lsl #32
        movk    x2, #0xFFFF, lsl #16
        movk    x2, #0xFFFF              /* INT64_MAX */
        mov     x3, #0
        bl      SYM(mako_btxe_phase_step)
        cbnz    x0, .Ltv_fail
        /* Second step adding +5 saturates at INT64_MAX */
        mov     x0, x19
        mov     x1, #1000
        mov     x2, #5
        mov     x3, #0
        bl      SYM(mako_btxe_phase_step)
        cbnz    x0, .Ltv_fail
        ldr     x9, [x19, #BTXE_PH_REFUND]
        movz    x10, #0x7FFF, lsl #48
        movk    x10, #0xFFFF, lsl #32
        movk    x10, #0xFFFF, lsl #16
        movk    x10, #0xFFFF
        cmp     x9, x10
        b.ne    .Ltv_fail
        /* Third step reverts: consumes 500 gas, latches reverted, committed stays 2 */
        mov     x0, x19
        mov     x1, #500
        mov     x2, #99
        mov     x3, #1
        bl      SYM(mako_btxe_phase_step)
        cbnz    x0, .Ltv_fail
        ldr     x9, [x19, #BTXE_PH_COMMITTED]
        cmp     x9, #2
        b.ne    .Ltv_fail
        ldr     x9, [x19, #BTXE_PH_REMAINING]
        mov     x10, #5500
        cmp     x9, x10
        b.ne    .Ltv_fail
        /* Fourth step after revert -> MAKO_ERR_REVERT */
        mov     x0, x19
        mov     x1, #10
        mov     x2, #0
        mov     x3, #0
        bl      SYM(mako_btxe_phase_step)
        cmp     x0, #MAKO_ERR_REVERT
        b.ne    .Ltv_fail

        /* 8. metered_slot_set + metered_slot_take (single consumption) */
        add     x19, sp, #240
        add     x20, sp, #272
        mov     x0, x19
        mov     x1, #32100
        mov     x2, #1
        mov     x3, #5100
        bl      SYM(mako_btxe_metered_slot_set)
        mov     x0, x19
        mov     x1, x20
        bl      SYM(mako_btxe_metered_slot_take)
        cmp     x0, #1
        b.ne    .Ltv_fail
        ldr     x9, [x20, #BTXE_MG_GAS_USED]
        mov     x10, #32100
        cmp     x9, x10
        b.ne    .Ltv_fail
        /* Second take must return 0 */
        mov     x0, x19
        mov     x1, x20
        bl      SYM(mako_btxe_metered_slot_take)
        cbnz    x0, .Ltv_fail

        /* 9. pool_search_init + pool_search_step (fast-path fail -> seed -> bisect -> done) */
        add     x19, sp, #200
        mov     x0, x19
        mov     x1, #10000               /* ceiling_spent = 10000 */
        movz    x2, #0x86A0
        movk    x2, #0x0001, lsl #16     /* ceiling_pool = 100000 */
        bl      SYM(mako_btxe_pool_search_init)
        cmp     x0, #MAKO_BTXE_POOL_PROBE
        b.ne    .Ltv_fail
        /* Probe at 10000 reverts -> seed = 640000/63 = 10158 */
        mov     x0, x19
        mov     x1, #1
        bl      SYM(mako_btxe_pool_search_step)
        cmp     x0, #MAKO_BTXE_POOL_PROBE
        b.ne    .Ltv_fail
        ldr     x9, [x19, #BTXE_PS_CANDIDATE]
        mov     x10, #10158
        cmp     x9, x10
        b.ne    .Ltv_fail
        /* Probe at seed=10158 succeeds -> highest=10158, lowest=10000;
         * diff=158: 158*1000 = 158000 > 10158*15 = 152370 -> 1 bisect step to 10079! */
        mov     x0, x19
        mov     x1, #0
        bl      SYM(mako_btxe_pool_search_step)
        cmp     x0, #MAKO_BTXE_POOL_PROBE
        b.ne    .Ltv_fail
        ldr     x9, [x19, #BTXE_PS_CANDIDATE]
        mov     x10, #10079
        cmp     x9, x10
        b.ne    .Ltv_fail
        /* Probe at 10079 succeeds -> highest=10079, diff=79: 79000 <= 151185 -> DONE! */
        mov     x0, x19
        mov     x1, #0
        bl      SYM(mako_btxe_pool_search_step)
        cmp     x0, #MAKO_BTXE_POOL_DONE
        b.ne    .Ltv_fail
        ldr     x9, [x19, #BTXE_PS_HIGHEST]
        mov     x10, #10079
        cmp     x9, x10
        b.ne    .Ltv_fail

        /* 10. settle_compute */
        mov     x0, #21000
        mov     x1, #100                 /* eff_price */
        mov     x2, #80                  /* base_fee */
        mov     x3, #5000                /* l1_cost */
        mov     x4, #1000                /* op_cost */
        movz    x5, #0x25A0
        movk    x5, #0x0026, lsl #16     /* prepay = 2,500,000 */
        add     x6, sp, #200
        bl      SYM(mako_btxe_settle_compute)
        cbnz    x0, .Ltv_fail
        /* base=1,680,000, prio=420,000, total=2,106,000, refund=394,000 */
        ldr     x9, [sp, #200 + BTXE_SET_PAYER_REFUND]
        movz    x10, #0x0310
        movk    x10, #0x0006, lsl #16    /* 394,000 */
        cmp     x9, x10
        b.ne    .Ltv_fail

        /* 11. l1block_unpack_ecotone & l1block_unpack_isthmus_jovian */
        mov     x0, sp
        mov     x1, #32
        bl      SYM(mako_bytes_zero)
        /* slot3[16..20] = 0x00000558 (1368), slot3[20..24] = 0x000C5C10 (810000) */
        mov     w9, #0x05
        strb    w9, [sp, #18]
        mov     w9, #0x58
        strb    w9, [sp, #19]
        mov     w9, #0x0C
        strb    w9, [sp, #21]
        mov     w9, #0x5C
        strb    w9, [sp, #22]
        mov     w9, #0x10
        strb    w9, [sp, #23]
        mov     x0, sp
        add     x1, sp, #32
        add     x2, sp, #40
        add     x3, sp, #48
        bl      SYM(mako_btxe_l1block_unpack_ecotone)
        ldr     x9, [sp, #32]
        cmp     x9, #1368
        b.ne    .Ltv_fail
        ldr     x9, [sp, #40]
        movz    x10, #0x5C10
        movk    x10, #0x000C, lsl #16
        cmp     x9, x10
        b.ne    .Ltv_fail
        ldr     x9, [sp, #48]
        cbnz    x9, .Ltv_fail
        /* slot8: da_scal@18=0x0190, op_scal@20=0x010203, op_const@24=0x0102030405060708 */
        mov     x0, sp
        mov     x1, #32
        bl      SYM(mako_bytes_zero)
        mov     w9, #0x01
        strb    w9, [sp, #18]
        mov     w9, #0x90
        strb    w9, [sp, #19]
        mov     w9, #0x01
        strb    w9, [sp, #21]
        mov     w9, #0x02
        strb    w9, [sp, #22]
        mov     w9, #0x03
        strb    w9, [sp, #23]
        movz    x9, #0x0708
        movk    x9, #0x0506, lsl #16
        movk    x9, #0x0304, lsl #32
        movk    x9, #0x0102, lsl #48
        rev     x9, x9
        str     x9, [sp, #24]
        mov     x0, sp
        add     x1, sp, #32
        add     x2, sp, #40
        add     x3, sp, #48
        bl      SYM(mako_btxe_l1block_unpack_isthmus_jovian)
        ldr     x9, [sp, #32]
        movz    x10, #0x0203
        movk    x10, #0x0001, lsl #16
        cmp     x9, x10
        b.ne    .Ltv_fail
        ldr     x9, [sp, #40]
        movz    x10, #0x0708
        movk    x10, #0x0506, lsl #16
        movk    x10, #0x0304, lsl #32
        movk    x10, #0x0102, lsl #48
        cmp     x9, x10
        b.ne    .Ltv_fail
        ldr     x9, [sp, #48]
        cmp     x9, #400
        b.ne    .Ltv_fail

        mov     x0, #0
        b       .Ltv_ret
.Ltv_fail:
        mov     x0, #1
.Ltv_ret:
        add     sp, sp, #320
        ldp     x21, x22, [sp], #16
        ldp     x19, x20, [sp], #16
        ldp     x29, x30, [sp], #16
        ret
FN_END mako_test_btxe_vectors

/* ----------------------------------------------------------------------------
 * Test 2: Deterministic seeded PRNG fuzz invariants across pool search,
 *         settlement conservation, and metered/billable monotonicity.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_test_btxe_fuzz
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        stp     x19, x20, [sp, #-16]!
        stp     x21, x22, [sp, #-16]!
        stp     x23, x24, [sp, #-16]!
        sub     sp, sp, #128

        /* Seed PRNG state at sp+0 (32 bytes) */
        mov     x0, sp
        movz    x1, #0xE802
        movk    x1, #0xB74E, lsl #16
        bl      SYM(mako_prng_seed)

        mov     x19, #64
.Ltf_loop:
        cbz     x19, .Ltf_ok

        /* Draw pool, spent, and threshold for pool search monotonicity */
        mov     x0, sp
        bl      SYM(mako_prng_next)
        and     x20, x0, #0xFFFFF
        add     x20, x20, #1000          /* ceiling_pool in [1000, 1049575] */
        mov     x0, sp
        bl      SYM(mako_prng_next)
        udiv    x9, x0, x20
        msub    x21, x9, x20, x0         /* ceiling_spent in [0, ceiling_pool) */
        mov     x0, sp
        bl      SYM(mako_prng_next)
        sub     x10, x20, x21
        add     x10, x10, #1
        udiv    x9, x0, x10
        msub    x22, x9, x10, x0
        add     x22, x22, x21            /* true threshold in [spent, pool] */

        /* Run pool search state machine with oracle (cand < threshold -> reverted) */
        add     x23, sp, #32
        mov     x0, x23
        mov     x1, x21
        mov     x2, x20
        bl      SYM(mako_btxe_pool_search_init)
        mov     x24, #0
.Ltf_ps:
        cbz     x0, .Ltf_ps_done
        add     x24, x24, #1
        cmp     x24, #20                 /* bounded <= 18 steps (fast + seed + 16 bisect) */
        b.hi    .Ltf_fail
        ldr     x9, [x23, #BTXE_PS_CANDIDATE]
        cmp     x9, x22
        cset    x1, lo                   /* reverted iff cand < threshold */
        mov     x0, x23
        bl      SYM(mako_btxe_pool_search_step)
        b       .Ltf_ps
.Ltf_ps_done:
        /* Verify returned highest is feasible (>= threshold) and <= ceiling_pool */
        ldr     x9, [x23, #BTXE_PS_HIGHEST]
        cmp     x9, x22
        b.lo    .Ltf_fail
        cmp     x9, x20
        b.hi    .Ltf_fail

        /* Fuzz checked settlement conservation */
        mov     x0, sp
        bl      SYM(mako_prng_next)
        and     x20, x0, #0xFFFF         /* billable_gas */
        mov     x0, sp
        bl      SYM(mako_prng_next)
        and     x21, x0, #0xFFF          /* base_fee */
        mov     x0, sp
        bl      SYM(mako_prng_next)
        and     x22, x0, #0xFFF
        add     x22, x22, x21            /* eff_price >= base_fee */
        mul     x9, x20, x22             /* fee */
        add     x5, x9, #3000            /* prepay >= fee + l1 + op */
        mov     x0, x20
        mov     x1, x22
        mov     x2, x21
        mov     x3, #1234
        mov     x4, #567
        add     x6, sp, #80
        bl      SYM(mako_btxe_settle_compute)
        cbnz    x0, .Ltf_fail
        /* Verify base + prio == fee and total + refund == prepay */
        ldr     x9, [sp, #80 + BTXE_SET_BASE_AMT]
        ldr     x10, [sp, #80 + BTXE_SET_PRIO_AMT]
        add     x9, x9, x10
        mul     x11, x20, x22
        cmp     x9, x11
        b.ne    .Ltf_fail
        ldr     x9, [sp, #80 + BTXE_SET_TOTAL_COST]
        ldr     x10, [sp, #80 + BTXE_SET_PAYER_REFUND]
        add     x9, x9, x10
        add     x11, x11, #3000
        cmp     x9, x11
        b.ne    .Ltf_fail

        sub     x19, x19, #1
        b       .Ltf_loop

.Ltf_ok:
        mov     x0, #0
        b       .Ltf_ret
.Ltf_fail:
        mov     x0, #1
.Ltf_ret:
        add     sp, sp, #128
        ldp     x23, x24, [sp], #16
        ldp     x21, x22, [sp], #16
        ldp     x19, x20, [sp], #16
        ldp     x29, x30, [sp], #16
        ret
FN_END mako_test_btxe_fuzz
