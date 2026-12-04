/* ============================================================================
 * src/common/consensus/btx_exec.S
 *
 * Base EVM / TxBase (0x79) Execution Accounting, Gas-Limit Billing, MeteredGas,
 * Phased-Call State Machine, Pool Search, Checked Settlement & L1BlockInfo
 * Unpacking.
 *
 * Reference: public base/base crates/common/evm/src/{base_tx,metered_gas,
 *            base_tx_committed_phases,spec,l1block}.rs and
 *            crates/execution/base-tx/src/fee.rs.
 * ============================================================================ */

#include "mako/abi.inc"
#include "mako/errno.inc"
#include "mako/layout.inc"

.text

/* ----------------------------------------------------------------------------
 * 1. mako_btxe_spec_is_enabled(x0=spec_upg, x1=target_upg) -> x0 (0 or 1)
 *
 * BaseSpecId::is_enabled_in: 1 iff both upgrade indices are valid (< 17)
 * and target_upg <= spec_upg.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_spec_is_enabled
        cmp     x0, #MAKO_SCHED_UPG_COUNT
        b.hs    .Lsie_false
        cmp     x1, #MAKO_SCHED_UPG_COUNT
        b.hs    .Lsie_false
        cmp     x1, x0
        cset    x0, ls
        ret
.Lsie_false:
        mov     x0, #0
        ret
FN_END mako_btxe_spec_is_enabled

/* ----------------------------------------------------------------------------
 * 2. mako_btxe_spec_gas_limit_billing(x0=spec_upg) -> x0 (0 or 1)
 *
 * Returns 1 iff BaseFeature::GasLimitBilling is active (Everest..Zenith).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_spec_gas_limit_billing
        cmp     x0, #MAKO_SCHED_UPG_EVEREST
        b.lo    .Lsglb_false
        cmp     x0, #MAKO_SCHED_UPG_COUNT
        cset    x0, lo
        ret
.Lsglb_false:
        mov     x0, #0
        ret
FN_END mako_btxe_spec_gas_limit_billing

/* ----------------------------------------------------------------------------
 * 3. mako_btxe_max_chargeable_gas(x0=gas_limit, x1=payer_auth_cost) -> x0
 *
 * FeeCheck::max_chargeable_gas: gas_limit.saturating_add(payer_auth_cost).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_max_chargeable_gas
        adds    x0, x0, x1
        csinv   x0, x0, xzr, cc
        ret
FN_END mako_btxe_max_chargeable_gas

/* ----------------------------------------------------------------------------
 * 4. mako_btxe_effective_gas_price(x0=max_fee, x1=max_prio, x2=base_fee) -> x0
 *
 * FeeCheck::effective_gas_price: min(max_fee, base_fee.saturating_add(max_prio)).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_effective_gas_price
        adds    x3, x2, x1
        csinv   x3, x3, xzr, cc
        cmp     x0, x3
        csel    x0, x0, x3, ls
        ret
FN_END mako_btxe_effective_gas_price

/* ----------------------------------------------------------------------------
 * 5. mako_btxe_validate_fees(x0=max_fee, x1=max_prio, x2=base_fee) -> x0
 *
 * FeeCheck::validate_fees:
 *   max_prio > max_fee -> MAKO_BTXE_FEE_TIP_ABOVE_CAP (1)
 *   max_fee < base_fee -> MAKO_BTXE_FEE_CAP_BELOW_BASE (2)
 *   otherwise          -> MAKO_BTXE_FEE_OK (0)
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_validate_fees
        cmp     x1, x0
        b.hi    .Lvf_tip
        cmp     x0, x2
        b.lo    .Lvf_base
        mov     x0, #MAKO_BTXE_FEE_OK
        ret
.Lvf_tip:
        mov     x0, #MAKO_BTXE_FEE_TIP_ABOVE_CAP
        ret
.Lvf_base:
        mov     x0, #MAKO_BTXE_FEE_CAP_BELOW_BASE
        ret
FN_END mako_btxe_validate_fees

/* ----------------------------------------------------------------------------
 * 6. mako_btxe_validate_gas_and_tip(x0=payer_bal, x1=sender_bal,
 *        x2=payer_is_sender, x3=prepay, x4=tip) -> x0 (MAKO_BTXE_FEE_*)
 *
 * Exact 256-bit FeeCheck::validate_gas_and_tip:
 *   - payer_is_sender != 0: payer_bal >= sat_add_u256(prepay, tip)
 *   - payer_is_sender == 0: payer_bal >= prepay && sender_bal >= tip
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_validate_gas_and_tip
        cbz     x2, .Lvgt_sponsored
        ldp     x5, x6, [x3, #0]
        ldp     x7, x8, [x3, #16]
        ldp     x9, x10, [x4, #0]
        ldp     x11, x12, [x4, #16]
        adds    x5, x5, x9
        adcs    x6, x6, x10
        adcs    x7, x7, x11
        adcs    x8, x8, x12
        mov     x13, #-1
        csel    x5, x13, x5, cs
        csel    x6, x13, x6, cs
        csel    x7, x13, x7, cs
        csel    x8, x13, x8, cs
        ldp     x9, x10, [x0, #0]
        ldp     x11, x12, [x0, #16]
        subs    xzr, x9, x5
        sbcs    xzr, x10, x6
        sbcs    xzr, x11, x7
        sbcs    xzr, x12, x8
        mov     x13, #MAKO_BTXE_FEE_INSUFF_PAYER
        csel    x0, x13, xzr, cc
        ret
.Lvgt_sponsored:
        ldp     x5, x6, [x0, #0]
        ldp     x7, x8, [x0, #16]
        ldp     x9, x10, [x3, #0]
        ldp     x11, x12, [x3, #16]
        subs    xzr, x5, x9
        sbcs    xzr, x6, x10
        sbcs    xzr, x7, x11
        sbcs    xzr, x8, x12
        b.cc    .Lvgt_insuff_payer
        ldp     x5, x6, [x1, #0]
        ldp     x7, x8, [x1, #16]
        ldp     x9, x10, [x4, #0]
        ldp     x11, x12, [x4, #16]
        subs    xzr, x5, x9
        sbcs    xzr, x6, x10
        sbcs    xzr, x7, x11
        sbcs    xzr, x8, x12
        mov     x13, #MAKO_BTXE_FEE_INSUFF_SENDER
        csel    x0, x13, xzr, cc
        ret
.Lvgt_insuff_payer:
        mov     x0, #MAKO_BTXE_FEE_INSUFF_PAYER
        ret
FN_END mako_btxe_validate_gas_and_tip

/* ----------------------------------------------------------------------------
 * 7. mako_btxe_capped_refund(x0=signed_refund(i64), x1=gross_used(u64)) -> x0
 *
 * EIP-3529 TxBaseExecutor::capped_refund:
 *   min(max(signed_refund, 0), gross_used / 5).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_capped_refund
        cmp     x0, #0
        csel    x0, xzr, x0, le
        mov     x2, #MAKO_BTXE_MAX_REFUND_QUOTIENT
        udiv    x3, x1, x2
        cmp     x0, x3
        csel    x0, x0, x3, ls
        ret
FN_END mako_btxe_capped_refund

/* ----------------------------------------------------------------------------
 * 8. mako_btxe_metered_gas_used(x0=sender_intr, x1=sender_floor,
 *        x2=payer_auth, x3=call_gas_spent, x4=signed_refund(i64)) -> x0
 *
 * TxBaseExecutor::metered_gas_used:
 *   gross   = sat_add(sender_intr, call_gas_spent)
 *   refund  = min(max(signed_refund, 0), gross / 5)
 *   net     = sat_sub(gross, refund)
 *   floored = max(net, sender_floor)
 *   return sat_add(floored, payer_auth)
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_metered_gas_used
        adds    x5, x0, x3
        csinv   x5, x5, xzr, cc
        cmp     x4, #0
        csel    x6, xzr, x4, le
        mov     x7, #MAKO_BTXE_MAX_REFUND_QUOTIENT
        udiv    x8, x5, x7
        cmp     x6, x8
        csel    x6, x6, x8, ls
        subs    x5, x5, x6
        csel    x5, xzr, x5, cc
        cmp     x5, x1
        csel    x5, x5, x1, hs
        adds    x0, x5, x2
        csinv   x0, x0, xzr, cc
        ret
FN_END mako_btxe_metered_gas_used

/* ----------------------------------------------------------------------------
 * 9. mako_btxe_billable_gas(x0=outcome(*MakoBtxOutcome), x1=call_gas_spent,
 *        x2=signed_refund(i64), x3=spec_upg) -> x0
 *
 * TxBaseExecutor::billable_gas:
 *   - Everest+ (GasLimitBilling): sat_add(gas_limit, payer_auth)
 *   - Pre-Everest:                metered_gas_used(...)
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_billable_gas
        cmp     x3, #MAKO_SCHED_UPG_EVEREST
        b.lo    .Lbg_metered
        cmp     x3, #MAKO_SCHED_UPG_COUNT
        b.hs    .Lbg_metered
        ldr     x4, [x0, #BTXE_OUT_GAS_LIMIT]
        ldr     x5, [x0, #BTXE_OUT_PAYER_AUTH]
        adds    x0, x4, x5
        csinv   x0, x0, xzr, cc
        ret
.Lbg_metered:
        stp     x29, x30, [sp, #-16]!
        mov     x29, sp
        mov     x4, x2
        mov     x3, x1
        ldr     x2, [x0, #BTXE_OUT_PAYER_AUTH]
        ldr     x1, [x0, #BTXE_OUT_SENDER_FLOOR]
        ldr     x0, [x0, #BTXE_OUT_SENDER_INTR]
        bl      SYM(mako_btxe_metered_gas_used)
        ldp     x29, x30, [sp], #16
        ret
FN_END mako_btxe_billable_gas

/* ----------------------------------------------------------------------------
 * 10. mako_btxe_estimate_gas_total(x0=sender_intr, x1=sender_floor,
 *         x2=payer_auth, x3=feasible_pool, x4=spec_upg) -> x0
 *
 * TxBaseExecutor::simulate final gas estimate:
 *   sender_budget = max(sat_add(sender_intr, feasible_pool), sender_floor)
 *   Everest+  -> sender_budget
 *   otherwise -> sat_add(sender_budget, payer_auth)
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_estimate_gas_total
        adds    x5, x0, x3
        csinv   x5, x5, xzr, cc
        cmp     x5, x1
        csel    x5, x5, x1, hs
        cmp     x4, #MAKO_SCHED_UPG_EVEREST
        b.lo    .Legt_add_payer
        cmp     x4, #MAKO_SCHED_UPG_COUNT
        b.hs    .Legt_add_payer
        mov     x0, x5
        ret
.Legt_add_payer:
        adds    x0, x5, x2
        csinv   x0, x0, xzr, cc
        ret
FN_END mako_btxe_estimate_gas_total

/* ----------------------------------------------------------------------------
 * 11. mako_btxe_sim_clamp_gas_limit(x0=tx_gas_limit, x1=tx_gas_cap,
 *         x2=payer_auth) -> x0
 *
 * EIP-7825 simulation clamp: min(tx_gas_limit, sat_sub(tx_gas_cap, payer_auth)).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_sim_clamp_gas_limit
        subs    x3, x1, x2
        csel    x3, xzr, x3, cc
        cmp     x0, x3
        csel    x0, x0, x3, ls
        ret
FN_END mako_btxe_sim_clamp_gas_limit

/* ----------------------------------------------------------------------------
 * 12. mako_btxe_resolve_exec_gas(x0=gas_limit, x1=sender_intr, x2=sender_floor,
 *         x3=payer_auth, x4=tx_gas_cap, x5=out_avail(*u64)) -> x0 (MAKO_ERR_*)
 *
 * Enforces sender_floor, sender_intrinsic, and EIP-7825 max_chargeable_gas cap.
 * Writes gas_limit - sender_intr to *out_avail on success.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_resolve_exec_gas
        cmp     x0, x2
        b.lo    .Lreg_oog
        cmp     x0, x1
        b.lo    .Lreg_oog
        adds    x6, x0, x3
        csinv   x6, x6, xzr, cc
        cmp     x6, x4
        b.hi    .Lreg_cap
        sub     x7, x0, x1
        str     x7, [x5]
        mov     x0, #MAKO_OK
        ret
.Lreg_oog:
        mov     x0, #MAKO_ERR_OUT_OF_GAS
        ret
.Lreg_cap:
        mov     x0, #MAKO_ERR_OVERFLOW
        ret
FN_END mako_btxe_resolve_exec_gas

/* ----------------------------------------------------------------------------
 * 13. mako_btxe_root_call_access_gas(x0=target_prepaid, x1=target_cold,
 *         x2=has_delegate, x3=delegate_cold) -> x0
 *
 * TxBaseExecutor::root_call_access_gas (EIP-2929):
 *   target_gas = target_prepaid ? 0 : (target_cold ? 2600 : 100)
 *   del_gas    = has_delegate ? (delegate_cold ? 2600 : 100) : 0
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_root_call_access_gas
        mov     x4, #MAKO_BTXE_COLD_ACCT_COST
        mov     x5, #MAKO_BTXE_WARM_ACCT_COST
        cmp     x1, #0
        csel    x6, x4, x5, ne
        cmp     x0, #0
        csel    x6, xzr, x6, ne
        cmp     x3, #0
        csel    x7, x4, x5, ne
        cmp     x2, #0
        csel    x7, x7, xzr, ne
        add     x0, x6, x7
        ret
FN_END mako_btxe_root_call_access_gas

/* ----------------------------------------------------------------------------
 * 14. mako_btxe_phase_init(x0=st(*MakoBtxPhaseState), x1=pool) -> void
 *
 * Initializes TxBase phased-call accounting state.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_phase_init
        stp     x1, x1, [x0, #BTXE_PH_POOL]
        stp     xzr, xzr, [x0, #BTXE_PH_REFUND]
        str     xzr, [x0, #BTXE_PH_REVERTED]
        ret
FN_END mako_btxe_phase_init

/* ----------------------------------------------------------------------------
 * 15. mako_btxe_phase_step(x0=st(*MakoBtxPhaseState), x1=phase_gas_spent,
 *         x2=phase_refund(i64), x3=phase_reverted) -> x0 (MAKO_ERR_*)
 *
 * Applies one phase result:
 *   - already reverted             -> MAKO_ERR_REVERT
 *   - phase_gas_spent > remaining  -> MAKO_ERR_OVERFLOW
 *   - remaining -= phase_gas_spent
 *   - reverted != 0: latches reverted=1; committed & refund unchanged
 *   - reverted == 0: committed += 1; refund = i64_sat_add(refund, phase_refund)
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_phase_step
        ldr     x4, [x0, #BTXE_PH_REVERTED]
        cbnz    x4, .Lphs_already_rev
        ldr     x5, [x0, #BTXE_PH_REMAINING]
        cmp     x1, x5
        b.hi    .Lphs_ovf
        sub     x5, x5, x1
        str     x5, [x0, #BTXE_PH_REMAINING]
        cbnz    x3, .Lphs_set_rev
        ldp     x6, x7, [x0, #BTXE_PH_REFUND]
        adds    x8, x6, x2
        movz    x9, #0x8000, lsl #48
        lsr     x10, x8, #63
        sub     x9, x9, x10
        csel    x8, x9, x8, vs
        add     x7, x7, #1
        stp     x8, x7, [x0, #BTXE_PH_REFUND]
        mov     x0, #MAKO_OK
        ret
.Lphs_set_rev:
        mov     x4, #1
        str     x4, [x0, #BTXE_PH_REVERTED]
        mov     x0, #MAKO_OK
        ret
.Lphs_already_rev:
        mov     x0, #MAKO_ERR_REVERT
        ret
.Lphs_ovf:
        mov     x0, #MAKO_ERR_OVERFLOW
        ret
FN_END mako_btxe_phase_step

/* ----------------------------------------------------------------------------
 * 16. mako_btxe_metered_slot_set(x0=slot(*MakoBtxMetered), x1=gas_used,
 *         x2=has_payer_auth, x3=payer_auth_res) -> void
 *
 * Writes the single-consumption MeteredGas handoff slot.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_metered_slot_set
        mov     x4, #1
        cmp     x2, #0
        cset    x5, ne
        csel    x6, x3, xzr, ne
        stp     x4, x1, [x0, #BTXE_MG_PRESENT]
        stp     x5, x6, [x0, #BTXE_MG_HAS_PAYER_AUTH]
        ret
FN_END mako_btxe_metered_slot_set

/* ----------------------------------------------------------------------------
 * 17. mako_btxe_metered_slot_take(x0=slot(*MakoBtxMetered),
 *         x1=out(*MakoBtxMetered)) -> x0 (0 or 1)
 *
 * Single-consumption take: copies slot into out (or zeros out if empty),
 * always clears slot, and returns 1 iff slot was populated.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_metered_slot_take
        ldp     x2, x3, [x0, #BTXE_MG_PRESENT]
        ldp     x4, x5, [x0, #BTXE_MG_HAS_PAYER_AUTH]
        stp     xzr, xzr, [x0, #BTXE_MG_PRESENT]
        stp     xzr, xzr, [x0, #BTXE_MG_HAS_PAYER_AUTH]
        cbz     x2, .Lmst_empty
        mov     x6, #1
        stp     x6, x3, [x1, #BTXE_MG_PRESENT]
        stp     x4, x5, [x1, #BTXE_MG_HAS_PAYER_AUTH]
        mov     x0, #1
        ret
.Lmst_empty:
        stp     xzr, xzr, [x1, #BTXE_MG_PRESENT]
        stp     xzr, xzr, [x1, #BTXE_MG_HAS_PAYER_AUTH]
        mov     x0, #0
        ret
FN_END mako_btxe_metered_slot_take

/* ----------------------------------------------------------------------------
 * 18. mako_btxe_pool_search_init(x0=st(*MakoBtxPoolSearch),
 *         x1=ceiling_spent, x2=ceiling_pool) -> x0 (0=DONE, 1=PROBE)
 *
 * Initializes search_estimate_pool state machine:
 *   spent = min(ceiling_spent, ceiling_pool)
 *   if spent >= ceiling_pool -> DONE (highest = spent)
 *   else                     -> PROBE candidate = spent (stage = FAST_SPENT)
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_pool_search_init
        cmp     x1, x2
        csel    x3, x1, x2, ls
        stp     x3, x2, [x0, #BTXE_PS_LOWEST]
        stp     xzr, x3, [x0, #BTXE_PS_ITERS]
        cmp     x3, x2
        b.hs    .Lpsi_done
        mov     x4, #MAKO_BTXE_PS_FAST_SPENT
        str     x4, [x0, #BTXE_PS_STAGE]
        mov     x0, #MAKO_BTXE_POOL_PROBE
        ret
.Lpsi_done:
        mov     x4, #MAKO_BTXE_PS_DONE
        str     x4, [x0, #BTXE_PS_STAGE]
        mov     x0, #MAKO_BTXE_POOL_DONE
        ret
FN_END mako_btxe_pool_search_init

/* ----------------------------------------------------------------------------
 * 19. mako_btxe_pool_search_step(x0=st(*MakoBtxPoolSearch),
 *         x1=reverted) -> x0 (0=DONE, 1=PROBE)
 *
 * Advances search_estimate_pool across FAST_SPENT -> 64/63 SEED -> BISECT -> DONE
 * matching base-ref common/evm/src/base_tx.rs::search_estimate_pool exactly.
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_pool_search_step
        ldp     x2, x3, [x0, #BTXE_PS_LOWEST]
        ldp     x4, x5, [x0, #BTXE_PS_ITERS]
        ldr     x6, [x0, #BTXE_PS_STAGE]
        cbz     x6, .Lpss_ret_done
        cmp     x6, #MAKO_BTXE_PS_FAST_SPENT
        b.eq    .Lpss_fast
        cmp     x6, #MAKO_BTXE_PS_SEED
        b.eq    .Lpss_seed
        cmp     x6, #MAKO_BTXE_PS_BISECT
        b.ne    .Lpss_ret_done
        cmp     x1, #0
        csel    x2, x5, x2, ne
        csel    x3, x3, x5, ne
        add     x4, x4, #1
        b       .Lpss_bisect
.Lpss_fast:
        cbnz    x1, .Lpss_fast_rev
        str     x2, [x0, #BTXE_PS_HIGHEST]
        str     x2, [x0, #BTXE_PS_CANDIDATE]
        str     xzr, [x0, #BTXE_PS_STAGE]
        mov     x0, #MAKO_BTXE_POOL_DONE
        ret
.Lpss_fast_rev:
        lsr     x7, x2, #58
        lsl     x8, x2, #6
        cmp     x7, #0
        csinv   x8, x8, xzr, eq
        mov     x9, #63
        udiv    x8, x8, x9
        cmp     x8, x2
        b.ls    .Lpss_bisect
        cmp     x8, x3
        b.hs    .Lpss_bisect
        str     x8, [x0, #BTXE_PS_CANDIDATE]
        mov     x9, #MAKO_BTXE_PS_SEED
        str     x9, [x0, #BTXE_PS_STAGE]
        mov     x0, #MAKO_BTXE_POOL_PROBE
        ret
.Lpss_seed:
        cmp     x1, #0
        csel    x2, x5, x2, ne
        csel    x3, x3, x5, ne
.Lpss_bisect:
        stp     x2, x3, [x0, #BTXE_PS_LOWEST]
        str     x4, [x0, #BTXE_PS_ITERS]
        cmp     x2, x3
        b.hs    .Lpss_finish
        sub     x8, x3, x2
        cmp     x8, #1
        b.ls    .Lpss_finish
        cmp     x4, #MAKO_BTXE_POOL_SEARCH_MAX_ITERS
        b.hs    .Lpss_finish
        mov     x9, #1000
        umulh   x7, x8, x9
        mul     x10, x8, x9
        cmp     x7, #0
        csinv   x10, x10, xzr, eq
        mov     x9, #MAKO_BTXE_POOL_TOL_PER_MILLE
        umulh   x7, x3, x9
        mul     x11, x3, x9
        cmp     x7, #0
        csinv   x11, x11, xzr, eq
        cmp     x10, x11
        b.ls    .Lpss_finish
        lsr     x8, x8, #1
        add     x5, x2, x8
        str     x5, [x0, #BTXE_PS_CANDIDATE]
        mov     x9, #MAKO_BTXE_PS_BISECT
        str     x9, [x0, #BTXE_PS_STAGE]
        mov     x0, #MAKO_BTXE_POOL_PROBE
        ret
.Lpss_finish:
        str     x3, [x0, #BTXE_PS_CANDIDATE]
        str     xzr, [x0, #BTXE_PS_STAGE]
.Lpss_ret_done:
        mov     x0, #MAKO_BTXE_POOL_DONE
        ret
FN_END mako_btxe_pool_search_step

/* ----------------------------------------------------------------------------
 * 20. mako_btxe_settle_compute(x0=billable_gas, x1=eff_price, x2=base_fee,
 *         x3=l1_cost, x4=op_cost, x5=prepay, x6=out(*MakoBtxSettle)) -> x0
 *
 * Checked fee settlement split with conservation:
 *   fee      = checked_mul(billable_gas, eff_price)
 *   base_amt = checked_mul(billable_gas, base_fee)
 *   prio_amt = checked_sub(fee, base_amt)
 *   total    = checked_add(checked_add(fee, l1_cost), op_cost)
 *   refund   = checked_sub(prepay, total)
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_settle_compute
        umulh   x7, x0, x1
        cbnz    x7, .Lsc_ovf
        mul     x8, x0, x1
        umulh   x7, x0, x2
        cbnz    x7, .Lsc_ovf
        mul     x9, x0, x2
        subs    x10, x8, x9
        b.cc    .Lsc_udf
        adds    x11, x8, x3
        b.cs    .Lsc_ovf
        adds    x11, x11, x4
        b.cs    .Lsc_ovf
        subs    x12, x5, x11
        b.cc    .Lsc_udf
        stp     x0, x9, [x6, #BTXE_SET_BILLABLE_GAS]
        stp     x10, x11, [x6, #BTXE_SET_PRIO_AMT]
        str     x12, [x6, #BTXE_SET_PAYER_REFUND]
        mov     x0, #MAKO_OK
        ret
.Lsc_ovf:
        mov     x0, #MAKO_ERR_OVERFLOW
        ret
.Lsc_udf:
        mov     x0, #MAKO_ERR_UNDERFLOW
        ret
FN_END mako_btxe_settle_compute

/* ----------------------------------------------------------------------------
 * 21. mako_btxe_l1block_unpack_ecotone(x0=slot3_be(*u8[32]),
 *         x1=out_base_scal(*u64), x2=out_blob_scal(*u64),
 *         x3=out_empty(*u64)) -> void
 *
 * Unpacks Ecotone L1Block slot 3 (BE u32 base_fee_scalar @16,
 * BE u32 blob_base_fee_scalar @20, and empty_ecotone_scalars flag).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_l1block_unpack_ecotone
        ldr     x4, [x0, #MAKO_BTXE_L1B_OFF_BASE_SCAL]
        rev     x4, x4
        lsr     x5, x4, #32
        ubfx    x6, x4, #0, #32
        cmp     x4, #0
        cset    x7, eq
        str     x5, [x1]
        str     x6, [x2]
        str     x7, [x3]
        ret
FN_END mako_btxe_l1block_unpack_ecotone

/* ----------------------------------------------------------------------------
 * 22. mako_btxe_l1block_unpack_isthmus_jovian(x0=slot8_be(*u8[32]),
 *         x1=out_op_scal(*u64), x2=out_op_const(*u64),
 *         x3=out_da_scal(*u64)) -> void
 *
 * Unpacks Isthmus/Jovian L1Block slot 8 (BE u16 da_footprint_gas_scalar @18,
 * BE u32 operator_fee_scalar @20, BE u64 operator_fee_constant @24).
 * ---------------------------------------------------------------------------- */
FN_BEGIN mako_btxe_l1block_unpack_isthmus_jovian
        ldr     x4, [x0, #16]
        rev     x4, x4
        ubfx    x5, x4, #0, #32
        ubfx    x6, x4, #32, #16
        ldr     x7, [x0, #MAKO_BTXE_L1B_OFF_OP_CONST]
        rev     x7, x7
        str     x5, [x1]
        str     x7, [x2]
        str     x6, [x3]
        ret
FN_END mako_btxe_l1block_unpack_isthmus_jovian
