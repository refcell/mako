"""Formal Z3 specifications for src/common/consensus/btx_exec.S (22 functions)."""

import z3
from aarch64_sem import bv64, load_le
from spec_api import (
    MemRegion,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

# Constants mirroring include/mako/layout.inc
UPG_EVEREST = 15
UPG_COUNT = 17

MAX_REFUND_QUOTIENT = 5
POOL_SEARCH_MAX_ITERS = 16
POOL_TOL_PER_MILLE = 15
COLD_ACCT_COST = 2600
WARM_ACCT_COST = 100

FEE_OK = 0
FEE_TIP_ABOVE_CAP = 1
FEE_CAP_BELOW_BASE = 2
FEE_INSUFF_PAYER = 3
FEE_INSUFF_SENDER = 4

POOL_DONE = 0
POOL_PROBE = 1
PS_DONE = 0
PS_FAST_SPENT = 1
PS_SEED = 2
PS_BISECT = 3

MAKO_OK = 0
MAKO_ERR_OVERFLOW = (1 << 64) - 2
MAKO_ERR_OUT_OF_GAS = (1 << 64) - 7
MAKO_ERR_UNDERFLOW = (1 << 64) - 3
MAKO_ERR_REVERT = (1 << 64) - 11

OUT_GAS_LIMIT = 0
OUT_SENDER_INTR = 8
OUT_SENDER_FLOOR = 16
OUT_PAYER_AUTH = 24
OUT_SIZE = 64

PH_POOL = 0
PH_REMAINING = 8
PH_REFUND = 16
PH_COMMITTED = 24
PH_REVERTED = 32
PH_SIZE = 40

MG_PRESENT = 0
MG_GAS_USED = 8
MG_HAS_PAYER_AUTH = 16
MG_PAYER_AUTH_RES = 24
MG_SIZE = 32

PS_LOWEST = 0
PS_HIGHEST = 8
PS_ITERS = 16
PS_CANDIDATE = 24
PS_STAGE = 32
PS_SIZE = 40

SET_BILLABLE_GAS = 0
SET_BASE_AMT = 8
SET_PRIO_AMT = 16
SET_TOTAL_COST = 24
SET_PAYER_REFUND = 32
SET_SIZE = 40

MAX_U64 = (1 << 64) - 1
INT64_MAX = (1 << 63) - 1
INT64_MIN = 1 << 63


def _disjoint(a, sz_a, b, sz_b):
    return z3.Or(z3.ULE(a + bv64(sz_a), b), z3.ULE(b + bv64(sz_b), a))


def _sat_add(a, b):
    s = a + b
    return z3.If(z3.Not(z3.ULT(s, a)), s, bv64(MAX_U64))


def _sat_sub(a, b):
    return z3.If(z3.ULT(a, b), bv64(0), a - b)


def _sat_mul_const(a, c):
    hi = z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.BitVecVal(c, 128))
    lo = a * bv64(c)
    return z3.If(hi == bv64(0), lo, bv64(MAX_U64))


def _min_u64(a, b):
    return z3.If(z3.ULE(a, b), a, b)


def _max_u64(a, b):
    return z3.If(z3.UGE(a, b), a, b)


def _udiv64(a, b):
    return z3.If(b == bv64(0), bv64(0), z3.UDiv(a, b))


def _metered_gas_expr(intr, floor, payer, call_spent, sref):
    gross = _sat_add(intr, call_spent)
    clamped = z3.If(sref <= bv64(0), bv64(0), sref)
    cap = _udiv64(gross, bv64(MAX_REFUND_QUOTIENT))
    ref = _min_u64(clamped, cap)
    net = _sat_sub(gross, ref)
    floored = _max_u64(net, floor)
    return _sat_add(floored, payer)


def _load_u256(mem, base):
    l0 = load_le(mem, base, 8)
    l1 = load_le(mem, base + bv64(8), 8)
    l2 = load_le(mem, base + bv64(16), 8)
    l3 = load_le(mem, base + bv64(24), 8)
    return z3.Concat(l3, l2, l1, l0)


def _sat_add_u256(a, b):
    s = a + b
    max256 = z3.BitVecVal((1 << 256) - 1, 256)
    return z3.If(z3.ULT(s, a), max256, s)


def _sat_add_i64(a, b):
    s257 = z3.SignExt(1, a) + z3.SignExt(1, b)
    hi = z3.BitVecVal(INT64_MAX, 65)
    lo = z3.BitVecVal(-INT64_MIN, 65)
    return z3.If(
        s257 > hi,
        bv64(INT64_MAX),
        z3.If(s257 < lo, bv64(INT64_MIN), a + b),
    )


def _bswap64(v):
    return z3.Concat(
        z3.Extract(7, 0, v),
        z3.Extract(15, 8, v),
        z3.Extract(23, 16, v),
        z3.Extract(31, 24, v),
        z3.Extract(39, 32, v),
        z3.Extract(47, 40, v),
        z3.Extract(55, 48, v),
        z3.Extract(63, 56, v),
    )


# -----------------------------------------------------------------------------
# 1. mako_btxe_spec_is_enabled
# -----------------------------------------------------------------------------
def _post_spec_is_enabled(e, x):
    s, t = e.regs[0], e.regs[1]
    ok = z3.And(z3.ULT(s, bv64(UPG_COUNT)), z3.ULT(t, bv64(UPG_COUNT)), z3.ULE(t, s))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(name="mako_btxe_spec_is_enabled", postcond=_post_spec_is_enabled))


# -----------------------------------------------------------------------------
# 2. mako_btxe_spec_gas_limit_billing
# -----------------------------------------------------------------------------
def _post_spec_gas_limit_billing(e, x):
    s = e.regs[0]
    ok = z3.And(z3.UGE(s, bv64(UPG_EVEREST)), z3.ULT(s, bv64(UPG_COUNT)))
    return x.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(
    ProofSpec(name="mako_btxe_spec_gas_limit_billing", postcond=_post_spec_gas_limit_billing)
)


# -----------------------------------------------------------------------------
# 3. mako_btxe_max_chargeable_gas
# -----------------------------------------------------------------------------
register_spec(
    ProofSpec(
        name="mako_btxe_max_chargeable_gas",
        postcond=lambda e, x: x.regs[0] == _sat_add(e.regs[0], e.regs[1]),
    )
)


# -----------------------------------------------------------------------------
# 4. mako_btxe_effective_gas_price
# -----------------------------------------------------------------------------
register_spec(
    ProofSpec(
        name="mako_btxe_effective_gas_price",
        postcond=lambda e, x: x.regs[0] == _min_u64(e.regs[0], _sat_add(e.regs[2], e.regs[1])),
    )
)


# -----------------------------------------------------------------------------
# 5. mako_btxe_validate_fees
# -----------------------------------------------------------------------------
def _post_validate_fees(e, x):
    mf, mp, bf = e.regs[0], e.regs[1], e.regs[2]
    exp = z3.If(
        z3.UGT(mp, mf),
        bv64(FEE_TIP_ABOVE_CAP),
        z3.If(z3.ULT(mf, bf), bv64(FEE_CAP_BELOW_BASE), bv64(FEE_OK)),
    )
    return x.regs[0] == exp


register_spec(ProofSpec(name="mako_btxe_validate_fees", postcond=_post_validate_fees))


# -----------------------------------------------------------------------------
# 6. mako_btxe_validate_gas_and_tip
# -----------------------------------------------------------------------------
def _setup_validate_gas_and_tip(st):
    st.regions.append(MemRegion("payer_bal", st.regs[0], bv64(32), False))
    st.regions.append(MemRegion("sender_bal", st.regs[1], bv64(32), False))
    st.regions.append(MemRegion("prepay", st.regs[3], bv64(32), False))
    st.regions.append(MemRegion("tip", st.regs[4], bv64(32), False))


def _post_validate_gas_and_tip(e, x):
    pbal = _load_u256(e.mem, e.regs[0])
    sbal = _load_u256(e.mem, e.regs[1])
    same = e.regs[2] != bv64(0)
    prepay = _load_u256(e.mem, e.regs[3])
    tip = _load_u256(e.mem, e.regs[4])
    req = _sat_add_u256(prepay, tip)
    exp = z3.If(
        same,
        z3.If(z3.ULT(pbal, req), bv64(FEE_INSUFF_PAYER), bv64(FEE_OK)),
        z3.If(
            z3.ULT(pbal, prepay),
            bv64(FEE_INSUFF_PAYER),
            z3.If(z3.ULT(sbal, tip), bv64(FEE_INSUFF_SENDER), bv64(FEE_OK)),
        ),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_btxe_validate_gas_and_tip",
        setup=_setup_validate_gas_and_tip,
        postcond=_post_validate_gas_and_tip,
    )
)


# -----------------------------------------------------------------------------
# 7. mako_btxe_capped_refund
# -----------------------------------------------------------------------------
def _post_capped_refund(e, x):
    sref, gross = e.regs[0], e.regs[1]
    clamped = z3.If(sref <= bv64(0), bv64(0), sref)
    cap = _udiv64(gross, bv64(MAX_REFUND_QUOTIENT))
    return x.regs[0] == _min_u64(clamped, cap)


register_spec(ProofSpec(name="mako_btxe_capped_refund", postcond=_post_capped_refund))


# -----------------------------------------------------------------------------
# 8. mako_btxe_metered_gas_used
# -----------------------------------------------------------------------------
register_spec(
    ProofSpec(
        name="mako_btxe_metered_gas_used",
        postcond=lambda e, x: x.regs[0]
        == _metered_gas_expr(e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]),
    )
)


# -----------------------------------------------------------------------------
# 9. mako_btxe_billable_gas
# -----------------------------------------------------------------------------
def _setup_billable_gas(st):
    st.regions.append(MemRegion("outcome", st.regs[0], bv64(OUT_SIZE), False))


def _call_billable_gas(st, target, obligations):
    if target == "mako_btxe_metered_gas_used":
        res = _metered_gas_expr(st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4])
        clobber_caller_saved(st, "metered")
        st.regs[0] = res
        return True
    return False


def _post_billable_gas(e, x):
    base = e.regs[0]
    gl = load_le(e.mem, base + bv64(OUT_GAS_LIMIT), 8)
    intr = load_le(e.mem, base + bv64(OUT_SENDER_INTR), 8)
    flr = load_le(e.mem, base + bv64(OUT_SENDER_FLOOR), 8)
    pa = load_le(e.mem, base + bv64(OUT_PAYER_AUTH), 8)
    is_ev = z3.And(z3.UGE(e.regs[3], bv64(UPG_EVEREST)), z3.ULT(e.regs[3], bv64(UPG_COUNT)))
    exp = z3.If(
        is_ev,
        _sat_add(gl, pa),
        _metered_gas_expr(intr, flr, pa, e.regs[1], e.regs[2]),
    )
    return x.regs[0] == exp


register_spec(
    ProofSpec(
        name="mako_btxe_billable_gas",
        setup=_setup_billable_gas,
        call_handler=_call_billable_gas,
        postcond=_post_billable_gas,
    )
)


# -----------------------------------------------------------------------------
# 10. mako_btxe_estimate_gas_total
# -----------------------------------------------------------------------------
def _post_estimate_gas_total(e, x):
    budget = _max_u64(_sat_add(e.regs[0], e.regs[3]), e.regs[1])
    is_ev = z3.And(z3.UGE(e.regs[4], bv64(UPG_EVEREST)), z3.ULT(e.regs[4], bv64(UPG_COUNT)))
    return x.regs[0] == z3.If(is_ev, budget, _sat_add(budget, e.regs[2]))


register_spec(ProofSpec(name="mako_btxe_estimate_gas_total", postcond=_post_estimate_gas_total))


# -----------------------------------------------------------------------------
# 11. mako_btxe_sim_clamp_gas_limit
# -----------------------------------------------------------------------------
register_spec(
    ProofSpec(
        name="mako_btxe_sim_clamp_gas_limit",
        postcond=lambda e, x: x.regs[0] == _min_u64(e.regs[0], _sat_sub(e.regs[1], e.regs[2])),
    )
)


# -----------------------------------------------------------------------------
# 12. mako_btxe_resolve_exec_gas
# -----------------------------------------------------------------------------
def _setup_resolve_exec_gas(st):
    st.regions.append(MemRegion("out_avail", st.regs[5], bv64(8), True))


def _post_resolve_exec_gas(e, x):
    gl, intr, flr, pa, cap, outp = (
        e.regs[0],
        e.regs[1],
        e.regs[2],
        e.regs[3],
        e.regs[4],
        e.regs[5],
    )
    oog = z3.Or(z3.ULT(gl, flr), z3.ULT(gl, intr))
    ovf = z3.UGT(_sat_add(gl, pa), cap)
    ok = z3.And(z3.Not(oog), z3.Not(ovf))
    ret_exp = z3.If(oog, bv64(MAKO_ERR_OUT_OF_GAS), z3.If(ovf, bv64(MAKO_ERR_OVERFLOW), bv64(0)))
    return z3.And(
        x.regs[0] == ret_exp,
        z3.Implies(ok, load_le(x.mem, outp, 8) == gl - intr),
    )


register_spec(
    ProofSpec(
        name="mako_btxe_resolve_exec_gas",
        setup=_setup_resolve_exec_gas,
        postcond=_post_resolve_exec_gas,
    )
)


# -----------------------------------------------------------------------------
# 13. mako_btxe_root_call_access_gas
# -----------------------------------------------------------------------------
def _post_root_call_access_gas(e, x):
    prepaid, tcold, has_del, dcold = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    tgas = z3.If(
        prepaid != bv64(0),
        bv64(0),
        z3.If(tcold != bv64(0), bv64(COLD_ACCT_COST), bv64(WARM_ACCT_COST)),
    )
    dgas = z3.If(
        has_del != bv64(0),
        z3.If(dcold != bv64(0), bv64(COLD_ACCT_COST), bv64(WARM_ACCT_COST)),
        bv64(0),
    )
    return x.regs[0] == tgas + dgas


register_spec(
    ProofSpec(name="mako_btxe_root_call_access_gas", postcond=_post_root_call_access_gas)
)


# -----------------------------------------------------------------------------
# 14. mako_btxe_phase_init
# -----------------------------------------------------------------------------
def _setup_phase_init(st):
    st.regions.append(MemRegion("st", st.regs[0], bv64(PH_SIZE), True))


def _post_phase_init(e, x):
    p, pool = e.regs[0], e.regs[1]
    return z3.And(
        load_le(x.mem, p + bv64(PH_POOL), 8) == pool,
        load_le(x.mem, p + bv64(PH_REMAINING), 8) == pool,
        load_le(x.mem, p + bv64(PH_REFUND), 8) == bv64(0),
        load_le(x.mem, p + bv64(PH_COMMITTED), 8) == bv64(0),
        load_le(x.mem, p + bv64(PH_REVERTED), 8) == bv64(0),
    )


register_spec(
    ProofSpec(name="mako_btxe_phase_init", setup=_setup_phase_init, postcond=_post_phase_init)
)


# -----------------------------------------------------------------------------
# 15. mako_btxe_phase_step
# -----------------------------------------------------------------------------
def _setup_phase_step(st):
    st.regions.append(MemRegion("st", st.regs[0], bv64(PH_SIZE), True))


def _post_phase_step(e, x):
    p, spent, pref, prev = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    rem0 = load_le(e.mem, p + bv64(PH_REMAINING), 8)
    ref0 = load_le(e.mem, p + bv64(PH_REFUND), 8)
    com0 = load_le(e.mem, p + bv64(PH_COMMITTED), 8)
    rev0 = load_le(e.mem, p + bv64(PH_REVERTED), 8)

    rem1 = load_le(x.mem, p + bv64(PH_REMAINING), 8)
    ref1 = load_le(x.mem, p + bv64(PH_REFUND), 8)
    com1 = load_le(x.mem, p + bv64(PH_COMMITTED), 8)
    rev1 = load_le(x.mem, p + bv64(PH_REVERTED), 8)

    already = rev0 != bv64(0)
    ovf = z3.And(z3.Not(already), z3.UGT(spent, rem0))
    ok_rev = z3.And(z3.Not(already), z3.ULE(spent, rem0), prev != bv64(0))
    ok_com = z3.And(z3.Not(already), z3.ULE(spent, rem0), prev == bv64(0))

    return z3.And(
        z3.Implies(already, x.regs[0] == bv64(MAKO_ERR_REVERT)),
        z3.Implies(ovf, x.regs[0] == bv64(MAKO_ERR_OVERFLOW)),
        z3.Implies(
            ok_rev,
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                rem1 == rem0 - spent,
                ref1 == ref0,
                com1 == com0,
                rev1 == bv64(1),
            ),
        ),
        z3.Implies(
            ok_com,
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                rem1 == rem0 - spent,
                ref1 == _sat_add_i64(ref0, pref),
                com1 == com0 + bv64(1),
                rev1 == bv64(0),
            ),
        ),
    )


register_spec(
    ProofSpec(name="mako_btxe_phase_step", setup=_setup_phase_step, postcond=_post_phase_step)
)


# -----------------------------------------------------------------------------
# 16. mako_btxe_metered_slot_set
# -----------------------------------------------------------------------------
def _setup_metered_slot_set(st):
    st.regions.append(MemRegion("slot", st.regs[0], bv64(MG_SIZE), True))


def _post_metered_slot_set(e, x):
    p, gas, has_pa, res = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    hp = has_pa != bv64(0)
    return z3.And(
        load_le(x.mem, p + bv64(MG_PRESENT), 8) == bv64(1),
        load_le(x.mem, p + bv64(MG_GAS_USED), 8) == gas,
        load_le(x.mem, p + bv64(MG_HAS_PAYER_AUTH), 8) == z3.If(hp, bv64(1), bv64(0)),
        load_le(x.mem, p + bv64(MG_PAYER_AUTH_RES), 8) == z3.If(hp, res, bv64(0)),
    )


register_spec(
    ProofSpec(
        name="mako_btxe_metered_slot_set",
        setup=_setup_metered_slot_set,
        postcond=_post_metered_slot_set,
    )
)


# -----------------------------------------------------------------------------
# 17. mako_btxe_metered_slot_take
# -----------------------------------------------------------------------------
def _setup_metered_slot_take(st):
    st.regions.append(MemRegion("slot", st.regs[0], bv64(MG_SIZE), True))
    st.regions.append(MemRegion("out", st.regs[1], bv64(MG_SIZE), True))
    st.path_conds.append(_disjoint(st.regs[0], MG_SIZE, st.regs[1], MG_SIZE))


def _post_metered_slot_take(e, x):
    sp, op = e.regs[0], e.regs[1]
    pres0 = load_le(e.mem, sp + bv64(MG_PRESENT), 8)
    gas0 = load_le(e.mem, sp + bv64(MG_GAS_USED), 8)
    hpa0 = load_le(e.mem, sp + bv64(MG_HAS_PAYER_AUTH), 8)
    res0 = load_le(e.mem, sp + bv64(MG_PAYER_AUTH_RES), 8)
    was_pres = pres0 != bv64(0)
    cleared = z3.And(
        load_le(x.mem, sp + bv64(MG_PRESENT), 8) == bv64(0),
        load_le(x.mem, sp + bv64(MG_GAS_USED), 8) == bv64(0),
        load_le(x.mem, sp + bv64(MG_HAS_PAYER_AUTH), 8) == bv64(0),
        load_le(x.mem, sp + bv64(MG_PAYER_AUTH_RES), 8) == bv64(0),
    )
    out_ok = z3.If(
        was_pres,
        z3.And(
            x.regs[0] == bv64(1),
            load_le(x.mem, op + bv64(MG_PRESENT), 8) == bv64(1),
            load_le(x.mem, op + bv64(MG_GAS_USED), 8) == gas0,
            load_le(x.mem, op + bv64(MG_HAS_PAYER_AUTH), 8) == hpa0,
            load_le(x.mem, op + bv64(MG_PAYER_AUTH_RES), 8) == res0,
        ),
        z3.And(
            x.regs[0] == bv64(0),
            load_le(x.mem, op + bv64(MG_PRESENT), 8) == bv64(0),
            load_le(x.mem, op + bv64(MG_GAS_USED), 8) == bv64(0),
            load_le(x.mem, op + bv64(MG_HAS_PAYER_AUTH), 8) == bv64(0),
            load_le(x.mem, op + bv64(MG_PAYER_AUTH_RES), 8) == bv64(0),
        ),
    )
    return z3.And(cleared, out_ok)


register_spec(
    ProofSpec(
        name="mako_btxe_metered_slot_take",
        setup=_setup_metered_slot_take,
        postcond=_post_metered_slot_take,
    )
)


# -----------------------------------------------------------------------------
# 18. mako_btxe_pool_search_init
# -----------------------------------------------------------------------------
def _setup_pool_search_init(st):
    st.regions.append(MemRegion("st", st.regs[0], bv64(PS_SIZE), True))


def _post_pool_search_init(e, x):
    p, cspent, cpool = e.regs[0], e.regs[1], e.regs[2]
    spent = _min_u64(cspent, cpool)
    done = z3.UGE(spent, cpool)
    return z3.And(
        load_le(x.mem, p + bv64(PS_LOWEST), 8) == spent,
        load_le(x.mem, p + bv64(PS_HIGHEST), 8) == cpool,
        load_le(x.mem, p + bv64(PS_ITERS), 8) == bv64(0),
        load_le(x.mem, p + bv64(PS_CANDIDATE), 8) == spent,
        load_le(x.mem, p + bv64(PS_STAGE), 8)
        == z3.If(done, bv64(PS_DONE), bv64(PS_FAST_SPENT)),
        x.regs[0] == z3.If(done, bv64(POOL_DONE), bv64(POOL_PROBE)),
    )


register_spec(
    ProofSpec(
        name="mako_btxe_pool_search_init",
        setup=_setup_pool_search_init,
        postcond=_post_pool_search_init,
    )
)


# -----------------------------------------------------------------------------
# 19. mako_btxe_pool_search_step
# -----------------------------------------------------------------------------
def _setup_pool_search_step(st):
    st.regions.append(MemRegion("st", st.regs[0], bv64(PS_SIZE), True))


def _bisect_outcome(lo, hi, iters):
    diff = hi - lo
    stop = z3.Or(
        z3.UGE(lo, hi),
        z3.ULE(diff, bv64(1)),
        z3.UGE(iters, bv64(POOL_SEARCH_MAX_ITERS)),
        z3.ULE(_sat_mul_const(diff, 1000), _sat_mul_const(hi, POOL_TOL_PER_MILLE)),
    )
    mid = lo + z3.LShR(diff, 1)
    cand = z3.If(stop, hi, mid)
    stage = z3.If(stop, bv64(PS_DONE), bv64(PS_BISECT))
    ret = z3.If(stop, bv64(POOL_DONE), bv64(POOL_PROBE))
    return cand, stage, ret


def _post_pool_search_step(e, x):
    p, rev = e.regs[0], e.regs[1]
    lo0 = load_le(e.mem, p + bv64(PS_LOWEST), 8)
    hi0 = load_le(e.mem, p + bv64(PS_HIGHEST), 8)
    it0 = load_le(e.mem, p + bv64(PS_ITERS), 8)
    cd0 = load_le(e.mem, p + bv64(PS_CANDIDATE), 8)
    st0 = load_le(e.mem, p + bv64(PS_STAGE), 8)

    lo1 = load_le(x.mem, p + bv64(PS_LOWEST), 8)
    hi1 = load_le(x.mem, p + bv64(PS_HIGHEST), 8)
    it1 = load_le(x.mem, p + bv64(PS_ITERS), 8)
    cd1 = load_le(x.mem, p + bv64(PS_CANDIDATE), 8)
    st1 = load_le(x.mem, p + bv64(PS_STAGE), 8)

    reverted = rev != bv64(0)
    sat64 = z3.If(z3.LShR(lo0, 58) == bv64(0), lo0 << 6, bv64(MAX_U64))
    seed = _udiv64(sat64, bv64(63))
    seed_in = z3.And(z3.UGT(seed, lo0), z3.ULT(seed, hi0))

    b_fast_cd, b_fast_st, b_fast_ret = _bisect_outcome(lo0, hi0, it0)

    lo_s = z3.If(reverted, cd0, lo0)
    hi_s = z3.If(reverted, hi0, cd0)
    b_seed_cd, b_seed_st, b_seed_ret = _bisect_outcome(lo_s, hi_s, it0)
    b_bis_cd, b_bis_st, b_bis_ret = _bisect_outcome(lo_s, hi_s, it0 + bv64(1))

    invalid_stage = z3.Or(st0 == bv64(PS_DONE), z3.UGT(st0, bv64(PS_BISECT)))

    return z3.And(
        z3.Implies(invalid_stage, x.regs[0] == bv64(POOL_DONE)),
        z3.Implies(
            z3.And(st0 == bv64(PS_FAST_SPENT), z3.Not(reverted)),
            z3.And(
                x.regs[0] == bv64(POOL_DONE),
                hi1 == lo0,
                cd1 == lo0,
                st1 == bv64(PS_DONE),
            ),
        ),
        z3.Implies(
            z3.And(st0 == bv64(PS_FAST_SPENT), reverted, seed_in),
            z3.And(
                x.regs[0] == bv64(POOL_PROBE),
                cd1 == seed,
                st1 == bv64(PS_SEED),
            ),
        ),
        z3.Implies(
            z3.And(st0 == bv64(PS_FAST_SPENT), reverted, z3.Not(seed_in)),
            z3.And(
                x.regs[0] == b_fast_ret,
                lo1 == lo0,
                hi1 == hi0,
                it1 == it0,
                cd1 == b_fast_cd,
                st1 == b_fast_st,
            ),
        ),
        z3.Implies(
            st0 == bv64(PS_SEED),
            z3.And(
                x.regs[0] == b_seed_ret,
                lo1 == lo_s,
                hi1 == hi_s,
                it1 == it0,
                cd1 == b_seed_cd,
                st1 == b_seed_st,
            ),
        ),
        z3.Implies(
            st0 == bv64(PS_BISECT),
            z3.And(
                x.regs[0] == b_bis_ret,
                lo1 == lo_s,
                hi1 == hi_s,
                it1 == it0 + bv64(1),
                cd1 == b_bis_cd,
                st1 == b_bis_st,
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_btxe_pool_search_step",
        setup=_setup_pool_search_step,
        postcond=_post_pool_search_step,
    )
)


# -----------------------------------------------------------------------------
# 20. mako_btxe_settle_compute
# -----------------------------------------------------------------------------
def _setup_settle_compute(st):
    st.regions.append(MemRegion("out", st.regs[6], bv64(SET_SIZE), True))


def _post_settle_compute(e, x):
    gas, eff, bf, l1c, opc, prepay, outp = (
        e.regs[0],
        e.regs[1],
        e.regs[2],
        e.regs[3],
        e.regs[4],
        e.regs[5],
        e.regs[6],
    )
    fee_hi = z3.Extract(127, 64, z3.ZeroExt(64, gas) * z3.ZeroExt(64, eff))
    fee = gas * eff
    base_hi = z3.Extract(127, 64, z3.ZeroExt(64, gas) * z3.ZeroExt(64, bf))
    base = gas * bf
    prio = fee - base
    sum1 = fee + l1c
    tot = sum1 + opc
    ref = prepay - tot

    ovf1 = fee_hi != bv64(0)
    ovf2 = z3.And(z3.Not(ovf1), base_hi != bv64(0))
    udf1 = z3.And(z3.Not(ovf1), z3.Not(ovf2), z3.ULT(fee, base))
    ovf3 = z3.And(z3.Not(ovf1), z3.Not(ovf2), z3.Not(udf1), z3.ULT(sum1, fee))
    ovf4 = z3.And(
        z3.Not(ovf1), z3.Not(ovf2), z3.Not(udf1), z3.Not(ovf3), z3.ULT(tot, sum1)
    )
    udf2 = z3.And(
        z3.Not(ovf1),
        z3.Not(ovf2),
        z3.Not(udf1),
        z3.Not(ovf3),
        z3.Not(ovf4),
        z3.ULT(prepay, tot),
    )
    ok = z3.And(
        z3.Not(ovf1),
        z3.Not(ovf2),
        z3.Not(udf1),
        z3.Not(ovf3),
        z3.Not(ovf4),
        z3.Not(udf2),
    )
    ovf = z3.Or(ovf1, ovf2, ovf3, ovf4)
    udf = z3.Or(udf1, udf2)

    return z3.And(
        z3.Implies(ovf, x.regs[0] == bv64(MAKO_ERR_OVERFLOW)),
        z3.Implies(udf, x.regs[0] == bv64(MAKO_ERR_UNDERFLOW)),
        z3.Implies(
            ok,
            z3.And(
                x.regs[0] == bv64(MAKO_OK),
                load_le(x.mem, outp + bv64(SET_BILLABLE_GAS), 8) == gas,
                load_le(x.mem, outp + bv64(SET_BASE_AMT), 8) == base,
                load_le(x.mem, outp + bv64(SET_PRIO_AMT), 8) == prio,
                load_le(x.mem, outp + bv64(SET_TOTAL_COST), 8) == tot,
                load_le(x.mem, outp + bv64(SET_PAYER_REFUND), 8) == ref,
                base + prio == fee,
                tot + ref == prepay,
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_btxe_settle_compute",
        setup=_setup_settle_compute,
        postcond=_post_settle_compute,
    )
)


# -----------------------------------------------------------------------------
# 21. mako_btxe_l1block_unpack_ecotone
# -----------------------------------------------------------------------------
def _setup_unpack_ecotone(st):
    st.regions.append(MemRegion("slot3", st.regs[0], bv64(32), False))
    st.regions.append(MemRegion("out_base", st.regs[1], bv64(8), True))
    st.regions.append(MemRegion("out_blob", st.regs[2], bv64(8), True))
    st.regions.append(MemRegion("out_empty", st.regs[3], bv64(8), True))
    st.path_conds.append(_disjoint(st.regs[0], 32, st.regs[1], 8))
    st.path_conds.append(_disjoint(st.regs[0], 32, st.regs[2], 8))
    st.path_conds.append(_disjoint(st.regs[0], 32, st.regs[3], 8))
    st.path_conds.append(_disjoint(st.regs[1], 8, st.regs[2], 8))
    st.path_conds.append(_disjoint(st.regs[1], 8, st.regs[3], 8))
    st.path_conds.append(_disjoint(st.regs[2], 8, st.regs[3], 8))


def _post_unpack_ecotone(e, x):
    w = _bswap64(load_le(e.mem, e.regs[0] + bv64(16), 8))
    base_s = z3.ZeroExt(32, z3.Extract(63, 32, w))
    blob_s = z3.ZeroExt(32, z3.Extract(31, 0, w))
    empty = z3.If(z3.And(base_s == bv64(0), blob_s == bv64(0)), bv64(1), bv64(0))
    return z3.And(
        load_le(x.mem, e.regs[1], 8) == base_s,
        load_le(x.mem, e.regs[2], 8) == blob_s,
        load_le(x.mem, e.regs[3], 8) == empty,
    )


register_spec(
    ProofSpec(
        name="mako_btxe_l1block_unpack_ecotone",
        setup=_setup_unpack_ecotone,
        postcond=_post_unpack_ecotone,
    )
)


# -----------------------------------------------------------------------------
# 22. mako_btxe_l1block_unpack_isthmus_jovian
# -----------------------------------------------------------------------------
def _setup_unpack_isthmus_jovian(st):
    st.regions.append(MemRegion("slot8", st.regs[0], bv64(32), False))
    st.regions.append(MemRegion("out_op_scal", st.regs[1], bv64(8), True))
    st.regions.append(MemRegion("out_op_const", st.regs[2], bv64(8), True))
    st.regions.append(MemRegion("out_da_scal", st.regs[3], bv64(8), True))
    st.path_conds.append(_disjoint(st.regs[0], 32, st.regs[1], 8))
    st.path_conds.append(_disjoint(st.regs[0], 32, st.regs[2], 8))
    st.path_conds.append(_disjoint(st.regs[0], 32, st.regs[3], 8))
    st.path_conds.append(_disjoint(st.regs[1], 8, st.regs[2], 8))
    st.path_conds.append(_disjoint(st.regs[1], 8, st.regs[3], 8))
    st.path_conds.append(_disjoint(st.regs[2], 8, st.regs[3], 8))


def _post_unpack_isthmus_jovian(e, x):
    w16 = _bswap64(load_le(e.mem, e.regs[0] + bv64(16), 8))
    w24 = _bswap64(load_le(e.mem, e.regs[0] + bv64(24), 8))
    op_scal = z3.ZeroExt(32, z3.Extract(31, 0, w16))
    da_scal = z3.ZeroExt(48, z3.Extract(47, 32, w16))
    return z3.And(
        load_le(x.mem, e.regs[1], 8) == op_scal,
        load_le(x.mem, e.regs[2], 8) == w24,
        load_le(x.mem, e.regs[3], 8) == da_scal,
    )


register_spec(
    ProofSpec(
        name="mako_btxe_l1block_unpack_isthmus_jovian",
        setup=_setup_unpack_isthmus_jovian,
        postcond=_post_unpack_isthmus_jovian,
    )
)
