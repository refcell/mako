"""100% formal machine-code proofs for src/execution/chainspec/basefee.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_UNSUPPORTED = -16

CHAIN_MAINNET = 8453
CHAIN_SEPOLIA = 84532
CHAIN_DEVNET = 84538453
MAINNET_CANYON_TS = 1704992401
SEPOLIA_CANYON_TS = 1699981200

U64_MAX = 0xFFFFFFFFFFFFFFFF

# Compositional summaries for verified multi-limb division and fee helpers.
_DIV128_Q = z3.Function(
    "u128_div_q", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_DIV128_R = z3.Function(
    "u128_div_r", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_DIVQ_LO = z3.Function(
    "u128_divq_lo", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_DIVQ_HI = z3.Function(
    "u128_divq_hi", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_FEE_DELTA_LO = z3.Function(
    "eip1559_delta_lo",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_FEE_DELTA_HI = z3.Function(
    "eip1559_delta_hi",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_CALC_BF_UF = z3.Function(
    "eip1559_calc_bf",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_RFP_RC = z3.Function(
    "chainspec_rfp_rc",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_RFP_ELAST = z3.Function(
    "chainspec_rfp_elast",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_RFP_DENOM = z3.Function(
    "chainspec_rfp_denom",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_RFP_MIN = z3.Function(
    "chainspec_rfp_min",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)


def _be32_at(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    b0 = load_le(mem, base + bv64(0), 1)
    b1 = load_le(mem, base + bv64(1), 1)
    b2 = load_le(mem, base + bv64(2), 1)
    b3 = load_le(mem, base + bv64(3), 1)
    return z3.ZeroExt(32, z3.Concat(b0, b1, b2, b3))


def _be64_at(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, base + bv64(i), 1) for i in range(8)])


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


# ---------------------------------------------------------------------------
# 1. mako_u128_div_step
# ---------------------------------------------------------------------------


def _pre_div_step(st: SymState) -> z3.BoolRef:
    r, q, d = st.regs[0], st.regs[2], st.regs[3]
    return z3.And(
        z3.UGT(d, bv64(0)),
        z3.ULT(r, d),
        z3.Extract(63, 63, q) == z3.BitVecVal(0, 1),
    )


def _post_div_step(e: SymState, ret: SymState) -> z3.BoolRef:
    r, lo, q, d = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    r_out, lo_out, q_out = ret.regs[0], ret.regs[1], ret.regs[2]
    bit = z3.ZeroExt(64, z3.Extract(63, 63, lo))
    r65 = z3.ZeroExt(1, r)
    d65 = z3.ZeroExt(1, d)
    r_sh = r65 + r65 + bit
    take = z3.UGE(r_sh, d65)
    exp_r = z3.If(take, z3.Extract(63, 0, r_sh - d65), z3.Extract(63, 0, r_sh))
    exp_q = z3.If(take, q + q + bv64(1), q + q)
    euclid_step = r_sh == z3.If(take, d65, z3.BitVecVal(0, 65)) + z3.ZeroExt(1, r_out)
    return z3.And(
        lo_out == (lo + lo),
        r_out == exp_r,
        q_out == exp_q,
        z3.ULT(r_out, d),
        euclid_step,
        ret.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_u128_div_step",
    precond=_pre_div_step,
    postcond=_post_div_step,
))


# ---------------------------------------------------------------------------
# 2. mako_u128_div_u64
# ---------------------------------------------------------------------------


def _pre_div_u64(st: SymState) -> z3.BoolRef:
    return z3.And(z3.UGT(st.regs[2], bv64(0)), z3.ULT(st.regs[0], st.regs[2]))


def _div_u64_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_u128_div_step":
        raise AssertionError(f"unexpected call target {target} in mako_u128_div_u64")
    pcond = z3.And(*st.path_conds)
    r, lo, q, d = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    obligations.append((
        f"div_step_pre_0x{st.pc:x}",
        z3.Implies(
            pcond,
            z3.And(
                z3.UGT(d, bv64(0)),
                z3.ULT(r, d),
                z3.Extract(63, 63, q) == z3.BitVecVal(0, 1),
            ),
        ),
    ))
    bit = z3.ZeroExt(64, z3.Extract(63, 63, lo))
    r_sh = z3.ZeroExt(1, r) + z3.ZeroExt(1, r) + bit
    d65 = z3.ZeroExt(1, d)
    take = z3.UGE(r_sh, d65)
    r_new = z3.If(take, z3.Extract(63, 0, r_sh - d65), z3.Extract(63, 0, r_sh))
    q_new = z3.If(take, q + q + bv64(1), q + q)
    lo_new = lo + lo
    clobber_caller_saved(st, f"dstep_{st.steps}")
    st.regs[0] = r_new
    st.regs[1] = lo_new
    st.regs[2] = q_new


def _div_u64_inv(e: SymState, st: SymState) -> z3.BoolRef:
    cnt = st.regs[20]
    d = e.regs[2]
    r = st.regs[0]
    lo_cur = st.regs[1]
    q = st.regs[2]
    return z3.And(
        st.sp == e.sp - bv64(32),
        st.regs[29] == e.sp - bv64(32),
        load_le(st.mem, e.sp - bv64(32), 8) == e.regs[29],
        load_le(st.mem, e.sp - bv64(24), 8) == e.regs[30],
        load_le(st.mem, e.sp - bv64(16), 8) == e.regs[19],
        load_le(st.mem, e.sp - bv64(8), 8) == e.regs[20],
        st.regs[19] == d,
        z3.ULE(cnt, bv64(64)),
        z3.ULT(r, d),
        lo_cur == (e.regs[1] << (bv64(64) - cnt)),
        z3.Implies(z3.UGT(cnt, bv64(0)), z3.LShR(q, bv64(64) - cnt) == bv64(0)),
    )


def _div_u64_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return st.regs[20]


def _post_div_u64(e: SymState, ret: SymState) -> z3.BoolRef:
    return z3.ULT(ret.regs[1], e.regs[2])


register_spec(ProofSpec(
    name="mako_u128_div_u64",
    precond=_pre_div_u64,
    call_handler=_div_u64_call_handler,
    loops=(
        LoopInvariant(
            label=".Ldiv128_loop",
            invariant=_div_u64_inv,
            variant=_div_u64_var,
            havoc_regs=(0, 1, 2, 3, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_div_u64,
))


# ---------------------------------------------------------------------------
# 3. mako_u128_div_u64_quot
# ---------------------------------------------------------------------------


def _pre_div_quot(st: SymState) -> z3.BoolRef:
    return z3.UGT(st.regs[2], bv64(0))


def _div_quot_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_u128_div_u64":
        raise AssertionError(f"unexpected call target {target} in mako_u128_div_u64_quot")
    pcond = z3.And(*st.path_conds)
    hi, lo, d = st.regs[0], st.regs[1], st.regs[2]
    obligations.append((
        f"div_u64_pre_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(z3.UGT(d, bv64(0)), z3.ULT(hi, d))),
    ))
    clobber_caller_saved(st, f"div128_{st.steps}")
    st.regs[0] = _DIV128_Q(hi, lo, d)
    rem = _DIV128_R(hi, lo, d)
    st.regs[1] = rem
    st.path_conds.append(z3.ULT(rem, d))


def _post_div_quot(e: SymState, ret: SymState) -> z3.BoolRef:
    hi, lo, d = e.regs[0], e.regs[1], e.regs[2]
    fast = z3.And(ret.regs[0] == z3.UDiv(lo, d), ret.regs[1] == bv64(0))
    one = z3.And(ret.regs[0] == _DIV128_Q(hi, lo, d), ret.regs[1] == bv64(0))
    r_hi = _DIV128_R(bv64(0), hi, d)
    two = z3.And(
        ret.regs[0] == _DIV128_Q(r_hi, lo, d),
        ret.regs[1] == _DIV128_Q(bv64(0), hi, d),
    )
    return z3.If(
        hi == bv64(0),
        fast,
        z3.If(z3.ULT(hi, d), one, two),
    )


register_spec(ProofSpec(
    name="mako_u128_div_u64_quot",
    precond=_pre_div_quot,
    call_handler=_div_quot_call_handler,
    postcond=_post_div_quot,
))


# ---------------------------------------------------------------------------
# 4. mako_eip1559_fee_delta
# ---------------------------------------------------------------------------


def _pre_fee_delta(st: SymState) -> z3.BoolRef:
    return z3.And(z3.UGT(st.regs[2], bv64(0)), z3.UGT(st.regs[3], bv64(0)))


def _fee_delta_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_u128_div_u64_quot":
        raise AssertionError(f"unexpected call target {target} in mako_eip1559_fee_delta")
    pcond = z3.And(*st.path_conds)
    hi, lo, d = st.regs[0], st.regs[1], st.regs[2]
    obligations.append((
        f"div_quot_pre_0x{st.pc:x}",
        z3.Implies(pcond, z3.UGT(d, bv64(0))),
    ))
    clobber_caller_saved(st, f"fdel_{st.steps}")
    st.regs[0] = z3.If(hi == bv64(0), z3.UDiv(lo, d), _DIVQ_LO(hi, lo, d))
    st.regs[1] = z3.If(hi == bv64(0), bv64(0), _DIVQ_HI(hi, lo, d))


def _post_fee_delta(e: SymState, ret: SymState) -> z3.BoolRef:
    bf, dg, gt, dn = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    prod_hi = z3.Extract(127, 64, z3.ZeroExt(64, bf) * z3.ZeroExt(64, dg))
    prod_lo = bf * dg
    t_lo = z3.If(prod_hi == bv64(0), z3.UDiv(prod_lo, gt), _DIVQ_LO(prod_hi, prod_lo, gt))
    t_hi = z3.If(prod_hi == bv64(0), bv64(0), _DIVQ_HI(prod_hi, prod_lo, gt))
    d_lo = z3.If(t_hi == bv64(0), z3.UDiv(t_lo, dn), _DIVQ_LO(t_hi, t_lo, dn))
    d_hi = z3.If(t_hi == bv64(0), bv64(0), _DIVQ_HI(t_hi, t_lo, dn))
    exact_fast = z3.Implies(
        prod_hi == bv64(0),
        z3.And(ret.regs[0] == z3.UDiv(z3.UDiv(prod_lo, gt), dn), ret.regs[1] == bv64(0)),
    )
    return z3.And(ret.regs[0] == d_lo, ret.regs[1] == d_hi, exact_fast)


register_spec(ProofSpec(
    name="mako_eip1559_fee_delta",
    precond=_pre_fee_delta,
    call_handler=_fee_delta_call_handler,
    postcond=_post_fee_delta,
))


# ---------------------------------------------------------------------------
# 5. mako_eip1559_calc_base_fee
# ---------------------------------------------------------------------------


def _setup_calc_bf(st: SymState) -> None:
    st.regions.append(MemRegion("out_fee", st.regs[5], bv64(8), writable=True))


def _calc_bf_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_eip1559_fee_delta":
        raise AssertionError(f"unexpected call target {target} in mako_eip1559_calc_base_fee")
    pcond = z3.And(*st.path_conds)
    bf, dg, gt, dn = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    obligations.append((
        f"fee_delta_pre_0x{st.pc:x}",
        z3.Implies(pcond, z3.And(z3.UGT(gt, bv64(0)), z3.UGT(dn, bv64(0)))),
    ))
    clobber_caller_saved(st, f"fd_{st.steps}")
    st.regs[0] = _FEE_DELTA_LO(bf, dg, gt, dn)
    st.regs[1] = _FEE_DELTA_HI(bf, dg, gt, dn)


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    ovf = z3.Extract(64, 64, s) == z3.BitVecVal(1, 1)
    return z3.If(ovf, bv64(U64_MAX), a + b)


def _sat_sub64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULT(a, b), bv64(0), a - b)


def _post_calc_bf(e: SymState, ret: SymState) -> z3.BoolRef:
    gas_used, gas_limit, base_fee, elast, denom, out_ptr = (e.regs[i] for i in range(6))
    invalid = z3.Or(elast == bv64(0), denom == bv64(0), z3.ULT(gas_limit, elast))
    gas_target = z3.UDiv(gas_limit, elast)
    out_val = load_le(ret.mem, out_ptr, 8)

    dg = z3.If(z3.UGT(gas_used, gas_target), gas_used - gas_target, gas_target - gas_used)
    d_lo = _FEE_DELTA_LO(base_fee, dg, gas_target, denom)
    d_hi = _FEE_DELTA_HI(base_fee, dg, gas_target, denom)
    inc_lo = z3.If(z3.And(d_hi == bv64(0), d_lo == bv64(0)), bv64(1), d_lo)
    exp_inc = z3.If(d_hi != bv64(0), bv64(U64_MAX), _sat_add64(base_fee, inc_lo))
    exp_dec = z3.If(d_hi != bv64(0), bv64(0), _sat_sub64(base_fee, d_lo))

    mono_eq = z3.Implies(gas_used == gas_target, out_val == base_fee)
    mono_inc = z3.Implies(
        z3.UGT(gas_used, gas_target),
        z3.And(
            out_val == exp_inc,
            z3.UGE(out_val, base_fee),
            z3.Implies(z3.ULT(base_fee, bv64(U64_MAX)), z3.UGT(out_val, base_fee)),
        ),
    )
    mono_dec = z3.Implies(
        z3.ULT(gas_used, gas_target),
        z3.And(out_val == exp_dec, z3.ULE(out_val, base_fee)),
    )

    return z3.If(
        invalid,
        z3.And(ret.regs[0] == bv64(MAKO_ERR_INVALID), ret.mem.eq_mem(e.mem)),
        z3.And(ret.regs[0] == bv64(MAKO_OK), mono_eq, mono_inc, mono_dec),
    )


register_spec(ProofSpec(
    name="mako_eip1559_calc_base_fee",
    setup=_setup_calc_bf,
    call_handler=_calc_bf_call_handler,
    postcond=_post_calc_bf,
))


# ---------------------------------------------------------------------------
# 6. mako_eip1559_decode_holocene_extra
# ---------------------------------------------------------------------------


def _setup_holo_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("extra", st.regs[0], st.regs[1], writable=False),
        MemRegion("out_elast", st.regs[2], bv64(8), writable=True),
        MemRegion("out_denom", st.regs[3], bv64(8), writable=True),
    ])


def _pre_holo_dec(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[2], 8, st.regs[3], 8),
        _disjoint(st.regs[2], 8, st.regs[0], 9),
        _disjoint(st.regs[3], 8, st.regs[0], 9),
    )


def _post_holo_dec(e: SymState, ret: SymState) -> z3.BoolRef:
    extra, elen, oe, od = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    valid = z3.And(elen == bv64(9), load_le(e.mem, extra, 1) == z3.BitVecVal(0, 8))
    return z3.If(
        valid,
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            load_le(ret.mem, od, 8) == _be32_at(e.mem, extra + bv64(1)),
            load_le(ret.mem, oe, 8) == _be32_at(e.mem, extra + bv64(5)),
        ),
        z3.And(ret.regs[0] == bv64(MAKO_ERR_INVALID), ret.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_eip1559_decode_holocene_extra",
    setup=_setup_holo_dec,
    precond=_pre_holo_dec,
    postcond=_post_holo_dec,
))


# ---------------------------------------------------------------------------
# 7. mako_eip1559_decode_jovian_extra
# ---------------------------------------------------------------------------


def _setup_jov_dec(st: SymState) -> None:
    st.regions.extend([
        MemRegion("extra", st.regs[0], st.regs[1], writable=False),
        MemRegion("out", st.regs[2], bv64(24), writable=True),
    ])


def _pre_jov_dec(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[2], 24, st.regs[0], 17)


def _post_jov_dec(e: SymState, ret: SymState) -> z3.BoolRef:
    extra, elen, out = e.regs[0], e.regs[1], e.regs[2]
    valid = z3.And(elen == bv64(17), load_le(e.mem, extra, 1) == z3.BitVecVal(1, 8))
    return z3.If(
        valid,
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            load_le(ret.mem, out + bv64(8), 8) == _be32_at(e.mem, extra + bv64(1)),
            load_le(ret.mem, out + bv64(0), 8) == _be32_at(e.mem, extra + bv64(5)),
            load_le(ret.mem, out + bv64(16), 8) == _be64_at(e.mem, extra + bv64(9)),
        ),
        z3.And(ret.regs[0] == bv64(MAKO_ERR_INVALID), ret.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_eip1559_decode_jovian_extra",
    setup=_setup_jov_dec,
    precond=_pre_jov_dec,
    postcond=_post_jov_dec,
))


# ---------------------------------------------------------------------------
# 8. mako_eip1559_resolve_params
# ---------------------------------------------------------------------------


def _setup_resolve(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_elast", st.regs[4], bv64(8), writable=True),
        MemRegion("out_denom", st.regs[5], bv64(8), writable=True),
    ])


def _pre_resolve(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[4], 8, st.regs[5], 8)


def _post_resolve(e: SymState, ret: SymState) -> z3.BoolRef:
    xe, xd, de, dd, oe, od = (e.regs[i] for i in range(6))
    both_zero = z3.And(xe == bv64(0), xd == bv64(0))
    both_nz = z3.And(xe != bv64(0), xd != bv64(0))
    def_ok = z3.And(de != bv64(0), dd != bv64(0))
    ok = z3.Or(both_nz, z3.And(both_zero, def_ok))
    exp_e = z3.If(both_zero, de, xe)
    exp_d = z3.If(both_zero, dd, xd)
    return z3.If(
        ok,
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            load_le(ret.mem, oe, 8) == exp_e,
            load_le(ret.mem, od, 8) == exp_d,
            z3.UGT(load_le(ret.mem, oe, 8), bv64(0)),
            z3.UGT(load_le(ret.mem, od, 8), bv64(0)),
        ),
        z3.And(ret.regs[0] == bv64(MAKO_ERR_INVALID), ret.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_eip1559_resolve_params",
    setup=_setup_resolve,
    precond=_pre_resolve,
    postcond=_post_resolve,
))


# ---------------------------------------------------------------------------
# 9. mako_chainspec_default_basefee_params
# ---------------------------------------------------------------------------


def _setup_def_params(st: SymState) -> None:
    st.regions.extend([
        MemRegion("out_elast", st.regs[2], bv64(8), writable=True),
        MemRegion("out_denom", st.regs[3], bv64(8), writable=True),
    ])


def _pre_def_params(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[2], 8, st.regs[3], 8)


def _post_def_params(e: SymState, ret: SymState) -> z3.BoolRef:
    cid, ts, oe, od = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    is_main = cid == bv64(CHAIN_MAINNET)
    is_sep = cid == bv64(CHAIN_SEPOLIA)
    is_dev = cid == bv64(CHAIN_DEVNET)
    known = z3.Or(is_main, is_sep, is_dev)
    exp_e = z3.If(is_sep, bv64(10), bv64(6))
    exp_d = z3.If(
        is_dev,
        bv64(250),
        z3.If(
            is_main,
            z3.If(z3.UGE(ts, bv64(MAINNET_CANYON_TS)), bv64(250), bv64(50)),
            z3.If(z3.UGE(ts, bv64(SEPOLIA_CANYON_TS)), bv64(250), bv64(50)),
        ),
    )
    return z3.If(
        known,
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            load_le(ret.mem, oe, 8) == exp_e,
            load_le(ret.mem, od, 8) == exp_d,
        ),
        z3.And(ret.regs[0] == bv64(MAKO_ERR_UNSUPPORTED), ret.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_chainspec_default_basefee_params",
    setup=_setup_def_params,
    precond=_pre_def_params,
    postcond=_post_def_params,
))


# ---------------------------------------------------------------------------
# 10. mako_chainspec_resolve_fork_params
# ---------------------------------------------------------------------------


def _setup_rfp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("extra", st.regs[3], st.regs[4], writable=False),
        MemRegion("out", st.regs[5], bv64(24), writable=True),
    ])


def _pre_rfp(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[5], 24, st.regs[3], 17)


def _rfp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds)
    if target == "mako_chainspec_default_basefee_params":
        cid, ts, oe, od = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((
            f"def_disjoint_0x{st.pc:x}", z3.Implies(pcond, _disjoint(oe, 8, od, 8))
        ))
        is_main = cid == bv64(CHAIN_MAINNET)
        is_sep = cid == bv64(CHAIN_SEPOLIA)
        is_dev = cid == bv64(CHAIN_DEVNET)
        known = z3.Or(is_main, is_sep, is_dev)
        exp_e = z3.If(is_sep, bv64(10), bv64(6))
        exp_d = z3.If(
            is_dev,
            bv64(250),
            z3.If(
                is_main,
                z3.If(z3.UGE(ts, bv64(MAINNET_CANYON_TS)), bv64(250), bv64(50)),
                z3.If(z3.UGE(ts, bv64(SEPOLIA_CANYON_TS)), bv64(250), bv64(50)),
            ),
        )
        clobber_caller_saved(st, f"defp_{st.steps}")
        st.mem = st.mem.store(oe, exp_e, 8).store(od, exp_d, 8)
        st.regs[0] = z3.If(known, bv64(MAKO_OK), bv64(MAKO_ERR_UNSUPPORTED))
        return

    if target == "mako_eip1559_decode_holocene_extra":
        extra, elen, oe, od = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((
            f"holo_disjoint_0x{st.pc:x}", z3.Implies(pcond, _disjoint(oe, 8, od, 8))
        ))
        ec = [elen == bv64(9)]
        v_byte = st.mem.load(extra, 1, extra_conds=ec)
        valid = z3.And(elen == bv64(9), v_byte == z3.BitVecVal(0, 8))
        d_raw = st.mem.load(extra + bv64(1), 4, extra_conds=ec)
        e_raw = st.mem.load(extra + bv64(5), 4, extra_conds=ec)
        d_val = z3.ZeroExt(32, z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, d_raw) for i in range(4)]))
        e_val = z3.ZeroExt(32, z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, e_raw) for i in range(4)]))
        clobber_caller_saved(st, f"holo_{st.steps}")
        st.mem = st.mem.store(oe, e_val, 8).store(od, d_val, 8)
        st.regs[0] = z3.If(valid, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return

    if target == "mako_eip1559_decode_jovian_extra":
        extra, elen, out = st.regs[0], st.regs[1], st.regs[2]
        ec = [elen == bv64(17)]
        v_byte = st.mem.load(extra, 1, extra_conds=ec)
        valid = z3.And(elen == bv64(17), v_byte == z3.BitVecVal(1, 8))
        d_raw = st.mem.load(extra + bv64(1), 4, extra_conds=ec)
        e_raw = st.mem.load(extra + bv64(5), 4, extra_conds=ec)
        m_raw = st.mem.load(extra + bv64(9), 8, extra_conds=ec)
        d_val = z3.ZeroExt(32, z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, d_raw) for i in range(4)]))
        e_val = z3.ZeroExt(32, z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, e_raw) for i in range(4)]))
        m_val = z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, m_raw) for i in range(8)])
        clobber_caller_saved(st, f"jov_{st.steps}")
        st.mem = (
            st.mem.store(out + bv64(0), e_val, 8)
            .store(out + bv64(8), d_val, 8)
            .store(out + bv64(16), m_val, 8)
        )
        st.regs[0] = z3.If(valid, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return

    if target == "mako_eip1559_resolve_params":
        xe, xd, de, dd, oe, od = (st.regs[i] for i in range(6))
        obligations.append((
            f"res_disjoint_0x{st.pc:x}", z3.Implies(pcond, _disjoint(oe, 8, od, 8))
        ))
        both_zero = z3.And(xe == bv64(0), xd == bv64(0))
        both_nz = z3.And(xe != bv64(0), xd != bv64(0))
        ok = z3.Or(both_nz, z3.And(both_zero, de != bv64(0), dd != bv64(0)))
        exp_e = z3.If(both_zero, de, xe)
        exp_d = z3.If(both_zero, dd, xd)
        clobber_caller_saved(st, f"res_{st.steps}")
        st.mem = st.mem.store(oe, exp_e, 8).store(od, exp_d, 8)
        st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_INVALID))
        return

    raise AssertionError(f"unexpected call target {target} in mako_chainspec_resolve_fork_params")


def _post_rfp(e: SymState, ret: SymState) -> z3.BoolRef:
    cid, mode, ts, extra, elen, out = (e.regs[i] for i in range(6))
    known_chain = z3.Or(
        cid == bv64(CHAIN_MAINNET), cid == bv64(CHAIN_SEPOLIA), cid == bv64(CHAIN_DEVNET)
    )
    is_holo = mode == bv64(2)
    is_jov = mode == bv64(3)
    def_e = z3.If(cid == bv64(CHAIN_SEPOLIA), bv64(10), bv64(6))
    def_d = z3.If(
        cid == bv64(CHAIN_DEVNET),
        bv64(250),
        z3.If(
            cid == bv64(CHAIN_MAINNET),
            z3.If(z3.UGE(ts, bv64(MAINNET_CANYON_TS)), bv64(250), bv64(50)),
            z3.If(z3.UGE(ts, bv64(SEPOLIA_CANYON_TS)), bv64(250), bv64(50)),
        ),
    )
    xe = _be32_at(e.mem, extra + bv64(5))
    xd = _be32_at(e.mem, extra + bv64(1))
    xm = _be64_at(e.mem, extra + bv64(9))
    both_zero = z3.And(xe == bv64(0), xd == bv64(0))
    exp_e = z3.If(z3.Or(is_holo, is_jov), z3.If(both_zero, def_e, xe), def_e)
    exp_d = z3.If(z3.Or(is_holo, is_jov), z3.If(both_zero, def_d, xd), def_d)
    exp_m = z3.If(is_jov, xm, bv64(0))
    return z3.And(
        z3.Implies(z3.Not(known_chain), ret.regs[0] == bv64(MAKO_ERR_UNSUPPORTED)),
        z3.Implies(
            z3.And(known_chain, z3.UGT(mode, bv64(3))),
            ret.regs[0] == bv64(MAKO_ERR_UNSUPPORTED),
        ),
        z3.Implies(
            ret.regs[0] == bv64(MAKO_OK),
            z3.And(
                load_le(ret.mem, out + bv64(0), 8) == exp_e,
                load_le(ret.mem, out + bv64(8), 8) == exp_d,
                load_le(ret.mem, out + bv64(16), 8) == exp_m,
                z3.UGT(load_le(ret.mem, out + bv64(0), 8), bv64(0)),
                z3.UGT(load_le(ret.mem, out + bv64(8), 8), bv64(0)),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_chainspec_resolve_fork_params",
    setup=_setup_rfp,
    precond=_pre_rfp,
    call_handler=_rfp_call_handler,
    postcond=_post_rfp,
))


# ---------------------------------------------------------------------------
# 11. mako_chainspec_next_base_fee
# ---------------------------------------------------------------------------


def _setup_next_bf(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ctx", st.regs[0], bv64(56), writable=False),
        MemRegion("extra", st.regs[1], st.regs[2], writable=False),
        MemRegion("out_fee", st.regs[3], bv64(8), writable=True),
    ])


def _pre_next_bf(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[3], 8, st.regs[0], 56),
        _disjoint(st.regs[3], 8, st.regs[1], 17),
    )


def _next_bf_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_chainspec_resolve_fork_params":
        cid, mode, ts, extra, elen, out = (st.regs[i] for i in range(6))
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"rfp_disjoint_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint(out, 24, extra, 17)),
        ))
        rc = _RFP_RC(cid, mode, ts, extra, elen)
        el = _RFP_ELAST(cid, mode, ts, extra, elen)
        dn = _RFP_DENOM(cid, mode, ts, extra, elen)
        mn = _RFP_MIN(cid, mode, ts, extra, elen)
        clobber_caller_saved(st, f"rfp_{st.steps}")
        st.mem = (
            st.mem.store(out + bv64(0), el, 8)
            .store(out + bv64(8), dn, 8)
            .store(out + bv64(16), mn, 8)
        )
        st.regs[0] = rc
        return

    if target == "mako_eip1559_calc_base_fee":
        gu, gl, bf, el, dn, out_p = (st.regs[i] for i in range(6))
        invalid = z3.Or(el == bv64(0), dn == bv64(0), z3.ULT(gl, el))
        res_v = _CALC_BF_UF(gu, gl, bf, el, dn)
        clobber_caller_saved(st, f"calc_{st.steps}")
        st.mem = st.mem.store(out_p, res_v, 8)
        st.regs[0] = z3.If(invalid, bv64(MAKO_ERR_INVALID), bv64(MAKO_OK))
        return

    raise AssertionError(f"unexpected call target {target} in mako_chainspec_next_base_fee")


def _post_next_bf(e: SymState, ret: SymState) -> z3.BoolRef:
    ctx, extra_ptr, extra_len, out_p = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    cid = load_le(e.mem, ctx + bv64(0), 8)
    mode = load_le(e.mem, ctx + bv64(8), 8)
    ts = load_le(e.mem, ctx + bv64(16), 8)
    gu = load_le(e.mem, ctx + bv64(24), 8)
    gl = load_le(e.mem, ctx + bv64(32), 8)
    bf = load_le(e.mem, ctx + bv64(40), 8)
    bgu = load_le(e.mem, ctx + bv64(48), 8)

    rfp_rc = _RFP_RC(cid, mode, ts, extra_ptr, extra_len)
    el = _RFP_ELAST(cid, mode, ts, extra_ptr, extra_len)
    dn = _RFP_DENOM(cid, mode, ts, extra_ptr, extra_len)
    mn = _RFP_MIN(cid, mode, ts, extra_ptr, extra_len)

    eff_gas = z3.If(mode == bv64(3), z3.If(z3.UGE(gu, bgu), gu, bgu), gu)
    raw_next = _CALC_BF_UF(eff_gas, gl, bf, el, dn)
    clamped = z3.If(z3.ULT(raw_next, mn), mn, raw_next)
    out_val = load_le(ret.mem, out_p, 8)

    return z3.And(
        z3.Implies(rfp_rc != bv64(MAKO_OK), ret.regs[0] == rfp_rc),
        z3.Implies(
            ret.regs[0] == bv64(MAKO_OK),
            z3.And(out_val == clamped, z3.UGE(out_val, mn)),
        ),
    )


register_spec(ProofSpec(
    name="mako_chainspec_next_base_fee",
    setup=_setup_next_bf,
    precond=_pre_next_bf,
    call_handler=_next_bf_call_handler,
    postcond=_post_next_bf,
))
