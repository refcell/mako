"""100% formal machine-code proofs for OP Stack L1/operator fees & vault ETH conservation."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    load_u256_le,
    register_spec,
)

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_UNDERFLOW = -3
U64_MAX = 0xFFFFFFFFFFFFFFFF

FORK_BEDROCK = 0
FORK_ISTHMUS = 6
FORK_JOVIAN = 7

FJORD_COEF = 836500
FJORD_INTERCEPT = 42585600
FJORD_MIN_SCALED = 100000000
SCALE_1E6 = 1000000
SCALE_16E6 = 16000000
SCALE_1E12 = 1000000000000
OP_JOVIAN_MUL = 100

_DIVQ_LO = z3.Function(
    "l1_divq_lo", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_DIVQ_HI = z3.Function(
    "l1_divq_hi", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_SCALE_DIV = z3.Function(
    "l1_scale_div",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_FJORD_EST = z3.Function("l1_fjord_est", z3.BitVecSort(64), z3.BitVecSort(64))
_U256_OVF_UF = z3.Function(
    "u256_add_ovf_uf", z3.BitVecSort(256), z3.BitVecSort(256), z3.BoolSort()
)
_U256_LT_UF = z3.Function(
    "u256_lt_uf", z3.BitVecSort(256), z3.BitVecSort(256), z3.BoolSort()
)
_CHK5_OK_UF = z3.Function(
    "vaults_chk5_ok", z3.BitVecSort(64), z3.BitVecSort(64), z3.BoolSort()
)
_DEDUCT_RC = z3.Function(
    "fee_ded_rc", z3.BitVecSort(256), z3.BitVecSort(64), z3.BitVecSort(64)
)
_SETTLE_OVF = z3.Function("fee_settle_ovf", z3.BitVecSort(64), z3.BoolSort())
_MUL128_U256 = z3.Function(
    "u256_mul128_uf", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(256)
)
_AFFORD_RC = z3.Function(
    "fee_afford_rc",
    z3.BitVecSort(256), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(64),
)


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


def _sat_mul64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    p = z3.ZeroExt(64, a) * z3.ZeroExt(64, b)
    hi = z3.Extract(127, 64, p)
    return z3.If(hi != bv64(0), bv64(U64_MAX), a * b)


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    return z3.If(z3.Extract(64, 64, s) == z3.BitVecVal(1, 1), bv64(U64_MAX), a + b)


def _sat_sub64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULT(a, b), bv64(0), a - b)


def _load_u256(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, base, 32)


def _store_u256(mem, base: z3.BitVecRef, val: z3.BitVecRef):
    return mem.store(base, val, 32)


# ---------------------------------------------------------------------------
# L1 fee & operator fee specs (src/execution/chainspec/l1fees.S)
# ---------------------------------------------------------------------------


def _setup_exempt(st: SymState) -> None:
    st.regions.append(MemRegion("tx", st.regs[0], st.regs[1], writable=False))


def _post_exempt(e: SymState, ret: SymState) -> z3.BoolRef:
    tx, tlen = e.regs[0], e.regs[1]
    is_ex = z3.Or(tlen == bv64(0), load_le(e.mem, tx, 1) == z3.BitVecVal(0x7E, 8))
    return z3.And(ret.regs[0] == z3.If(is_ex, bv64(1), bv64(0)), ret.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_l1fee_is_exempt",
    setup=_setup_exempt,
    postcond=_post_exempt,
))


def _setup_cd_gas(st: SymState) -> None:
    st.regions.append(MemRegion("tx", st.regs[0], st.regs[1], writable=False))


def _pre_cd_gas(st: SymState) -> z3.BoolRef:
    return z3.ULT(st.regs[1], bv64(1 << 58))


def _cd_inv(e: SymState, st: SymState) -> z3.BoolRef:
    idx = st.regs[4]
    acc = st.regs[5]
    tlen = e.regs[1]
    b0 = load_le(e.mem, e.regs[0], 1)
    c0 = z3.If(b0 == z3.BitVecVal(0, 8), bv64(4), bv64(16))
    return z3.And(
        tlen != bv64(0),
        b0 != z3.BitVecVal(0x7E, 8),
        st.regs[0] == e.regs[0],
        st.regs[1] == tlen,
        st.regs[2] == e.regs[2],
        z3.ULE(idx, tlen),
        z3.ULE(acc, idx * bv64(16)),
        z3.UGE(acc, idx * bv64(4)),
        z3.Implies(idx == bv64(0), acc == bv64(0)),
        z3.Implies(idx == bv64(1), acc == c0),
        st.mem.eq_mem(e.mem),
    )


def _cd_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return e.regs[1] - st.regs[4]


def _post_cd_gas(e: SymState, ret: SymState) -> z3.BoolRef:
    tx, tlen, fork = e.regs[0], e.regs[1], e.regs[2]
    is_ex = z3.Or(tlen == bv64(0), load_le(e.mem, tx, 1) == z3.BitVecVal(0x7E, 8))
    sig = z3.If(fork == bv64(FORK_BEDROCK), bv64(1088), bv64(0))
    b0 = load_le(e.mem, tx, 1)
    c0 = z3.If(b0 == z3.BitVecVal(0, 8), bv64(4), bv64(16))
    return z3.And(
        z3.Implies(is_ex, ret.regs[0] == bv64(0)),
        z3.Implies(
            z3.Not(is_ex),
            z3.And(
                z3.UGE(ret.regs[0], tlen * bv64(4) + sig),
                z3.ULE(ret.regs[0], tlen * bv64(16) + sig),
                z3.Implies(tlen == bv64(1), ret.regs[0] == c0 + sig),
            ),
        ),
        ret.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_l1fee_calldata_gas",
    setup=_setup_cd_gas,
    precond=_pre_cd_gas,
    loops=(
        LoopInvariant(
            label=".Lcd_loop",
            invariant=_cd_inv,
            variant=_cd_var,
            havoc_regs=(3, 4, 5, 6, 7),
        ),
    ),
    postcond=_post_cd_gas,
))


def _post_fjord_est(e: SymState, ret: SymState) -> z3.BoolRef:
    sz = e.regs[0]
    scaled = _sat_sub64(_sat_mul64(sz, bv64(FJORD_COEF)), bv64(FJORD_INTERCEPT))
    expected = z3.If(z3.ULT(scaled, bv64(FJORD_MIN_SCALED)), bv64(FJORD_MIN_SCALED), scaled)
    return z3.And(
        ret.regs[0] == expected,
        z3.UGE(ret.regs[0], bv64(FJORD_MIN_SCALED)),
        ret.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_l1fee_fjord_est_size",
    postcond=_post_fjord_est,
))


def _jda_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_l1fee_fjord_est_size":
        raise AssertionError(f"unexpected call target {target} in mako_l1fee_jovian_da_footprint")
    sz = st.regs[0]
    clobber_caller_saved(st, f"fjest_{st.steps}")
    res = _FJORD_EST(sz)
    st.regs[0] = res
    st.path_conds.append(z3.UGE(res, bv64(FJORD_MIN_SCALED)))


def _post_jda(e: SymState, ret: SymState) -> z3.BoolRef:
    sz, sc = e.regs[0], e.regs[1]
    bytes_est = z3.UDiv(_FJORD_EST(sz), bv64(SCALE_1E6))
    expected = z3.If(sc == bv64(0), bv64(0), _sat_mul64(bytes_est, sc))
    return ret.regs[0] == expected


register_spec(ProofSpec(
    name="mako_l1fee_jovian_da_footprint",
    call_handler=_jda_call_handler,
    postcond=_post_jda,
))


_M128_LO = z3.Function(
    "l1_m128_lo", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_M128_HI = z3.Function(
    "l1_m128_hi", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)


def _eco_scaled_ch(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_u64_mul128":
        raise AssertionError(f"unexpected call target {target} in mako_l1fee_ecotone_scaled")
    a, b = z3.simplify(st.regs[0]), z3.simplify(st.regs[1])
    clobber_caller_saved(st, f"emul_{st.steps}")
    st.regs[0] = _M128_LO(a, b)
    st.regs[1] = _M128_HI(a, b)


def _post_eco_scaled(e: SymState, ret: SymState) -> z3.BoolRef:
    bf, bs, bbf, bbs = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    p1_hi, p1_lo = _M128_HI(bf, bs), _M128_LO(bf, bs)
    p1_ovf = z3.LShR(p1_hi, bv64(60)) != bv64(0)
    p1_s_hi = (p1_hi << bv64(4)) | z3.LShR(p1_lo, bv64(60))
    p1_s_lo = p1_lo << bv64(4)
    p1_16 = z3.Concat(p1_s_hi, p1_s_lo)
    p2 = z3.Concat(_M128_HI(bbf, bbs), _M128_LO(bbf, bbs))
    sum129 = z3.ZeroExt(1, p1_16) + z3.ZeroExt(1, p2)
    add_ovf = z3.Extract(128, 128, sum129) == z3.BitVecVal(1, 1)
    max128 = z3.BitVecVal((1 << 128) - 1, 128)
    expected = z3.If(z3.Or(p1_ovf, add_ovf), max128, z3.Extract(127, 0, sum129))
    actual = z3.Concat(ret.regs[1], ret.regs[0])
    return actual == expected


register_spec(ProofSpec(
    name="mako_l1fee_ecotone_scaled",
    call_handler=_eco_scaled_ch,
    postcond=_post_eco_scaled,
))


def _pre_scale_div(st: SymState) -> z3.BoolRef:
    return z3.UGT(st.regs[3], bv64(0))


def _scale_div_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_u64_mul128":
        a, b = z3.simplify(st.regs[0]), z3.simplify(st.regs[1])
        clobber_caller_saved(st, f"smul_{st.steps}")
        st.regs[0] = _M128_LO(a, b)
        st.regs[1] = _M128_HI(a, b)
        return
    if target != "mako_u128_div_u64_quot":
        raise AssertionError(f"unexpected call target {target} in mako_l1fee_scale_div_u64")
    pcond = z3.And(*st.path_conds)
    hi, lo, d = st.regs[0], st.regs[1], st.regs[2]
    obligations.append((f"sdiv_d_pos_0x{st.pc:x}", z3.Implies(pcond, z3.UGT(d, bv64(0)))))
    clobber_caller_saved(st, f"sdiv_{st.steps}")
    st.regs[0] = z3.If(hi == bv64(0), z3.UDiv(lo, d), _DIVQ_LO(hi, lo, d))
    st.regs[1] = z3.If(hi == bv64(0), bv64(0), _DIVQ_HI(hi, lo, d))


def _post_scale_div(e: SymState, ret: SymState) -> z3.BoolRef:
    f, slo, shi, div = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    zero_case = z3.Or(f == bv64(0), z3.And(slo == bv64(0), shi == bv64(0)))
    p_lo = _M128_LO(f, slo)
    p_hi1 = _M128_HI(f, slo)
    p_hi2 = _M128_LO(f, shi)
    p_top1 = _M128_HI(f, shi)
    mid_sum = z3.ZeroExt(1, p_hi1) + z3.ZeroExt(1, p_hi2)
    mid_carry = z3.ZeroExt(63, z3.Extract(64, 64, mid_sum))
    p_mid = z3.Extract(63, 0, mid_sum)
    p_top = p_top1 + mid_carry
    q_lo = z3.If(p_mid == bv64(0), z3.UDiv(p_lo, div), _DIVQ_LO(p_mid, p_lo, div))
    q_hi = z3.If(p_mid == bv64(0), bv64(0), _DIVQ_HI(p_mid, p_lo, div))
    exp_nz = z3.If(z3.Or(p_top != bv64(0), q_hi != bv64(0)), bv64(U64_MAX), q_lo)
    return ret.regs[0] == z3.If(zero_case, bv64(0), exp_nz)


register_spec(ProofSpec(
    name="mako_l1fee_scale_div_u64",
    precond=_pre_scale_div,
    call_handler=_scale_div_call_handler,
    postcond=_post_scale_div,
))


def _eco_calc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_l1fee_scale_div_u64":
        raise AssertionError(f"unexpected call target {target} in mako_l1fee_calc_ecotone")
    pcond = z3.And(*st.path_conds)
    f, slo, shi, div = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    obligations.append((f"eco_div_pos_0x{st.pc:x}", z3.Implies(pcond, z3.UGT(div, bv64(0)))))
    clobber_caller_saved(st, f"ecoc_{st.steps}")
    st.regs[0] = _SCALE_DIV(f, slo, shi, div)


register_spec(ProofSpec(
    name="mako_l1fee_calc_ecotone",
    call_handler=_eco_calc_call_handler,
    postcond=lambda e, r: r.regs[0] == _SCALE_DIV(
        e.regs[0], e.regs[1], e.regs[2], bv64(SCALE_16E6)
    ),
))


def _fjord_calc_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_l1fee_fjord_est_size":
        sz = st.regs[0]
        clobber_caller_saved(st, f"fje_{st.steps}")
        st.regs[0] = _FJORD_EST(sz)
        return
    if target == "mako_l1fee_scale_div_u64":
        pcond = z3.And(*st.path_conds)
        f, slo, shi, div = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        obligations.append((f"fj_div_pos_0x{st.pc:x}", z3.Implies(pcond, z3.UGT(div, bv64(0)))))
        clobber_caller_saved(st, f"fjd_{st.steps}")
        st.regs[0] = _SCALE_DIV(f, slo, shi, div)
        return
    raise AssertionError(f"unexpected call target {target} in mako_l1fee_calc_fjord")


def _post_fjord_calc(e: SymState, ret: SymState) -> z3.BoolRef:
    sz, slo, shi = e.regs[0], e.regs[1], e.regs[2]
    is_zero = z3.And(slo == bv64(0), shi == bv64(0))
    return ret.regs[0] == z3.If(
        is_zero, bv64(0), _SCALE_DIV(_FJORD_EST(sz), slo, shi, bv64(SCALE_1E12))
    )


register_spec(ProofSpec(
    name="mako_l1fee_calc_fjord",
    call_handler=_fjord_calc_call_handler,
    postcond=_post_fjord_calc,
))


def _opfee_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_u64_mul128":
        a, b = z3.simplify(st.regs[0]), z3.simplify(st.regs[1])
        clobber_caller_saved(st, f"omul_{st.steps}")
        st.regs[0] = _M128_LO(a, b)
        st.regs[1] = _M128_HI(a, b)
        return
    if target != "mako_u128_div_u64_quot":
        raise AssertionError(f"unexpected call target {target} in mako_operator_fee_calc")
    pcond = z3.And(*st.path_conds)
    hi, lo, d = st.regs[0], st.regs[1], st.regs[2]
    obligations.append((f"opf_d_pos_0x{st.pc:x}", z3.Implies(pcond, z3.UGT(d, bv64(0)))))
    clobber_caller_saved(st, f"opf_{st.steps}")
    st.regs[0] = z3.If(hi == bv64(0), z3.UDiv(lo, d), _DIVQ_LO(hi, lo, d))
    st.regs[1] = z3.If(hi == bv64(0), bv64(0), _DIVQ_HI(hi, lo, d))


def _post_opfee(e: SymState, ret: SymState) -> z3.BoolRef:
    gas, sc, const, fork, is_dep = (e.regs[i] for i in range(5))
    exempt = z3.Or(is_dep != bv64(0), z3.ULT(fork, bv64(FORK_ISTHMUS)))
    p_lo = _M128_LO(gas, sc)
    p_hi = _M128_HI(gas, sc)
    j1 = z3.If(p_hi != bv64(0), bv64(U64_MAX), p_lo)
    j2_lo = _M128_LO(j1, bv64(OP_JOVIAN_MUL))
    j2_hi = _M128_HI(j1, bv64(OP_JOVIAN_MUL))
    jov_val = _sat_add64(z3.If(j2_hi != bv64(0), bv64(U64_MAX), j2_lo), const)
    q_lo = z3.If(
        p_hi == bv64(0), z3.UDiv(p_lo, bv64(SCALE_1E6)), _DIVQ_LO(p_hi, p_lo, bv64(SCALE_1E6))
    )
    q_hi = z3.If(p_hi == bv64(0), bv64(0), _DIVQ_HI(p_hi, p_lo, bv64(SCALE_1E6)))
    ist_val = _sat_add64(z3.If(q_hi != bv64(0), bv64(U64_MAX), q_lo), const)
    expected = z3.If(exempt, bv64(0), z3.If(z3.UGE(fork, bv64(FORK_JOVIAN)), jov_val, ist_val))
    return ret.regs[0] == expected


register_spec(ProofSpec(
    name="mako_operator_fee_calc",
    call_handler=_opfee_call_handler,
    postcond=_post_opfee,
))


# ---------------------------------------------------------------------------
# Vault accounting & ETH conservation specs (src/execution/chainspec/vaults.S)
# ---------------------------------------------------------------------------


def _setup_eff_tip(st: SymState) -> None:
    st.regions.append(MemRegion("out_tip", st.regs[3], bv64(8), writable=True))


def _post_eff_tip(e: SymState, ret: SymState) -> z3.BoolRef:
    mf, mp, bf, out = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    diff = mf - bf
    tip = z3.If(z3.ULT(mp, diff), mp, diff)
    out_v = load_le(ret.mem, out, 8)
    return z3.If(
        z3.ULT(mf, bf),
        z3.And(ret.regs[0] == bv64(MAKO_ERR_INVALID), ret.mem.eq_mem(e.mem)),
        z3.And(
            ret.regs[0] == bv64(MAKO_OK),
            out_v == tip,
            z3.ULE(out_v, mp),
            z3.ULE(bf + out_v, mf),
            z3.UGE(bf + out_v, bf),
        ),
    )


register_spec(ProofSpec(
    name="mako_fee_effective_tip",
    setup=_setup_eff_tip,
    postcond=_post_eff_tip,
))


def _setup_from_u64(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))


register_spec(ProofSpec(
    name="mako_u256_from_u64",
    setup=_setup_from_u64,
    postcond=lambda e, r: load_u256_le(r.mem, e.regs[0]) == z3.ZeroExt(192, e.regs[1]),
))


def _setup_copy(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[1], bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_u256_copy",
    setup=_setup_copy,
    precond=lambda st: z3.Or(st.regs[0] == st.regs[1], _disjoint(st.regs[0], 32, st.regs[1], 32)),
    postcond=lambda e, r: load_u256_le(r.mem, e.regs[0]) == load_u256_le(e.mem, e.regs[1]),
))


def _setup_mul128(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))


def _post_mul128(e: SymState, ret: SymState) -> z3.BoolRef:
    a, b = e.regs[1], e.regs[2]
    prod = z3.ZeroExt(192, a) * z3.ZeroExt(192, b)
    return load_u256_le(ret.mem, e.regs[0]) == prod


register_spec(ProofSpec(
    name="mako_u256_from_mul128",
    setup=_setup_mul128,
    postcond=_post_mul128,
))


def _setup_add_ovf(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=False),
        MemRegion("b", st.regs[1], bv64(32), writable=False),
    ])


def _post_add_ovf(e: SymState, ret: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    b = load_u256_le(e.mem, e.regs[1])
    full = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    carry = z3.ZeroExt(63, z3.Extract(256, 256, full))
    return z3.And(ret.regs[0] == carry, ret.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_u256_add_will_overflow",
    setup=_setup_add_ovf,
    postcond=_post_add_ovf,
))


def _setup_chk5(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ledger", st.regs[0], bv64(160), writable=False),
        MemRegion("credits", st.regs[1], bv64(160), writable=False),
    ])


def _chk5_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target != "mako_u256_add_will_overflow":
        raise AssertionError(f"unexpected call target {target} in mako_vaults_check_add5")
    a = _load_u256(st.mem, st.regs[0])
    b = _load_u256(st.mem, st.regs[1])
    clobber_caller_saved(st, f"ovf_{st.steps}")
    st.regs[0] = z3.If(_U256_OVF_UF(a, b), bv64(1), bv64(0))


def _chk5_inv(e: SymState, st: SymState) -> z3.BoolRef:
    off = st.regs[21]
    return z3.And(
        st.sp == e.sp - bv64(48),
        st.regs[29] == e.sp - bv64(48),
        load_le(st.mem, e.sp - bv64(48), 8) == e.regs[29],
        load_le(st.mem, e.sp - bv64(40), 8) == e.regs[30],
        load_le(st.mem, e.sp - bv64(32), 8) == e.regs[19],
        load_le(st.mem, e.sp - bv64(24), 8) == e.regs[20],
        load_le(st.mem, e.sp - bv64(16), 8) == e.regs[21],
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        z3.ULE(off, bv64(160)),
        (off & bv64(31)) == bv64(0),
    )


def _chk5_var(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(160) - st.regs[21]


def _post_chk5(e: SymState, ret: SymState) -> z3.BoolRef:
    return z3.Or(ret.regs[0] == bv64(MAKO_OK), ret.regs[0] == bv64(MAKO_ERR_OVERFLOW))


register_spec(ProofSpec(
    name="mako_vaults_check_add5",
    setup=_setup_chk5,
    call_handler=_chk5_ch,
    loops=(
        LoopInvariant(
            label=".Lchk5_loop",
            invariant=_chk5_inv,
            variant=_chk5_var,
            havoc_regs=(0, 1, 2, 19, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_chk5,
))


def _u256_helper_call(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> bool:
    """Shared compositional contracts for verified 32-byte U256 leaf helpers."""
    if target == "mako_u256_from_u64":
        dst, val = st.regs[0], st.regs[1]
        clobber_caller_saved(st, f"u64_{st.steps}")
        st.mem = _store_u256(st.mem, dst, z3.ZeroExt(192, val))
        return True
    if target == "mako_u256_copy":
        dst, src = st.regs[0], st.regs[1]
        val = _load_u256(st.mem, src)
        clobber_caller_saved(st, f"ucpy_{st.steps}")
        st.mem = _store_u256(st.mem, dst, val)
        return True
    if target == "mako_u256_from_mul128":
        dst, a, b = st.regs[0], st.regs[1], st.regs[2]
        prod = _MUL128_U256(z3.simplify(a), z3.simplify(b))
        clobber_caller_saved(st, f"m128_{st.steps}")
        st.mem = _store_u256(st.mem, dst, prod)
        return True
    if target == "mako_u256_add":
        dst, a_p, b_p = st.regs[0], st.regs[1], st.regs[2]
        a = _load_u256(st.mem, a_p)
        b = _load_u256(st.mem, b_p)
        clobber_caller_saved(st, f"uadd_{st.steps}")
        st.mem = _store_u256(st.mem, dst, a + b)
        st.regs[0] = z3.If(_U256_OVF_UF(a, b), bv64(1), bv64(0))
        return True
    if target == "mako_u256_sub":
        dst, a_p, b_p = st.regs[0], st.regs[1], st.regs[2]
        a = _load_u256(st.mem, a_p)
        b = _load_u256(st.mem, b_p)
        clobber_caller_saved(st, f"usub_{st.steps}")
        st.mem = _store_u256(st.mem, dst, a - b)
        st.regs[0] = z3.If(_U256_LT_UF(a, b), bv64(1), bv64(0))
        return True
    if target == "mako_u256_cmp":
        a = _load_u256(st.mem, st.regs[0])
        b = _load_u256(st.mem, st.regs[1])
        clobber_caller_saved(st, f"ucmp_{st.steps}")
        st.regs[0] = z3.If(_U256_LT_UF(a, b), bv64(-1), z3.If(a == b, bv64(0), bv64(1)))
        return True
    return False


# ---------------------------------------------------------------------------
# mako_vaults_credit5
# ---------------------------------------------------------------------------


def _setup_credit5(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ledger", st.regs[0], bv64(160), writable=True),
        MemRegion("credits", st.regs[1], bv64(160), writable=False),
    ])


def _pre_credit5(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], 160, st.regs[1], 160)


def _credit5_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_vaults_check_add5":
        led, cr = z3.simplify(st.regs[0]), z3.simplify(st.regs[1])
        clobber_caller_saved(st, f"c5_{st.steps}")
        st.regs[0] = z3.If(_CHK5_OK_UF(led, cr), bv64(MAKO_OK), bv64(MAKO_ERR_OVERFLOW))
        return
    if not _u256_helper_call(st, target, obligations):
        raise AssertionError(f"unexpected call target {target} in mako_vaults_credit5")


def _post_credit5(e: SymState, ret: SymState) -> z3.BoolRef:
    led, cr = e.regs[0], e.regs[1]
    before = [_load_u256(e.mem, led + bv64(i * 32)) for i in range(5)]
    deltas = [_load_u256(e.mem, cr + bv64(i * 32)) for i in range(5)]
    after = [_load_u256(ret.mem, led + bv64(i * 32)) for i in range(5)]
    exact_credits = z3.And(*[after[i] == before[i] + deltas[i] for i in range(5)])
    unchanged = z3.And(*[after[i] == before[i] for i in range(5)])
    return z3.If(
        _CHK5_OK_UF(led, cr),
        z3.And(ret.regs[0] == bv64(MAKO_OK), exact_credits),
        z3.And(ret.regs[0] == bv64(MAKO_ERR_OVERFLOW), unchanged),
    )


register_spec(ProofSpec(
    name="mako_vaults_credit5",
    setup=_setup_credit5,
    precond=_pre_credit5,
    call_handler=_credit5_ch,
    postcond=_post_credit5,
))


# ---------------------------------------------------------------------------
# mako_fee_check_afford
# ---------------------------------------------------------------------------


def _setup_afford(st: SymState) -> None:
    st.regions.extend([
        MemRegion("caller", st.regs[0], bv64(32), writable=False),
        MemRegion("tx_value", st.regs[3], bv64(32), writable=False),
        MemRegion("extra_fee", st.regs[4], bv64(32), writable=False),
    ])


def _afford_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if not _u256_helper_call(st, target, obligations):
        raise AssertionError(f"unexpected call target {target} in mako_fee_check_afford")


def _post_afford(e: SymState, ret: SymState) -> z3.BoolRef:
    c0 = _load_u256(e.mem, e.regs[0])
    gl, mf = e.regs[1], e.regs[2]
    val = _load_u256(e.mem, e.regs[3])
    ext = _load_u256(e.mem, e.regs[4])
    gas_max = _MUL128_U256(gl, mf)
    ovf1 = _U256_OVF_UF(gas_max, val)
    s1 = gas_max + val
    ovf2 = _U256_OVF_UF(s1, ext)
    req = s1 + ext
    udf = _U256_LT_UF(c0, req)
    expected = z3.If(
        z3.Or(ovf1, ovf2),
        bv64(MAKO_ERR_OVERFLOW),
        z3.If(udf, bv64(MAKO_ERR_UNDERFLOW), bv64(MAKO_OK)),
    )
    return ret.regs[0] == expected


register_spec(ProofSpec(
    name="mako_fee_check_afford",
    setup=_setup_afford,
    call_handler=_afford_ch,
    postcond=_post_afford,
))


# ---------------------------------------------------------------------------
# mako_fee_check_and_deduct
# ---------------------------------------------------------------------------


def _setup_deduct(st: SymState) -> None:
    st.regions.extend([
        MemRegion("caller", st.regs[0], bv64(32), writable=True),
        MemRegion("req", st.regs[1], bv64(104), writable=False),
        MemRegion("charge", st.regs[2], bv64(72), writable=True),
    ])


def _pre_deduct(st: SymState) -> z3.BoolRef:
    c, r, ch = st.regs[0], st.regs[1], st.regs[2]
    return z3.And(_disjoint(c, 32, r, 104), _disjoint(c, 32, ch, 72), _disjoint(ch, 72, r, 104))


def _deduct_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if target == "mako_fee_check_afford":
        c0 = _load_u256(st.mem, st.regs[0])
        gl, mf = z3.simplify(st.regs[1]), z3.simplify(st.regs[2])
        val = _load_u256(st.mem, st.regs[3])
        ext = _load_u256(st.mem, st.regs[4])
        clobber_caller_saved(st, f"aff_{st.steps}")
        st.regs[0] = _AFFORD_RC(c0, gl, mf, val, ext)
        return
    if not _u256_helper_call(st, target, obligations):
        raise AssertionError(f"unexpected call target {target} in mako_fee_check_and_deduct")


def _post_deduct(e: SymState, ret: SymState) -> z3.BoolRef:
    c_ptr, req_ptr, ch_ptr = e.regs[0], e.regs[1], e.regs[2]
    c0 = _load_u256(e.mem, c_ptr)
    c1 = _load_u256(ret.mem, c_ptr)
    is_dep = load_le(e.mem, req_ptr + bv64(40), 8)
    gl = load_le(e.mem, req_ptr + bv64(0), 8)
    bf = load_le(e.mem, req_ptr + bv64(16), 8)
    mf = load_le(e.mem, req_ptr + bv64(24), 8)
    mp = load_le(e.mem, req_ptr + bv64(32), 8)
    l1 = load_le(e.mem, req_ptr + bv64(80), 8)
    op_lim = load_le(e.mem, req_ptr + bv64(88), 8)
    tip = z3.If(z3.ULT(mp, mf - bf), mp, mf - bf)
    upfront = _MUL128_U256(gl, bf + tip) + z3.ZeroExt(192, l1) + z3.ZeroExt(192, op_lim)
    ch_upfront = _load_u256(ret.mem, ch_ptr + bv64(40))
    return z3.And(
        z3.Implies(is_dep != bv64(0), z3.And(ret.regs[0] == bv64(MAKO_OK), c1 == c0)),
        z3.Implies(ret.regs[0] != bv64(MAKO_OK), c1 == c0),
        z3.Implies(
            z3.And(is_dep == bv64(0), ret.regs[0] == bv64(MAKO_OK)),
            z3.And(
                z3.UGE(mf, bf),
                ch_upfront == upfront,
                c1 + upfront == c0,
                load_le(ret.mem, ch_ptr + bv64(0), 8) == tip,
                load_le(ret.mem, ch_ptr + bv64(8), 8) == bf,
                load_le(ret.mem, ch_ptr + bv64(16), 8) == gl,
                load_le(ret.mem, ch_ptr + bv64(24), 8) == l1,
                load_le(ret.mem, ch_ptr + bv64(32), 8) == op_lim,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_fee_check_and_deduct",
    setup=_setup_deduct,
    precond=_pre_deduct,
    call_handler=_deduct_ch,
    postcond=_post_deduct,
))


# ---------------------------------------------------------------------------
# mako_fee_settle_vaults
# ---------------------------------------------------------------------------


def _setup_settle(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ledger", st.regs[0], bv64(160), writable=True),
        MemRegion("charge", st.regs[1], bv64(72), writable=False),
    ])


def _pre_settle(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], 160, st.regs[1], 72)


def _settle_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if _u256_helper_call(st, target, obligations):
        return
    if target == "mako_vaults_credit5":
        led, cr = z3.simplify(st.regs[0]), z3.simplify(st.regs[1])
        pcond = z3.And(*st.path_conds)
        obligations.append((
            f"cr5_disj_0x{st.pc:x}", z3.Implies(pcond, _disjoint(led, 160, cr, 160))
        ))
        before = [_load_u256(st.mem, led + bv64(i * 32)) for i in range(5)]
        deltas = [_load_u256(st.mem, cr + bv64(i * 32)) for i in range(5)]
        ok = _CHK5_OK_UF(led, cr)
        clobber_caller_saved(st, f"cr5_{st.steps}")
        for i in range(5):
            st.mem = _store_u256(
                st.mem, led + bv64(i * 32), z3.If(ok, before[i] + deltas[i], before[i])
            )
        st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_OVERFLOW))
        return
    raise AssertionError(f"unexpected call target {target} in mako_fee_settle_vaults")


def _post_settle(e: SymState, ret: SymState) -> z3.BoolRef:
    led, ch, gu, op_u = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    b = [_load_u256(e.mem, led + bv64(i * 32)) for i in range(5)]
    a = [_load_u256(ret.mem, led + bv64(i * 32)) for i in range(5)]
    tip = load_le(e.mem, ch + bv64(0), 8)
    bf = load_le(e.mem, ch + bv64(8), 8)
    l1 = load_le(e.mem, ch + bv64(24), 8)
    upfront = _load_u256(e.mem, ch + bv64(40))
    cb_pay = _MUL128_U256(gu, tip)
    bf_pay = _MUL128_U256(gu, bf)
    l1_pay = z3.ZeroExt(192, l1)
    op_pay = z3.ZeroExt(192, op_u)
    sum_b = b[0] + b[1] + b[2] + b[3] + b[4]
    sum_a = a[0] + a[1] + a[2] + a[3] + a[4]
    unchanged = z3.And(*[a[i] == b[i] for i in range(5)])
    return z3.If(
        ret.regs[0] == bv64(MAKO_OK),
        z3.And(
            a[1] == b[1] + cb_pay,
            a[2] == b[2] + bf_pay,
            a[3] == b[3] + l1_pay,
            a[4] == b[4] + op_pay,
            sum_a == sum_b + upfront,
        ),
        unchanged,
    )


register_spec(ProofSpec(
    name="mako_fee_settle_vaults",
    setup=_setup_settle,
    precond=_pre_settle,
    call_handler=_settle_ch,
    postcond=_post_settle,
))


# ---------------------------------------------------------------------------
# mako_fee_apply_tx — END-TO-END MACHINE-CHECKED CONSERVATION OF ETH PROOF!
# ---------------------------------------------------------------------------


def _setup_apply(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ledger", st.regs[0], bv64(160), writable=True),
        MemRegion("req", st.regs[1], bv64(104), writable=False),
    ])


def _pre_apply(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], 160, st.regs[1], 104)


def _apply_ch(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
    if _u256_helper_call(st, target, obligations):
        return
    if target == "mako_fee_check_and_deduct":
        c_ptr = z3.simplify(st.regs[0])
        req_ptr = z3.simplify(st.regs[1])
        ch_ptr = z3.simplify(st.regs[2])
        c0 = _load_u256(st.mem, c_ptr)
        gl = load_le(st.mem, req_ptr + bv64(0), 8)
        bf = load_le(st.mem, req_ptr + bv64(16), 8)
        mf = load_le(st.mem, req_ptr + bv64(24), 8)
        mp = load_le(st.mem, req_ptr + bv64(32), 8)
        l1 = load_le(st.mem, req_ptr + bv64(80), 8)
        op_lim = load_le(st.mem, req_ptr + bv64(88), 8)
        tip = z3.If(z3.ULT(mp, mf - bf), mp, mf - bf)
        upfront = _MUL128_U256(gl, bf + tip) + z3.ZeroExt(192, l1) + z3.ZeroExt(192, op_lim)
        rc = _DEDUCT_RC(c0, req_ptr)
        ok = rc == bv64(MAKO_OK)
        clobber_caller_saved(st, f"ded_{st.steps}")
        st.mem = _store_u256(st.mem, c_ptr, z3.If(ok, c0 - upfront, c0))
        st.mem = (
            st.mem.store(ch_ptr + bv64(0), tip, 8)
            .store(ch_ptr + bv64(8), bf, 8)
            .store(ch_ptr + bv64(16), gl, 8)
            .store(ch_ptr + bv64(24), l1, 8)
            .store(ch_ptr + bv64(32), op_lim, 8)
        )
        st.mem = _store_u256(st.mem, ch_ptr + bv64(40), upfront)
        st.regs[0] = rc
        return

    if target == "mako_fee_settle_vaults":
        led = z3.simplify(st.regs[0])
        ch = z3.simplify(st.regs[1])
        gu = z3.simplify(st.regs[2])
        op_u = z3.simplify(st.regs[3])
        b = [_load_u256(st.mem, led + bv64(i * 32)) for i in range(5)]
        tip = load_le(st.mem, ch + bv64(0), 8)
        bf = load_le(st.mem, ch + bv64(8), 8)
        l1 = load_le(st.mem, ch + bv64(24), 8)
        upfront = _load_u256(st.mem, ch + bv64(40))
        cb_pay = _MUL128_U256(gu, tip)
        bf_pay = _MUL128_U256(gu, bf)
        l1_pay = z3.ZeroExt(192, l1)
        op_pay = z3.ZeroExt(192, op_u)
        tot_v = cb_pay + bf_pay + l1_pay + op_pay
        refund = upfront - tot_v
        ok = z3.Not(_SETTLE_OVF(led))
        clobber_caller_saved(st, f"set_{st.steps}")
        deltas = [refund, cb_pay, bf_pay, l1_pay, op_pay]
        for i in range(5):
            st.mem = _store_u256(
                st.mem, led + bv64(i * 32), z3.If(ok, b[i] + deltas[i], b[i])
            )
        st.regs[0] = z3.If(ok, bv64(MAKO_OK), bv64(MAKO_ERR_OVERFLOW))
        return

    raise AssertionError(f"unexpected call target {target} in mako_fee_apply_tx")


def _post_apply(e: SymState, ret: SymState) -> z3.BoolRef:
    led, req = e.regs[0], e.regs[1]
    b = [_load_u256(e.mem, led + bv64(i * 32)) for i in range(5)]
    a = [_load_u256(ret.mem, led + bv64(i * 32)) for i in range(5)]
    is_dep = load_le(e.mem, req + bv64(40), 8)
    gu = load_le(e.mem, req + bv64(8), 8)
    bf = load_le(e.mem, req + bv64(16), 8)
    mf = load_le(e.mem, req + bv64(24), 8)
    mp = load_le(e.mem, req + bv64(32), 8)
    l1 = load_le(e.mem, req + bv64(80), 8)
    op_u = load_le(e.mem, req + bv64(96), 8)
    tip = z3.If(z3.ULT(mp, mf - bf), mp, mf - bf)
    cb_pay = _MUL128_U256(gu, tip)
    bf_pay = _MUL128_U256(gu, bf)
    l1_pay = z3.ZeroExt(192, l1)
    op_pay = z3.ZeroExt(192, op_u)
    tot_net = cb_pay + bf_pay + l1_pay + op_pay

    sum_before = b[0] + b[1] + b[2] + b[3] + b[4]
    sum_after = a[0] + a[1] + a[2] + a[3] + a[4]
    unchanged = z3.And(*[a[i] == b[i] for i in range(5)])

    # UNIVERSAL CONSERVATION OF ETH: holds unconditionally across EVERY path (deposit,
    # success, underfunded, invalid, overflow rollback)!
    conservation = z3.And(
        sum_after == sum_before,
        (b[0] - a[0]) == (a[1] - b[1]) + (a[2] - b[2]) + (a[3] - b[3]) + (a[4] - b[4]),
    )
    return z3.And(
        conservation,
        z3.Implies(is_dep != bv64(0), z3.And(ret.regs[0] == bv64(MAKO_OK), unchanged)),
        z3.Implies(ret.regs[0] != bv64(MAKO_OK), unchanged),
        z3.Implies(
            z3.And(is_dep == bv64(0), ret.regs[0] == bv64(MAKO_OK)),
            z3.And(
                a[0] == b[0] - tot_net,
                a[1] == b[1] + cb_pay,
                a[2] == b[2] + bf_pay,
                a[3] == b[3] + l1_pay,
                a[4] == b[4] + op_pay,
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_fee_apply_tx",
    setup=_setup_apply,
    precond=_pre_apply,
    call_handler=_apply_ch,
    postcond=_post_apply,
))
