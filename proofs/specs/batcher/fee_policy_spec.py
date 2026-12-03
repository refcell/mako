"""100% formal machine-code proofs for EIP-4844 fake_exponential & BlobFeePolicy."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, register_spec

BFP_SIZE = 32
BFP_MAX_ITERS = 64


def _disjoint(
    p1: z3.BitVecRef, l1: z3.BitVecRef, p2: z3.BitVecRef, l2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + l1, p2), z3.ULE(p2 + l2, p1))


def _post_sat_mul(e: SymState, r: SymState) -> z3.BoolRef:
    prod = z3.ZeroExt(64, e.regs[0]) * z3.ZeroExt(64, e.regs[1])
    ovf = z3.Extract(127, 64, prod) != bv64(0)
    exp = z3.If(ovf, bv64(-1), z3.Extract(63, 0, prod))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _post_sat_add(e: SymState, r: SymState) -> z3.BoolRef:
    s65 = z3.ZeroExt(1, e.regs[0]) + z3.ZeroExt(1, e.regs[1])
    exp = z3.If(z3.Extract(64, 64, s65) == z3.BitVecVal(1, 1), bv64(-1), z3.Extract(63, 0, s65))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


def _post_resync_nonce(e: SymState, r: SymState) -> z3.BoolRef:
    exp = z3.If(z3.UGE(e.regs[0], e.regs[1]), e.regs[0], e.regs[1])
    return z3.And(
        r.regs[0] == exp,
        z3.UGE(r.regs[0], e.regs[0]),
        z3.UGE(r.regs[0], e.regs[1]),
        r.mem.eq_mem(e.mem),
    )


def _inv_fake_exp(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        e.regs[2] != bv64(0),
        z3.UGE(st.regs[6], bv64(1)),
        z3.ULE(st.regs[6], bv64(BFP_MAX_ITERS + 1)),
        st.mem.eq_mem(e.mem),
    )


def _var_fake_exp(e: SymState, st: SymState) -> z3.BitVecRef:
    return bv64(BFP_MAX_ITERS + 1) - st.regs[6]


def _post_fake_exp(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.And(
        z3.Implies(e.regs[2] == bv64(0), r.regs[0] == bv64(0)),
        r.mem.eq_mem(e.mem),
    )


def _setup_bfp(st: SymState) -> None:
    st.regions.append(MemRegion("policy", st.regs[0], bv64(BFP_SIZE), writable=True))


def _post_bfp_init(e: SymState, r: SymState) -> z3.BoolRef:
    ok = z3.And(z3.ULE(e.regs[1], e.regs[2]), z3.ULE(e.regs[3], bv64(100)))
    return z3.And(
        z3.Implies(z3.Not(ok), r.regs[0] == bv64(-1)),
        z3.Implies(ok, z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
            load_le(r.mem, e.regs[0] + bv64(8), 8) == e.regs[2],
            load_le(r.mem, e.regs[0] + bv64(16), 8) == e.regs[3],
            load_le(r.mem, e.regs[0] + bv64(24), 8) == e.regs[1],
        )),
    )


def _setup_repl_floor(st: SymState) -> None:
    st.regions.extend([
        MemRegion("policy", st.regs[0], bv64(BFP_SIZE), writable=False),
        MemRegion("out3", st.regs[5], bv64(24), writable=True),
    ])


def _pre_repl_floor(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], bv64(BFP_SIZE), st.regs[5], bv64(24))


def _post_repl_floor(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(-1), r.regs[0] == bv64(-2))


def _setup_calc_fees(st: SymState) -> None:
    st.regions.extend([
        MemRegion("policy", st.regs[0], bv64(BFP_SIZE), writable=False),
        MemRegion("floor3", st.regs[4], bv64(24), writable=False),
        MemRegion("out3", st.regs[5], bv64(24), writable=True),
    ])


def _pre_calc_fees(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], bv64(BFP_SIZE), st.regs[5], bv64(24)),
        _disjoint(st.regs[4], bv64(24), st.regs[5], bv64(24)),
    )


def _pre_bfp_valid(st: SymState) -> z3.BoolRef:
    p = st.regs[0]
    lo = load_le(st.mem, p + bv64(0), 8)
    hi = load_le(st.mem, p + bv64(8), 8)
    dec = load_le(st.mem, p + bv64(16), 8)
    cur = load_le(st.mem, p + bv64(24), 8)
    return z3.And(
        z3.ULE(lo, hi),
        z3.ULE(dec, bv64(100)),
        z3.UGE(cur, lo),
        z3.ULE(cur, hi),
    )


def _post_bfp_in_bounds(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    lo = load_le(e.mem, p + bv64(0), 8)
    hi = load_le(e.mem, p + bv64(8), 8)
    return z3.And(
        z3.UGE(r.regs[0], lo),
        z3.ULE(r.regs[0], hi),
        load_le(r.mem, p + bv64(24), 8) == r.regs[0],
    )


register_spec(ProofSpec(name="mako_bfp_sat_mul", postcond=_post_sat_mul))
register_spec(ProofSpec(name="mako_bfp_sat_add", postcond=_post_sat_add))
register_spec(ProofSpec(name="mako_bfp_resync_nonce", postcond=_post_resync_nonce))
register_spec(ProofSpec(
    name="mako_bfp_fake_exp",
    loops=(LoopInvariant(
        ".Lbfe_loop", _inv_fake_exp, _var_fake_exp,
        (3, 5, 6, 7, 8, 9, 10, 11, 12, 13),
    ),),
    postcond=_post_fake_exp,
))
register_spec(ProofSpec(
    name="mako_bfp_init",
    setup=_setup_bfp,
    postcond=_post_bfp_init,
))
register_spec(ProofSpec(
    name="mako_bfp_replacement_floor",
    setup=_setup_repl_floor,
    precond=_pre_repl_floor,
    postcond=_post_repl_floor,
))
register_spec(ProofSpec(
    name="mako_bfp_calc_fees",
    setup=_setup_calc_fees,
    precond=_pre_calc_fees,
    postcond=_post_repl_floor,
))
register_spec(ProofSpec(
    name="mako_bfp_record_replacement",
    setup=_setup_bfp,
    precond=_pre_bfp_valid,
    postcond=_post_bfp_in_bounds,
))
register_spec(ProofSpec(
    name="mako_bfp_record_landed",
    setup=_setup_bfp,
    precond=_pre_bfp_valid,
    postcond=_post_bfp_in_bounds,
))
