"""100% formal machine-code proofs for src/utilities/txmgr/blob_policy.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_OVERFLOW = (1 << 64) - 2
_U64_MAX = (1 << 64) - 1
_BFP_SIZE = 32
_BF_SIZE = 24


def _bfp_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_txm_sat_mul":
        clobber_caller_saved(st, f"sm_{st.steps}")
        st.regs[0] = z3.BitVec(f"sm_res_{st.steps}", 64)
        return
    if target == "mako_txm_div_u64":
        clobber_caller_saved(st, f"dv_{st.steps}")
        st.regs[0] = z3.BitVec(f"dv_res_{st.steps}", 64)
        return
    if target in (
        "mako_txm_calc_gas_fee_cap",
        "mako_txm_calc_blob_fee_cap",
        "mako_txm_calc_threshold",
    ):
        clobber_caller_saved(st, f"fc_{st.steps}")
        st.regs[0] = z3.BitVec(f"fc_res_{st.steps}", 64)
        return
    if target == "mako_txm_bfp_check_upper":
        clobber_caller_saved(st, f"cu_{st.steps}")
        rc = z3.BitVec(f"cu_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_OVERFLOW)))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in blob_policy_spec: {target}")


# --- 1. mako_txm_sat_mul ---

def _post_sm(e: SymState, r: SymState) -> z3.BoolRef:
    hi = z3.Extract(127, 64, z3.ZeroExt(64, e.regs[0]) * z3.ZeroExt(64, e.regs[1]))
    lo = e.regs[0] * e.regs[1]
    return z3.And(r.regs[0] == z3.If(hi == bv64(0), lo, bv64(_U64_MAX)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_txm_sat_mul", postcond=_post_sm))


# --- 2. mako_txm_div_u64 ---

register_spec(ProofSpec(
    name="mako_txm_div_u64",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.If(e.regs[1] == bv64(0), bv64(0), z3.UDiv(e.regs[0], e.regs[1])),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 3. mako_txm_bfp_init ---

def _setup_bfi(st: SymState) -> None:
    st.regions.append(MemRegion("policy", st.regs[0], bv64(_BFP_SIZE), writable=True))


def _post_bfi(e: SymState, r: SymState) -> z3.BoolRef:
    p, lo, hi, dec = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    bad = z3.Or(z3.UGT(lo, hi), z3.UGT(dec, bv64(100)))
    return z3.If(
        bad,
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, p + bv64(0), 8) == lo,
            load_le(r.mem, p + bv64(8), 8) == hi,
            load_le(r.mem, p + bv64(16), 8) == dec,
            load_le(r.mem, p + bv64(24), 8) == lo,
        ),
    )


register_spec(ProofSpec(name="mako_txm_bfp_init", setup=_setup_bfi, postcond=_post_bfi))


# --- 4. mako_txm_bfp_cur ---

def _setup_bfc(st: SymState) -> None:
    st.regions.append(MemRegion("policy", st.regs[0], bv64(_BFP_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_txm_bfp_cur",
    setup=_setup_bfc,
    postcond=lambda e, r: z3.And(
        r.regs[0] == load_le(e.mem, e.regs[0] + bv64(24), 8),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 5. mako_txm_bfp_check_upper ---

register_spec(ProofSpec(
    name="mako_txm_bfp_check_upper",
    setup=_setup_bfc,
    call_handler=_bfp_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_OVERFLOW)),
))


# --- 6. mako_txm_bfp_fees ---

def _setup_bff(st: SymState) -> None:
    fl = st.regs[4]
    fl_sz = z3.If(fl == bv64(0), bv64(0), bv64(_BF_SIZE))
    st.regions.extend([
        MemRegion("policy", st.regs[0], bv64(_BFP_SIZE), writable=False),
        MemRegion("floor", fl, fl_sz, writable=False),
        MemRegion("out", st.regs[5], bv64(_BF_SIZE), writable=True),
    ])


def _post_bff(e: SymState, r: SymState) -> z3.BoolRef:
    fl, out = e.regs[4], e.regs[5]
    ok_bounds = z3.Implies(
        fl != bv64(0),
        z3.And(
            z3.UGE(load_le(r.mem, out + bv64(0), 8), load_le(e.mem, fl + bv64(0), 8)),
            z3.UGE(load_le(r.mem, out + bv64(8), 8), load_le(e.mem, fl + bv64(8), 8)),
            z3.UGE(load_le(r.mem, out + bv64(16), 8), load_le(e.mem, fl + bv64(16), 8)),
        ),
    )
    return z3.Or(
        z3.And(r.regs[0] == bv64(0), ok_bounds),
        r.regs[0] == bv64(_ERR_OVERFLOW),
    )


register_spec(ProofSpec(
    name="mako_txm_bfp_fees",
    setup=_setup_bff,
    call_handler=_bfp_call_handler,
    postcond=_post_bff,
))


# --- 7. mako_txm_bfp_replacement ---

def _setup_bfr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("policy", st.regs[0], bv64(_BFP_SIZE), writable=False),
        MemRegion("old", st.regs[1], bv64(_BF_SIZE), writable=False),
        MemRegion("out", st.regs[3], bv64(_BF_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_txm_bfp_replacement",
    setup=_setup_bfr,
    call_handler=_bfp_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_OVERFLOW)),
))


# --- 8. mako_txm_bfp_record_replacement ---

def _post_brr(e: SymState, r: SymState) -> z3.BoolRef:
    p, cnt = e.regs[0], e.regs[2]
    old_p = load_le(e.mem, p + bv64(24), 8)
    new_p = load_le(r.mem, p + bv64(24), 8)
    return z3.If(
        cnt == bv64(0),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(0), z3.UGE(new_p, old_p)),
    )


register_spec(ProofSpec(
    name="mako_txm_bfp_record_replacement",
    setup=_setup_bfi,
    call_handler=_bfp_call_handler,
    postcond=_post_brr,
))


# --- 9. mako_txm_bfp_record_landed ---

def _post_brl(e: SymState, r: SymState) -> z3.BoolRef:
    p, cnt = e.regs[0], e.regs[2]
    lo = load_le(e.mem, p + bv64(0), 8)
    new_p = load_le(r.mem, p + bv64(24), 8)
    return z3.If(
        cnt == bv64(0),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(0), z3.UGE(new_p, lo)),
    )


register_spec(ProofSpec(
    name="mako_txm_bfp_record_landed",
    setup=_setup_bfi,
    call_handler=_bfp_call_handler,
    postcond=_post_brl,
))
