"""100% formal machine-code proofs for src/utilities/txmgr/{fees,state}.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_OVERFLOW = (1 << 64) - 2
_ERR_NOT_FOUND = (1 << 64) - 13
_ERR_FULL = (1 << 64) - 14
_U64_MAX = (1 << 64) - 1
_NC_SIZE = 168
_SS_SIZE = 328


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    return z3.If(z3.Extract(64, 64, s) == z3.BitVecVal(1, 1), bv64(_U64_MAX), a + b)


def _sat_sub64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.UGE(a, b), a - b, bv64(0))


def _sat_mul64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    p = z3.ZeroExt(64, a) * z3.ZeroExt(64, b)
    hi = z3.Extract(127, 64, p)
    return z3.If(hi != bv64(0), bv64(_U64_MAX), z3.Extract(63, 0, p))


def _txm_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_txm_div10":
        x = st.regs[0]
        clobber_caller_saved(st, f"d10_{st.steps}")
        q = z3.BitVec(f"d10_q_{st.steps}", 64)
        st.path_conds.append(z3.ULE(q, x))
        st.regs[0] = q
        return
    if target == "mako_txm_calc_threshold":
        x = st.regs[0]
        clobber_caller_saved(st, f"cth_{st.steps}")
        res = z3.BitVec(f"cth_r_{st.steps}", 64)
        st.path_conds.append(z3.UGE(res, x))
        st.regs[0] = res
        return
    if target == "mako_txm_calc_gas_fee_cap":
        bf, tip = st.regs[0], st.regs[1]
        clobber_caller_saved(st, f"cfg_{st.steps}")
        st.regs[0] = _sat_add64(tip, _sat_add64(bf, bf))
        return
    raise AssertionError(f"unexpected call target in txmgr_spec: {target}")


# ======================== fees.S ========================

register_spec(ProofSpec(
    name="mako_txm_div10",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.UDiv(e.regs[0], bv64(10)),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_txm_calc_gas_fee_cap",
    postcond=lambda e, r: z3.And(
        r.regs[0] == _sat_add64(e.regs[1], _sat_add64(e.regs[0], e.regs[0])),
        z3.UGE(r.regs[0], e.regs[1]),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_txm_base_fee_from_caps",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.LShR(_sat_sub64(e.regs[0], e.regs[1]), bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))

register_spec(ProofSpec(
    name="mako_txm_calc_blob_fee_cap",
    postcond=lambda e, r: z3.And(
        r.regs[0] == _sat_add64(e.regs[0], e.regs[0]),
        r.mem.eq_mem(e.mem),
    ),
))


def _post_thresh(e: SymState, r: SymState) -> z3.BoolRef:
    x = e.regs[0]
    return z3.And(
        z3.UGE(r.regs[0], x),
        z3.Implies(z3.ULT(x, bv64(_U64_MAX)), z3.UGT(r.regs[0], x)),
    )


register_spec(ProofSpec(
    name="mako_txm_calc_threshold",
    call_handler=_txm_call_handler,
    postcond=_post_thresh,
))


def _setup_uf(st: SymState) -> None:
    st.regions.append(MemRegion("out_pair", st.regs[5], bv64(16), writable=True))


def _post_uf(e: SymState, r: SymState) -> z3.BoolRef:
    tip = load_le(r.mem, e.regs[5] + bv64(0), 8)
    cap = load_le(r.mem, e.regs[5] + bv64(8), 8)
    return z3.And(
        z3.UGE(tip, e.regs[0]),
        z3.UGE(tip, e.regs[2]),
        z3.UGE(cap, tip),
        z3.UGE(cap, e.regs[1]),
    )


register_spec(ProofSpec(
    name="mako_txm_update_fees",
    setup=_setup_uf,
    call_handler=_txm_call_handler,
    postcond=_post_uf,
))


def _post_limits(e: SymState, r: SymState) -> z3.BoolRef:
    fee, sug, mult, thr = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    ceil = _sat_mul64(mult, sug)
    exp = z3.If(
        z3.ULT(sug, thr), bv64(0),
        z3.If(z3.UGT(fee, ceil), bv64(_ERR_OVERFLOW), bv64(0)),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_txm_check_limits", postcond=_post_limits))


# ======================== state.S (NonceState) ========================

def _setup_nc(st: SymState) -> None:
    st.regions.append(MemRegion("ns", st.regs[0], bv64(_NC_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_txm_nonce_init",
    setup=_setup_nc,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(24), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_txm_nonce_reset",
    setup=_setup_nc,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(0), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(16), 8)
        == load_le(e.mem, e.regs[0] + bv64(16), 8) + bv64(1),
        load_le(r.mem, e.regs[0] + bv64(24), 8) == load_le(e.mem, e.regs[0] + bv64(24), 8),
        load_le(r.mem, e.regs[0] + bv64(32), 8) == load_le(e.mem, e.regs[0] + bv64(32), 8),
    ),
))


def _inv_seed(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[9] == e.regs[0] + bv64(40),
        z3.ULE(st.regs[8], bv64(16)),
        z3.ULE(st.regs[10], st.regs[8]),
        z3.ULE(st.regs[11], st.regs[10]),
    )


register_spec(ProofSpec(
    name="mako_txm_nonce_seed",
    setup=_setup_nc,
    loops=(
        LoopInvariant(
            label=".Ltns_loop",
            invariant=_inv_seed,
            variant=lambda e, st: st.regs[8] - st.regs[10],
            havoc_regs=(10, 11, 12),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.ULE(load_le(r.mem, e.regs[0] + bv64(32), 8), bv64(16))),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


def _inv_ret_find(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[9] == e.regs[0] + bv64(40),
        z3.ULE(st.regs[8], bv64(16)),
        z3.ULE(st.regs[10], st.regs[8]),
    )


def _inv_ret_shift(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        st.regs[9] == e.regs[0] + bv64(40),
        z3.ULT(st.regs[8], bv64(16)),
        z3.ULE(st.regs[10], st.regs[8]),
        z3.ULE(st.regs[10], st.regs[11]),
        z3.ULE(st.regs[11], st.regs[8]),
    )


register_spec(ProofSpec(
    name="mako_txm_nonce_return",
    setup=_setup_nc,
    loops=(
        LoopInvariant(
            label=".Ltnr_find",
            invariant=_inv_ret_find,
            variant=lambda e, st: st.regs[8] - st.regs[10],
            havoc_regs=(10, 11),
            havoc_mem=False,
        ),
        LoopInvariant(
            label=".Ltnr_shift",
            invariant=_inv_ret_shift,
            variant=lambda e, st: st.regs[11] - st.regs[10],
            havoc_regs=(11, 12, 13),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(_ERR_FULL)),
))


def _setup_nc_alloc(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ns", st.regs[0], bv64(_NC_SIZE), writable=True),
        MemRegion("out", st.regs[1], bv64(8), writable=True),
    ])


def _inv_alloc_shift(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[9] == e.regs[0] + bv64(40),
        z3.UGE(st.regs[8], bv64(1)),
        z3.ULE(st.regs[8], bv64(16)),
        z3.UGE(st.regs[11], bv64(1)),
        z3.ULE(st.regs[11], st.regs[8]),
    )


register_spec(ProofSpec(
    name="mako_txm_nonce_alloc",
    setup=_setup_nc_alloc,
    loops=(
        LoopInvariant(
            label=".Ltna_shift",
            invariant=_inv_alloc_shift,
            variant=lambda e, st: st.regs[8] - st.regs[11],
            havoc_regs=(11, 12, 13),
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_NOT_FOUND),
        r.regs[0] == bv64(_ERR_OVERFLOW),
    ),
))


# ======================== state.S (SendState) ========================

def _setup_ss(st: SymState) -> None:
    st.regions.append(MemRegion("ss", st.regs[0], bv64(_SS_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_txm_send_init",
    setup=_setup_ss,
    postcond=lambda e, r: z3.If(
        e.regs[1] == bv64(0),
        r.regs[0] == bv64(_ERR_INVALID),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(0), 8) == e.regs[1],
            load_le(r.mem, e.regs[0] + bv64(8), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(48), 8) == bv64(0),
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_txm_send_on_ntl",
    setup=_setup_ss,
    postcond=lambda e, r: load_le(r.mem, e.regs[0] + bv64(16), 8)
    == _sat_add64(load_le(e.mem, e.regs[0] + bv64(16), 8), bv64(1)),
))


def _setup_ss_hash(st: SymState) -> None:
    st.regions.extend([
        MemRegion("ss", st.regs[0], bv64(_SS_SIZE), writable=True),
        MemRegion("h32", st.regs[1], bv64(32), writable=False),
    ])


def _inv_mined_find(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[9] == e.regs[0] + bv64(72),
        st.regs[8] == load_le(st.mem, e.regs[0] + bv64(48), 8),
        z3.ULE(st.regs[8], bv64(8)),
        z3.ULE(st.regs[10], st.regs[8]),
    )


register_spec(ProofSpec(
    name="mako_txm_send_tx_mined",
    setup=_setup_ss_hash,
    loops=(
        LoopInvariant(
            label=".Ltsm_find",
            invariant=_inv_mined_find,
            variant=lambda e, st: st.regs[8] - st.regs[10],
            havoc_regs=(2, 3, 4, 5, 10, 11),
            havoc_mem=False,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == bv64(0), z3.ULE(load_le(r.mem, e.regs[0] + bv64(48), 8), bv64(8))),
        r.regs[0] == bv64(_ERR_FULL),
    ),
))

register_spec(ProofSpec(
    name="mako_txm_send_tx_not_mined",
    setup=_setup_ss_hash,
    loops=(
        LoopInvariant(
            label=".Ltsn_find",
            invariant=_inv_mined_find,
            variant=lambda e, st: st.regs[8] - st.regs[10],
            havoc_regs=(2, 3, 4, 5, 10, 11),
            havoc_mem=False,
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(
            z3.And(r.regs[0] == bv64(1), load_le(r.mem, e.regs[0] + bv64(48), 8) == bv64(0)),
            load_le(r.mem, e.regs[0] + bv64(16), 8) == bv64(0),
        ),
    ),
))


def _setup_ss_ro(st: SymState) -> None:
    st.regions.append(MemRegion("ss", st.regs[0], bv64(_SS_SIZE), writable=False))


def _post_crit(e: SymState, r: SymState) -> z3.BoolRef:
    ss, now = e.regs[0], e.regs[1]
    thr = load_le(e.mem, ss + bv64(0), 8)
    pub = load_le(e.mem, ss + bv64(8), 8)
    ntl = load_le(e.mem, ss + bv64(16), 8)
    has_dl = load_le(e.mem, ss + bv64(32), 8)
    dl = load_le(e.mem, ss + bv64(40), 8)
    mlen = load_le(e.mem, ss + bv64(48), 8)
    exp = z3.If(
        mlen != bv64(0), bv64(0),
        z3.If(
            z3.And(pub == bv64(0), ntl != bv64(0)), bv64(1),
            z3.If(
                z3.UGE(ntl, thr), bv64(1),
                z3.If(
                    z3.And(pub == bv64(0), has_dl != bv64(0), z3.UGE(now, dl)),
                    bv64(2), bv64(0),
                ),
            ),
        ),
    )
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_txm_send_critical_err",
    setup=_setup_ss_ro,
    postcond=_post_crit,
))
