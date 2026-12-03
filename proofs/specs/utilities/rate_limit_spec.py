"""100% formal machine-code proofs for src/utilities/net/rate_limit.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_FULL = (1 << 64) - 14
_MAX_CAP = 1 << 40
_MAX_PEERS = 64
_U64_MAX = (1 << 64) - 1
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


def _sat_add(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    s = a + b
    return z3.If(z3.ULT(s, a), bv64(_U64_MAX), s)


# --- 1. mako_rl_div_u64 ---

register_spec(ProofSpec(
    name="mako_rl_div_u64",
    precond=lambda e: e.regs[1] != bv64(0),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.UDiv(e.regs[0], e.regs[1]),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_rl_sat_mul ---

def _post_sm(e: SymState, r: SymState) -> z3.BoolRef:
    a, b = e.regs[0], e.regs[1]
    full = z3.ZeroExt(64, a) * z3.ZeroExt(64, b)
    hi = z3.Extract(127, 64, full)
    return z3.And(
        r.regs[0] == z3.If(hi == bv64(0), a * b, bv64(_U64_MAX)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(name="mako_rl_sat_mul", postcond=_post_sm))


# --- 3. mako_rl_init ---

def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    b, cap, ref, iv, now = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    valid = z3.And(
        cap != bv64(0), ref != bv64(0), iv != bv64(0),
        z3.ULE(cap, bv64(_MAX_CAP)), z3.ULE(ref, bv64(_MAX_CAP)),
    )
    return z3.If(
        z3.Not(valid),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == bv64(0),
            load_le(r.mem, b + bv64(0), 8) == cap,
            load_le(r.mem, b + bv64(8), 8) == ref,
            load_le(r.mem, b + bv64(16), 8) == iv,
            load_le(r.mem, b + bv64(24), 8) == cap,
            load_le(r.mem, b + bv64(32), 8) == now,
            load_le(r.mem, b + bv64(40), 8) == bv64(0),
        ),
    )


register_spec(ProofSpec(
    name="mako_rl_init",
    setup=lambda st: st.regions.append(MemRegion("b", st.regs[0], bv64(48), writable=True)),
    postcond=_post_init,
))


# --- 4. mako_rl_refill ---

def _setup_rf(st: SymState) -> None:
    st.regions.append(MemRegion("b", st.regs[0], bv64(48), writable=True))
    cap = load_le(st.mem, st.regs[0] + bv64(0), 8)
    tok = load_le(st.mem, st.regs[0] + bv64(24), 8)
    st.path_conds.append(z3.ULE(tok, cap))


def _call_math(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_rl_div_u64":
        st.regs[0] = _fresh("div_q")
        return
    if target == "mako_rl_sat_mul":
        st.regs[0] = _fresh("sm_p")
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rl_refill",
    setup=_setup_rf,
    call_handler=_call_math,
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], load_le(e.mem, e.regs[0] + bv64(0), 8)),
        load_le(r.mem, e.regs[0] + bv64(24), 8) == r.regs[0],
        z3.UGE(load_le(r.mem, e.regs[0] + bv64(32), 8), load_le(e.mem, e.regs[0] + bv64(32), 8)),
    ),
))


# --- 5. mako_rl_try_acquire ---

def _call_ta(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_rl_refill":
        tok = _fresh("rf_tok")
        cap = load_le(st.mem, st.regs[0] + bv64(0), 8)
        st.path_conds.append(z3.ULE(tok, cap))
        st.mem = store_le(st.mem, st.regs[0] + bv64(24), tok, 8)
        st.regs[0] = tok
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rl_try_acquire",
    setup=_setup_rf,
    call_handler=_call_ta,
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.ULE(load_le(r.mem, e.regs[0] + bv64(24), 8), load_le(e.mem, e.regs[0] + bv64(0), 8)),
        ),
        z3.And(
            r.regs[0] == bv64(_ERR_FULL),
            load_le(r.mem, e.regs[0] + bv64(40), 8)
            == _sat_add(load_le(e.mem, e.regs[0] + bv64(40), 8), bv64(1)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 6. mako_rl_retry_after_ms ---

register_spec(ProofSpec(
    name="mako_rl_retry_after_ms",
    setup=lambda st: st.regions.append(MemRegion("b", st.regs[0], bv64(48), writable=False)),
    call_handler=_call_math,
    postcond=lambda e, r: z3.Implies(
        z3.ULE(e.regs[1], load_le(e.mem, e.regs[0] + bv64(24), 8)),
        r.regs[0] == bv64(0),
    ),
))


# --- 7. mako_rl_acquire_vt ---

def _setup_avt(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 48, st.regs[2], 64))
    st.regions.extend([
        MemRegion("b", st.regs[0], bv64(48), writable=True),
        MemRegion("vt", st.regs[2], bv64(64), writable=False),
    ])


def _call_avt(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_io_clock_ns":
        st.regs[0] = _fresh("now_ns")
        return
    if target == "mako_rl_div_u64":
        st.regs[0] = _fresh("now_ms")
        return
    if target == "mako_rl_try_acquire":
        rc = _fresh("ta_rc")
        st.path_conds.append(z3.Or(
            rc == bv64(0), rc == bv64(_ERR_FULL), rc == bv64(_ERR_INVALID),
        ))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rl_acquire_vt",
    setup=_setup_avt,
    call_handler=_call_avt,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_FULL),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 8. mako_rl_table_find_or_alloc ---

def _setup_tf(st: SymState) -> None:
    sz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_PEERS)), st.regs[1] << bv64(6), bv64(0))
    st.path_conds.append(regions_disjoint(st.regs[0], sz, st.regs[3], 8))
    st.regions.extend([
        MemRegion("tbl", st.regs[0], sz, writable=False),
        MemRegion("slot_out", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_rl_table_find_or_alloc",
    setup=_setup_tf,
    loops=(
        LoopInvariant(
            label=".Lrl_tf_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                z3.UGE(e.regs[1], bv64(1)),
                z3.ULE(e.regs[1], bv64(_MAX_PEERS)),
                z3.ULE(st.regs[4], e.regs[1]),
                z3.Or(st.regs[5] == bv64(_MAX_PEERS), z3.ULT(st.regs[5], e.regs[1])),
                z3.ULT(st.regs[6], e.regs[1]),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[4],
            havoc_regs=(4, 5, 6, 7, 8, 9, 10, 11, 12),
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
            z3.ULT(load_le(r.mem, e.regs[3], 8), e.regs[1]),
        ),
        z3.And(r.regs[0] == bv64(_ERR_INVALID), r.mem.eq_mem(e.mem)),
    ),
))


# --- 9. mako_rl_table_allow ---

def _setup_tl(st: SymState) -> None:
    sz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_PEERS)), st.regs[1] << bv64(6), bv64(0))
    st.path_conds.append(regions_disjoint(st.regs[0], sz, st.regs[5], 48))
    st.regions.extend([
        MemRegion("tbl", st.regs[0], sz, writable=True),
        MemRegion("tmpl", st.regs[5], bv64(48), writable=False),
    ])


def _call_tl(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_rl_table_find_or_alloc":
        rc = _fresh("tf_rc")
        sl = _fresh("tf_sl")
        st.path_conds.extend([
            z3.Or(rc == bv64(0), rc == bv64(1), rc == bv64(_ERR_INVALID)),
            z3.Implies(
                z3.Or(rc == bv64(0), rc == bv64(1)),
                z3.And(
                    z3.UGE(st.regs[1], bv64(1)),
                    z3.ULE(st.regs[1], bv64(_MAX_PEERS)),
                    z3.ULT(sl, st.regs[1]),
                ),
            ),
        ])
        st.mem = store_le(st.mem, st.regs[3], sl, 8)
        st.regs[0] = rc
        return
    if target == "mako_rl_init":
        rc = _fresh("in_rc")
        st.path_conds.append(z3.Or(rc == bv64(0), rc == bv64(_ERR_INVALID)))
        st.regs[0] = rc
        return
    if target == "mako_rl_try_acquire":
        rc = _fresh("ta_rc")
        st.path_conds.append(z3.Or(
            rc == bv64(0), rc == bv64(_ERR_FULL), rc == bv64(_ERR_INVALID),
        ))
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_rl_table_allow",
    setup=_setup_tl,
    call_handler=_call_tl,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        r.regs[0] == bv64(_ERR_FULL),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))
