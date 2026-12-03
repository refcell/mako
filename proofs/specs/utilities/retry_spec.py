"""100% formal machine-code proofs for src/utilities/retry/retry.S."""

from __future__ import annotations

import z3
from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_U64_MAX = (1 << 64) - 1
_MIN_DELAY = 1_000_000
_DEF_INIT = 100_000_000
_DEF_MAX = 10_000_000_000
_ERR_BOUNDS = (1 << 64) - 4

_OFF_MAX_ATTEMPTS = 0
_OFF_INIT = 8
_OFF_MAX = 16
_OFF_CUR = 24
_OFF_ATTEMPT = 32
_OFF_JITTER = 40
_POLICY_SIZE = 48


def _load64(mem, addr: z3.BitVecRef) -> z3.BitVecRef:
    return load_le(mem, addr, 8)


def _u64_min(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.ULE(a, b), a, b)


def _u64_max(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.If(z3.UGE(a, b), a, b)


def _disjoint(
    a: z3.BitVecRef, la: z3.BitVecRef, b: z3.BitVecRef, lb: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + la, b), z3.ULE(b + lb, a))


def _in_data(addr: z3.BitVecRef, size: int) -> z3.BoolRef:
    return z3.And(z3.UGE(addr, bv64(0x10000)), z3.ULE(addr + bv64(size), bv64(1 << 48)))


def _sat_double_spec(val: z3.BitVecRef, cap: z3.BitVecRef) -> z3.BitVecRef:
    v128 = z3.ZeroExt(64, val)
    dbl128 = v128 + v128
    u64max128 = z3.BitVecVal(_U64_MAX, 128)
    sat = z3.If(z3.UGT(dbl128, u64max128), bv64(_U64_MAX), z3.Extract(63, 0, dbl128))
    return _u64_min(sat, cap)


def _retry_call_handler(st: SymState, target: str, _ret_pc: int) -> None:
    if target == "mako_retry_sat_double":
        val, cap = st.regs[0], st.regs[1]
        clobber_caller_saved(st, f"rsd_{st.steps}")
        st.regs[0] = _sat_double_spec(val, cap)
        return
    if target == "mako_retry_jitter":
        span = st.regs[0]
        clobber_caller_saved(st, f"rjt_{st.steps}")
        j = z3.BitVec(f"rjt_{st.steps}", 64)
        st.path_conds.append(z3.If(span == bv64(0), j == bv64(0), z3.ULT(j, span)))
        st.regs[0] = j
        return
    if target == "mako_retry_init":
        p, ma, ini, mx, jen = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        clobber_caller_saved(st, f"rinit_{st.steps}")
        norm_max = _u64_max(mx, bv64(_MIN_DELAY))
        norm_init = _u64_min(_u64_max(ini, bv64(_MIN_DELAY)), norm_max)
        jen_b = z3.If(jen != bv64(0), bv64(1), bv64(0))
        st.mem = store_le(st.mem, p + bv64(_OFF_MAX_ATTEMPTS), ma, 8)
        st.mem = store_le(st.mem, p + bv64(_OFF_INIT), norm_init, 8)
        st.mem = store_le(st.mem, p + bv64(_OFF_MAX), norm_max, 8)
        st.mem = store_le(st.mem, p + bv64(_OFF_CUR), norm_init, 8)
        st.mem = store_le(st.mem, p + bv64(_OFF_ATTEMPT), bv64(0), 8)
        st.mem = store_le(st.mem, p + bv64(_OFF_JITTER), jen_b, 8)
        return
    raise AssertionError(f"unexpected call {target}")


# 1. mako_retry_sat_double: exact 128-bit min(2*val, cap) with zero overflow wrap.
register_spec(ProofSpec(
    name="mako_retry_sat_double",
    postcond=lambda e, r: r.regs[0] == _sat_double_spec(e.regs[0], e.regs[1]),
))


# 2. mako_retry_jitter: 0 when span==0, strictly < span for ALL span > 0 and ALL rng.
register_spec(ProofSpec(
    name="mako_retry_jitter",
    postcond=lambda e, r: z3.If(
        e.regs[0] == bv64(0),
        r.regs[0] == bv64(0),
        z3.ULT(r.regs[0], e.regs[0]),
    ),
))


def _setup_policy_rw(st: SymState) -> None:
    st.path_conds.append(_in_data(st.regs[0], _POLICY_SIZE))
    st.regions.append(MemRegion("policy", st.regs[0], bv64(_POLICY_SIZE), writable=True))


def _setup_policy_ro(st: SymState) -> None:
    st.path_conds.append(_in_data(st.regs[0], _POLICY_SIZE))
    st.regions.append(MemRegion("policy", st.regs[0], bv64(_POLICY_SIZE), writable=False))


# 3. mako_retry_init: exact base/base normalization invariants on all 6 policy fields.
def _init_post(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    norm_max = _u64_max(e.regs[3], bv64(_MIN_DELAY))
    norm_init = _u64_min(_u64_max(e.regs[2], bv64(_MIN_DELAY)), norm_max)
    jen = z3.If(e.regs[4] != bv64(0), bv64(1), bv64(0))
    return z3.And(
        _load64(r.mem, p + bv64(_OFF_MAX_ATTEMPTS)) == e.regs[1],
        _load64(r.mem, p + bv64(_OFF_INIT)) == norm_init,
        _load64(r.mem, p + bv64(_OFF_MAX)) == norm_max,
        _load64(r.mem, p + bv64(_OFF_CUR)) == norm_init,
        _load64(r.mem, p + bv64(_OFF_ATTEMPT)) == bv64(0),
        _load64(r.mem, p + bv64(_OFF_JITTER)) == jen,
        z3.UGE(norm_max, bv64(_MIN_DELAY)),
        z3.UGE(norm_init, bv64(_MIN_DELAY)),
        z3.ULE(norm_init, norm_max),
    )


register_spec(ProofSpec(
    name="mako_retry_init",
    setup=_setup_policy_rw,
    postcond=_init_post,
))


# 4. mako_retry_init_default: sets exact Base defaults (5, 100ms, 10s, jitter=1).
register_spec(ProofSpec(
    name="mako_retry_init_default",
    setup=_setup_policy_rw,
    call_handler=_retry_call_handler,
    postcond=lambda e, r: z3.And(
        _load64(r.mem, e.regs[0] + bv64(_OFF_MAX_ATTEMPTS)) == bv64(5),
        _load64(r.mem, e.regs[0] + bv64(_OFF_INIT)) == bv64(_DEF_INIT),
        _load64(r.mem, e.regs[0] + bv64(_OFF_MAX)) == bv64(_DEF_MAX),
        _load64(r.mem, e.regs[0] + bv64(_OFF_CUR)) == bv64(_DEF_INIT),
        _load64(r.mem, e.regs[0] + bv64(_OFF_ATTEMPT)) == bv64(0),
        _load64(r.mem, e.regs[0] + bv64(_OFF_JITTER)) == bv64(1),
    ),
))


# 5. mako_retry_init_unbounded: sets max_attempts=UINT64_MAX with normalized bounds.
register_spec(ProofSpec(
    name="mako_retry_init_unbounded",
    setup=_setup_policy_rw,
    call_handler=_retry_call_handler,
    postcond=lambda e, r: z3.And(
        _load64(r.mem, e.regs[0] + bv64(_OFF_MAX_ATTEMPTS)) == bv64(_U64_MAX),
        _load64(r.mem, e.regs[0] + bv64(_OFF_ATTEMPT)) == bv64(0),
        z3.ULE(
            _load64(r.mem, e.regs[0] + bv64(_OFF_INIT)),
            _load64(r.mem, e.regs[0] + bv64(_OFF_MAX)),
        ),
    ),
))


# 6. mako_retry_reset: restores cur_delay = init_delay and attempt = 0.
register_spec(ProofSpec(
    name="mako_retry_reset",
    setup=_setup_policy_rw,
    postcond=lambda e, r: z3.And(
        _load64(r.mem, e.regs[0] + bv64(_OFF_CUR))
        == _load64(e.mem, e.regs[0] + bv64(_OFF_INIT)),
        _load64(r.mem, e.regs[0] + bv64(_OFF_ATTEMPT)) == bv64(0),
    ),
))


# 7. mako_retry_can_retry: returns 1 iff max_attempts == UINT64_MAX or attempt < max_attempts.
def _can_retry_post(e: SymState, r: SymState) -> z3.BoolRef:
    ma = _load64(e.mem, e.regs[0] + bv64(_OFF_MAX_ATTEMPTS))
    att = _load64(e.mem, e.regs[0] + bv64(_OFF_ATTEMPT))
    allowed = z3.Or(ma == bv64(_U64_MAX), z3.ULT(att, ma))
    return r.regs[0] == z3.If(allowed, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_retry_can_retry",
    setup=_setup_policy_ro,
    postcond=_can_retry_post,
))


# 8. mako_retry_next_delay_ns:
#    - Returns MAKO_ERR_BOUNDS iff bounded and attempt >= max_attempts (policy untouched).
#    - Otherwise returns MAKO_OK, writes delay in [min(cur,max), max], doubles cur capped
#      at max, and saturating-increments attempt.
def _setup_next_delay(st: SymState) -> None:
    p, out = st.regs[0], st.regs[2]
    st.path_conds.append(z3.And(
        _in_data(p, _POLICY_SIZE),
        _in_data(out, 8),
        _disjoint(p, bv64(_POLICY_SIZE), out, bv64(8)),
    ))
    st.regions.append(MemRegion("policy", p, bv64(_POLICY_SIZE), writable=True))
    st.regions.append(MemRegion("delay_out", out, bv64(8), writable=True))


def _next_delay_post(e: SymState, r: SymState) -> z3.BoolRef:
    p, out = e.regs[0], e.regs[2]
    ma = _load64(e.mem, p + bv64(_OFF_MAX_ATTEMPTS))
    att = _load64(e.mem, p + bv64(_OFF_ATTEMPT))
    cur = _load64(e.mem, p + bv64(_OFF_CUR))
    cap = _load64(e.mem, p + bv64(_OFF_MAX))
    exhausted = z3.And(ma != bv64(_U64_MAX), z3.UGE(att, ma))
    delay = _load64(r.mem, out)
    base_clamped = _u64_min(cur, cap)
    next_att = z3.If(att == bv64(_U64_MAX), bv64(_U64_MAX), att + bv64(1))
    return z3.If(
        exhausted,
        z3.And(
            r.regs[0] == bv64(_ERR_BOUNDS),
            _load64(r.mem, p + bv64(_OFF_ATTEMPT)) == att,
            _load64(r.mem, p + bv64(_OFF_CUR)) == cur,
        ),
        z3.And(
            r.regs[0] == bv64(0),
            z3.UGE(delay, base_clamped),
            z3.ULE(delay, cap),
            _load64(r.mem, p + bv64(_OFF_CUR)) == _sat_double_spec(cur, cap),
            _load64(r.mem, p + bv64(_OFF_ATTEMPT)) == next_att,
        ),
    )


register_spec(ProofSpec(
    name="mako_retry_next_delay_ns",
    setup=_setup_next_delay,
    call_handler=_retry_call_handler,
    postcond=_next_delay_post,
))
