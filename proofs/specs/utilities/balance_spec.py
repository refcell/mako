"""100% formal machine-code proofs for src/utilities/balance/balance.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

_ERR_BOUNDS = (1 << 64) - 4
_BAL_SIZE = 112
_MIN_POLL_NS = 1_000_000
_MAX_CAP = 1 << 40

_BAL_WEI = 24
_BAL_LOW_WEI = 56
_BAL_CRIT_WEI = 64
_BAL_HYST_WEI = 72
_BAL_POLL_NS = 80
_BAL_NEXT_POLL_NS = 88
_BAL_UPDATES = 96
_BAL_ALERT = 104

_ALERT_OK = 1
_ALERT_LOW = 2
_ALERT_CRIT = 3


def _sat_add64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    ext = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    return z3.If(z3.Extract(64, 64, ext) == z3.BitVecVal(1, 1), bv64((1 << 64) - 1), a + b)


def _bal_call_handler(st: SymState, target: str, _obligations) -> None:
    if target == "mako_bal_classify_u256":
        clobber_caller_saved(st, f"bcu_{st.steps}")
        rc = z3.BitVec(f"bcu_rc_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rc == bv64(_ALERT_OK), rc == bv64(_ALERT_LOW), rc == bv64(_ALERT_CRIT))
        )
        st.regs[0] = rc
        return
    if target == "mako_u64_to_dec":
        cap = st.regs[2]
        clobber_caller_saved(st, f"fud_{st.steps}")
        rc = z3.BitVec(f"fud_rc_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(z3.UGE(rc, bv64(1)), z3.ULE(rc, bv64(20)), z3.ULE(rc, cap)),
            rc == bv64(_ERR_BOUNDS),
        ))
        st.regs[0] = rc
        return
    if target == "mako_bal_write_frac6":
        cap = st.regs[2]
        clobber_caller_saved(st, f"bwf_{st.steps}")
        st.regs[0] = z3.If(z3.UGE(cap, bv64(7)), bv64(7), bv64(_ERR_BOUNDS))
        return
    if target == "mako_fmt_addr_0x":
        cap = st.regs[2]
        clobber_caller_saved(st, f"fa0_{st.steps}")
        st.regs[0] = z3.If(z3.UGE(cap, bv64(42)), bv64(42), bv64(_ERR_BOUNDS))
        return
    if target == "mako_json_w_init":
        w, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"jwi_{st.steps}")
        st.mem = store_le(st.mem, w + bv64(0), buf, 8)
        st.mem = store_le(st.mem, w + bv64(8), cap, 8)
        st.mem = store_le(st.mem, w + bv64(16), bv64(0), 8)
        return
    if target in ("mako_json_w_raw", "mako_json_w_u64"):
        w = st.regs[0]
        cap = load_le(st.mem, w + bv64(8), 8)
        old_len = load_le(st.mem, w + bv64(16), 8)
        clobber_caller_saved(st, f"jw_{st.steps}")
        rc = z3.BitVec(f"jw_rc_{st.steps}", 64)
        new_len = z3.BitVec(f"jw_len_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            z3.And(rc == bv64(0), z3.UGE(new_len, old_len), z3.ULE(new_len, cap)),
            z3.And(rc == bv64(_ERR_BOUNDS), new_len == old_len),
        ))
        st.mem = store_le(st.mem, w + bv64(16), new_len, 8)
        st.regs[0] = rc
        return
    raise AssertionError(f"unexpected call target in balance_spec: {target}")


# --- 1. mako_bal_init ---

def _setup_init(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mon", st.regs[0], bv64(_BAL_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ])


def _post_init(e: SymState, r: SymState) -> z3.BoolRef:
    m = e.regs[0]
    exp_poll = z3.If(z3.ULT(e.regs[2], bv64(_MIN_POLL_NS)), bv64(_MIN_POLL_NS), e.regs[2])
    exp_crit = z3.If(z3.UGT(e.regs[4], e.regs[3]), e.regs[3], e.regs[4])
    return z3.And(
        load_le(r.mem, m + bv64(_BAL_POLL_NS), 8) == exp_poll,
        load_le(r.mem, m + bv64(_BAL_LOW_WEI), 8) == e.regs[3],
        load_le(r.mem, m + bv64(_BAL_CRIT_WEI), 8) == exp_crit,
        load_le(r.mem, m + bv64(_BAL_HYST_WEI), 8) == e.regs[5],
        load_le(r.mem, m + bv64(_BAL_NEXT_POLL_NS), 8) == bv64(0),
        load_le(r.mem, m + bv64(_BAL_UPDATES), 8) == bv64(0),
        load_le(r.mem, m + bv64(_BAL_ALERT), 8) == bv64(0),
        load_le(r.mem, m + bv64(_BAL_WEI), 8) == bv64(0),
    )


register_spec(ProofSpec(name="mako_bal_init", setup=_setup_init, postcond=_post_init))


# --- 2. mako_bal_is_due ---

def _setup_mon_ro(st: SymState) -> None:
    st.regions.append(MemRegion("mon", st.regs[0], bv64(_BAL_SIZE), writable=False))


def _post_is_due(e: SymState, r: SymState) -> z3.BoolRef:
    m, now = e.regs[0], e.regs[1]
    upd = load_le(e.mem, m + bv64(_BAL_UPDATES), 8)
    nxt = load_le(e.mem, m + bv64(_BAL_NEXT_POLL_NS), 8)
    due = z3.Or(upd == bv64(0), z3.UGE(now, nxt))
    return z3.And(r.regs[0] == z3.If(due, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_bal_is_due", setup=_setup_mon_ro, postcond=_post_is_due))


# --- 3. mako_bal_classify_u256 ---

def _setup_classify(st: SymState) -> None:
    st.regions.append(MemRegion("wei4", st.regs[0], bv64(32), writable=False))


def _post_classify(e: SymState, r: SymState) -> z3.BoolRef:
    p = e.regs[0]
    w0 = load_le(e.mem, p + bv64(0), 8)
    w1 = load_le(e.mem, p + bv64(8), 8)
    w2 = load_le(e.mem, p + bv64(16), 8)
    w3 = load_le(e.mem, p + bv64(24), 8)
    low, crit, hyst, prev = e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    hi_nz = (w1 | w2 | w3) != bv64(0)
    is_crit = z3.And(
        z3.Not(hi_nz),
        z3.Or(
            z3.ULE(w0, crit),
            z3.And(prev == bv64(_ALERT_CRIT), z3.ULE(w0, _sat_add64(crit, hyst))),
        ),
    )
    is_low = z3.And(
        z3.Not(hi_nz),
        z3.Not(is_crit),
        z3.Or(
            z3.ULE(w0, low),
            z3.And(prev == bv64(_ALERT_LOW), z3.ULE(w0, _sat_add64(low, hyst))),
        ),
    )
    exp = z3.If(is_crit, bv64(_ALERT_CRIT), z3.If(is_low, bv64(_ALERT_LOW), bv64(_ALERT_OK)))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_bal_classify_u256",
    setup=_setup_classify,
    postcond=_post_classify,
))


# --- 4. mako_bal_record ---

def _setup_record(st: SymState) -> None:
    st.regions.extend([
        MemRegion("mon", st.regs[0], bv64(_BAL_SIZE), writable=True),
        MemRegion("wei4", st.regs[1], bv64(32), writable=False),
    ])


def _post_record(e: SymState, r: SymState) -> z3.BoolRef:
    m, w, now = e.regs[0], e.regs[1], e.regs[2]
    upd0 = load_le(e.mem, m + bv64(_BAL_UPDATES), 8)
    poll = load_le(e.mem, m + bv64(_BAL_POLL_NS), 8)
    return z3.And(
        z3.Or(
            r.regs[0] == bv64(_ALERT_OK),
            r.regs[0] == bv64(_ALERT_LOW),
            r.regs[0] == bv64(_ALERT_CRIT),
        ),
        load_le(r.mem, m + bv64(_BAL_ALERT), 8) == r.regs[0],
        load_le(r.mem, m + bv64(_BAL_UPDATES), 8) == _sat_add64(upd0, bv64(1)),
        load_le(r.mem, m + bv64(_BAL_NEXT_POLL_NS), 8) == _sat_add64(now, poll),
        load_le(r.mem, m + bv64(_BAL_WEI), 8) == load_le(e.mem, w, 8),
    )


register_spec(ProofSpec(
    name="mako_bal_record",
    setup=_setup_record,
    call_handler=_bal_call_handler,
    postcond=_post_record,
))


# --- 5. mako_bal_record_err ---

def _setup_mon_rw(st: SymState) -> None:
    st.regions.append(MemRegion("mon", st.regs[0], bv64(_BAL_SIZE), writable=True))


def _post_record_err(e: SymState, r: SymState) -> z3.BoolRef:
    m, now = e.regs[0], e.regs[1]
    poll = load_le(e.mem, m + bv64(_BAL_POLL_NS), 8)
    return z3.And(
        load_le(r.mem, m + bv64(_BAL_NEXT_POLL_NS), 8) == _sat_add64(now, poll),
        load_le(r.mem, m + bv64(_BAL_UPDATES), 8) == load_le(e.mem, m + bv64(_BAL_UPDATES), 8),
        load_le(r.mem, m + bv64(_BAL_ALERT), 8) == load_le(e.mem, m + bv64(_BAL_ALERT), 8),
    )


register_spec(ProofSpec(
    name="mako_bal_record_err",
    setup=_setup_mon_rw,
    postcond=_post_record_err,
))


# --- 6. mako_bal_wei_to_gwei ---

register_spec(ProofSpec(
    name="mako_bal_wei_to_gwei",
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.UDiv(e.regs[0], bv64(1_000_000_000)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 7. mako_bal_write_frac6 ---

def _setup_wf6(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_CAP)))
    st.regions.append(MemRegion("dst", st.regs[1], st.regs[2], writable=True))


def _post_wf6(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.If(
        z3.ULT(e.regs[2], bv64(7)),
        r.regs[0] == bv64(_ERR_BOUNDS),
        z3.And(
            r.regs[0] == bv64(7),
            load_le(r.mem, e.regs[1], 1) == z3.BitVecVal(ord("."), 8),
        ),
    )


register_spec(ProofSpec(name="mako_bal_write_frac6", setup=_setup_wf6, postcond=_post_wf6))


# --- 8. mako_bal_format_eth ---

def _setup_fmt_eth(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[2], bv64(_MAX_CAP)))
    st.regions.append(MemRegion("dst", st.regs[1], st.regs[2], writable=True))


register_spec(ProofSpec(
    name="mako_bal_format_eth",
    setup=_setup_fmt_eth,
    call_handler=_bal_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.And(z3.UGE(r.regs[0], bv64(8)), z3.ULE(r.regs[0], e.regs[2])),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))


# --- 9. mako_bal_format_rpc_req ---

def _setup_rpc(st: SymState) -> None:
    st.path_conds.append(z3.ULE(st.regs[3], bv64(_MAX_CAP)))
    st.regions.extend([
        MemRegion("mon", st.regs[0], bv64(_BAL_SIZE), writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


register_spec(ProofSpec(
    name="mako_bal_format_rpc_req",
    setup=_setup_rpc,
    call_handler=_bal_call_handler,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[3]),
        r.regs[0] == bv64(_ERR_BOUNDS),
    ),
))
