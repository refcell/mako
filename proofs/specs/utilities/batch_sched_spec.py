"""Formal Z3 specifications for src/utilities/rpc/batch_sched.S (14 functions)."""

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
)

_OK = 0
_ERR_INVALID = (1 << 64) - 1
_ERR_IO = (1 << 64) - 12
_ERR_NOT_FOUND = (1 << 64) - 13
_ERR_FULL = (1 << 64) - 14

_CB_CLOSED = 0
_CB_OPEN = 1
_CB_HALF_OPEN = 2
_MAX_COOLDOWN = 86400_000_000_000

_CB_STATE = 0
_CB_FAIL_THRESH = 8
_CB_SUCC_THRESH = 16
_CB_COOLDOWN = 24
_CB_HO_MAX = 32
_CB_FAIL_CNT = 40
_CB_SUCC_CNT = 48
_CB_HO_INFLIGHT = 56
_CB_OPENED_AT = 64
_CB_TRIPS = 72
_CB_SIZE = 80

_RSCH_SLOTS_N = 32
_PRIO_HIGH = 2
_ENT_SIZE = 40
_RSCH_NEXT_ID = 0
_RSCH_ACTIVE_CNT = 8
_RSCH_DEF_TO = 16
_RSCH_COMPLETED = 24
_RSCH_TIMED_OUT = 32
_RSCH_REJECTED = 40
_RSCH_LAST_RTT = 48
_RSCH_SLOTS = 64
_RSCH_SIZE = 1344

_B0 = 0x1000_0000
_B1 = 0x2000_0000
_B2 = 0x3000_0000
_B3 = 0x4000_0000


def _call_stub(st, target, obs):
    if target == "mako_io_clock_ns":
        clobber_caller_saved(st, f"clk_{len(obs)}")
        st.regs[0] = z3.BitVec(f"clk_ns_{len(obs)}", 64)
        return True
    if target == "mako_rcb_allow":
        clobber_caller_saved(st, f"cba_{len(obs)}")
        r = z3.BitVec(f"cba_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_rcb_record_failure":
        clobber_caller_saved(st, f"cbf_{len(obs)}")
        r = z3.BitVec(f"cbf_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(_CB_CLOSED), r == bv64(_CB_OPEN)))
        st.regs[0] = r
        return True
    if target == "mako_rsch_submit":
        clobber_caller_saved(st, f"sub_{len(obs)}")
        r = z3.BitVec(f"sub_r_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(r == bv64(_OK), r == bv64(_ERR_INVALID), r == bv64(_ERR_FULL))
        )
        st.regs[0] = r
        return True
    return False


# 1. mako_rcb_init(cb, fail_thresh, succ_thresh, cooldown_ns, half_open_max)
def _post_cb_init(e, r):
    valid = z3.And(
        e.regs[1] != bv64(0),
        e.regs[2] != bv64(0),
        e.regs[4] != bv64(0),
        z3.ULE(e.regs[3], bv64(_MAX_COOLDOWN)),
    )
    return z3.If(
        valid,
        z3.And(
            r.regs[0] == bv64(_OK),
            load_le(r.mem, e.regs[0] + bv64(_CB_STATE), 8) == bv64(_CB_CLOSED),
            load_le(r.mem, e.regs[0] + bv64(_CB_FAIL_THRESH), 8) == e.regs[1],
            load_le(r.mem, e.regs[0] + bv64(_CB_SUCC_THRESH), 8) == e.regs[2],
            load_le(r.mem, e.regs[0] + bv64(_CB_COOLDOWN), 8) == e.regs[3],
            load_le(r.mem, e.regs[0] + bv64(_CB_HO_MAX), 8) == e.regs[4],
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    )


register_spec(
    ProofSpec(
        name="mako_rcb_init",
        setup=lambda st: st.regions.append(MemRegion("cb", bv64(_B0), bv64(_CB_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=_post_cb_init,
    )
)


# 2. mako_rcb_allow(cb, now_ns)
def _post_cb_allow(e, r):
    cb, now = e.regs[0], e.regs[1]
    st0 = load_le(e.mem, cb + bv64(_CB_STATE), 8)
    opened = load_le(e.mem, cb + bv64(_CB_OPENED_AT), 8)
    cool = load_le(e.mem, cb + bv64(_CB_COOLDOWN), 8)
    ho_inf = load_le(e.mem, cb + bv64(_CB_HO_INFLIGHT), 8)
    ho_max = load_le(e.mem, cb + bv64(_CB_HO_MAX), 8)
    open_ready = z3.And(z3.UGE(now, opened), z3.UGE(now - opened, cool))
    expected = z3.If(
        st0 == bv64(_CB_CLOSED),
        bv64(1),
        z3.If(
            st0 == bv64(_CB_OPEN),
            z3.If(open_ready, bv64(1), bv64(0)),
            z3.If(
                st0 == bv64(_CB_HALF_OPEN),
                z3.If(z3.ULT(ho_inf, ho_max), bv64(1), bv64(0)),
                bv64(0),
            ),
        ),
    )
    return z3.And(
        r.regs[0] == expected,
        z3.Implies(
            z3.And(st0 == bv64(_CB_OPEN), open_ready),
            load_le(r.mem, cb + bv64(_CB_STATE), 8) == bv64(_CB_HALF_OPEN),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_rcb_allow",
        setup=lambda st: st.regions.append(MemRegion("cb", bv64(_B0), bv64(_CB_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=_post_cb_allow,
    )
)


# 3. mako_rcb_record_success(cb)
def _post_cb_success(e, r):
    cb = e.regs[0]
    st0 = load_le(e.mem, cb + bv64(_CB_STATE), 8)
    sc0 = load_le(e.mem, cb + bv64(_CB_SUCC_CNT), 8)
    sth = load_le(e.mem, cb + bv64(_CB_SUCC_THRESH), 8)
    sat_sc = z3.If(sc0 == bv64((1 << 64) - 1), sc0, sc0 + bv64(1))
    return z3.And(
        z3.Implies(st0 == bv64(_CB_CLOSED), r.regs[0] == bv64(_CB_CLOSED)),
        z3.Implies(
            st0 == bv64(_CB_HALF_OPEN),
            r.regs[0]
            == z3.If(z3.UGE(sat_sc, sth), bv64(_CB_CLOSED), bv64(_CB_HALF_OPEN)),
        ),
        z3.Implies(
            z3.And(st0 != bv64(_CB_CLOSED), st0 != bv64(_CB_HALF_OPEN)),
            r.regs[0] == st0,
        ),
    )


register_spec(
    ProofSpec(
        name="mako_rcb_record_success",
        setup=lambda st: st.regions.append(MemRegion("cb", bv64(_B0), bv64(_CB_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=_post_cb_success,
    )
)


# 4. mako_rcb_record_failure(cb, now_ns)
def _post_cb_failure(e, r):
    cb = e.regs[0]
    st0 = load_le(e.mem, cb + bv64(_CB_STATE), 8)
    fc0 = load_le(e.mem, cb + bv64(_CB_FAIL_CNT), 8)
    fth = load_le(e.mem, cb + bv64(_CB_FAIL_THRESH), 8)
    sat_fc = z3.If(fc0 == bv64((1 << 64) - 1), fc0, fc0 + bv64(1))
    return z3.And(
        z3.Implies(
            st0 == bv64(_CB_CLOSED),
            r.regs[0] == z3.If(z3.UGE(sat_fc, fth), bv64(_CB_OPEN), bv64(_CB_CLOSED)),
        ),
        z3.Implies(st0 != bv64(_CB_CLOSED), r.regs[0] == bv64(_CB_OPEN)),
    )


register_spec(
    ProofSpec(
        name="mako_rcb_record_failure",
        setup=lambda st: st.regions.append(MemRegion("cb", bv64(_B0), bv64(_CB_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=_post_cb_failure,
    )
)


# 5. mako_rcb_reset(cb)
register_spec(
    ProofSpec(
        name="mako_rcb_reset",
        setup=lambda st: st.regions.append(MemRegion("cb", bv64(_B0), bv64(_CB_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.And(
            load_le(r.mem, e.regs[0] + bv64(_CB_STATE), 8) == bv64(_CB_CLOSED),
            load_le(r.mem, e.regs[0] + bv64(_CB_FAIL_CNT), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(_CB_SUCC_CNT), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(_CB_HO_INFLIGHT), 8) == bv64(0),
            load_le(r.mem, e.regs[0] + bv64(_CB_TRIPS), 8)
            == load_le(e.mem, e.regs[0] + bv64(_CB_TRIPS), 8),
        ),
    )
)


# 6. mako_rcb_allow_vt(cb, vt)
register_spec(
    ProofSpec(
        name="mako_rcb_allow_vt",
        setup=lambda st: (
            st.regions.append(MemRegion("cb", bv64(_B0), bv64(_CB_SIZE), True)),
            st.regions.append(MemRegion("vt", bv64(_B1), bv64(64), False)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        call_handler=_call_stub,
    )
)


# 7. mako_rcb_record_failure_vt(cb, vt)
register_spec(
    ProofSpec(
        name="mako_rcb_record_failure_vt",
        setup=lambda st: (
            st.regions.append(MemRegion("cb", bv64(_B0), bv64(_CB_SIZE), True)),
            st.regions.append(MemRegion("vt", bv64(_B1), bv64(64), False)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_CB_CLOSED), r.regs[0] == bv64(_CB_OPEN)),
        call_handler=_call_stub,
    )
)


# 8. mako_rsch_init(sch, default_timeout_ns)
register_spec(
    ProofSpec(
        name="mako_rsch_init",
        setup=lambda st: st.regions.append(MemRegion("sch", bv64(_B0), bv64(_RSCH_SIZE), True)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.If(
            z3.And(e.regs[1] != bv64(0), z3.ULE(e.regs[1], bv64(_MAX_COOLDOWN))),
            z3.And(
                r.regs[0] == bv64(_OK),
                load_le(r.mem, e.regs[0] + bv64(_RSCH_NEXT_ID), 8) == bv64(1),
                load_le(r.mem, e.regs[0] + bv64(_RSCH_ACTIVE_CNT), 8) == bv64(0),
                load_le(r.mem, e.regs[0] + bv64(_RSCH_DEF_TO), 8) == e.regs[1],
            ),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        loops=(
            LoopInvariant(
                label=".Lrsi_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    e.regs[1] != bv64(0),
                    z3.ULE(e.regs[1], bv64(_MAX_COOLDOWN)),
                    z3.ULE(st.regs[5], bv64(_RSCH_SLOTS_N)),
                    st.regs[4] == e.regs[0] + bv64(_RSCH_SLOTS) + st.regs[5] * bv64(_ENT_SIZE),
                    load_le(st.mem, e.regs[0] + bv64(_RSCH_NEXT_ID), 8) == bv64(1),
                    load_le(st.mem, e.regs[0] + bv64(_RSCH_ACTIVE_CNT), 8) == bv64(0),
                    load_le(st.mem, e.regs[0] + bv64(_RSCH_DEF_TO), 8) == e.regs[1],
                ),
                variant=lambda e, st: bv64(_RSCH_SLOTS_N) - st.regs[5],
            ),
        ),
    )
)


# 9. mako_rsch_submit(sch, now_ns, timeout_ns, prio, req_id_out)
register_spec(
    ProofSpec(
        name="mako_rsch_submit",
        setup=lambda st: (
            st.regions.append(MemRegion("sch", bv64(_B0), bv64(_RSCH_SIZE), True)),
            st.regions.append(MemRegion("id_out", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[4] == bv64(_B1)),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_INVALID),
                r.regs[0] == bv64(_ERR_FULL),
            ),
            z3.Implies(z3.UGT(e.regs[3], bv64(_PRIO_HIGH)), r.regs[0] == bv64(_ERR_INVALID)),
        ),
        loops=(
            LoopInvariant(
                label=".Lrss_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[3] == e.regs[3],
                    st.regs[4] == e.regs[4],
                    z3.ULE(e.regs[3], bv64(_PRIO_HIGH)),
                    z3.ULE(st.regs[9], bv64(_RSCH_SLOTS_N)),
                    st.regs[8] == e.regs[0] + bv64(_RSCH_SLOTS) + st.regs[9] * bv64(_ENT_SIZE),
                ),
                variant=lambda e, st: bv64(_RSCH_SLOTS_N) - st.regs[9],
            ),
        ),
    )
)


# 10. mako_rsch_complete(sch, req_id, now_ns, rtt_ns_out)
register_spec(
    ProofSpec(
        name="mako_rsch_complete",
        setup=lambda st: (
            st.regions.append(MemRegion("sch", bv64(_B0), bv64(_RSCH_SIZE), True)),
            st.regions.append(MemRegion("rtt_out", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[3] == bv64(_B1)),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_INVALID),
                r.regs[0] == bv64(_ERR_NOT_FOUND),
            ),
            z3.Implies(e.regs[1] == bv64(0), r.regs[0] == bv64(_ERR_INVALID)),
        ),
        loops=(
            LoopInvariant(
                label=".Lrsc_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    e.regs[1] != bv64(0),
                    z3.ULE(st.regs[5], bv64(_RSCH_SLOTS_N)),
                    st.regs[4] == e.regs[0] + bv64(_RSCH_SLOTS) + st.regs[5] * bv64(_ENT_SIZE),
                ),
                variant=lambda e, st: bv64(_RSCH_SLOTS_N) - st.regs[5],
            ),
        ),
    )
)


# 11. mako_rsch_sweep_expired(sch, now_ns, expired_ids_out, cap)
register_spec(
    ProofSpec(
        name="mako_rsch_sweep_expired",
        setup=lambda st: (
            st.regions.append(MemRegion("sch", bv64(_B0), bv64(_RSCH_SIZE), True)),
            st.regions.append(MemRegion("exp_out", bv64(_B1), st.regs[3] * bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[3], bv64(64)),
        ),
        postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_RSCH_SLOTS_N)),
        loops=(
            LoopInvariant(
                label=".Lrse_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    st.regs[3] == e.regs[3],
                    z3.ULE(st.regs[5], bv64(_RSCH_SLOTS_N)),
                    z3.ULE(st.regs[6], st.regs[5]),
                    st.regs[4] == e.regs[0] + bv64(_RSCH_SLOTS) + st.regs[5] * bv64(_ENT_SIZE),
                ),
                variant=lambda e, st: bv64(_RSCH_SLOTS_N) - st.regs[5],
            ),
        ),
    )
)


# 12. mako_rsch_next_deadline_ns(sch, now_ns)
register_spec(
    ProofSpec(
        name="mako_rsch_next_deadline_ns",
        setup=lambda st: st.regions.append(MemRegion("sch", bv64(_B0), bv64(_RSCH_SIZE), False)),
        precond=lambda st: st.regs[0] == bv64(_B0),
        postcond=lambda e, r: z3.BoolVal(True),
        loops=(
            LoopInvariant(
                label=".Lrsd_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(st.regs[3], bv64(_RSCH_SLOTS_N)),
                    z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(1)),
                    st.regs[2] == e.regs[0] + bv64(_RSCH_SLOTS) + st.regs[3] * bv64(_ENT_SIZE),
                ),
                variant=lambda e, st: bv64(_RSCH_SLOTS_N) - st.regs[3],
            ),
        ),
    )
)


# 13. mako_rsch_pick_urgent(sch, req_id_out)
register_spec(
    ProofSpec(
        name="mako_rsch_pick_urgent",
        setup=lambda st: (
            st.regions.append(MemRegion("sch", bv64(_B0), bv64(_RSCH_SIZE), False)),
            st.regions.append(MemRegion("id_out", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_NOT_FOUND)),
        loops=(
            LoopInvariant(
                label=".Lrsp_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    z3.ULE(st.regs[3], bv64(_RSCH_SLOTS_N)),
                    z3.Or(st.regs[4] == bv64(0), st.regs[4] == bv64(1)),
                    st.regs[2] == e.regs[0] + bv64(_RSCH_SLOTS) + st.regs[3] * bv64(_ENT_SIZE),
                ),
                variant=lambda e, st: bv64(_RSCH_SLOTS_N) - st.regs[3],
            ),
        ),
    )
)


# 14. mako_rsch_dispatch_guarded(sch, cb, vt, timeout_ns, prio, req_id_out)
register_spec(
    ProofSpec(
        name="mako_rsch_dispatch_guarded",
        setup=lambda st: (
            st.regions.append(MemRegion("sch", bv64(_B0), bv64(_RSCH_SIZE), True)),
            st.regions.append(MemRegion("cb", bv64(_B1), bv64(_CB_SIZE), True)),
            st.regions.append(MemRegion("vt", bv64(_B2), bv64(64), False)),
            st.regions.append(MemRegion("id_out", bv64(_B3), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[1] == bv64(_B1),
            st.regs[2] == bv64(_B2),
            st.regs[5] == bv64(_B3),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_INVALID),
                r.regs[0] == bv64(_ERR_IO),
                r.regs[0] == bv64(_ERR_FULL),
            ),
            z3.Implies(z3.UGT(e.regs[4], bv64(_PRIO_HIGH)), r.regs[0] == bv64(_ERR_INVALID)),
        ),
        call_handler=_call_stub,
    )
)
