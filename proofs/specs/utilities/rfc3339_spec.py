"""Formal Z3 specifications for src/utilities/time/rfc3339.S (20 functions)."""

import z3
from spec_api import (
    LoopInvariant,
    MemRegion,
    ProofSpec,
    bv64,
    clobber_caller_saved,
    load_le,
    register_spec,
    store_le,
)

_OK = 0
_ERR_INVALID = (1 << 64) - 1
_ERR_OVERFLOW = (1 << 64) - 2
_ERR_BOUNDS = (1 << 64) - 4

_MAX_DAYS = 2932896
_MAX_SEC = 253402300799
_NS_PER_SEC = 1_000_000_000
_SEC_PER_DAY = 86400
_CIV_SIZE = 64

_B0 = 0x1000_0000
_B1 = 0x2000_0000
_B2 = 0x3000_0000
_B3 = 0x4000_0000


def _call_stub(st, target, obs):
    if target == "mako_rfc3339_divmod":
        x, d, rp = st.regs[0], st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"rdm_{len(obs)}")
        q = z3.BitVec(f"rdm_q_{len(obs)}", 64)
        rem = z3.BitVec(f"rdm_r_{len(obs)}", 64)
        ds = z3.simplify(d)
        d_val = ds.as_long() if z3.is_bv_value(ds) else None
        if d_val is not None and d_val > 0:
            max_q = ((1 << 64) - 1) // d_val
            st.path_conds.append(
                z3.And(
                    z3.ULT(rem, d),
                    z3.ULE(q, bv64(max_q)),
                    z3.ULE(q * d, x),
                    q * d + rem == x,
                )
            )
        else:
            st.path_conds.append(z3.And(z3.ULT(rem, d), z3.ULE(q, x)))
        st.mem = store_le(st.mem, rp, rem, 8)
        st.regs[0] = q
        return True
    if target == "mako_rfc3339_is_leap_year":
        clobber_caller_saved(st, f"rly_{len(obs)}")
        r = z3.BitVec(f"rly_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), r == bv64(1)))
        st.regs[0] = r
        return True
    if target == "mako_rfc3339_days_in_month":
        clobber_caller_saved(st, f"rdim_{len(obs)}")
        r = z3.BitVec(f"rdim_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(0), z3.And(z3.UGE(r, bv64(28)), z3.ULE(r, bv64(31)))))
        st.regs[0] = r
        return True
    if target == "mako_rfc3339_doe_to_ydoy":
        yp, dp = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"rdy_{len(obs)}")
        yoe = z3.BitVec(f"rdy_y_{len(obs)}", 64)
        doy = z3.BitVec(f"rdy_d_{len(obs)}", 64)
        st.path_conds.append(z3.And(z3.ULE(yoe, bv64(399)), z3.ULE(doy, bv64(365))))
        st.mem = store_le(st.mem, yp, yoe, 8)
        st.mem = store_le(st.mem, dp, doy, 8)
        return True
    if target == "mako_rfc3339_doy_to_md":
        mp, dp = st.regs[1], st.regs[2]
        clobber_caller_saved(st, f"rmd_{len(obs)}")
        m = z3.BitVec(f"rmd_m_{len(obs)}", 64)
        d = z3.BitVec(f"rmd_d_{len(obs)}", 64)
        st.path_conds.append(
            z3.And(
                z3.UGE(m, bv64(1)),
                z3.ULE(m, bv64(12)),
                z3.UGE(d, bv64(1)),
                z3.ULE(d, bv64(31)),
            )
        )
        st.mem = store_le(st.mem, mp, m, 8)
        st.mem = store_le(st.mem, dp, d, 8)
        return True
    if target == "mako_rfc3339_civil_from_days":
        yp, mp, dp = st.regs[1], st.regs[2], st.regs[3]
        clobber_caller_saved(st, f"rcfd_{len(obs)}")
        r = z3.BitVec(f"rcfd_r_{len(obs)}", 64)
        y = z3.BitVec(f"rcfd_y_{len(obs)}", 64)
        m = z3.BitVec(f"rcfd_m_{len(obs)}", 64)
        d = z3.BitVec(f"rcfd_d_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(
                    r == bv64(_OK),
                    z3.UGE(y, bv64(1970)),
                    z3.ULE(y, bv64(9999)),
                    z3.UGE(m, bv64(1)),
                    z3.ULE(m, bv64(12)),
                    z3.UGE(d, bv64(1)),
                    z3.ULE(d, bv64(31)),
                ),
                r == bv64(_ERR_OVERFLOW),
            )
        )
        st.mem = store_le(st.mem, yp, y, 8)
        st.mem = store_le(st.mem, mp, m, 8)
        st.mem = store_le(st.mem, dp, d, 8)
        st.regs[0] = r
        return True
    if target == "mako_rfc3339_days_from_civil":
        clobber_caller_saved(st, f"rdfc_{len(obs)}")
        r = z3.BitVec(f"rdfc_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(z3.ULE(r, bv64(_MAX_DAYS)), r == bv64(_ERR_INVALID)))
        st.regs[0] = r
        return True
    if target in ("mako_rfc3339_from_unix_sec", "mako_rfc3339_from_unix_ns"):
        outp = st.regs[2] if target == "mako_rfc3339_from_unix_sec" else st.regs[1]
        clobber_caller_saved(st, f"rfu_{len(obs)}")
        r = z3.BitVec(f"rfu_r_{len(obs)}", 64)
        y = z3.BitVec(f"rfu_y_{len(obs)}", 64)
        m = z3.BitVec(f"rfu_m_{len(obs)}", 64)
        d = z3.BitVec(f"rfu_d_{len(obs)}", 64)
        hh = z3.BitVec(f"rfu_h_{len(obs)}", 64)
        mm = z3.BitVec(f"rfu_mi_{len(obs)}", 64)
        ss = z3.BitVec(f"rfu_s_{len(obs)}", 64)
        ns = z3.BitVec(f"rfu_n_{len(obs)}", 64)
        wd = z3.BitVec(f"rfu_w_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(
                    r == bv64(_OK),
                    z3.UGE(y, bv64(1970)),
                    z3.ULE(y, bv64(9999)),
                    z3.UGE(m, bv64(1)),
                    z3.ULE(m, bv64(12)),
                    z3.UGE(d, bv64(1)),
                    z3.ULE(d, bv64(31)),
                    z3.ULT(hh, bv64(24)),
                    z3.ULT(mm, bv64(60)),
                    z3.ULT(ss, bv64(60)),
                    z3.ULT(ns, bv64(_NS_PER_SEC)),
                    z3.ULT(wd, bv64(7)),
                ),
                r == bv64(_ERR_OVERFLOW),
                r == bv64(_ERR_INVALID),
            )
        )
        st.mem = store_le(st.mem, outp + bv64(0), y, 8)
        st.mem = store_le(st.mem, outp + bv64(8), m, 8)
        st.mem = store_le(st.mem, outp + bv64(16), d, 8)
        st.mem = store_le(st.mem, outp + bv64(24), hh, 8)
        st.mem = store_le(st.mem, outp + bv64(32), mm, 8)
        st.mem = store_le(st.mem, outp + bv64(40), ss, 8)
        st.mem = store_le(st.mem, outp + bv64(48), ns, 8)
        st.mem = store_le(st.mem, outp + bv64(56), wd, 8)
        st.regs[0] = r
        return True
    if target == "mako_rfc3339_to_unix_sec":
        sp = st.regs[1]
        clobber_caller_saved(st, f"rtus_{len(obs)}")
        r = z3.BitVec(f"rtus_r_{len(obs)}", 64)
        sv = z3.BitVec(f"rtus_s_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(r == bv64(_OK), z3.ULE(sv, bv64(_MAX_SEC))),
                r == bv64(_ERR_INVALID),
            )
        )
        st.mem = store_le(st.mem, sp, sv, 8)
        st.regs[0] = r
        return True
    if target in ("mako_rfc3339_write_digits", "mako_rfc3339_format_core"):
        clobber_caller_saved(st, f"rwd_{len(obs)}")
        return True
    if target in ("mako_rfc3339_parse_digits", "mako_rfc3339_parse_frac_ns"):
        vp = st.regs[2]
        clobber_caller_saved(st, f"rpd_{len(obs)}")
        r = z3.BitVec(f"rpd_r_{len(obs)}", 64)
        v = z3.BitVec(f"rpd_v_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(r == bv64(_OK), z3.ULT(v, bv64(_NS_PER_SEC))),
                r == bv64(_ERR_INVALID),
            )
        )
        st.mem = store_le(st.mem, vp, v, 8)
        st.regs[0] = r
        return True
    if target == "mako_rfc3339_parse_tz":
        op = st.regs[2]
        clobber_caller_saved(st, f"rpt_{len(obs)}")
        r = z3.BitVec(f"rpt_r_{len(obs)}", 64)
        ov = z3.BitVec(f"rpt_o_{len(obs)}", 64)
        st.path_conds.append(
            z3.Or(
                z3.And(r == bv64(_OK), ov >= bv64((1 << 64) - 86340), ov <= bv64(86340)),
                r == bv64(_ERR_INVALID),
            )
        )
        st.mem = store_le(st.mem, op, ov, 8)
        st.regs[0] = r
        return True
    if target == "mako_rfc3339_parse_hms":
        clobber_caller_saved(st, f"rph_{len(obs)}")
        r = z3.BitVec(f"rph_r_{len(obs)}", 64)
        st.path_conds.append(z3.Or(r == bv64(_OK), r == bv64(_ERR_INVALID)))
        st.regs[0] = r
        return True
    return False


# 1. mako_rfc3339_divmod
register_spec(
    ProofSpec(
        name="mako_rfc3339_divmod",
        setup=lambda st: st.regions.append(MemRegion("rem_out", bv64(_B0), bv64(8), True)),
        precond=lambda st: z3.And(st.regs[1] != bv64(0), st.regs[2] == bv64(_B0)),
        postcond=lambda e, r: z3.And(
            r.regs[0] == z3.UDiv(e.regs[0], e.regs[1]),
            load_le(r.mem, e.regs[2], 8) == e.regs[0] - z3.UDiv(e.regs[0], e.regs[1]) * e.regs[1],
        ),
    )
)


# 2. mako_rfc3339_is_leap_year
register_spec(
    ProofSpec(
        name="mako_rfc3339_is_leap_year",
        precond=lambda st: z3.ULE(st.regs[0], bv64(9999)),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        call_handler=_call_stub,
    )
)


# 3. mako_rfc3339_days_in_month
register_spec(
    ProofSpec(
        name="mako_rfc3339_days_in_month",
        precond=lambda st: z3.ULE(st.regs[0], bv64(9999)),
        postcond=lambda e, r: z3.If(
            z3.And(z3.UGE(e.regs[1], bv64(1)), z3.ULE(e.regs[1], bv64(12))),
            z3.And(z3.UGE(r.regs[0], bv64(28)), z3.ULE(r.regs[0], bv64(31))),
            r.regs[0] == bv64(0),
        ),
        call_handler=_call_stub,
    )
)


# 4. mako_rfc3339_doe_to_ydoy
register_spec(
    ProofSpec(
        name="mako_rfc3339_doe_to_ydoy",
        setup=lambda st: (
            st.regions.append(MemRegion("yoe", bv64(_B0), bv64(8), True)),
            st.regions.append(MemRegion("doy", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            z3.ULE(st.regs[0], bv64(146096)),
            st.regs[1] == bv64(_B0),
            st.regs[2] == bv64(_B1),
        ),
        postcond=lambda e, r: z3.And(
            z3.ULE(load_le(r.mem, e.regs[1], 8), bv64(399)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(365)),
        ),
        call_handler=_call_stub,
    )
)


# 5. mako_rfc3339_doy_to_md
register_spec(
    ProofSpec(
        name="mako_rfc3339_doy_to_md",
        setup=lambda st: (
            st.regions.append(MemRegion("m", bv64(_B0), bv64(8), True)),
            st.regions.append(MemRegion("d", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            z3.ULE(st.regs[0], bv64(365)),
            st.regs[1] == bv64(_B0),
            st.regs[2] == bv64(_B1),
        ),
        postcond=lambda e, r: z3.And(
            z3.UGE(load_le(r.mem, e.regs[1], 8), bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[1], 8), bv64(12)),
            z3.UGE(load_le(r.mem, e.regs[2], 8), bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(31)),
        ),
        call_handler=_call_stub,
    )
)


# 6. mako_rfc3339_civil_from_days
register_spec(
    ProofSpec(
        name="mako_rfc3339_civil_from_days",
        setup=lambda st: (
            st.regions.append(MemRegion("y", bv64(_B0), bv64(8), True)),
            st.regions.append(MemRegion("m", bv64(_B1), bv64(8), True)),
            st.regions.append(MemRegion("d", bv64(_B2), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[1] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
        ),
        postcond=lambda e, r: z3.If(
            z3.ULE(e.regs[0], bv64(_MAX_DAYS)),
            z3.And(
                r.regs[0] == bv64(_OK),
                z3.UGE(load_le(r.mem, e.regs[2], 8), bv64(1)),
                z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(12)),
                z3.UGE(load_le(r.mem, e.regs[3], 8), bv64(1)),
                z3.ULE(load_le(r.mem, e.regs[3], 8), bv64(31)),
            ),
            r.regs[0] == bv64(_ERR_OVERFLOW),
        ),
        call_handler=_call_stub,
    )
)


# 7. mako_rfc3339_days_from_civil
register_spec(
    ProofSpec(
        name="mako_rfc3339_days_from_civil",
        postcond=lambda e, r: z3.Or(
            z3.ULE(r.regs[0], bv64(_MAX_DAYS)),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)


# 8. mako_rfc3339_from_unix_sec
register_spec(
    ProofSpec(
        name="mako_rfc3339_from_unix_sec",
        setup=lambda st: st.regions.append(MemRegion("out", bv64(_B0), bv64(_CIV_SIZE), True)),
        precond=lambda st: st.regs[2] == bv64(_B0),
        postcond=lambda e, r: z3.And(
            z3.Or(
                r.regs[0] == bv64(_OK),
                r.regs[0] == bv64(_ERR_OVERFLOW),
                r.regs[0] == bv64(_ERR_INVALID),
            ),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    z3.ULT(load_le(r.mem, e.regs[2] + bv64(24), 8), bv64(24)),
                    z3.ULT(load_le(r.mem, e.regs[2] + bv64(32), 8), bv64(60)),
                    z3.ULT(load_le(r.mem, e.regs[2] + bv64(40), 8), bv64(60)),
                    z3.ULT(load_le(r.mem, e.regs[2] + bv64(56), 8), bv64(7)),
                ),
            ),
        ),
        call_handler=_call_stub,
    )
)


# 9. mako_rfc3339_from_unix_ns
register_spec(
    ProofSpec(
        name="mako_rfc3339_from_unix_ns",
        setup=lambda st: st.regions.append(MemRegion("out", bv64(_B0), bv64(_CIV_SIZE), True)),
        precond=lambda st: st.regs[1] == bv64(_B0),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(_OK),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)


# 10. mako_rfc3339_to_unix_sec
register_spec(
    ProofSpec(
        name="mako_rfc3339_to_unix_sec",
        setup=lambda st: (
            st.regions.append(MemRegion("ct", bv64(_B0), bv64(_CIV_SIZE), False)),
            st.regions.append(MemRegion("sout", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.ULE(load_le(r.mem, e.regs[1], 8), bv64(_MAX_SEC)),
            ),
        ),
        call_handler=_call_stub,
    )
)


# 11. mako_rfc3339_write_digits
register_spec(
    ProofSpec(
        name="mako_rfc3339_write_digits",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), st.regs[2], True)),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            z3.UGE(st.regs[2], bv64(1)),
            z3.ULE(st.regs[2], bv64(9)),
        ),
        postcond=lambda e, r: z3.BoolVal(True),
        loops=(
            LoopInvariant(
                label=".Lrwd_loop",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(64),
                    st.regs[19] == e.regs[0],
                    z3.ULE(st.regs[21], e.regs[2]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                ),
                variant=lambda e, st: st.regs[21],
            ),
        ),
        call_handler=_call_stub,
    )
)


# 12. mako_rfc3339_format_core
register_spec(
    ProofSpec(
        name="mako_rfc3339_format_core",
        setup=lambda st: (
            st.regions.append(MemRegion("ct", bv64(_B0), bv64(_CIV_SIZE), False)),
            st.regions.append(MemRegion("dst", bv64(_B1), bv64(19), True)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.BoolVal(True),
        call_handler=_call_stub,
    )
)


# 13. mako_rfc3339_format_sec
register_spec(
    ProofSpec(
        name="mako_rfc3339_format_sec",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), st.regs[2], True)),
        precond=lambda st: z3.And(st.regs[1] == bv64(_B0), z3.ULE(st.regs[2], bv64(256))),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(20),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)


# 14. mako_rfc3339_format_ns
register_spec(
    ProofSpec(
        name="mako_rfc3339_format_ns",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), st.regs[2], True)),
        precond=lambda st: z3.And(st.regs[1] == bv64(_B0), z3.ULE(st.regs[2], bv64(256))),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(30),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)


# 15. mako_rfc3339_format_http_date
register_spec(
    ProofSpec(
        name="mako_rfc3339_format_http_date",
        setup=lambda st: st.regions.append(MemRegion("dst", bv64(_B0), st.regs[2], True)),
        precond=lambda st: z3.And(st.regs[1] == bv64(_B0), z3.ULE(st.regs[2], bv64(256))),
        postcond=lambda e, r: z3.Or(
            r.regs[0] == bv64(29),
            r.regs[0] == bv64(_ERR_BOUNDS),
            r.regs[0] == bv64(_ERR_OVERFLOW),
            r.regs[0] == bv64(_ERR_INVALID),
        ),
        call_handler=_call_stub,
    )
)


# 16. mako_rfc3339_parse_digits
register_spec(
    ProofSpec(
        name="mako_rfc3339_parse_digits",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("vout", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(16)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.ULT(load_le(r.mem, e.regs[2], 8), bv64(_NS_PER_SEC)),
            ),
        ),
        loops=(
            LoopInvariant(
                label=".Lrpd_loop",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.UGE(e.regs[1], bv64(1)),
                    z3.ULE(e.regs[1], bv64(9)),
                    z3.ULE(st.regs[4], e.regs[1]),
                    z3.If(
                        st.regs[4] == bv64(0),
                        st.regs[3] == bv64(0),
                        z3.If(
                            st.regs[4] == bv64(1),
                            z3.ULT(st.regs[3], bv64(10)),
                            z3.If(
                                st.regs[4] == bv64(2),
                                z3.ULT(st.regs[3], bv64(100)),
                                z3.If(
                                    st.regs[4] == bv64(3),
                                    z3.ULT(st.regs[3], bv64(1000)),
                                    z3.If(
                                        st.regs[4] == bv64(4),
                                        z3.ULT(st.regs[3], bv64(10_000)),
                                        z3.If(
                                            st.regs[4] == bv64(5),
                                            z3.ULT(st.regs[3], bv64(100_000)),
                                            z3.If(
                                                st.regs[4] == bv64(6),
                                                z3.ULT(st.regs[3], bv64(1_000_000)),
                                                z3.If(
                                                    st.regs[4] == bv64(7),
                                                    z3.ULT(st.regs[3], bv64(10_000_000)),
                                                    z3.If(
                                                        st.regs[4] == bv64(8),
                                                        z3.ULT(st.regs[3], bv64(100_000_000)),
                                                        z3.ULT(st.regs[3], bv64(_NS_PER_SEC)),
                                                    ),
                                                ),
                                            ),
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[4],
            ),
        ),
    )
)


def _pow10_bound(idx, acc):
    return z3.If(
        idx == bv64(0),
        acc == bv64(0),
        z3.If(
            idx == bv64(1),
            z3.ULT(acc, bv64(10)),
            z3.If(
                idx == bv64(2),
                z3.ULT(acc, bv64(100)),
                z3.If(
                    idx == bv64(3),
                    z3.ULT(acc, bv64(1000)),
                    z3.If(
                        idx == bv64(4),
                        z3.ULT(acc, bv64(10_000)),
                        z3.If(
                            idx == bv64(5),
                            z3.ULT(acc, bv64(100_000)),
                            z3.If(
                                idx == bv64(6),
                                z3.ULT(acc, bv64(1_000_000)),
                                z3.If(
                                    idx == bv64(7),
                                    z3.ULT(acc, bv64(10_000_000)),
                                    z3.If(
                                        idx == bv64(8),
                                        z3.ULT(acc, bv64(100_000_000)),
                                        z3.ULT(acc, bv64(_NS_PER_SEC)),
                                    ),
                                ),
                            ),
                        ),
                    ),
                ),
            ),
        ),
    )


# 17. mako_rfc3339_parse_frac_ns
register_spec(
    ProofSpec(
        name="mako_rfc3339_parse_frac_ns",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("nout", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(16)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.ULT(load_le(r.mem, e.regs[2], 8), bv64(_NS_PER_SEC)),
            ),
        ),
        loops=(
            LoopInvariant(
                label=".Lrpf_dig",
                invariant=lambda e, st: z3.And(
                    st.regs[0] == e.regs[0],
                    st.regs[1] == e.regs[1],
                    st.regs[2] == e.regs[2],
                    z3.UGE(e.regs[1], bv64(1)),
                    z3.ULE(e.regs[1], bv64(9)),
                    z3.ULE(st.regs[4], e.regs[1]),
                    _pow10_bound(st.regs[4], st.regs[3]),
                ),
                variant=lambda e, st: e.regs[1] - st.regs[4],
            ),
            LoopInvariant(
                label=".Lrpf_pad",
                invariant=lambda e, st: z3.And(
                    st.regs[2] == e.regs[2],
                    z3.ULE(st.regs[4], bv64(9)),
                    _pow10_bound(st.regs[4], st.regs[3]),
                ),
                variant=lambda e, st: bv64(9) - st.regs[4],
            ),
        ),
    )
)


# 18. mako_rfc3339_parse_tz
register_spec(
    ProofSpec(
        name="mako_rfc3339_parse_tz",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("oout", bv64(_B1), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            z3.ULE(st.regs[1], bv64(36)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    load_le(r.mem, e.regs[2], 8) >= bv64((1 << 64) - 86340),
                    load_le(r.mem, e.regs[2], 8) <= bv64(86340),
                ),
            ),
        ),
        call_handler=_call_stub,
    )
)


# 19. mako_rfc3339_parse_hms
register_spec(
    ProofSpec(
        name="mako_rfc3339_parse_hms",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), bv64(19), False)),
            st.regions.append(MemRegion("ct", bv64(_B1), bv64(_CIV_SIZE), True)),
        ),
        precond=lambda st: z3.And(st.regs[0] == bv64(_B0), st.regs[1] == bv64(_B1)),
        postcond=lambda e, r: z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
        call_handler=_call_stub,
    )
)


# 20. mako_rfc3339_parse
register_spec(
    ProofSpec(
        name="mako_rfc3339_parse",
        setup=lambda st: (
            st.regions.append(MemRegion("src", bv64(_B0), st.regs[1], False)),
            st.regions.append(MemRegion("sout", bv64(_B1), bv64(8), True)),
            st.regions.append(MemRegion("nout", bv64(_B2), bv64(8), True)),
        ),
        precond=lambda st: z3.And(
            st.regs[0] == bv64(_B0),
            st.regs[2] == bv64(_B1),
            st.regs[3] == bv64(_B2),
            z3.ULE(st.regs[1], bv64(64)),
        ),
        postcond=lambda e, r: z3.And(
            z3.Or(r.regs[0] == bv64(_OK), r.regs[0] == bv64(_ERR_INVALID)),
            z3.Implies(
                r.regs[0] == bv64(_OK),
                z3.And(
                    z3.ULE(load_le(r.mem, e.regs[2], 8), bv64(_MAX_SEC)),
                    z3.ULT(load_le(r.mem, e.regs[3], 8), bv64(_NS_PER_SEC)),
                ),
            ),
        ),
        loops=(
            LoopInvariant(
                label=".Lrp_fscan",
                havoc_sp=True,
                invariant=lambda e, st: z3.And(
                    st.sp == e.sp - bv64(144),
                    st.regs[19] == e.regs[0],
                    st.regs[20] == e.regs[1],
                    st.regs[21] == e.regs[2],
                    st.regs[22] == e.regs[3],
                    z3.UGE(e.regs[1], bv64(20)),
                    z3.ULE(e.regs[1], bv64(36)),
                    st.regs[23] == bv64(20),
                    st.regs[24] == bv64(0),
                    z3.UGE(st.regs[9], bv64(20)),
                    z3.ULE(st.regs[9], e.regs[1]),
                    load_le(st.mem, st.sp, 8) == e.regs[29],
                    load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                    load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                    load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                    load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                    load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                    load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                    load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                ),
                variant=lambda e, st: e.regs[1] - st.regs[9],
            ),
        ),
        call_handler=_call_stub,
    )
)
