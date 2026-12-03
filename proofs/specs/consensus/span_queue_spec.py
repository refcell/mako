"""Formal verification specs for src/consensus/derive/span_queue.S (12 functions)."""

from __future__ import annotations

from typing import List, Tuple

import z3

from aarch64_sem import (
    MemRegion,
    SymState,
    bv64,
    check_mem_access,
    load_le,
)
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_BINFO_SIZE = 80
_L2BINFO_SIZE = 128
_RCFG_SIZE = 320
_SBATCH_SIZE = 96
_SPAN_SIZE = 112
_MAX_L1 = 4096
_MAX_BLOCKS = 10_000_000

_FORK_ACT = z3.Function(
    "spanq_fork_active", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BoolSort()
)
_MAX_DRIFT = z3.Function(
    "spanq_max_drift", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_HASH20_EQ = z3.Function(
    "spanq_hash20_eq", z3.BitVecSort(64), z3.BitVecSort(64), z3.BoolSort()
)
_ORG_HASH20_EQ = z3.Function(
    "spanq_org_hash20_eq",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BoolSort(),
)
_ORG_TS = z3.Function(
    "spanq_org_ts", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_CHECK_DRIFT = z3.Function(
    "spanq_check_drift",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_FIND_ORG = z3.Function(
    "spanq_find_org",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_CHECK_TIMING = z3.Function(
    "spanq_check_timing",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_CHECK_TIMING_TS = z3.Function(
    "spanq_check_timing_ts",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_CHK_TS_OK = z3.Function(
    "spanq_chk_ts_ok", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BoolSort()
)
_CHK_TS_VAL = z3.Function(
    "spanq_chk_ts_val", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_CALC_PNUM_OK = z3.Function(
    "spanq_calc_pnum_ok",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BoolSort(),
)
_CALC_PNUM_VAL = z3.Function(
    "spanq_calc_pnum_val",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_SB_HASH_W0 = z3.Function(
    "spanq_sb_h0", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_BORG_OK = z3.Function(
    "spanq_borg_ok",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BoolSort(),
)
_BORG_TS = z3.Function(
    "spanq_borg_ts",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
)
_CHK_WIN_OK = z3.Function(
    "spanq_chk_win_ok",
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BitVecSort(64),
    z3.BoolSort(),
)


def _disjoint(a: z3.BitVecRef, sa: z3.BitVecRef, b: z3.BitVecRef, sb: z3.BitVecRef) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a + sa, a),
        z3.UGE(b + sb, b),
        z3.Or(z3.ULE(a + sa, b), z3.ULE(b + sb, a)),
    )


def _no_wrap(base: z3.BitVecRef, size: z3.BitVecRef) -> z3.BoolRef:
    return z3.UGE(base + size, base)


def _l1_bytes(cnt: z3.BitVecRef) -> z3.BitVecRef:
    return (cnt << bv64(6)) + (cnt << bv64(4))


def _sq_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rollup_fork_active":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"fk_0x{st.pc:x}")
        act = _FORK_ACT(st.regs[0], st.regs[1], st.regs[2])
        clobber_caller_saved(st, f"fk_{st.steps}")
        st.regs[0] = z3.If(act, bv64(1), bv64(0))
        return

    if target == "mako_rollup_max_seq_drift":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"md_0x{st.pc:x}")
        res = _MAX_DRIFT(st.regs[0], st.regs[1])
        clobber_caller_saved(st, f"md_{st.steps}")
        st.regs[0] = res
        return

    if target == "mako_span_check_hash20":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"h20a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"h20b_0x{st.pc:x}")
        eq = _HASH20_EQ(st.regs[0], st.regs[1])
        clobber_caller_saved(st, f"h20_{st.steps}")
        st.regs[0] = z3.If(eq, bv64(1), bv64(0))
        return

    if target == "mako_span_origin_ts":
        l1s, idx = st.regs[0], st.regs[1]
        off = (idx << bv64(6)) + (idx << bv64(4))
        check_mem_access(st, l1s + off, _BINFO_SIZE, False, obligations, f"ots_0x{st.pc:x}")
        ts = _ORG_TS(l1s, idx)
        clobber_caller_saved(st, f"ots_{st.steps}")
        st.regs[0] = ts
        return

    if target == "mako_span_check_origin_hash20":
        chk, l1s, idx = st.regs[0], st.regs[1], st.regs[2]
        off = (idx << bv64(6)) + (idx << bv64(4))
        check_mem_access(st, chk, 20, False, obligations, f"oh20a_0x{st.pc:x}")
        check_mem_access(st, l1s + off, _BINFO_SIZE, False, obligations, f"oh20b_0x{st.pc:x}")
        eq = _ORG_HASH20_EQ(chk, l1s, idx)
        clobber_caller_saved(st, f"oh20_{st.steps}")
        st.regs[0] = z3.If(eq, bv64(1), bv64(0))
        return

    if target == "mako_span_copy_origin_sb":
        out_sb, l1s, idx, ep, bts = (
            st.regs[0],
            st.regs[1],
            st.regs[2],
            st.regs[3],
            st.regs[4],
        )
        off = (idx << bv64(6)) + (idx << bv64(4))
        check_mem_access(st, out_sb, _SBATCH_SIZE, True, obligations, f"csbo_0x{st.pc:x}")
        check_mem_access(st, l1s + off, _BINFO_SIZE, False, obligations, f"csbi_0x{st.pc:x}")
        st.mem = st.mem.store(out_sb, bv64(0), 8)
        st.mem = st.mem.store(out_sb + bv64(32), _SB_HASH_W0(l1s, idx), 8)
        st.mem = st.mem.store(out_sb + bv64(64), ep, 8)
        st.mem = st.mem.store(out_sb + bv64(72), bts, 8)
        st.mem = st.mem.store(out_sb + bv64(80), bv64(0), 8)
        st.mem = st.mem.store(out_sb + bv64(88), bv64(0), 8)
        clobber_caller_saved(st, f"csb_{st.steps}")
        return

    if target == "mako_span_find_origin_idx":
        l1s, cnt, start, tgt = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        idx = _FIND_ORG(l1s, cnt, start, tgt)
        st.path_conds.append(
            z3.Or(
                idx == bv64(-13),
                z3.And(z3.UGE(idx, start), z3.ULT(idx, cnt)),
            )
        )
        clobber_caller_saved(st, f"fo_{st.steps}")
        st.regs[0] = idx
        return

    if target == "mako_span_checked_ts":
        base_ts, count, bt = st.regs[0], st.regs[1], st.regs[2]
        ok = _CHK_TS_OK(base_ts, count, bt)
        val = _CHK_TS_VAL(base_ts, count, bt)
        clobber_caller_saved(st, f"cts_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-2))
        st.regs[1] = z3.If(ok, val, bv64(0))
        return

    if target == "mako_span_calc_parent_num":
        start_ts, snum, sts, bt = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        ok = _CALC_PNUM_OK(start_ts, snum, sts, bt)
        val = _CALC_PNUM_VAL(start_ts, snum, sts, bt)
        clobber_caller_saved(st, f"pn_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(-1))
        st.regs[1] = z3.If(ok, val, bv64(0))
        return

    if target == "mako_span_batch_origin_ts":
        l1s, cnt, sep = st.regs[0], st.regs[1], st.regs[2]
        ok = _BORG_OK(l1s, cnt, sep)
        ts = _BORG_TS(l1s, cnt, sep)
        clobber_caller_saved(st, f"bo_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(0), bv64(2))
        st.regs[1] = z3.If(ok, ts, bv64(0))
        return

    if target == "mako_span_check_window":
        sep, sws, incl, pl1 = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        ok = _CHK_WIN_OK(sep, sws, incl, pl1)
        clobber_caller_saved(st, f"cw_{st.steps}")
        st.regs[0] = z3.If(ok, bv64(1), bv64(0))
        return

    if target == "mako_span_check_timing":
        span, cfg, safe, incl = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, span, _SPAN_SIZE, False, obligations, f"ts_0x{st.pc:x}")
        check_mem_access(st, cfg, _RCFG_SIZE, False, obligations, f"tc_0x{st.pc:x}")
        check_mem_access(st, safe, _L2BINFO_SIZE, False, obligations, f"th_0x{st.pc:x}")
        check_mem_access(st, incl, _BINFO_SIZE, False, obligations, f"ti_0x{st.pc:x}")
        v = _CHECK_TIMING(span, cfg, safe, incl)
        ts = _CHECK_TIMING_TS(span, cfg, safe, incl)
        st.path_conds.append(z3.ULE(v, bv64(4)))
        clobber_caller_saved(st, f"tim_{st.steps}")
        st.regs[0] = v
        st.regs[1] = ts
        return

    if target == "mako_batch_check_drift":
        bts, tlen, same_ep, org, l1s, cnt, mdrift = (
            st.regs[0],
            st.regs[1],
            st.regs[2],
            st.regs[3],
            st.regs[4],
            st.regs[5],
            st.regs[6],
        )
        check_mem_access(st, org, _BINFO_SIZE, False, obligations, f"cd_0x{st.pc:x}")
        v = _CHECK_DRIFT(bts, tlen, same_ep, org, l1s, cnt, mdrift)
        st.path_conds.append(z3.ULE(v, bv64(2)))
        clobber_caller_saved(st, f"cd_{st.steps}")
        st.regs[0] = v
        return

    raise AssertionError(f"unhandled call target: {target}")


# 1. mako_span_check_hash20
def _setup_h20(st: SymState) -> None:
    st.regions.extend([
        MemRegion("chk", st.regs[0], bv64(20), writable=False),
        MemRegion("h32", st.regs[1], bv64(32), writable=False),
    ])


def _post_h20(e: SymState, r: SymState) -> z3.BoolRef:
    chk, h32 = e.regs[0], e.regs[1]
    eq = z3.And(
        load_le(e.mem, chk, 8) == load_le(e.mem, h32, 8),
        load_le(e.mem, chk + bv64(8), 8) == load_le(e.mem, h32 + bv64(8), 8),
        load_le(e.mem, chk + bv64(16), 4) == load_le(e.mem, h32 + bv64(16), 4),
    )
    return z3.And(r.regs[0] == z3.If(eq, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


# 2. mako_span_origin_ts
def _setup_org_ts(st: SymState) -> None:
    l1s, idx = st.regs[0], st.regs[1]
    sz = _l1_bytes(idx + bv64(1))
    st.regions.append(MemRegion("l1s", l1s, sz, writable=False))
    st.path_conds.extend([z3.ULT(idx, bv64(_MAX_L1)), _no_wrap(l1s, sz)])


def _post_org_ts(e: SymState, r: SymState) -> z3.BoolRef:
    l1s, idx = e.regs[0], e.regs[1]
    off = (idx << bv64(6)) + (idx << bv64(4))
    return z3.And(r.regs[0] == load_le(e.mem, l1s + off + bv64(72), 8), r.mem.eq_mem(e.mem))


# 3. mako_span_check_origin_hash20
def _setup_org_h20(st: SymState) -> None:
    chk, l1s, idx = st.regs[0], st.regs[1], st.regs[2]
    sz = _l1_bytes(idx + bv64(1))
    st.regions.extend([
        MemRegion("chk", chk, bv64(20), writable=False),
        MemRegion("l1s", l1s, sz, writable=False),
    ])
    st.path_conds.extend([z3.ULT(idx, bv64(_MAX_L1)), _no_wrap(l1s, sz)])


def _post_org_h20(e: SymState, r: SymState) -> z3.BoolRef:
    chk, l1s, idx = e.regs[0], e.regs[1], e.regs[2]
    org = l1s + (idx << bv64(6)) + (idx << bv64(4))
    eq = z3.And(
        load_le(e.mem, chk, 8) == load_le(e.mem, org, 8),
        load_le(e.mem, chk + bv64(8), 8) == load_le(e.mem, org + bv64(8), 8),
        load_le(e.mem, chk + bv64(16), 4) == load_le(e.mem, org + bv64(16), 4),
    )
    return z3.And(r.regs[0] == z3.If(eq, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


# 4. mako_span_copy_origin_sb
def _setup_copy_sb(st: SymState) -> None:
    out_sb, l1s, idx = st.regs[0], st.regs[1], st.regs[2]
    sz = _l1_bytes(idx + bv64(1))
    st.regions.extend([
        MemRegion("out_sb", out_sb, bv64(_SBATCH_SIZE), writable=True),
        MemRegion("l1s", l1s, sz, writable=False),
    ])
    st.path_conds.extend([
        z3.ULT(idx, bv64(_MAX_L1)),
        _no_wrap(l1s, sz),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), l1s, sz),
    ])


def _post_copy_sb(e: SymState, r: SymState) -> z3.BoolRef:
    out_sb, l1s, idx, ep, bts = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    org = l1s + (idx << bv64(6)) + (idx << bv64(4))
    return z3.And(
        load_le(r.mem, out_sb, 8) == bv64(0),
        load_le(r.mem, out_sb + bv64(8), 8) == bv64(0),
        load_le(r.mem, out_sb + bv64(16), 8) == bv64(0),
        load_le(r.mem, out_sb + bv64(24), 8) == bv64(0),
        load_le(r.mem, out_sb + bv64(32), 8) == load_le(e.mem, org, 8),
        load_le(r.mem, out_sb + bv64(40), 8) == load_le(e.mem, org + bv64(8), 8),
        load_le(r.mem, out_sb + bv64(48), 8) == load_le(e.mem, org + bv64(16), 8),
        load_le(r.mem, out_sb + bv64(56), 8) == load_le(e.mem, org + bv64(24), 8),
        load_le(r.mem, out_sb + bv64(64), 8) == ep,
        load_le(r.mem, out_sb + bv64(72), 8) == bts,
        load_le(r.mem, out_sb + bv64(80), 8) == bv64(0),
        load_le(r.mem, out_sb + bv64(88), 8) == bv64(0),
    )


# 5. mako_span_find_origin_idx
def _setup_find_org(st: SymState) -> None:
    st.regions.append(MemRegion("l1s", st.regs[0], _l1_bytes(st.regs[1]), writable=False))
    st.path_conds.extend([
        z3.ULE(st.regs[1], bv64(_MAX_L1)),
        _no_wrap(st.regs[0], _l1_bytes(st.regs[1])),
    ])


def _inv_find_org(e: SymState, s: SymState) -> z3.BoolRef:
    return z3.And(
        s.regs[0] == e.regs[0],
        s.regs[1] == e.regs[1],
        s.regs[3] == e.regs[3],
        s.sp == e.sp,
        s.mem.eq_mem(e.mem),
        z3.UGE(s.regs[4], e.regs[2]),
        z3.Or(z3.ULE(s.regs[4], s.regs[1]), s.regs[4] == e.regs[2]),
    )


def _var_find_org(_e: SymState, s: SymState) -> z3.BitVecRef:
    return z3.If(z3.UGT(s.regs[1], s.regs[4]), s.regs[1] - s.regs[4], bv64(0))


def _post_find_org(e: SymState, r: SymState) -> z3.BoolRef:
    l1s, cnt, start, tgt = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    ret = r.regs[0]
    off = (ret << bv64(6)) + (ret << bv64(4))
    found = z3.And(
        z3.UGE(ret, start),
        z3.ULT(ret, cnt),
        load_le(e.mem, l1s + off + bv64(64), 8) == tgt,
    )
    return z3.And(z3.Or(ret == bv64(-13), found), r.mem.eq_mem(e.mem))


# 6. mako_span_checked_ts (pure register QF_BV)
def _post_checked_ts(e: SymState, r: SymState) -> z3.BoolRef:
    base_ts, cnt, bt = e.regs[0], e.regs[1], e.regs[2]
    wide_prod = z3.ZeroExt(64, cnt) * z3.ZeroExt(64, bt)
    wide_sum = z3.ZeroExt(64, base_ts) + wide_prod
    ovf = z3.UGT(wide_sum, z3.BitVecVal((1 << 64) - 1, 128))
    return z3.If(
        ovf,
        z3.And(r.regs[0] == bv64(-2), r.regs[1] == bv64(0), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(0), r.regs[1] == base_ts + cnt * bt, r.mem.eq_mem(e.mem)),
    )


# 7. mako_span_calc_parent_num (pure register QF_BV)
def _post_calc_pnum(e: SymState, r: SymState) -> z3.BoolRef:
    start_ts, safe_num, safe_ts, bt = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    next_ts = safe_ts + bt
    next_ovf = z3.ULT(next_ts, safe_ts)
    diff = safe_ts - start_ts
    q = z3.If(bv64(0) == bt, bv64(0), z3.UDiv(diff, bt))
    rem = diff - q * bt
    ovl = q + bv64(1)
    ovl_ovf = z3.ULT(ovl, q)
    bad_bt = z3.Or(bv64(0) == bt, next_ovf)
    direct = z3.And(z3.Not(bad_bt), start_ts == next_ts)
    hi = z3.And(z3.UGE(start_ts, safe_ts), z3.Not(start_ts == safe_ts))
    invalid = z3.Or(bad_bt, z3.And(z3.Not(direct), z3.Or(hi, rem != bv64(0))))
    underflow = z3.And(
        z3.Not(bad_bt),
        z3.Not(direct),
        z3.Not(hi),
        rem == bv64(0),
        z3.Or(ovl_ovf, z3.ULT(safe_num, ovl)),
    )
    overlap = z3.And(
        z3.Not(bad_bt),
        z3.Not(direct),
        z3.Not(hi),
        rem == bv64(0),
        z3.Not(ovl_ovf),
        z3.Not(z3.ULT(safe_num, ovl)),
    )
    return z3.And(
        r.mem.eq_mem(e.mem),
        z3.Implies(invalid, z3.And(r.regs[0] == bv64(-1), r.regs[1] == bv64(0))),
        z3.Implies(direct, z3.And(r.regs[0] == bv64(0), r.regs[1] == safe_num)),
        z3.Implies(underflow, z3.And(r.regs[0] == bv64(-3), r.regs[1] == bv64(0))),
        z3.Implies(overlap, z3.And(r.regs[0] == bv64(0), r.regs[1] == safe_num - ovl)),
    )


# 8. mako_span_check_timing
def _setup_check_timing(st: SymState) -> None:
    span, cfg, safe, incl = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
    st.regions.extend([
        MemRegion("span", span, bv64(_SPAN_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("safe", safe, bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("incl", incl, bv64(_BINFO_SIZE), writable=False),
    ])


def _post_check_timing(e: SymState, r: SymState) -> z3.BoolRef:
    span, cfg, safe, incl = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    bc = load_le(e.mem, span + bv64(56), 8)
    bt = load_le(e.mem, cfg + bv64(88), 8)
    safe_num = load_le(e.mem, safe + bv64(64), 8)
    safe_ts = load_le(e.mem, safe + bv64(72), 8)
    next_ts = safe_ts + bt
    next_ovf = z3.ULT(next_ts, safe_ts)
    denim = _FORK_ACT(cfg, bv64(10), next_ts)
    gen_ts = load_le(e.mem, cfg + bv64(80), 8)
    rel_ts = load_le(e.mem, span, 8)
    start_ts = gen_ts + rel_ts
    start_ovf = z3.ULT(start_ts, gen_ts)
    fin_ok = _CHK_TS_OK(start_ts, bc - bv64(1), bt)
    fin_ts = _CHK_TS_VAL(start_ts, bc - bv64(1), bt)
    hol = _FORK_ACT(cfg, bv64(7), load_le(e.mem, incl + bv64(72), 8))
    pnum_ok = _CALC_PNUM_OK(start_ts, safe_num, safe_ts, bt)
    exp = z3.If(
        bc == bv64(0),
        bv64(2),
        z3.If(
            z3.Or(bt == bv64(0), next_ovf, start_ovf, denim, z3.Not(fin_ok)),
            bv64(0),
            z3.If(
                z3.UGT(start_ts, next_ts),
                z3.If(hol, bv64(0), bv64(3)),
                z3.If(
                    z3.ULT(fin_ts, next_ts),
                    z3.If(hol, bv64(4), bv64(0)),
                    z3.If(z3.Or(start_ts == next_ts, pnum_ok), bv64(1), bv64(0)),
                ),
            ),
        ),
    )
    return z3.And(
        r.regs[0] == exp,
        r.regs[1] == z3.If(exp == bv64(1), start_ts, bv64(0)),
    )


# 9a. mako_span_batch_origin_ts
def _setup_borg_ts(st: SymState) -> None:
    l1s, cnt = st.regs[0], st.regs[1]
    st.regions.append(MemRegion("l1s", l1s, _l1_bytes(cnt), writable=False))
    st.path_conds.extend([z3.ULE(cnt, bv64(_MAX_L1)), _no_wrap(l1s, _l1_bytes(cnt))])


def _post_borg_ts(e: SymState, r: SymState) -> z3.BoolRef:
    l1s, cnt, sep = e.regs[0], e.regs[1], e.regs[2]
    l1_0_num = load_le(e.mem, l1s + bv64(64), 8)
    adv = z3.And(l1_0_num != bv64(-1), sep == l1_0_num + bv64(1))
    und = z3.Or(cnt == bv64(0), z3.And(adv, z3.ULT(cnt, bv64(2))))
    ts = z3.If(
        adv,
        load_le(e.mem, l1s + bv64(_BINFO_SIZE + 72), 8),
        load_le(e.mem, l1s + bv64(72), 8),
    )
    return z3.If(
        und,
        z3.And(r.regs[0] == bv64(2), r.regs[1] == bv64(0), r.mem.eq_mem(e.mem)),
        z3.And(r.regs[0] == bv64(0), r.regs[1] == ts, r.mem.eq_mem(e.mem)),
    )


# 9b. mako_span_check_window
def _post_check_window(e: SymState, r: SymState) -> z3.BoolRef:
    sep, sws, incl, pl1 = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    win_end = sep + sws
    too_late = z3.And(z3.UGE(win_end, sep), z3.ULT(win_end, incl))
    too_far = z3.And(pl1 != bv64(-1), z3.UGT(sep, pl1 + bv64(1)))
    ok = z3.Not(z3.Or(too_late, too_far))
    return z3.And(r.regs[0] == z3.If(ok, bv64(1), bv64(0)), r.mem.eq_mem(e.mem))


# 9. mako_span_validate_prefix
def _setup_validate_prefix(st: SymState) -> None:
    span, cfg, l1s, l1_cnt, safe, incl, _sep, par = (
        st.regs[0],
        st.regs[1],
        st.regs[2],
        st.regs[3],
        st.regs[4],
        st.regs[5],
        st.regs[6],
        st.regs[7],
    )
    st.regions.extend([
        MemRegion("span", span, bv64(_SPAN_SIZE), writable=False),
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("l1s", l1s, _l1_bytes(l1_cnt), writable=False),
        MemRegion("safe", safe, bv64(_L2BINFO_SIZE), writable=False),
        MemRegion("incl", incl, bv64(_BINFO_SIZE), writable=False),
        MemRegion("parent", par, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.extend([
        z3.ULE(l1_cnt, bv64(_MAX_L1)),
        _no_wrap(l1s, _l1_bytes(l1_cnt)),
    ])


def _post_validate_prefix(e: SymState, r: SymState) -> z3.BoolRef:
    span, cfg, l1s, l1_cnt, safe, incl, sep, par = (
        e.regs[0],
        e.regs[1],
        e.regs[2],
        e.regs[3],
        e.regs[4],
        e.regs[5],
        e.regs[6],
        e.regs[7],
    )
    borg_ok = _BORG_OK(l1s, l1_cnt, sep)
    borg_ts = _BORG_TS(l1s, l1_cnt, sep)
    delta_ok = _FORK_ACT(cfg, bv64(3), borg_ts)
    tim_v = _CHECK_TIMING(span, cfg, safe, incl)
    pchk_ok = _HASH20_EQ(span + bv64(16), par)
    sws = load_le(e.mem, cfg + bv64(104), 8)
    incl_num = load_le(e.mem, incl + bv64(64), 8)
    par_l1 = load_le(e.mem, par + bv64(112), 8)
    win_ok = _CHK_WIN_OK(sep, sws, incl_num, par_l1)
    end_ep = load_le(e.mem, span + bv64(8), 8)
    eidx = _FIND_ORG(l1s, l1_cnt, bv64(0), end_ep)
    echk_ok = _ORG_HASH20_EQ(span + bv64(36), l1s, eidx)
    too_old = z3.ULT(sep, par_l1)
    exp = z3.If(
        z3.Not(borg_ok),
        bv64(2),
        z3.If(
            z3.Not(delta_ok),
            bv64(0),
            z3.If(
                tim_v != bv64(1),
                tim_v,
                z3.If(
                    z3.Or(z3.Not(pchk_ok), z3.Not(win_ok)),
                    bv64(0),
                    z3.If(
                        eidx == bv64(-13),
                        bv64(2),
                        z3.If(z3.Or(z3.Not(echk_ok), too_old), bv64(0), bv64(1)),
                    ),
                ),
            ),
        ),
    )
    return r.regs[0] == exp


# 10. mako_span_validate_block
def _setup_validate_block(st: SymState) -> None:
    cfg, l1s, l1_cnt, io_idx = st.regs[4], st.regs[5], st.regs[6], st.regs[7]
    st.regions.extend([
        MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False),
        MemRegion("l1s", l1s, _l1_bytes(l1_cnt), writable=False),
        MemRegion("io_idx", io_idx, bv64(8), writable=True),
    ])
    st.path_conds.extend([
        z3.ULE(l1_cnt, bv64(_MAX_L1)),
        _no_wrap(l1s, _l1_bytes(l1_cnt)),
        _disjoint(io_idx, bv64(8), cfg, bv64(_RCFG_SIZE)),
        _disjoint(io_idx, bv64(8), l1s, _l1_bytes(l1_cnt)),
    ])


def _post_validate_block(e: SymState, r: SymState) -> z3.BoolRef:
    bts, bep, txc, adv, cfg, l1s, l1_cnt, io_idx = (
        e.regs[0],
        e.regs[1],
        e.regs[2],
        e.regs[3],
        e.regs[4],
        e.regs[5],
        e.regs[6],
        e.regs[7],
    )
    cur = load_le(e.mem, io_idx, 8)
    idx = _FIND_ORG(l1s, l1_cnt, cur, bep)
    org_p = l1s + (idx << bv64(6)) + (idx << bv64(4))
    rem = l1_cnt - idx
    md = _MAX_DRIFT(cfg, _ORG_TS(l1s, idx))
    same_ep = z3.If(adv == bv64(0), bv64(1), bv64(0))
    dv = _CHECK_DRIFT(bts, txc, same_ep, org_p, org_p, rem, md)
    return z3.If(
        z3.Or(z3.UGE(cur, l1_cnt), idx == bv64(-13)),
        z3.And(r.regs[0] == bv64(0), load_le(r.mem, io_idx, 8) == cur),
        z3.And(r.regs[0] == dv, load_le(r.mem, io_idx, 8) == idx),
    )


# 11. mako_span_validate_tx_byte
def _setup_validate_tx(st: SymState) -> None:
    st.regions.append(MemRegion("cfg", st.regs[2], bv64(_RCFG_SIZE), writable=False))


def _post_validate_tx(e: SymState, r: SymState) -> z3.BoolRef:
    fb, tx_len, cfg, bts = e.regs[0] & bv64(0xFF), e.regs[1], e.regs[2], e.regs[3]
    isthmus = _FORK_ACT(cfg, bv64(8), bts)
    exp = z3.If(
        z3.Or(tx_len == bv64(0), fb == bv64(0x7E)),
        bv64(0),
        z3.If(fb == bv64(4), z3.If(isthmus, bv64(1), bv64(0)), bv64(1)),
    )
    return r.regs[0] == exp


# 12. mako_span_expand_block
def _setup_expand_block(st: SymState) -> None:
    out_sb, bidx, origins, l1s, l1_cnt, safe = (
        st.regs[0],
        st.regs[1],
        st.regs[4],
        st.regs[5],
        st.regs[6],
        st.regs[7],
    )
    org_sz = (bidx + bv64(1)) << bv64(3)
    st.regions.extend([
        MemRegion("out_sb", out_sb, bv64(_SBATCH_SIZE), writable=True),
        MemRegion("origins", origins, org_sz, writable=False),
        MemRegion("l1s", l1s, _l1_bytes(l1_cnt), writable=False),
        MemRegion("safe", safe, bv64(_L2BINFO_SIZE), writable=False),
    ])
    st.path_conds.extend([
        z3.ULT(bidx, bv64(_MAX_BLOCKS)),
        z3.ULE(l1_cnt, bv64(_MAX_L1)),
        _no_wrap(origins, org_sz),
        _no_wrap(l1s, _l1_bytes(l1_cnt)),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), origins, org_sz),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), l1s, _l1_bytes(l1_cnt)),
        _disjoint(out_sb, bv64(_SBATCH_SIZE), safe, bv64(_L2BINFO_SIZE)),
    ])


def _post_expand_block(e: SymState, r: SymState) -> z3.BoolRef:
    out_sb, bidx, sts, bt, origins, l1s, l1_cnt, safe = (
        e.regs[0],
        e.regs[1],
        e.regs[2],
        e.regs[3],
        e.regs[4],
        e.regs[5],
        e.regs[6],
        e.regs[7],
    )
    ts_ok = _CHK_TS_OK(sts, bidx, bt)
    bts = _CHK_TS_VAL(sts, bidx, bt)
    safe_ts = load_le(e.mem, safe + bv64(72), 8)
    ep = load_le(e.mem, origins + (bidx << bv64(3)), 8)
    safe_l1 = load_le(e.mem, safe + bv64(112), 8)
    idx = _FIND_ORG(l1s, l1_cnt, bv64(0), ep)
    untouched = z3.And(
        load_le(r.mem, out_sb, 8) == load_le(e.mem, out_sb, 8),
        load_le(r.mem, out_sb + bv64(72), 8) == load_le(e.mem, out_sb + bv64(72), 8),
    )
    emitted = z3.And(
        r.regs[0] == bv64(1),
        load_le(r.mem, out_sb, 8) == bv64(0),
        load_le(r.mem, out_sb + bv64(32), 8) == _SB_HASH_W0(l1s, idx),
        load_le(r.mem, out_sb + bv64(64), 8) == ep,
        load_le(r.mem, out_sb + bv64(72), 8) == bts,
        load_le(r.mem, out_sb + bv64(80), 8) == bv64(0),
        load_le(r.mem, out_sb + bv64(88), 8) == bv64(0),
    )
    return z3.If(
        z3.Not(ts_ok),
        z3.And(r.regs[0] == bv64(-2), untouched),
        z3.If(
            z3.ULE(bts, safe_ts),
            z3.And(r.regs[0] == bv64(0), untouched),
            z3.If(
                z3.ULT(ep, safe_l1),
                z3.And(r.regs[0] == bv64(-1), untouched),
                z3.If(
                    idx == bv64(-13),
                    z3.And(r.regs[0] == bv64(-13), untouched),
                    emitted,
                ),
            ),
        ),
    )


register_spec(ProofSpec(name="mako_span_check_hash20", setup=_setup_h20, postcond=_post_h20))
register_spec(ProofSpec(name="mako_span_origin_ts", setup=_setup_org_ts, postcond=_post_org_ts))
register_spec(
    ProofSpec(
        name="mako_span_check_origin_hash20",
        setup=_setup_org_h20,
        postcond=_post_org_h20,
    )
)
register_spec(
    ProofSpec(
        name="mako_span_copy_origin_sb",
        setup=_setup_copy_sb,
        postcond=_post_copy_sb,
    )
)
register_spec(
    ProofSpec(
        name="mako_span_find_origin_idx",
        setup=_setup_find_org,
        loops=(
            LoopInvariant(
                label=".Lsfo_loop",
                invariant=_inv_find_org,
                variant=_var_find_org,
                havoc_regs=(4, 5, 6),
                havoc_mem=False,
            ),
        ),
        postcond=_post_find_org,
    )
)
register_spec(ProofSpec(name="mako_span_checked_ts", postcond=_post_checked_ts))
register_spec(ProofSpec(name="mako_span_calc_parent_num", postcond=_post_calc_pnum))
register_spec(
    ProofSpec(
        name="mako_span_check_timing",
        setup=_setup_check_timing,
        call_handler=_sq_call_handler,
        postcond=_post_check_timing,
    )
)
register_spec(
    ProofSpec(
        name="mako_span_batch_origin_ts",
        setup=_setup_borg_ts,
        postcond=_post_borg_ts,
    )
)
register_spec(
    ProofSpec(
        name="mako_span_check_window",
        postcond=_post_check_window,
    )
)
register_spec(
    ProofSpec(
        name="mako_span_validate_prefix",
        setup=_setup_validate_prefix,
        call_handler=_sq_call_handler,
        postcond=_post_validate_prefix,
    )
)
register_spec(
    ProofSpec(
        name="mako_span_validate_block",
        setup=_setup_validate_block,
        call_handler=_sq_call_handler,
        postcond=_post_validate_block,
    )
)
register_spec(
    ProofSpec(
        name="mako_span_validate_tx_byte",
        setup=_setup_validate_tx,
        call_handler=_sq_call_handler,
        postcond=_post_validate_tx,
    )
)
register_spec(
    ProofSpec(
        name="mako_span_expand_block",
        setup=_setup_expand_block,
        call_handler=_sq_call_handler,
        postcond=_post_expand_block,
    )
)
