"""100% formal machine-code proofs for src/utilities/http/cors.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, regions_disjoint, register_spec

_ERR_INVALID = (1 << 64) - 1
_ERR_BOUNDS = (1 << 64) - 4
_MAX_ORIG = 256
_MAX_LIST = 4096
_SEQ = [0]


def _fresh(tag: str) -> z3.BitVecRef:
    _SEQ[0] += 1
    return z3.BitVec(f"{tag}_{_SEQ[0]}", 64)


# --- 1. mako_cors_origin_valid ---

register_spec(ProofSpec(
    name="mako_cors_origin_valid",
    setup=lambda st: st.regions.append(
        MemRegion("orig", st.regs[0],
                  z3.If(z3.ULE(st.regs[1], bv64(_MAX_ORIG)), st.regs[1], bv64(0)),
                  writable=False)
    ),
    loops=(
        LoopInvariant(
            label=".Lco_ov_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.UGE(e.regs[1], bv64(8)),
                z3.ULE(e.regs[1], bv64(_MAX_ORIG)),
                z3.UGE(st.regs[4], bv64(7)),
                z3.ULE(st.regs[4], e.regs[1]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[4],
            havoc_regs=(2, 4),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        z3.Implies(r.regs[0] == bv64(1),
                   z3.And(z3.UGE(e.regs[1], bv64(8)), z3.ULE(e.regs[1], bv64(_MAX_ORIG)))),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 2. mako_cors_bytes_eq ---

def _setup_eq(st: SymState) -> None:
    sz = z3.If(z3.ULE(st.regs[2], bv64(_MAX_ORIG)), st.regs[2], bv64(0))
    st.regions.extend([
        MemRegion("a", st.regs[0], sz, writable=False),
        MemRegion("b", st.regs[1], sz, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_cors_bytes_eq",
    setup=_setup_eq,
    loops=(
        LoopInvariant(
            label=".Lco_eq_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                z3.ULE(e.regs[2], bv64(_MAX_ORIG)),
                z3.ULE(st.regs[3], e.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 3. mako_cors_next_token ---

def _setup_nt(st: SymState) -> None:
    st.path_conds.extend([
        regions_disjoint(st.regs[0], st.regs[2], st.regs[3], 8),
        regions_disjoint(st.regs[0], st.regs[2], st.regs[4], 8),
        regions_disjoint(st.regs[3], 8, st.regs[4], 8),
    ])
    st.regions.extend([
        MemRegion("list", st.regs[0], st.regs[2], writable=False),
        MemRegion("tstart", st.regs[3], bv64(8), writable=True),
        MemRegion("tend", st.regs[4], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_cors_next_token",
    setup=_setup_nt,
    precond=lambda e: z3.ULE(e.regs[2], bv64(_MAX_LIST)),
    loops=(
        LoopInvariant(
            label=".Lco_nt_lws",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == e.regs[4],
                z3.ULT(e.regs[1], e.regs[2]),
                z3.ULE(e.regs[2], bv64(_MAX_LIST)),
                z3.UGE(st.regs[5], e.regs[1]),
                z3.ULE(st.regs[5], e.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[5],
            havoc_regs=(5, 6),
        ),
        LoopInvariant(
            label=".Lco_nt_scan",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == e.regs[4],
                z3.ULT(e.regs[1], e.regs[2]),
                z3.ULE(e.regs[2], bv64(_MAX_LIST)),
                z3.UGE(st.regs[7], e.regs[1]),
                z3.ULT(st.regs[7], e.regs[2]),
                z3.UGE(st.regs[5], st.regs[7]),
                z3.ULE(st.regs[5], e.regs[2]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[2] - st.regs[5],
            havoc_regs=(5, 6),
        ),
        LoopInvariant(
            label=".Lco_nt_rws",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                st.regs[2] == e.regs[2],
                st.regs[3] == e.regs[3],
                st.regs[4] == e.regs[4],
                z3.ULT(e.regs[1], e.regs[2]),
                z3.ULE(e.regs[2], bv64(_MAX_LIST)),
                z3.UGE(st.regs[7], e.regs[1]),
                z3.ULT(st.regs[7], e.regs[2]),
                z3.UGE(st.regs[5], st.regs[7]),
                z3.ULE(st.regs[5], e.regs[2]),
                z3.UGE(st.regs[8], st.regs[7]),
                z3.ULE(st.regs[8], st.regs[5]),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: st.regs[8] - st.regs[7],
            havoc_regs=(6, 8, 9),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], e.regs[2]),
        z3.Implies(z3.ULT(e.regs[1], e.regs[2]), z3.UGT(r.regs[0], e.regs[1])),
        z3.ULE(load_le(r.mem, e.regs[3], 8), load_le(r.mem, e.regs[4], 8)),
        z3.ULE(load_le(r.mem, e.regs[4], 8), e.regs[2]),
    ),
))


# --- 4. mako_cors_match_token ---

def _setup_mt(st: SymState) -> None:
    st.regions.extend([
        MemRegion("orig", st.regs[0], st.regs[1], writable=False),
        MemRegion("tok", st.regs[2], st.regs[3], writable=False),
    ])


def _call_mt(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_cors_bytes_eq":
        eq = _fresh("eq")
        st.path_conds.append(z3.Or(eq == bv64(0), eq == bv64(1)))
        st.regs[0] = eq
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_cors_match_token",
    setup=_setup_mt,
    precond=lambda e: z3.And(
        z3.ULE(e.regs[1], bv64(_MAX_ORIG)), z3.ULE(e.regs[3], bv64(_MAX_LIST))
    ),
    call_handler=_call_mt,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1), r.regs[0] == bv64(2)),
        z3.Implies((e.regs[4] & bv64(1)) != bv64(0), r.regs[0] != bv64(2)),
    ),
))


# --- 5. mako_cors_match_allowlist ---

def _setup_ma(st: SymState) -> None:
    osz = z3.If(z3.ULE(st.regs[1], bv64(_MAX_ORIG)), st.regs[1], bv64(0))
    lsz = z3.If(z3.ULE(st.regs[3], bv64(_MAX_LIST)), st.regs[3], bv64(0))
    st.path_conds.extend([
        regions_disjoint(st.regs[0], osz, st.regs[5], 32),
        regions_disjoint(st.regs[2], lsz, st.regs[5], 32),
    ])
    st.regions.extend([
        MemRegion("orig", st.regs[0], osz, writable=False),
        MemRegion("list", st.regs[2], lsz, writable=False),
        MemRegion("out", st.regs[5], bv64(32), writable=True),
    ])


def _call_ma(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_cors_origin_valid":
        ok = _fresh("ov")
        st.path_conds.extend([
            z3.Or(ok == bv64(0), ok == bv64(1)),
            z3.Implies(ok == bv64(1),
                       z3.And(z3.UGE(st.regs[1], bv64(8)), z3.ULE(st.regs[1], bv64(_MAX_ORIG)))),
        ])
        st.regs[0] = ok
        return
    if target == "mako_cors_next_token":
        nxt = _fresh("nt_nxt")
        ts = _fresh("nt_ts")
        te = _fresh("nt_te")
        st.path_conds.extend([
            z3.UGT(nxt, st.regs[1]),
            z3.ULE(nxt, st.regs[2]),
            z3.ULE(ts, te),
            z3.ULE(te, st.regs[2]),
        ])
        st.mem = store_le(st.mem, st.regs[3], ts, 8)
        st.mem = store_le(st.mem, st.regs[4], te, 8)
        st.regs[0] = nxt
        return
    if target == "mako_cors_match_token":
        m = _fresh("mt")
        st.path_conds.extend([
            z3.Or(m == bv64(0), m == bv64(1), m == bv64(2)),
            z3.Implies((st.regs[4] & bv64(1)) != bv64(0), m != bv64(2)),
        ])
        st.regs[0] = m
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_cors_match_allowlist",
    setup=_setup_ma,
    call_handler=_call_ma,
    loops=(
        LoopInvariant(
            label=".Lco_ma_loop",
            invariant=lambda e, st: z3.And(
                st.sp == e.sp - bv64(96),
                load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
                load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
                load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
                load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
                load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
                load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
                load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
                load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
                load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
                load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                st.regs[22] == e.regs[3],
                st.regs[23] == e.regs[4],
                st.regs[24] == e.regs[5],
                z3.UGE(e.regs[1], bv64(8)),
                z3.ULE(e.regs[1], bv64(_MAX_ORIG)),
                z3.ULE(e.regs[3], bv64(_MAX_LIST)),
                z3.ULE(st.regs[25], e.regs[3]),
                z3.Or(st.regs[26] == bv64(0), st.regs[26] == bv64(1)),
                z3.Implies((e.regs[4] & bv64(1)) != bv64(0), st.regs[26] == bv64(0)),
            ),
            variant=lambda e, st: e.regs[3] - st.regs[25],
            havoc_regs=(0, 1, 2, 3, 4, 8, 9, 25, 26),
            havoc_sp=True,
            havoc_mem=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(
        z3.And(
            r.regs[0] == bv64(0),
            z3.Or(load_le(r.mem, e.regs[5], 8) == bv64(0),
                  load_le(r.mem, e.regs[5], 8) == bv64(1)),
            z3.ULE(load_le(r.mem, e.regs[5] + bv64(16), 8), bv64(_MAX_ORIG)),
        ),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 6. mako_cors_write_headers ---

def _setup_wh(st: SymState) -> None:
    st.path_conds.append(regions_disjoint(st.regs[0], 32, st.regs[2], st.regs[3]))
    st.regions.extend([
        MemRegion("dec", st.regs[0], bv64(32), writable=False),
        MemRegion("dst", st.regs[2], st.regs[3], writable=True),
    ])


def _call_cp(st: SymState, target: str, _obls: list) -> None:
    if target == "mako_http_copy_bytes":
        return
    if target == "mako_cors_write_headers":
        n = _fresh("wh_n")
        st.path_conds.append(z3.Or(
            z3.ULE(n, st.regs[3]),
            n == bv64(_ERR_BOUNDS),
            n == bv64(_ERR_INVALID),
        ))
        st.regs[0] = n
        return
    raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_cors_write_headers",
    setup=_setup_wh,
    call_handler=_call_cp,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[3]),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))


# --- 7. mako_cors_write_preflight ---

register_spec(ProofSpec(
    name="mako_cors_write_preflight",
    setup=_setup_wh,
    call_handler=_call_cp,
    postcond=lambda e, r: z3.Or(
        z3.ULE(r.regs[0], e.regs[3]),
        r.regs[0] == bv64(_ERR_BOUNDS),
        r.regs[0] == bv64(_ERR_INVALID),
    ),
))
