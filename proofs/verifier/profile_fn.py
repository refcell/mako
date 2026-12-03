#!/usr/bin/env python3
"""Per-obligation Z3 solver & SymMem diagnostic profiler for mako proofs."""

from __future__ import annotations

from pathlib import Path
import sys
import time
from typing import List, Tuple
import z3

sys.dont_write_bytecode = True

VERIFIER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VERIFIER_DIR.parent.parent
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

import aarch64_sem  # noqa: E402
import spec_api  # noqa: E402


def _ast_node_count(expr: z3.ExprRef) -> int:
    seen = set()
    stack = [expr]
    while stack:
        cur = stack.pop()
        cid = cur.get_id()
        if cid in seen:
            continue
        seen.add(cid)
        stack.extend(cur.children())
    return len(seen)


def profile_function(fn_name: str, top_n: int = 20) -> int:
    """Profile symbolic execution, SymMem disjointness, and every Z3 obligation of `fn_name`."""
    import verify as vmod

    specs_root = REPO_ROOT / "proofs" / "specs"
    vmod._load_specs(specs_root)
    funcs = vmod._collect_functions()
    specs = spec_api.get_registry()
    if fn_name not in funcs or fn_name not in specs:
        matches = [n for n in sorted(funcs) if fn_name in n][:10]
        print(f"profile-fn: function '{fn_name}' not found. Matches: {matches}", file=sys.stderr)
        return 1

    func = funcs[fn_name]
    spec = specs[fn_name]

    # Instrument SymMem._ranges_disjoint, SymMem.load, _is_sat, and _prove_single.
    orig_rd = aarch64_sem._ranges_disjoint
    orig_fid = aarch64_sem._fast_interval_disjoint
    orig_load = aarch64_sem.SymMem.load
    orig_sat = spec_api._is_sat
    orig_prove = spec_api._prove_single

    rd_calls = 0
    rd_ms = 0.0
    fid_hits = 0
    load_calls = 0
    sat_calls = 0
    sat_ms = 0.0
    obs_rows: List[Tuple[float, str, str, int]] = []

    def _w_fid(a1, l1, a2, l2, idx):
        nonlocal fid_hits
        ok = orig_fid(a1, l1, a2, l2, idx)
        if ok:
            fid_hits += 1
        return ok

    def _w_rd(a1, l1, a2, l2, bvc, ic=None):
        nonlocal rd_calls, rd_ms
        t0 = time.monotonic()
        res = orig_rd(a1, l1, a2, l2, bvc, ic)
        rd_ms += (time.monotonic() - t0) * 1000.0
        rd_calls += 1
        return res

    def _w_load(self, addr, nbytes, extra_conds=None):
        nonlocal load_calls
        load_calls += 1
        return orig_load(self, addr, nbytes, extra_conds)

    def _w_sat(conds):
        nonlocal sat_calls, sat_ms
        t0 = time.monotonic()
        res = orig_sat(conds)
        sat_ms += (time.monotonic() - t0) * 1000.0
        sat_calls += 1
        return res

    def _w_prove(name, prop, emit_dir, fname, idx):
        logic = spec_api._logic_for([prop])
        nodes = _ast_node_count(prop)
        t0 = time.monotonic()
        orig_prove(name, prop, emit_dir, fname, idx)
        dt = (time.monotonic() - t0) * 1000.0
        obs_rows.append((dt, name, logic, nodes))

    aarch64_sem._fast_interval_disjoint = _w_fid
    aarch64_sem._ranges_disjoint = _w_rd
    aarch64_sem.SymMem.load = _w_load
    spec_api._is_sat = _w_sat
    spec_api._prove_single = _w_prove
    aarch64_sem._DISJOINT_SOLVER_CACHE.clear()

    t_total = time.monotonic()
    try:
        n_obs = spec_api.verify_function(func, spec)
    finally:
        aarch64_sem._fast_interval_disjoint = orig_fid
        aarch64_sem._ranges_disjoint = orig_rd
        aarch64_sem.SymMem.load = orig_load
        spec_api._is_sat = orig_sat
        spec_api._prove_single = orig_prove

    total_ms = (time.monotonic() - t_total) * 1000.0
    prove_ms = sum(r[0] for r in obs_rows)
    sym_ms = max(0.0, total_ms - prove_ms)
    fid_pct = (100.0 * fid_hits / rd_calls) if rd_calls else 100.0

    print(f"profile-fn: {fn_name} ({len(func.insns)} insns, {n_obs} obligations)")
    print(
        f"  total={total_ms:.1f}ms | sym_exec={sym_ms:.1f}ms (is_sat={sat_calls} calls "
        f"{sat_ms:.1f}ms, loads={load_calls}, disj={rd_calls} calls {rd_ms:.1f}ms, "
        f"fast_interval={fid_hits}/{rd_calls} [{fid_pct:.1f}%]) | prove={prove_ms:.1f}ms"
    )
    print(f"  top {min(top_n, len(obs_rows))} slowest obligations:")
    for dt, oname, logic, nodes in sorted(obs_rows, reverse=True)[:top_n]:
        print(f"    {dt:8.1f} ms  {logic:8s}  {nodes:6d} nodes  {oname}")
    return 0


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="mako per-obligation Z3 proof profiler")
    ap.add_argument("function", help="Exact function name (e.g. mako_u256_add)")
    ap.add_argument("--top", type=int, default=20, help="Number of slowest obligations to print")
    args = ap.parse_args()
    return profile_function(args.function, top_n=args.top)


if __name__ == "__main__":
    raise SystemExit(main())
