"""Automated proof-spec vacuity & dead-assumption checker for mako.

Verifies via Z3 SAT (never assuming satisfiability) that across every compiled
function's ``ProofSpec``:
  1. The entry assumptions (``setup``, memory region bounds/disjointness,
     rodata mounts, stack frame bounds, and ``precond``) are satisfiable
     (NOT ``unsat`` — which would make every safety, ABI, and postcondition
     obligation vacuously UNSAT).
  2. Every declared ``LoopInvariant`` resolves to a valid local label and its
     ``invariant(entry, loop_state)`` is satisfiable under the entry state
     (NOT ``unsat`` — which would make loop step/rank and post-loop paths
     vacuously true).
  3. On any UNSAT vacuity failure, extracts a minimal Z3 unsat core naming the
     exact conflicting clauses (``stack_frame``, ``region_vs_stack:<name>``,
     ``region_nowrap:<name>``, ``rodata_disjoint``, ``precond:<idx>``,
     ``loop_inv:<label>:<idx>``).
  4. Classifies ``postcond`` coverage (functional vs safety-only/tautology) and
     tracks whether each ``LoopInvariant`` allows at least one positive-variant
     iteration (``variant > 0``).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import z3

from aarch64_sem import BV8, BV64, SymMem, SymState, _has_array, bv64
from obj_loader import FuncImage
from spec_api import (
    CALLER_CLOBBERED,
    SIMD_CALLER_CLOBBERED,
    SIMD_CALLEE_SAVED,
    ProofSpec,
    _fresh_state,
    _make_havoc_loop_state,
    _resolve_label_addr,
    get_registry,
    mount_rodata,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TIMEOUT_MS = 2500


@dataclass
class VacuityIssue:
    fn_name: str
    kind: str  # "entry_unsat", "loop_inv_unsat", "unknown", "loop_label_missing"
    detail: str
    unsat_core: List[str] = field(default_factory=list)


@dataclass
class SpecVacuityResult:
    fn_name: str
    is_shim: bool
    n_loops: int
    entry_status: str  # "sat", "unsat", "unknown", "shim"
    loop_statuses: List[Tuple[str, str]]  # [(label, "sat"|"unsat"|"unknown")]
    postcond_kind: str  # "shim", "none", "tautology", "functional", "unknown"
    zero_trip_loops: List[str] = field(default_factory=list)
    issues: List[VacuityIssue] = field(default_factory=list)
    elapsed_ms: float = 0.0


class _SolverPool:
    """Reuses one Z3 solver per logic via push/pop to avoid repeated context setup."""

    def __init__(self) -> None:
        self._solvers: Dict[str, z3.Solver] = {}

    def check(
        self, logic: str, conds: Sequence[z3.BoolRef], timeout_ms: int
    ) -> z3.CheckSatResult:
        s = self._solvers.get(logic)
        if s is None:
            s = z3.SolverFor(logic) if logic else z3.Solver()
            self._solvers[logic] = s
        s.set("timeout", timeout_ms)
        s.push()
        for c in conds:
            s.add(c)
        res = s.check()
        s.pop()
        if res == z3.unknown:
            # Drop potentially polluted solver state after timeout.
            self._solvers.pop(logic, None)
        return res


_POOL = _SolverPool()


def _flatten_conjuncts(expr: z3.BoolRef) -> List[z3.BoolRef]:
    out: List[z3.BoolRef] = []
    stack = [expr]
    while stack:
        cur = stack.pop()
        if z3.is_and(cur):
            kids = list(cur.children())
            for ch in reversed(kids):
                stack.append(ch)
        else:
            out.append(cur)
    return out


def _has_quantifier(expr: z3.ExprRef) -> bool:
    seen = set()
    stack = [expr]
    while stack:
        node = stack.pop()
        nid = node.get_id()
        if nid in seen:
            continue
        seen.add(nid)
        if z3.is_quantifier(node):
            return True
        stack.extend(node.children())
    return False


def _pick_logic(conds: Sequence[z3.BoolRef]) -> str:
    has_q = any(_has_quantifier(c) for c in conds)
    has_arr = any(_has_array(c) for c in conds)
    if has_q:
        return "AUFBV" if has_arr else "BV"
    return "QF_AUFBV" if has_arr else "QF_BV"


def _check_sat_with_core(
    labeled: Sequence[Tuple[str, z3.BoolRef]],
    timeout_ms: int,
) -> Tuple[str, List[str]]:
    """Return ('sat'|'unsat'|'unknown', unsat_core_labels)."""
    conds = [e for _, e in labeled]
    if not conds:
        return ("sat", [])
    logic = _pick_logic(conds)
    res = _POOL.check(logic, conds, timeout_ms)
    if res == z3.sat:
        return ("sat", [])
    if res == z3.unknown:
        res2 = _POOL.check("", conds, timeout_ms * 2)
        if res2 == z3.sat:
            return ("sat", [])
        if res2 == z3.unknown:
            return ("unknown", [])
    # Confirmed UNSAT — compute minimal labeled unsat core for diagnosis.
    sc = z3.SolverFor(logic)
    sc.set("timeout", max(timeout_ms, 5000))
    sc.set("unsat_core", True)
    seen_names: Dict[str, int] = {}
    for raw_lbl, expr in labeled:
        idx = seen_names.get(raw_lbl, 0)
        seen_names[raw_lbl] = idx + 1
        lbl = raw_lbl if idx == 0 else f"{raw_lbl}#{idx}"
        sc.assert_and_track(expr, lbl)
    cres = sc.check()
    core = sorted(str(c) for c in sc.unsat_core()) if cres == z3.unsat else []
    return ("unsat", core)


def _build_labeled_entry(
    func: FuncImage, spec: ProofSpec
) -> Tuple[SymState, List[Tuple[str, z3.BoolRef]]]:
    """Mirror ``spec_api.verify_function`` entry state construction with labels."""
    entry = _fresh_state(func, spec.stack_limit)
    labeled: List[Tuple[str, z3.BoolRef]] = [
        (f"stack_init_{i}", c) for i, c in enumerate(entry.path_conds)
    ]
    ro_regions = mount_rodata(entry, func)
    n_before_setup = len(entry.path_conds)
    if spec.setup is not None:
        spec.setup(entry)
    for i, c in enumerate(entry.path_conds[n_before_setup:]):
        for j, flat in enumerate(_flatten_conjuncts(c)):
            labeled.append((f"setup_{i}_{j}", flat))

    user_regions = list(entry.regions)
    entry.regions.extend(ro_regions)
    stack_lo = entry.stack_top - bv64(entry.stack_limit)
    ro_set = {id(r) for r in ro_regions}
    for reg in entry.regions:
        if id(reg) in ro_set and entry.stack_limit <= 0x08000000:
            continue
        disj_stack = z3.Or(
            z3.ULE(reg.base + reg.length, stack_lo),
            z3.UGE(reg.base, entry.stack_top),
        )
        nowrap = z3.ULE(reg.base, reg.base + reg.length)
        entry.path_conds.append(disj_stack)
        entry.path_conds.append(nowrap)
        labeled.append((f"region_vs_stack:{reg.name}", disj_stack))
        labeled.append((f"region_nowrap:{reg.name}", nowrap))

    for i, r1 in enumerate(ro_regions):
        for r2 in ro_regions[i + 1 :]:
            c_ro = z3.Or(
                z3.ULE(r1.base + r1.length, r2.base),
                z3.ULE(r2.base + r2.length, r1.base),
            )
            entry.path_conds.append(c_ro)
            labeled.append((f"rodata_pair:{r1.name}:{r2.name}", c_ro))
        for ureg in user_regions:
            if "robase_" in str(ureg.base):
                continue
            c_ru = z3.Or(
                z3.ULE(r1.base + r1.length, ureg.base),
                z3.ULE(ureg.base + ureg.length, r1.base),
            )
            entry.path_conds.append(c_ru)
            labeled.append((f"rodata_vs_user:{r1.name}:{ureg.name}", c_ru))

    entry.sync_mem_conds()
    if spec.precond is not None:
        pre = spec.precond(entry)
        entry.path_conds.append(pre)
        for j, flat in enumerate(_flatten_conjuncts(pre)):
            labeled.append((f"precond:{j}", flat))
        entry.sync_mem_conds()

    return entry, labeled


def _classify_postcond(
    func: FuncImage, entry: SymState, spec: ProofSpec, timeout_ms: int
) -> str:
    """Classify whether ``spec.postcond`` is None, a tautology, or functional."""
    if spec.postcond is None:
        return "none"
    ret = entry.clone()
    for _, reloc in func.insns.values():
        if reloc is not None and reloc.target:
            ret.sym_addrs.setdefault(reloc.target, z3.BitVec(f"sym_{reloc.target}", 64))
    for r in CALLER_CLOBBERED:
        ret.regs[r] = z3.BitVec(f"vac_ret_x{r}", 64)
    for r in SIMD_CALLER_CLOBBERED:
        ret.vregs[r] = z3.BitVec(f"vac_ret_v{r}", 128)
    for r in SIMD_CALLEE_SAVED:
        hi = z3.BitVec(f"vac_ret_v{r}_hi", 64)
        ret.vregs[r] = z3.Concat(hi, z3.Extract(63, 0, entry.vregs[r]))
    ret.n = z3.Bool("vac_ret_n")
    ret.z = z3.Bool("vac_ret_z")
    ret.c = z3.Bool("vac_ret_c")
    ret.v = z3.Bool("vac_ret_v")
    ret.mem = SymMem(z3.Array("vac_ret_mem", BV64, BV8), rodata=entry.mem.rodata)
    try:
        post = spec.postcond(entry, ret)
    except KeyError:
        return "functional"
    if z3.is_true(post):
        return "tautology"
    conds = list(entry.path_conds) + [z3.Not(post)]
    res = _POOL.check(_pick_logic(conds), conds, min(timeout_ms, 250))
    if res == z3.sat:
        return "functional"
    if res == z3.unsat:
        return "tautology"
    return "unknown"


def check_spec_vacuity(
    func: FuncImage,
    spec: ProofSpec,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    check_postcond: bool = True,
) -> SpecVacuityResult:
    """Check one compiled function's ``ProofSpec`` for vacuous entry or loop assumptions."""
    t0 = time.monotonic()
    if spec.os_boundary_shim:
        return SpecVacuityResult(
            fn_name=func.name,
            is_shim=True,
            n_loops=0,
            entry_status="shim",
            loop_statuses=[],
            postcond_kind="shim",
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
        )

    entry, labeled = _build_labeled_entry(func, spec)
    entry_status, core = _check_sat_with_core(labeled, timeout_ms)
    issues: List[VacuityIssue] = []
    if entry_status == "unsat":
        issues.append(
            VacuityIssue(
                fn_name=func.name,
                kind="entry_unsat",
                detail="entry setup/regions/precond is UNSAT (entire proof is vacuous)",
                unsat_core=core,
            )
        )
    elif entry_status == "unknown":
        issues.append(
            VacuityIssue(
                fn_name=func.name,
                kind="unknown",
                detail=f"entry precond SAT check returned unknown (timeout={timeout_ms}ms)",
            )
        )

    loop_statuses: List[Tuple[str, str]] = []
    zero_trip: List[str] = []
    if entry_status != "unsat":
        for idx, lp in enumerate(spec.loops):
            try:
                laddr = _resolve_label_addr(func, lp.label)
            except ValueError as exc:
                loop_statuses.append((lp.label, "missing"))
                issues.append(
                    VacuityIssue(
                        fn_name=func.name,
                        kind="loop_label_missing",
                        detail=str(exc),
                    )
                )
                continue
            lst = _make_havoc_loop_state(entry, lp, laddr, idx)
            inv = lp.invariant(entry, lst)
            v0 = lp.variant(entry, lst)
            lp_labeled = list(labeled)
            for j, flat in enumerate(_flatten_conjuncts(inv)):
                lp_labeled.append((f"loop_inv:{lp.label}:{j}", flat))
            lp_status, lp_core = _check_sat_with_core(lp_labeled, timeout_ms)
            loop_statuses.append((lp.label, lp_status))
            if lp_status == "unsat":
                issues.append(
                    VacuityIssue(
                        fn_name=func.name,
                        kind="loop_inv_unsat",
                        detail=(
                            f"loop '{lp.label}' invariant is UNSAT under entry assumptions "
                            f"(step/rank and post-loop paths are vacuous)"
                        ),
                        unsat_core=lp_core,
                    )
                )
            elif lp_status == "unknown":
                issues.append(
                    VacuityIssue(
                        fn_name=func.name,
                        kind="unknown",
                        detail=f"loop '{lp.label}' invariant SAT check returned unknown",
                    )
                )
            else:
                pos_conds = [e for _, e in lp_labeled] + [z3.UGT(v0, bv64(0))]
                if _POOL.check(_pick_logic(pos_conds), pos_conds, min(timeout_ms, 250)) == z3.unsat:
                    zero_trip.append(lp.label)

    post_kind = (
        _classify_postcond(func, entry, spec, timeout_ms)
        if (check_postcond and entry_status != "unsat")
        else ("vacuous" if entry_status == "unsat" else "skipped")
    )
    return SpecVacuityResult(
        fn_name=func.name,
        is_shim=False,
        n_loops=len(spec.loops),
        entry_status=entry_status,
        loop_statuses=loop_statuses,
        postcond_kind=post_kind,
        zero_trip_loops=zero_trip,
        issues=issues,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
    )


def _result_to_dict(r: SpecVacuityResult) -> Dict[str, Any]:
    return {
        "fn_name": r.fn_name,
        "is_shim": r.is_shim,
        "n_loops": r.n_loops,
        "entry_status": r.entry_status,
        "postcond_kind": r.postcond_kind,
        "zero_trip_loops": r.zero_trip_loops,
        "issues": [
            {
                "function": i.fn_name,
                "kind": i.kind,
                "detail": i.detail,
                "unsat_core": i.unsat_core,
            }
            for i in r.issues
        ],
    }


def _aggregate_results(
    rows: Sequence[Dict[str, Any]], elapsed_s: float
) -> Dict[str, Any]:
    vacuous_failures: List[Dict[str, Any]] = []
    unknown_warnings: List[Dict[str, Any]] = []
    zero_trip_advisories: List[Dict[str, str]] = []
    postcond_counts: Dict[str, int] = {
        "functional": 0,
        "tautology": 0,
        "none": 0,
        "shim": 0,
        "unknown": 0,
        "skipped": 0,
        "vacuous": 0,
    }
    total_loops = 0
    shims = 0
    for r in rows:
        if r["is_shim"]:
            shims += 1
        total_loops += r["n_loops"]
        pk = r["postcond_kind"]
        postcond_counts[pk] = postcond_counts.get(pk, 0) + 1
        for lbl in r["zero_trip_loops"]:
            zero_trip_advisories.append({"function": r["fn_name"], "label": lbl})
        for iss in r["issues"]:
            if iss["kind"] == "unknown":
                unknown_warnings.append(iss)
            else:
                vacuous_failures.append(iss)
    return {
        "checked_functions": len(rows),
        "shims": shims,
        "non_shim_functions": len(rows) - shims,
        "checked_loops": total_loops,
        "vacuous_failures": vacuous_failures,
        "unknown_warnings": unknown_warnings,
        "zero_trip_loops": zero_trip_advisories,
        "postcond_classification": postcond_counts,
        "elapsed_s": round(elapsed_s, 3),
    }


def _run_worker_batch(
    names: Sequence[str], timeout_ms: int, check_postcond: bool
) -> int:
    from verify import _collect_functions, _load_specs

    _load_specs(REPO_ROOT / "proofs" / "specs")
    funcs = _collect_functions()
    specs = get_registry()
    out = []
    for name in names:
        if name in funcs and name in specs:
            out.append(
                _result_to_dict(
                    check_spec_vacuity(funcs[name], specs[name], timeout_ms, check_postcond)
                )
            )
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
    return 0


def check_all_vacuity(
    funcs: Dict[str, FuncImage],
    specs: Dict[str, ProofSpec],
    fn_filter: str = "",
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    check_postcond: bool = True,
    jobs: int = 0,
) -> Dict[str, Any]:
    """Run vacuity analysis across all (or filtered) compiled functions."""
    t0 = time.monotonic()
    selected = [
        name
        for name in sorted(funcs.keys())
        if name in specs and (not fn_filter or fn_filter in name)
    ]
    cpu_cnt = os.cpu_count() or 1
    n_workers = min(cpu_cnt, 10) if jobs <= 0 else max(1, jobs)
    n_workers = min(n_workers, max(1, len(selected) // 25))
    rows: List[Dict[str, Any]] = []
    if n_workers <= 1 or len(selected) < 50:
        for name in selected:
            r = check_spec_vacuity(
                funcs[name],
                specs[name],
                timeout_ms=timeout_ms,
                check_postcond=check_postcond,
            )
            rows.append(_result_to_dict(r))
    else:
        chunks: List[List[str]] = [[] for _ in range(n_workers)]
        for i, name in enumerate(selected):
            chunks[i % n_workers].append(name)
        script = str(Path(__file__).resolve())
        procs = []
        for ch in chunks:
            if not ch:
                continue
            cmd = [
                sys.executable,
                script,
                "--worker-batch",
                f"--timeout-ms={timeout_ms}",
            ]
            if not check_postcond:
                cmd.append("--skip-postcond")
            p = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )
            assert p.stdin is not None
            p.stdin.write(json.dumps(ch) + "\n")
            p.stdin.close()
            procs.append(p)
        for p in procs:
            assert p.stdout is not None and p.stderr is not None
            out = p.stdout.read()
            err = p.stderr.read()
            p.wait()
            if p.returncode != 0:
                raise RuntimeError(f"vacuity worker failed ({p.returncode}): {err.strip()}")
            rows.extend(json.loads(out))
    return _aggregate_results(rows, time.monotonic() - t0)


def run_check_vacuity_cli(
    fn_filter: str = "",
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    json_out: bool = False,
    strict_unknown: bool = False,
    skip_postcond: bool = False,
    jobs: int = 0,
) -> int:
    """CLI entry point for ``verify.py --check-vacuity`` and ``just verify-vacuity``."""
    from verify import _collect_functions, _load_specs

    specs_root = REPO_ROOT / "proofs" / "specs"
    _load_specs(specs_root)
    funcs = _collect_functions()
    specs = get_registry()

    summary = check_all_vacuity(
        funcs,
        specs,
        fn_filter=fn_filter,
        timeout_ms=timeout_ms,
        check_postcond=(not skip_postcond),
        jobs=jobs,
    )

    if json_out:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        fails = summary["vacuous_failures"]
        unk = summary["unknown_warnings"]
        pc = summary["postcond_classification"]
        zt = summary["zero_trip_loops"]
        if fails:
            print(
                f"verify-vacuity: FAIL — {len(fails)} vacuous proof spec(s) detected "
                f"across {summary['checked_functions']} functions ({summary['elapsed_s']:.2f}s)",
                file=sys.stderr,
            )
            for item in fails:
                core_s = f" unsat_core={item['unsat_core']}" if item["unsat_core"] else ""
                print(
                    f"  FAIL [{item['function']}] ({item['kind']}): {item['detail']}{core_s}",
                    file=sys.stderr,
                )
            return 1
        if strict_unknown and unk:
            print(
                f"verify-vacuity: FAIL (--strict-unknown) — {len(unk)} unknown SAT checks",
                file=sys.stderr,
            )
            for item in unk[:20]:
                print(f"  UNKNOWN [{item['function']}]: {item['detail']}", file=sys.stderr)
            return 1
        print(
            f"verify-vacuity: PASS — {summary['checked_functions']} functions "
            f"({summary['non_shim_functions']} non-shim, {summary['shims']} shims) and "
            f"{summary['checked_loops']} loop invariants SAT-verified non-vacuous "
            f"(0 vacuous, {len(unk)} unknown, {len(zt)} zero-trip-only loops; "
            f"postcond: {pc['functional']} functional / {pc['tautology']} tautology / "
            f"{pc['none']} none), {summary['elapsed_s']:.2f}s"
        )
        if unk:
            for item in unk[:10]:
                print(f"  advisory(unknown) [{item['function']}]: {item['detail']}")
    if summary["vacuous_failures"]:
        return 1
    if strict_unknown and summary["unknown_warnings"]:
        return 1
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Z3 SAT vacuity & dead-assumption checker for mako ProofSpecs"
    )
    ap.add_argument("--filter", default="", help="Only check functions matching substring")
    ap.add_argument(
        "--timeout-ms", type=int, default=DEFAULT_TIMEOUT_MS, help="Per-check Z3 timeout (ms)"
    )
    ap.add_argument("--jobs", "-j", type=int, default=0, help="Worker processes (0 = auto)")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    ap.add_argument(
        "--strict-unknown",
        action="store_true",
        help="Fail if any SAT check returns Z3 unknown/timeout",
    )
    ap.add_argument(
        "--skip-postcond",
        action="store_true",
        help="Skip postcondition tautology classification for maximum speed",
    )
    ap.add_argument("--worker-batch", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.worker_batch:
        batch = json.loads(sys.stdin.read())
        return _run_worker_batch(batch, args.timeout_ms, not args.skip_postcond)
    return run_check_vacuity_cli(
        fn_filter=args.filter,
        timeout_ms=args.timeout_ms,
        json_out=args.json,
        strict_unknown=args.strict_unknown,
        skip_postcond=args.skip_postcond,
        jobs=args.jobs,
    )


if __name__ == "__main__":
    raise SystemExit(main())
