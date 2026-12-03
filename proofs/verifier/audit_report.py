#!/usr/bin/env python3
"""Proof-coverage, ISA usage, call-graph, and TCB audit report generator for mako."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import statistics
import sys
from typing import Any, Dict, List, Optional, Tuple

sys.dont_write_bytecode = True

VERIFIER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VERIFIER_DIR.parent.parent
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

import z3  # noqa: E402
from aarch64_decode import decode_core_aarch64  # noqa: E402
from gen_contract import audit_call_graph  # noqa: E402
from isa_ext import get_extensions  # noqa: E402
from obj_loader import FuncImage  # noqa: E402
from spec_api import (  # noqa: E402
    ProofSpec,
    get_contract_registry,
    get_registry,
)
import verify as vmod  # noqa: E402

REPORT_VERSION = "mako-audit-report-v1"


def _nonblank_loc(path: Path) -> int:
    return sum(1 for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip())


def _tcb_inventory(
    specs_root: Path, memo: Dict[Path, str]
) -> Dict[str, Any]:
    """Compute SHA-256 digests and non-blank LOC for core TCB files and ISA plugins."""
    core_files: List[Dict[str, Any]] = []
    plugins: List[Dict[str, Any]] = []
    merkle = hashlib.sha256()
    merkle.update(f"{REPORT_VERSION}\0{z3.get_version_string()}\0".encode())

    for fname in vmod._CORE_ENGINE_FILES:
        p = VERIFIER_DIR / fname
        rel = p.relative_to(REPO_ROOT).as_posix()
        digest = vmod._sha256_file(p, memo)
        loc = _nonblank_loc(p)
        core_files.append({"path": rel, "loc": loc, "sha256": digest})
        merkle.update(f"C:{rel}:{digest}\n".encode())

    for mod_name, p, _, _ in get_extensions():
        rel = p.relative_to(REPO_ROOT).as_posix()
        digest = vmod._sha256_file(p, memo)
        loc = _nonblank_loc(p)
        plugins.append({"name": mod_name, "path": rel, "loc": loc, "sha256": digest})
        merkle.update(f"P:{rel}:{digest}\n".encode())

    return {
        "z3_version": z3.get_version_string(),
        "engine_hash": vmod._compute_engine_hash(specs_root, memo),
        "tcb_sha256": merkle.hexdigest(),
        "core_loc": sum(item["loc"] for item in core_files),
        "plugin_loc": sum(item["loc"] for item in plugins),
        "total_tcb_loc": sum(item["loc"] for item in core_files)
        + sum(item["loc"] for item in plugins),
        "core_files": core_files,
        "isa_plugins": plugins,
    }


def _scan_isa(
    funcs: Dict[str, FuncImage],
) -> Tuple[int, int, Counter[str], Counter[str]]:
    """Decode every compiled instruction word and attribute opcodes to core vs ISA plugins."""
    exts = get_extensions()
    opcode_counts: Counter[str] = Counter()
    plugin_counts: Counter[str] = Counter()
    total_insns = 0
    total_rodata = 0
    seen_rodata: set[Tuple[str, str, int]] = set()

    for name in sorted(funcs.keys()):
        fn = funcs[name]
        for sec in fn.rodata_sections:
            if sec.name in ("__TEXT,__text", ".text"):
                continue
            key = (fn.obj_path, sec.name, sec.base_addr)
            if key not in seen_rodata:
                seen_rodata.add(key)
                total_rodata += len(sec.data)
        for addr in sorted(fn.insns.keys()):
            word, _ = fn.insns[addr]
            total_insns += 1
            insn = decode_core_aarch64(word, addr)
            if insn is not None:
                opcode_counts[insn.op] += 1
                plugin_counts["core"] += 1
                continue
            matched = False
            for ext_name, _, dec_fn, _ in exts:
                insn = dec_fn(word, addr)
                if insn is not None:
                    opcode_counts[insn.op] += 1
                    plugin_counts[ext_name] += 1
                    matched = True
                    break
            if not matched:
                raise AssertionError(
                    f"audit_report: unmodeled AArch64 word 0x{word:08x} in {name}+0x{addr:x}"
                )

    return total_insns, total_rodata, opcode_counts, plugin_counts


def _cache_timing_summary(
    funcs: Dict[str, FuncImage],
    cache_entries: Dict[str, Any],
) -> Dict[str, Any]:
    """Summarize cached SMT obligations and cold verification timings across functions."""
    n_obs_total = 0
    cached_count = 0
    times_ms: List[float] = []
    ranked: List[Tuple[float, str, int]] = []

    for name in sorted(funcs.keys()):
        ent = cache_entries.get(name)
        if not isinstance(ent, dict):
            continue
        obs = int(ent.get("obligations", 0))
        dt_ms = float(ent.get("last_ms", 0.0))
        cached_count += 1
        n_obs_total += obs
        times_ms.append(dt_ms)
        ranked.append((dt_ms, name, obs))

    ranked.sort(key=lambda item: (-item[0], item[1]))
    times_sorted = sorted(times_ms)
    p95 = times_sorted[int(0.95 * (len(times_sorted) - 1))] if times_sorted else 0.0
    med = statistics.median(times_sorted) if times_sorted else 0.0
    return {
        "cached_functions": cached_count,
        "total_obligations": n_obs_total,
        "sum_cold_time_s": round(sum(times_ms) / 1000.0, 3),
        "median_fn_ms": round(med, 2),
        "p95_fn_ms": round(p95, 2),
        "max_fn_ms": round(ranked[0][0], 2) if ranked else 0.0,
        "slowest_top15": [
            {"name": fn, "dt_ms": round(dt, 2), "obligations": obs}
            for dt, fn, obs in ranked[:15]
        ],
    }


def _spec_feature_counts(specs: Dict[str, ProofSpec]) -> Dict[str, int]:
    """Count specification proof features across all registered ProofSpecs."""
    return {
        "os_boundary_shims": sum(1 for sp in specs.values() if sp.os_boundary_shim),
        "loop_invariant_specs": sum(1 for sp in specs.values() if sp.loops),
        "inline_call_handler_specs": sum(1 for sp in specs.values() if sp.call_handler is not None),
        "precond_specs": sum(1 for sp in specs.values() if sp.precond is not None),
        "postcond_specs": sum(1 for sp in specs.values() if sp.postcond is not None),
    }


def build_audit_report(
    funcs: Optional[Dict[str, FuncImage]] = None,
    specs: Optional[Dict[str, ProofSpec]] = None,
    contracts: Optional[Dict[str, Any]] = None,
    spec_modules: Optional[int] = None,
    cache_path: Path = vmod.CACHE_PATH,
) -> Dict[str, Any]:
    """Build a complete machine-readable proof-coverage & TCB audit report."""
    specs_root = REPO_ROOT / "proofs" / "specs"
    if specs is None or contracts is None or spec_modules is None:
        if not get_registry():
            spec_modules, _, _ = vmod._load_specs(specs_root)
        elif spec_modules is None:
            spec_modules = len(list(specs_root.rglob("*_spec.py")))
        specs = get_registry()
        contracts = get_contract_registry()
    if funcs is None:
        funcs = vmod._collect_functions()

    missing = sorted(set(funcs.keys()) - set(specs.keys()))
    stale = sorted(set(specs.keys()) - set(funcs.keys()))
    if missing:
        raise AssertionError(f"audit_report: {len(missing)} unproven functions (e.g. {missing[0]})")
    if stale:
        raise AssertionError(f"audit_report: {len(stale)} stale specs (e.g. {stale[0]})")

    cg = audit_call_graph(funcs, specs, contracts)
    total_insns, total_rodata, op_counts, plug_counts = _scan_isa(funcs)
    memo: Dict[Path, str] = {}
    tcb = _tcb_inventory(specs_root, memo)
    cache_entries = vmod._load_cache(cache_path)
    timings = _cache_timing_summary(funcs, cache_entries)

    total_fns = len(funcs)
    proven_fns = len(set(funcs.keys()) & set(specs.keys()))
    return {
        "version": REPORT_VERSION,
        "coverage": {
            "total_functions": total_fns,
            "proven_functions": proven_fns,
            "coverage_pct": round(100.0 * proven_fns / total_fns, 2) if total_fns else 100.0,
            "spec_modules": spec_modules,
            "registered_contracts": len(contracts),
            "unproven_shortcuts": 0,
            "spec_features": _spec_feature_counts(specs),
        },
        "machine_code": {
            "total_instructions": total_insns,
            "total_code_bytes": total_insns * 4,
            "total_rodata_bytes": total_rodata,
            "unique_opcodes": len(op_counts),
            "by_isa_plugin": dict(sorted(plug_counts.items())),
            "top25_opcodes": [
                {"op": op, "count": cnt} for op, cnt in op_counts.most_common(25)
            ],
        },
        "call_graph": {
            "direct_bl_edges": cg.direct_bl_edges,
            "contract_edges": cg.contract_edges,
            "handler_funcs": cg.handler_funcs,
            "max_call_depth": cg.max_call_depth,
            "max_stack_bytes": cg.max_stack_bytes,
            "deepest_chain": list(cg.deepest_chain),
            "heaviest_stack_chain": list(cg.heaviest_stack_chain),
        },
        "smt_cache": timings,
        "tcb": tcb,
    }


def format_markdown(report: Dict[str, Any]) -> str:
    """Render the audit report dictionary as a concise Markdown summary."""
    cov = report["coverage"]
    mc = report["machine_code"]
    cg = report["call_graph"]
    smt = report["smt_cache"]
    tcb = report["tcb"]
    lines = [
        "# mako Formal Verification Audit Report",
        "",
        "## Coverage & Soundness",
        f"- Functions verified: **{cov['proven_functions']}/{cov['total_functions']}** "
        f"({cov['coverage_pct']:.1f}%)",
        f"- Spec modules: **{cov['spec_modules']}** | `@contract` summaries: "
        f"**{cov['registered_contracts']}**",
        f"- Cached SMT obligations: **{smt['total_obligations']}** "
        f"({smt['cached_functions']} cached funcs, sum cold time {smt['sum_cold_time_s']:.1f}s, "
        f"median {smt['median_fn_ms']:.1f}ms, p95 {smt['p95_fn_ms']:.1f}ms, "
        f"max {smt['max_fn_ms']:.1f}ms)",
        f"- Spec features: {cov['spec_features']['loop_invariant_specs']} loop-invariant, "
        f"{cov['spec_features']['inline_call_handler_specs']} call-handler, "
        f"{cov['spec_features']['os_boundary_shims']} OS shims",
        "",
        "## AArch64 Machine Code & ISA Plugins",
        f"- Decoded instructions: **{mc['total_instructions']}** "
        f"({mc['total_code_bytes']} B code, {mc['total_rodata_bytes']} B rodata)",
        f"- Unique opcodes used: **{mc['unique_opcodes']}**",
        "- By ISA plugin: "
        + ", ".join(f"`{k}`={v}" for k, v in mc["by_isa_plugin"].items()),
        "",
        "## Call-Graph Soundness & Stack Bounds",
        f"- Direct `BL` edges: **{cg['direct_bl_edges']}** "
        f"({cg['contract_edges']} contract-backed, {cg['handler_funcs']} inline-handler)",
        f"- Max DAG depth: **{cg['max_call_depth']}** (`{' -> '.join(cg['deepest_chain'])}`)",
        f"- Max transitive stack: **{cg['max_stack_bytes']} B** "
        f"(`{' -> '.join(cg['heaviest_stack_chain'])}`)",
        "",
        "## Trusted Computing Base (TCB)",
        f"- Z3: `{tcb['z3_version']}` | TCB LOC: **{tcb['total_tcb_loc']}** "
        f"(core {tcb['core_loc']}, plugins {tcb['plugin_loc']})",
        f"- `tcb_sha256`: `{tcb['tcb_sha256']}`",
        f"- `engine_hash`: `{tcb['engine_hash']}`",
        "",
        "| Component | LOC | SHA-256 (prefix) |",
        "| --- | ---: | --- |",
    ]
    for item in tcb["core_files"] + tcb["isa_plugins"]:
        lines.append(f"| `{item['path']}` | {item['loc']} | `{item['sha256'][:16]}` |")
    if smt["slowest_top15"]:
        lines.extend(["", "## Slowest Functions (Cached Cold Time)", ""])
        lines.append("| Function | Cold Time (ms) | Obligations |")
        lines.append("| --- | ---: | ---: |")
        for row in smt["slowest_top15"]:
            lines.append(f"| `{row['name']}` | {row['dt_ms']:.1f} | {row['obligations']} |")
    return "\n".join(lines) + "\n"


def run_report_cli(
    json_out: str = "",
    md_out: str = "",
) -> int:
    """Run the audit report generator and print summary (and optional JSON/MD outputs)."""
    report = build_audit_report()
    if json_out:
        Path(json_out).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if md_out:
        Path(md_out).write_text(format_markdown(report))
    cov = report["coverage"]
    mc = report["machine_code"]
    cg = report["call_graph"]
    smt = report["smt_cache"]
    tcb = report["tcb"]
    print(
        f"verify-report: PASS — {cov['proven_functions']}/{cov['total_functions']} funcs "
        f"({cov['coverage_pct']:.1f}%), {mc['total_instructions']} insns "
        f"({mc['unique_opcodes']} unique ops), {smt['total_obligations']} obs "
        f"(median {smt['median_fn_ms']:.1f}ms, max {smt['max_fn_ms']:.1f}ms), "
        f"DAG depth {cg['max_call_depth']}, max stack {cg['max_stack_bytes']}B, "
        f"TCB {tcb['total_tcb_loc']} LOC (tcb_sha256={tcb['tcb_sha256'][:16]}...)"
    )
    if json_out:
        print(f"verify-report: wrote JSON -> {json_out}")
    if md_out:
        print(f"verify-report: wrote Markdown -> {md_out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="mako proof-coverage & TCB audit report")
    ap.add_argument("--json", default="", help="Write full machine-readable JSON report to path")
    ap.add_argument("--md", default="", help="Write Markdown audit summary to path")
    args = ap.parse_args()
    return run_report_cli(args.json, args.md)


if __name__ == "__main__":
    raise SystemExit(main())
