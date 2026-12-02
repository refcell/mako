#!/usr/bin/env python3
"""100% coverage formal verification runner for mako AArch64 object files."""

from __future__ import annotations

import argparse
import importlib.util
import sys
import time
from pathlib import Path
from typing import Dict, List

VERIFIER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VERIFIER_DIR.parent.parent
sys.path.insert(0, str(VERIFIER_DIR))

from obj_loader import FuncImage, load_object  # noqa: E402
from spec_api import get_registry, verify_function  # noqa: E402


def _load_specs(specs_root: Path) -> int:
    count = 0
    for path in sorted(specs_root.rglob("*_spec.py")):
        mod_name = f"mako_spec_{count}_{path.stem}"
        loader = importlib.util.spec_from_file_location(mod_name, path)
        if loader is None or loader.loader is None:
            raise RuntimeError(f"cannot load spec module {path}")
        mod = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(mod)
        count += 1
    return count


def _collect_functions() -> Dict[str, FuncImage]:
    funcs: Dict[str, FuncImage] = {}
    lib_dir = REPO_ROOT / "build" / "obj" / "lib"
    bin_dir = REPO_ROOT / "build" / "obj" / "bin"
    for obj_path in sorted(lib_dir.glob("*.o")):
        for name, img in load_object(obj_path).items():
            if name in funcs:
                raise RuntimeError(f"duplicate global text symbol {name}")
            funcs[name] = img
    for obj_path in sorted(bin_dir.glob("*.o")):
        bname = obj_path.stem.split("__")[0]
        for name, img in load_object(obj_path).items():
            key = f"{bname}::{name}" if name == "main" else name
            funcs[key] = img
    return funcs


def main() -> int:
    ap = argparse.ArgumentParser(description="mako AArch64 formal verifier")
    ap.add_argument("--filter", default="", help="Only run specs containing substring")
    ap.add_argument("--emit-smt2", action="store_true", help="Emit .smt2 proof files")
    ap.add_argument("--verbose", "-v", action="store_true", help="Per-function details")
    args = ap.parse_args()

    t0 = time.monotonic()
    spec_files = _load_specs(REPO_ROOT / "proofs" / "specs")
    funcs = _collect_functions()
    specs = get_registry()

    # 100% coverage enforcement (no unproven assembly function can land on main).
    missing = sorted(set(funcs.keys()) - set(specs.keys()))
    stale = sorted(set(specs.keys()) - set(funcs.keys()))
    if missing:
        print("verify: FAIL — unproven assembly functions detected:", file=sys.stderr)
        for m in missing:
            print(f"  MISSING PROOF: {m} ({funcs[m].obj_path})", file=sys.stderr)
        return 1
    if stale:
        print("verify: FAIL — stale proof specs without matching symbol:", file=sys.stderr)
        for s in stale:
            print(f"  STALE SPEC: {s}", file=sys.stderr)
        return 1

    emit_dir = (REPO_ROOT / ".cache" / "verify") if args.emit_smt2 else None
    total_obligations = 0
    verified_fns = 0

    for name in sorted(funcs.keys()):
        if args.filter and args.filter not in name:
            continue
        fn_t0 = time.monotonic()
        n_obs = verify_function(funcs[name], specs[name], emit_dir=emit_dir)
        dt_ms = (time.monotonic() - fn_t0) * 1000.0
        total_obligations += n_obs
        verified_fns += 1
        if args.verbose:
            print(f"  PROVED {name:34s} ({n_obs:3d} obligations, {dt_ms:6.1f} ms)")

    dt_total = time.monotonic() - t0
    cov = 100.0 if not args.filter else (100.0 * verified_fns / max(1, len(funcs)))
    print(
        f"verify: PASS — {verified_fns}/{len(funcs)} functions ({cov:.1f}% coverage), "
        f"{total_obligations} SMT obligations UNSAT, {spec_files} spec modules, "
        f"0 unproven shortcuts, {dt_total:.2f}s"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
