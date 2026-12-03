#!/usr/bin/env python3
"""Cross-architecture Linux AArch64 ELF64 full-repo assembly + formal verification driver."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Dict, List, Tuple

sys.dont_write_bytecode = True

VERIFIER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VERIFIER_DIR.parent.parent
ELF_OBJ_DIR = REPO_ROOT / ".cache" / "verify" / "elf_obj"
ELF_CACHE_PATH = REPO_ROOT / ".cache" / "verify" / "cache_elf.json"
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

from obj_loader import FuncImage, load_object  # noqa: E402
from spec_api import (  # noqa: E402
    check_contract_cycles,
    get_contract_registry,
    get_registry,
    verify_function,
)


def _assemble_one(src: Path, out_obj: Path, inc_dir: Path) -> Path:
    out_obj.parent.mkdir(parents=True, exist_ok=True)
    stamp = out_obj.with_suffix(".sha")
    # Hash source + headers so stale objects rebuild cleanly.
    h = hashlib.sha256(src.read_bytes())
    for inc in sorted(inc_dir.rglob("*.inc")):
        h.update(inc.read_bytes())
    digest = h.hexdigest()
    if out_obj.exists() and stamp.exists() and stamp.read_text().strip() == digest:
        return out_obj
    subprocess.check_call([
        "clang", "--target=aarch64-linux-gnu", "-Wa,-L", f"-I{inc_dir}",
        "-c", str(src), "-o", str(out_obj),
    ])
    stamp.write_text(digest + "\n")
    return out_obj


def collect_elf_functions(jobs: int = 0) -> Tuple[Dict[str, FuncImage], int]:
    """Cross-assemble all mako library + binary sources to Linux ELF64 and load FuncImages."""
    lib_srcs = sorted(
        p for p in (REPO_ROOT / "src").rglob("*.S")
        if not p.name.endswith("_test.S") and p.name != "os_darwin.S"
    )
    bin_srcs = sorted((REPO_ROOT / "bin").glob("*/main.S"))
    inc_dir = REPO_ROOT / "include"
    lib_dir = ELF_OBJ_DIR / "lib"
    bin_dir = ELF_OBJ_DIR / "bin"

    tasks: List[Tuple[str, Path, Path]] = []
    for s in lib_srcs:
        safe = s.relative_to(REPO_ROOT / "src").as_posix().replace("/", "__")
        tasks.append(("lib", s, lib_dir / f"{safe[:-2]}.o"))
    for s in bin_srcs:
        bname = s.parent.name
        tasks.append((bname, s, bin_dir / f"{bname}__main.o"))

    workers = min(os.cpu_count() or 1, max(1, jobs) if jobs > 0 else 8, max(1, len(tasks)))
    built: List[Tuple[str, Path]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(_assemble_one, src, dst, inc_dir): (tag, dst) for tag, src, dst in tasks
        }
        for fut in as_completed(futs):
            tag, dst = futs[fut]
            fut.result()
            built.append((tag, dst))

    funcs: Dict[str, FuncImage] = {}
    for tag, obj_p in sorted(built, key=lambda x: str(x[1])):
        for name, img in load_object(obj_p).items():
            assert img.obj_format == "elf", f"expected elf format for {obj_p}"
            key = f"{tag}::{name}" if (tag != "lib" and name == "main") else name
            if key in funcs:
                raise RuntimeError(f"duplicate Linux ELF symbol {key}")
            funcs[key] = img
    return funcs, len(tasks)


def run_cross_elf(
    flt: str = "",
    jobs_arg: int = 0,
    no_cache: bool = False,
    verbose: bool = False,
) -> int:
    """Cross-assemble and formally verify Linux AArch64 ELF64 objects with 100% coverage gate."""
    import verify as vmod

    t0 = time.monotonic()
    specs_root = REPO_ROOT / "proofs" / "specs"
    spec_files, spec_sources, contract_sources = vmod._load_specs(specs_root)
    funcs, n_objs = collect_elf_functions(jobs_arg)
    specs = get_registry()
    contracts = get_contract_registry()

    missing = sorted(set(funcs.keys()) - set(specs.keys()))
    stale = sorted(set(specs.keys()) - set(funcs.keys()))
    if missing:
        print("verify-elf: FAIL — unproven Linux ELF functions:", file=sys.stderr)
        for m in missing:
            print(f"  MISSING PROOF: {m} ({funcs[m].obj_path})", file=sys.stderr)
        return 1
    if stale:
        print("verify-elf: FAIL — stale proof specs without Linux ELF symbol:", file=sys.stderr)
        for s in stale:
            print(f"  STALE SPEC: {s}", file=sys.stderr)
        return 1
    check_contract_cycles(funcs, specs, contracts)

    cache_entries = {} if no_cache else vmod._load_cache(ELF_CACHE_PATH)
    file_memo: Dict[Path, str] = {}
    engine_hash = vmod._compute_engine_hash(specs_root, file_memo)
    selected = [n for n in sorted(funcs.keys()) if (not flt or flt in n)]

    digests: Dict[str, str] = {}
    results: Dict[str, Tuple[int, float, bool]] = {}
    shims: List[str] = []
    heavy: List[str] = []
    for name in selected:
        dig = vmod._func_digest(
            name, funcs[name], spec_sources[name], contract_sources, engine_hash, file_memo
        )
        digests[name] = dig
        cached = cache_entries.get(name) if not no_cache else None
        if cached and cached.get("digest") == dig and isinstance(cached.get("obligations"), int):
            results[name] = (cached["obligations"], 0.0, True)
        elif specs[name].os_boundary_shim:
            shims.append(name)
        else:
            heavy.append(name)

    live_cache = dict(cache_entries)
    ckpt = 0

    def _on_done(fn_name: str, n_obs_v: int, dt_v: float) -> None:
        nonlocal ckpt
        live_cache[fn_name] = {
            "digest": digests[fn_name],
            "obligations": n_obs_v,
            "last_ms": round(dt_v, 2),
        }
        ckpt += 1
        if ckpt % 16 == 0:
            vmod._save_cache(ELF_CACHE_PATH, live_cache)

    try:
        for name in shims:
            fn_t0 = time.monotonic()
            n_obs = verify_function(funcs[name], specs[name])
            dt_ms = (time.monotonic() - fn_t0) * 1000.0
            results[name] = (n_obs, dt_ms, False)
            _on_done(name, n_obs, dt_ms)

        cpu_cnt = os.cpu_count() or 1
        req_jobs = min(cpu_cnt, 10) if jobs_arg <= 0 else max(1, jobs_arg)
        n_workers = min(req_jobs, len(heavy)) if heavy else 0
        if n_workers <= 1:
            for name in heavy:
                fn_t0 = time.monotonic()
                n_obs = verify_function(funcs[name], specs[name])
                dt_ms = (time.monotonic() - fn_t0) * 1000.0
                results[name] = (n_obs, dt_ms, False)
                _on_done(name, n_obs, dt_ms)
        else:
            ordered = sorted(heavy, key=lambda n: len(funcs[n].insns), reverse=True)
            results.update(
                vmod._run_pipe_pool(ordered, funcs, None, specs_root, n_workers, _on_done)
            )
    except (AssertionError, RuntimeError, ValueError) as exc:
        print(f"verify-elf: FAIL — {exc}", file=sys.stderr)
        return 1

    vmod._save_cache(ELF_CACHE_PATH, live_cache)
    total_obs = sum(results[n][0] for n in selected)
    cached_cnt = sum(1 for n in selected if results[n][2])
    if verbose:
        for name in selected:
            n_obs, dt_ms, was_c = results[name]
            tag = "cached" if was_c else f"{dt_ms:6.1f} ms"
            print(f"  ELF-PROVED {name:34s} ({n_obs:3d} obligations, {tag})")
    dt_total = time.monotonic() - t0
    cov = 100.0 if not flt else (100.0 * len(selected) / max(1, len(funcs)))
    cnote = f" ({cached_cnt} cached)" if cached_cnt else ""
    print(
        f"verify-elf: PASS — {len(selected)}/{len(funcs)} Linux ELF64 functions ({cov:.1f}% "
        f"coverage, {n_objs} objs), {total_obs} SMT obligations UNSAT{cnote}, "
        f"{spec_files} spec modules, {dt_total:.2f}s"
    )
    return 0


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser(description="mako Linux ELF64 cross-architecture formal verifier")
    ap.add_argument("--filter", default="", help="Only verify functions containing substring")
    ap.add_argument("--jobs", "-j", type=int, default=0, help="Worker processes (0 = auto)")
    ap.add_argument("--no-cache", action="store_true", help="Bypass ELF incremental cache")
    ap.add_argument("--verbose", "-v", action="store_true", help="Per-function output")
    args = ap.parse_args()
    return run_cross_elf(args.filter, args.jobs, args.no_cache, args.verbose)


if __name__ == "__main__":
    raise SystemExit(main())
