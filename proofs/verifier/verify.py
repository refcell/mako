#!/usr/bin/env python3
"""100% coverage formal verification runner for mako AArch64 object files."""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ProcessPoolExecutor, as_completed
import hashlib
import importlib.util
import json
import multiprocessing as mp
import queue
import subprocess
import threading
import os
from pathlib import Path
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.dont_write_bytecode = True

VERIFIER_DIR = Path(__file__).resolve().parent
REPO_ROOT = VERIFIER_DIR.parent.parent
CACHE_PATH = REPO_ROOT / ".cache" / "verify" / "cache.json"
SMT2_DIR = REPO_ROOT / ".cache" / "verify" / "smt2"
CACHE_VERSION = "mako-verify-cache-v1"
if str(VERIFIER_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIER_DIR))

import z3  # noqa: E402
from obj_loader import FuncImage, load_object  # noqa: E402
from obj_loader import Reloc, RodataSection  # noqa: E402
from spec_api import (  # noqa: E402
    check_contract_cycles,
    check_smt2_file,
    direct_call_targets,
    get_contract_registry,
    get_registry,
    verify_function,
)


def _load_specs(specs_root: Path) -> Tuple[int, Dict[str, Path], Dict[str, Path]]:
    count = 0
    sources: Dict[str, Path] = {}
    contract_sources: Dict[str, Path] = {}
    for path in sorted(specs_root.rglob("*_spec.py")):
        before_specs = set(get_registry().keys())
        before_contracts = set(get_contract_registry().keys())
        mod_name = f"mako_spec_{count}_{path.stem}"
        loader = importlib.util.spec_from_file_location(mod_name, path)
        if loader is None or loader.loader is None:
            raise RuntimeError(f"cannot load spec module {path}")
        mod = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(mod)
        for name in set(get_registry().keys()) - before_specs:
            sources[name] = path
        for cname in set(get_contract_registry().keys()) - before_contracts:
            contract_sources[cname] = path
        count += 1
    return count, sources, contract_sources


def _collect_functions() -> Dict[str, FuncImage]:
    lib_dir = REPO_ROOT / "build" / "obj" / "lib"
    bin_dir = REPO_ROOT / "build" / "obj" / "bin"
    lib_objs = sorted(lib_dir.glob("*.o")) if lib_dir.exists() else []
    bin_objs = sorted(bin_dir.glob("*.o")) if bin_dir.exists() else []
    funcs: Dict[str, FuncImage] = {}
    for obj_path in lib_objs:
        for name, img in load_object(obj_path).items():
            if name in funcs:
                raise RuntimeError(f"duplicate global text symbol {name}")
            funcs[name] = img
    for obj_path in bin_objs:
        bname = obj_path.stem.split("__")[0]
        for name, img in load_object(obj_path).items():
            key = f"{bname}::{name}" if name == "main" else name
            funcs[key] = img
    return funcs


def _sha256_file(path: Path, memo: Dict[Path, str]) -> str:
    resolved = path.resolve()
    if resolved not in memo:
        memo[resolved] = hashlib.sha256(resolved.read_bytes()).hexdigest()
    return memo[resolved]


_CORE_ENGINE_FILES = (
    "obj_loader.py",
    "aarch64_decode.py",
    "aarch64_sem.py",
    "spec_api.py",
    "isa_ext.py",
)


def _compute_engine_hash(specs_root: Path, memo: Dict[Path, str]) -> str:
    h = hashlib.sha256()
    h.update(f"{CACHE_VERSION}\0{z3.get_version_string()}\0".encode())
    for fname in _CORE_ENGINE_FILES:
        py_path = VERIFIER_DIR / fname
        rel = py_path.relative_to(REPO_ROOT).as_posix()
        h.update(f"V:{rel}:{_sha256_file(py_path, memo)}\n".encode())
    for py_path in sorted(specs_root.rglob("*.py")):
        if py_path.name.endswith("_spec.py"):
            continue
        rel = py_path.relative_to(REPO_ROOT).as_posix()
        h.update(f"H:{rel}:{_sha256_file(py_path, memo)}\n".encode())
    specs_resolved = specs_root.resolve()
    extras: List[Tuple[str, str]] = []
    for mod_name, mod in list(sys.modules.items()):
        if mod_name.startswith("mako_spec_") or mod is None:
            continue
        mod_file = getattr(mod, "__file__", None)
        if not mod_file:
            continue
        mp_path = Path(mod_file).resolve()
        try:
            mp_path.relative_to(specs_resolved)
        except ValueError:
            continue
        rel = mp_path.relative_to(REPO_ROOT).as_posix()
        extras.append((rel, _sha256_file(mp_path, memo)))
    for rel, digest in sorted(set(extras)):
        h.update(f"I:{rel}:{digest}\n".encode())
    return h.hexdigest()


def _func_digest(
    name: str,
    func: FuncImage,
    spec_path: Path,
    contract_sources: Dict[str, Path],
    engine_hash: str,
    memo: Dict[Path, str],
) -> str:
    h = hashlib.sha256()
    h.update(f"{engine_hash}\0{name}\0".encode())
    h.update(f"O:{_sha256_file(Path(func.obj_path), memo)}\0".encode())
    h.update(f"S:{_sha256_file(spec_path, memo)}\0".encode())
    dep_paths = sorted({
        contract_sources[t] for t in direct_call_targets(func) if t in contract_sources
    })
    for dp in dep_paths:
        h.update(f"C:{dp.name}:{_sha256_file(dp, memo)}\0".encode())
    from isa_ext import used_ext_files

    for ext_p in used_ext_files(func):
        h.update(f"E:{ext_p.name}:{_sha256_file(ext_p, memo)}\0".encode())
    return h.hexdigest()


def _load_cache(path: Path) -> Dict[str, Dict[str, Any]]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text())
        if raw.get("version") != CACHE_VERSION or not isinstance(raw.get("entries"), dict):
            return {}
        return dict(raw["entries"])
    except (OSError, ValueError):
        return {}


def _save_cache(path: Path, entries: Dict[str, Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".tmp.{os.getpid()}")
    payload = {"version": CACHE_VERSION, "entries": entries}
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, path)


def _worker_init(specs_root_str: str) -> None:
    sys.dont_write_bytecode = True
    if str(VERIFIER_DIR) not in sys.path:
        sys.path.insert(0, str(VERIFIER_DIR))
    _load_specs(Path(specs_root_str))


def _worker_verify(task: Tuple[str, FuncImage, Optional[str]]) -> Tuple[str, int, float]:
    name, func, emit_dir_str = task
    spec = get_registry()[name]
    emit_dir = Path(emit_dir_str) if emit_dir_str is not None else None
    t0 = time.monotonic()
    n_obs = verify_function(func, spec, emit_dir=emit_dir)
    dt_ms = (time.monotonic() - t0) * 1000.0
    return name, n_obs, dt_ms


def _func_to_json(func: FuncImage) -> Dict[str, Any]:
    insns_j = [
        [addr, word, [rel.kind, rel.target, rel.addend] if rel is not None else None]
        for addr, (word, rel) in func.insns.items()
    ]
    ro_secs_j = [
        [s.name, s.base_addr, base64.b64encode(s.data).decode("ascii")]
        for s in func.rodata_sections
    ]
    return {
        "name": func.name,
        "obj_path": func.obj_path,
        "start_addr": func.start_addr,
        "end_addr": func.end_addr,
        "insns": insns_j,
        "local_syms": [[a, s] for a, s in func.local_syms.items()],
        "all_text_syms": [[a, s] for a, s in func.all_text_syms.items()],
        "rodata_sections": ro_secs_j,
        "rodata_syms": [[k, v[0], v[1]] for k, v in func.rodata_syms.items()],
        "obj_format": func.obj_format,
    }


def _func_from_json(data: Dict[str, Any]) -> FuncImage:
    insns = {
        int(a): (int(w), Reloc(r[0], r[1], int(r[2])) if r is not None else None)
        for a, w, r in data["insns"]
    }
    ro_secs = tuple(
        RodataSection(name=n, base_addr=int(b), data=base64.b64decode(d))
        for n, b, d in data.get("rodata_sections", [])
    )
    ro_syms = {k: (s, int(a)) for k, s, a in data.get("rodata_syms", [])}
    return FuncImage(
        name=data["name"],
        obj_path=data["obj_path"],
        start_addr=int(data["start_addr"]),
        end_addr=int(data["end_addr"]),
        insns=insns,
        local_syms={int(a): s for a, s in data["local_syms"]},
        all_text_syms={int(a): s for a, s in data["all_text_syms"]},
        rodata_sections=ro_secs,
        rodata_syms=ro_syms,
        obj_format=data.get("obj_format", "macho"),
    )


def _run_pipe_worker(specs_root_str: str) -> int:
    """Persistent stdin/stdout JSON-lines worker for sandboxed parallel verification."""
    _load_specs(Path(specs_root_str))
    specs = get_registry()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        name = req["name"]
        func = _func_from_json(req["func"])
        emit_dir = Path(req["emit_dir"]) if req["emit_dir"] is not None else None
        t0 = time.monotonic()
        try:
            n_obs = verify_function(func, specs[name], emit_dir=emit_dir)
            dt_ms = (time.monotonic() - t0) * 1000.0
            resp: Dict[str, Any] = {"ok": True, "name": name, "n_obs": n_obs, "dt_ms": dt_ms}
        except Exception as exc:  # noqa: BLE001
            resp = {"ok": False, "name": name, "error": str(exc)}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


def _worker_check_smt2(path_str: str) -> Tuple[str, str]:
    return check_smt2_file(Path(path_str))


def _run_smt2_pipe_worker() -> int:
    for line in sys.stdin:
        p = line.strip()
        if not p:
            continue
        try:
            fname, rule = check_smt2_file(Path(p))
            resp: Dict[str, Any] = {"ok": True, "name": fname, "rule": rule}
        except Exception as exc:  # noqa: BLE001
            resp = {"ok": False, "error": str(exc)}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


def _check_smt2_dir(smt2_dir: Path, flt: str, jobs_arg: int, verbose: bool) -> int:
    t0 = time.monotonic()
    from smt2_cert import verify_cert_manifest

    safe_flt = flt.replace("::", "__") if flt else ""
    files, bundle_sha, manifest_errs = verify_cert_manifest(smt2_dir, safe_flt)
    if manifest_errs:
        print(f"verify: CHECK-SMT2 FAIL — {manifest_errs[0]}", file=sys.stderr)
        for extra_err in manifest_errs[1:5]:
            print(f"  {extra_err}", file=sys.stderr)
        return 1
    # LPT by file size descending so largest SMT2 benchmarks start first.
    ordered = sorted(files, key=lambda p: p.stat().st_size, reverse=True)
    cpu_cnt = os.cpu_count() or 1
    req_jobs = cpu_cnt if jobs_arg <= 0 else max(1, jobs_arg)
    n_workers = min(req_jobs, len(ordered))
    checked = 0
    try:
        if n_workers <= 1:
            for p in ordered:
                fname, rule = check_smt2_file(p)
                checked += 1
                if verbose:
                    print(f"  CERTIFIED {fname} (proof={rule})")
        else:
            try:
                ctx = mp.get_context("spawn")
                with ProcessPoolExecutor(max_workers=n_workers, mp_context=ctx) as pool:
                    futs = [pool.submit(_worker_check_smt2, str(p)) for p in ordered]
                    for fut in as_completed(futs):
                        fname, rule = fut.result()
                        checked += 1
                        if verbose:
                            print(f"  CERTIFIED {fname} (proof={rule})")
            except (PermissionError, OSError):
                work_q: queue.Queue[Path] = queue.Queue()
                for p in ordered:
                    work_q.put(p)
                lock = threading.Lock()
                first_err: List[str] = []
                env = dict(os.environ)
                env["PYTHONDONTWRITEBYTECODE"] = "1"
                cmd = [sys.executable, str(Path(__file__).resolve()), "--smt2-worker"]

                def _drv() -> None:
                    nonlocal checked
                    proc = subprocess.Popen(
                        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env,
                    )
                    assert proc.stdin is not None and proc.stdout is not None
                    try:
                        while True:
                            with lock:
                                if first_err:
                                    break
                            try:
                                p = work_q.get_nowait()
                            except queue.Empty:
                                break
                            proc.stdin.write(str(p) + "\n")
                            proc.stdin.flush()
                            line = proc.stdout.readline()
                            if not line:
                                with lock:
                                    first_err.append(f"smt2 worker exited on {p.name}")
                                break
                            resp = json.loads(line)
                            if not resp.get("ok"):
                                with lock:
                                    first_err.append(resp.get("error", f"failed on {p.name}"))
                                break
                            with lock:
                                checked += 1
                                if verbose:
                                    print(f"  CERTIFIED {resp['name']} (proof={resp['rule']})")
                    finally:
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                        proc.wait()

                threads = [threading.Thread(target=_drv, daemon=True) for _ in range(n_workers)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                if first_err:
                    raise AssertionError(first_err[0])
    except (AssertionError, RuntimeError, ValueError, z3.Z3Exception) as exc:
        print(f"verify: CHECK-SMT2 FAIL — {exc}", file=sys.stderr)
        return 1
    dt = time.monotonic() - t0
    print(
        f"verify: CHECK-SMT2 PASS — {checked}/{len(ordered)} SMT-LIB2 proof certificates "
        f"verified UNSAT with Z3 proof objects"
        + (f" (bundle_sha256={bundle_sha[:16]}...)" if bundle_sha else "")
        + f", {dt:.2f}s"
    )
    return 0


def _run_pipe_pool(
    ordered: List[str],
    funcs: Dict[str, FuncImage],
    emit_str: Optional[str],
    specs_root: Path,
    n_workers: int,
    on_done: Optional[Callable[[str, int, float], None]] = None,
) -> Dict[str, Tuple[int, float, bool]]:
    work_q: queue.Queue[str] = queue.Queue()
    for name in ordered:
        work_q.put(name)
    out: Dict[str, Tuple[int, float, bool]] = {}
    lock = threading.Lock()
    first_err: List[str] = []
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [sys.executable, str(Path(__file__).resolve()), "--worker", str(specs_root)]

    def _driver() -> None:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            while True:
                with lock:
                    if first_err:
                        break
                try:
                    name = work_q.get_nowait()
                except queue.Empty:
                    break
                payload = {
                    "name": name,
                    "func": _func_to_json(funcs[name]),
                    "emit_dir": emit_str,
                }
                proc.stdin.write(json.dumps(payload) + "\n")
                proc.stdin.flush()
                resp_line = proc.stdout.readline()
                if not resp_line:
                    with lock:
                        first_err.append(f"worker exited unexpectedly while proving {name}")
                    break
                resp = json.loads(resp_line)
                if not resp.get("ok"):
                    with lock:
                        first_err.append(resp.get("error", f"worker failed on {name}"))
                    break
                with lock:
                    n_obs_i, dt_f = int(resp["n_obs"]), float(resp["dt_ms"])
                    out[resp["name"]] = (n_obs_i, dt_f, False)
                    if on_done is not None:
                        on_done(resp["name"], n_obs_i, dt_f)
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            proc.wait()

    threads = [threading.Thread(target=_driver, daemon=True) for _ in range(n_workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if first_err:
        raise AssertionError(first_err[0])
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="mako AArch64 formal verifier")
    ap.add_argument("--filter", default="", help="Only run specs containing substring")
    ap.add_argument("--emit-smt2", action="store_true", help="Emit .smt2 proof files")
    ap.add_argument(
        "--check-smt2", action="store_true", help="Re-verify emitted .smt2 proof certificates"
    )
    ap.add_argument(
        "--audit-smt2", action="store_true", help="Audit emitted .smt2 hygiene & portability"
    )
    ap.add_argument(
        "--smt2-dir", default="", help="Directory for --emit-smt2 / --check-smt2 files"
    )
    ap.add_argument(
        "--pack-smt2", default="", help="Pack emitted .smt2 bundle into a deterministic .tar.gz"
    )
    ap.add_argument(
        "--check-archive", default="", help="Verify a standalone .tar.gz SMT-LIB2 proof archive"
    )
    ap.add_argument("--verbose", "-v", action="store_true", help="Per-function details")
    ap.add_argument("--profile", action="store_true", help="Print top 15 slowest functions")
    ap.add_argument(
        "--profile-fn", default="", help="Profile per-obligation Z3 & SymMem stats for one fn"
    )
    ap.add_argument(
        "--cross-elf", action="store_true", help="Cross-assemble and verify Linux ELF64 objects"
    )
    ap.add_argument(
        "--elf-parity", action="store_true", help="Check Mach-O vs Linux ELF64 parity gate"
    )
    ap.add_argument(
        "--audit-contracts", action="store_true", help="Audit full call-graph contract soundness"
    )
    ap.add_argument(
        "--gen-contract", default="", help="Generate @contract template for one function"
    )
    ap.add_argument(
        "--check-contracts", action="store_true", help="Z3-verify @contract & handler soundness"
    )
    ap.add_argument(
        "--strict-handlers", action="store_true", help="With --check-contracts, require clobbers"
    )
    ap.add_argument(
        "--check-vacuity", action="store_true", help="Z3 SAT-check specs & loops for vacuity"
    )
    ap.add_argument(
        "--report", action="store_true", help="Print proof-coverage, ISA & TCB audit report"
    )
    ap.add_argument("--report-json", default="", help="Write audit report JSON to path")
    ap.add_argument("--report-md", default="", help="Write audit report Markdown to path")
    ap.add_argument(
        "--jobs", "-j", type=int, default=0, help="Worker processes (0 = CPU count)"
    )
    ap.add_argument("--no-cache", action="store_true", help="Bypass incremental proof cache")
    ap.add_argument("--clear-cache", action="store_true", help="Delete proof cache first")
    ap.add_argument("--worker", default="", help=argparse.SUPPRESS)
    ap.add_argument("--smt2-worker", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.worker:
        return _run_pipe_worker(args.worker)
    if args.smt2_worker:
        return _run_smt2_pipe_worker()
    if args.profile_fn:
        from profile_fn import profile_function

        return profile_function(args.profile_fn)
    if args.cross_elf:
        from cross_elf import run_cross_elf

        return run_cross_elf(args.filter, args.jobs, args.no_cache, args.verbose)
    if args.elf_parity:
        from cross_elf import run_elf_parity

        return run_elf_parity(args.jobs)
    if args.audit_contracts:
        from gen_contract import run_audit_cli

        return run_audit_cli()
    if args.gen_contract:
        from gen_contract import run_gen_cli

        return run_gen_cli(args.gen_contract)
    if args.check_contracts:
        from check_contracts import run_check_contracts_cli

        return run_check_contracts_cli(args.filter, args.strict_handlers)
    if args.check_vacuity:
        from check_vacuity import run_check_vacuity_cli

        return run_check_vacuity_cli(args.filter)
    if args.report or args.report_json or args.report_md:
        from audit_report import run_report_cli

        return run_report_cli(args.report_json, args.report_md)
    smt2_dir = Path(args.smt2_dir) if args.smt2_dir else SMT2_DIR
    if args.check_smt2 and not args.emit_smt2:
        return _check_smt2_dir(smt2_dir, args.filter, args.jobs, args.verbose)
    if args.audit_smt2 and not args.emit_smt2:
        from smt2_cert import audit_cert_dir

        rep = audit_cert_dir(smt2_dir, args.filter)
        if rep["errors"]:
            print(f"verify: AUDIT-SMT2 FAIL — {rep['errors'][0]}", file=sys.stderr)
            return 1
        print(
            f"verify: AUDIT-SMT2 OK — {rep['total_files']} certs ({rep['total_bytes']} B, "
            f"pure_smtlib26={rep['pure_smtlib26_files']}/{rep['total_files']}, "
            f"logics={rep['logics']}, extensions={rep['extensions']})"
        )
        return 0
    if args.check_archive:
        from smt2_cert import verify_cert_archive

        return verify_cert_archive(
            Path(args.check_archive), _check_smt2_dir, args.filter, args.jobs, args.verbose
        )

    if args.clear_cache and CACHE_PATH.exists():
        CACHE_PATH.unlink()

    t0 = time.monotonic()
    specs_root = REPO_ROOT / "proofs" / "specs"
    spec_files, spec_sources, contract_sources = _load_specs(specs_root)
    funcs = _collect_functions()
    specs = get_registry()
    contracts = get_contract_registry()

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
    unproved_contracts = sorted(set(contracts.keys()) - set(specs.keys()))
    if unproved_contracts:
        print("verify: FAIL — @contract without matching verified ProofSpec:", file=sys.stderr)
        for c in unproved_contracts:
            print(f"  UNPROVED CONTRACT: {c}", file=sys.stderr)
        return 1
    try:
        check_contract_cycles(funcs, specs, contracts)
    except AssertionError as exc:
        print(f"verify: FAIL — {exc}", file=sys.stderr)
        return 1

    emit_dir = smt2_dir if args.emit_smt2 else None
    if emit_dir is not None and emit_dir.exists():
        for old_smt in emit_dir.glob("*.smt2"):
            old_smt.unlink()
        old_manifest = emit_dir / "manifest.json"
        if old_manifest.exists():
            old_manifest.unlink()
    use_cache = (not args.no_cache) and (emit_dir is None)
    cache_entries = _load_cache(CACHE_PATH)
    file_memo: Dict[Path, str] = {}
    engine_hash = _compute_engine_hash(specs_root, file_memo)

    selected = [n for n in sorted(funcs.keys()) if (not args.filter or args.filter in n)]
    digests: Dict[str, str] = {}
    results: Dict[str, Tuple[int, float, bool]] = {}
    shims_to_run: List[str] = []
    heavy_to_run: List[str] = []

    for name in selected:
        dig = _func_digest(
            name, funcs[name], spec_sources[name], contract_sources, engine_hash, file_memo
        )
        digests[name] = dig
        cached = cache_entries.get(name) if use_cache else None
        if (
            cached is not None
            and cached.get("digest") == dig
            and isinstance(cached.get("obligations"), int)
        ):
            results[name] = (cached["obligations"], 0.0, True)
        elif specs[name].os_boundary_shim:
            shims_to_run.append(name)
        else:
            heavy_to_run.append(name)

    live_cache = dict(cache_entries)
    ckpt_count = 0

    def _record_done(fn_name: str, n_obs_v: int, dt_v: float) -> None:
        nonlocal ckpt_count
        live_cache[fn_name] = {
            "digest": digests[fn_name],
            "obligations": n_obs_v,
            "last_ms": round(dt_v, 2),
        }
        ckpt_count += 1
        if ckpt_count % 16 == 0:
            _save_cache(CACHE_PATH, live_cache)

    try:
        for name in shims_to_run:
            fn_t0 = time.monotonic()
            n_obs = verify_function(funcs[name], specs[name], emit_dir=emit_dir)
            dt_ms = (time.monotonic() - fn_t0) * 1000.0
            results[name] = (n_obs, dt_ms, False)
            _record_done(name, n_obs, dt_ms)

        cpu_cnt = os.cpu_count() or 1
        env_jobs = int(os.environ.get("MAKO_VERIFY_JOBS", "0") or "0")
        auto_jobs = env_jobs if env_jobs > 0 else min(cpu_cnt, 10)
        req_jobs = auto_jobs if args.jobs <= 0 else max(1, args.jobs)
        n_workers = min(req_jobs, len(heavy_to_run)) if heavy_to_run else 0
        if n_workers <= 1:
            for name in heavy_to_run:
                fn_t0 = time.monotonic()
                n_obs = verify_function(funcs[name], specs[name], emit_dir=emit_dir)
                dt_ms = (time.monotonic() - fn_t0) * 1000.0
                results[name] = (n_obs, dt_ms, False)
                _record_done(name, n_obs, dt_ms)
        else:
            # LPT scheduling: submit slowest/largest functions first to minimize tail latency.
            def _est_cost(fn_name: str) -> Tuple[float, int, str]:
                prev = cache_entries.get(fn_name, {}).get("last_ms")
                prev_ms = float(prev) if isinstance(prev, (int, float)) else -1.0
                return (prev_ms, len(funcs[fn_name].insns), fn_name)

            ordered = sorted(heavy_to_run, key=_est_cost, reverse=True)
            emit_str = str(emit_dir) if emit_dir is not None else None
            try:
                ctx = mp.get_context("spawn")
                with ProcessPoolExecutor(
                    max_workers=n_workers,
                    mp_context=ctx,
                    initializer=_worker_init,
                    initargs=(str(specs_root),),
                ) as pool:
                    futs = [pool.submit(_worker_verify, (n, funcs[n], emit_str)) for n in ordered]
                    for fut in as_completed(futs):
                        name, n_obs, dt_ms = fut.result()
                        results[name] = (n_obs, dt_ms, False)
                        _record_done(name, n_obs, dt_ms)
            except (PermissionError, OSError):
                results.update(
                    _run_pipe_pool(ordered, funcs, emit_str, specs_root, n_workers, _record_done)
                )
    except (AssertionError, RuntimeError, ValueError) as exc:
        print(f"verify: FAIL — {exc}", file=sys.stderr)
        return 1

    # Persist verified results atomically.
    new_cache = dict(cache_entries) if args.filter else {}
    if not args.filter:
        for k, v in cache_entries.items():
            if k in funcs:
                new_cache[k] = v
    for name in selected:
        n_obs, dt_ms, was_cached = results[name]
        if not was_cached:
            new_cache[name] = {
                "digest": digests[name],
                "obligations": n_obs,
                "last_ms": round(dt_ms, 2),
            }
    _save_cache(CACHE_PATH, new_cache)

    total_obligations = 0
    cached_fns = 0
    for name in selected:
        n_obs, dt_ms, was_cached = results[name]
        total_obligations += n_obs
        if was_cached:
            cached_fns += 1
        if args.verbose:
            tag = "cached" if was_cached else f"{dt_ms:6.1f} ms"
            print(f"  PROVED {name:34s} ({n_obs:3d} obligations, {tag})")

    dt_total = time.monotonic() - t0
    verified_fns = len(selected)
    cov = 100.0 if not args.filter else (100.0 * verified_fns / max(1, len(funcs)))
    cache_note = f" ({cached_fns} cached)" if cached_fns else ""
    print(
        f"verify: PASS — {verified_fns}/{len(funcs)} functions ({cov:.1f}% coverage), "
        f"{total_obligations} SMT obligations UNSAT{cache_note}, {spec_files} spec modules, "
        f"0 unproven shortcuts, {dt_total:.2f}s"
    )
    if args.profile:
        ranked = sorted(
            (
                (float(new_cache.get(n, {}).get("last_ms", 0.0)), results[n][0], n)
                for n in selected
            ),
            reverse=True,
        )
        print("verify: top 15 slowest functions:")
        for ms, n_obs, fn_name in ranked[:15]:
            print(f"  {ms / 1000.0:7.2f}s  ({n_obs:3d} obs)  {fn_name}")
    if emit_dir is not None:
        from smt2_cert import build_cert_manifest, pack_cert_archive

        func_digests = {n: digests[n] for n in selected if not specs[n].os_boundary_shim}
        func_obs = {n: results[n][0] for n in selected if not specs[n].os_boundary_shim}
        manifest = build_cert_manifest(
            emit_dir, func_digests, func_obs, z3.get_version_string(), filtered=bool(args.filter)
        )
        print(
            f"verify: EMIT-SMT2 — {manifest['expected_files']} certificates "
            f"({manifest['total_bytes']} B, bundle_sha256={manifest['bundle_sha256'][:16]}...)"
        )
        if args.pack_smt2:
            n_packed, b_sha, arc_sha = pack_cert_archive(emit_dir, Path(args.pack_smt2))
            print(
                f"verify: PACK-SMT2 — {args.pack_smt2} ({n_packed} certs, "
                f"bundle={b_sha[:16]}..., archive_sha256={arc_sha[:16]}...)"
            )
    elif args.pack_smt2:
        from smt2_cert import pack_cert_archive

        n_packed, b_sha, arc_sha = pack_cert_archive(smt2_dir, Path(args.pack_smt2))
        print(
            f"verify: PACK-SMT2 — {args.pack_smt2} ({n_packed} certs, "
            f"bundle={b_sha[:16]}..., archive_sha256={arc_sha[:16]}...)"
        )
    if args.audit_smt2:
        from smt2_cert import audit_cert_dir

        rep = audit_cert_dir(smt2_dir, args.filter)
        if rep["errors"]:
            print(f"verify: AUDIT-SMT2 FAIL — {rep['errors'][0]}", file=sys.stderr)
            return 1
        print(
            f"verify: AUDIT-SMT2 OK — {rep['total_files']} certs ({rep['total_bytes']} B, "
            f"pure_smtlib26={rep['pure_smtlib26_files']}/{rep['total_files']}, "
            f"logics={rep['logics']}, extensions={rep['extensions']})"
        )
    if args.check_smt2:
        return _check_smt2_dir(smt2_dir, args.filter, args.jobs, args.verbose)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
