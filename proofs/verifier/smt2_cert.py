"""Tamper-evident SMT-LIB2 proof-certificate manifest & deterministic .tar.gz archive."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

CERT_VERSION = "mako-smt2-cert-v2"
_ASSERT_FALSE_RE = re.compile(r"\(\s*assert\s+false\s*\)")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_smt2_hygiene(fname: str, raw: bytes) -> Optional[str]:
    text = raw.decode("utf-8", errors="replace")
    if "(check-sat)" not in text:
        return f"[{fname}] missing (check-sat) command"
    if _ASSERT_FALSE_RE.search(text):
        return f"[{fname}] forbidden vacuous (assert false) shortcut"
    return None


def _compute_bundle_root(
    z3_version: str,
    filtered: bool,
    files_meta: Dict[str, Dict[str, Any]],
    funcs_meta: Dict[str, Dict[str, Any]],
) -> str:
    h = hashlib.sha256()
    h.update(f"{CERT_VERSION}\0{z3_version}\0{int(filtered)}\n".encode())
    for fname in sorted(files_meta):
        ent = files_meta[fname]
        h.update(f"F:{fname}:{ent['sha256']}:{ent['bytes']}\n".encode())
    for fn_name in sorted(funcs_meta):
        ent = funcs_meta[fn_name]
        h.update(f"S:{fn_name}:{ent['digest']}:{ent['obligations']}\n".encode())
    return h.hexdigest()


def build_cert_manifest(
    smt2_dir: Path,
    func_digests: Dict[str, str],
    func_obs: Dict[str, int],
    z3_version: str,
    filtered: bool = False,
) -> Dict[str, Any]:
    """Build and write tamper-evident manifest.json over emitted .smt2 certificates."""
    smt2_dir.mkdir(parents=True, exist_ok=True)
    smt2_files = sorted(smt2_dir.glob("*.smt2"))
    files_meta: Dict[str, Dict[str, Any]] = {}
    total_bytes = 0
    for p in smt2_files:
        raw = p.read_bytes()
        err = _check_smt2_hygiene(p.name, raw)
        if err is not None:
            raise AssertionError(f"SMT2 certificate hygiene failed: {err}")
        files_meta[p.name] = {"sha256": _sha256_bytes(raw), "bytes": len(raw)}
        total_bytes += len(raw)

    funcs_meta = {
        fn: {"digest": func_digests[fn], "obligations": int(func_obs[fn])}
        for fn in sorted(func_obs)
    }
    expected_files = sum(int(v) for v in func_obs.values())
    if not filtered and len(smt2_files) != expected_files:
        raise AssertionError(
            f"SMT2 emission mismatch: wrote {len(smt2_files)} files, expected {expected_files}"
        )
    bundle_root = _compute_bundle_root(z3_version, filtered, files_meta, funcs_meta)
    manifest: Dict[str, Any] = {
        "version": CERT_VERSION,
        "z3_version": z3_version,
        "filtered": filtered,
        "expected_files": len(smt2_files),
        "total_bytes": total_bytes,
        "bundle_sha256": bundle_root,
        "functions": funcs_meta,
        "files": files_meta,
    }
    (smt2_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def verify_cert_manifest(
    smt2_dir: Path,
    safe_flt: str = "",
) -> Tuple[List[Path], Optional[str], List[str]]:
    """Fail-closed integrity check of manifest.json + every .smt2 file on disk."""
    errors: List[str] = []
    if not smt2_dir.exists():
        return [], None, [f"SMT2 directory not found: {smt2_dir}"]
    all_files = sorted(smt2_dir.glob("*.smt2"))
    files = [p for p in all_files if (not safe_flt or safe_flt in p.name)]
    if not files:
        return [], None, [f"no .smt2 certificates found in {smt2_dir}"]

    manifest_path = smt2_dir / "manifest.json"
    if not manifest_path.exists():
        for p in files:
            err = _check_smt2_hygiene(p.name, p.read_bytes())
            if err is not None:
                errors.append(err)
        return files, None, errors

    try:
        manifest = json.loads(manifest_path.read_text())
    except (OSError, ValueError) as exc:
        return files, None, [f"corrupt manifest.json: {exc}"]

    if manifest.get("version") != CERT_VERSION:
        exp = int(manifest.get("expected_files", -1))
        if not safe_flt and exp >= 0 and len(files) != exp:
            errors.append(f"SMT2 certificate count mismatch ({len(files)} != {exp})")
        for p in files:
            err = _check_smt2_hygiene(p.name, p.read_bytes())
            if err is not None:
                errors.append(err)
        return files, None, errors

    files_meta = manifest.get("files")
    funcs_meta = manifest.get("functions")
    if not isinstance(files_meta, dict) or not isinstance(funcs_meta, dict):
        return files, None, ["manifest.json missing files/functions tables"]

    disk_names = {p.name for p in all_files}
    meta_names = set(files_meta.keys())
    if not safe_flt:
        missing = sorted(meta_names - disk_names)
        extra = sorted(disk_names - meta_names)
        if missing:
            errors.append(f"missing {len(missing)} .smt2 certificates (e.g. {missing[0]})")
        if extra:
            errors.append(f"unexpected {len(extra)} extra .smt2 files (e.g. {extra[0]})")
        exp = int(manifest.get("expected_files", -1))
        if len(all_files) != exp:
            errors.append(f"SMT2 certificate count mismatch ({len(all_files)} != {exp})")

    live_meta: Dict[str, Dict[str, Any]] = {}
    for p in files:
        raw = p.read_bytes()
        err = _check_smt2_hygiene(p.name, raw)
        if err is not None:
            errors.append(err)
            continue
        ent = files_meta.get(p.name)
        if not isinstance(ent, dict):
            errors.append(f"[{p.name}] not listed in manifest.json")
            continue
        sha = _sha256_bytes(raw)
        if sha != ent.get("sha256") or len(raw) != ent.get("bytes"):
            errors.append(f"[{p.name}] SHA-256 or byte-length tampering detected")
            continue
        live_meta[p.name] = {"sha256": sha, "bytes": len(raw)}

    bundle_sha = str(manifest.get("bundle_sha256", ""))
    if not safe_flt and not errors:
        recomputed = _compute_bundle_root(
            str(manifest.get("z3_version", "")),
            bool(manifest.get("filtered", False)),
            live_meta,
            funcs_meta,
        )
        if recomputed != bundle_sha:
            errors.append(
                f"bundle_sha256 mismatch: expected {bundle_sha[:16]}..., got {recomputed[:16]}..."
            )
    return files, bundle_sha, errors


def pack_cert_archive(smt2_dir: Path, archive_path: Path) -> Tuple[int, str, str]:
    """Pack manifest.json and all .smt2 certificates into a deterministic .tar.gz archive."""
    files, bundle_sha, errors = verify_cert_manifest(smt2_dir)
    if errors:
        raise AssertionError("cannot pack invalid certificate dir: " + "; ".join(errors[:5]))
    manifest_path = smt2_dir / "manifest.json"
    if not manifest_path.exists():
        raise AssertionError(f"manifest.json missing in {smt2_dir}")
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    entries = [manifest_path] + sorted(files, key=lambda p: p.name)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for p in entries:
                raw = p.read_bytes()
                ti = tarfile.TarInfo(name=p.name)
                ti.size = len(raw)
                ti.mtime = 0
                ti.mode = 0o644
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                tf.addfile(ti, io.BytesIO(raw))
    raw_archive = buf.getvalue()
    archive_path.write_bytes(raw_archive)
    return len(files), bundle_sha or "", _sha256_bytes(raw_archive)


def extract_cert_archive(archive_path: Path, dst_dir: Path) -> int:
    """Safely extract a .tar.gz certificate archive, rejecting traversal or non-regular entries."""
    if not archive_path.exists():
        raise AssertionError(f"certificate archive not found: {archive_path}")
    count = 0
    with tarfile.open(archive_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                raise AssertionError(f"non-regular entry in cert archive: {member.name}")
            if member.name.startswith("/") or "/" in member.name or ".." in member.name:
                raise AssertionError(f"unsafe path in cert archive: {member.name}")
            if not (member.name == "manifest.json" or member.name.endswith(".smt2")):
                raise AssertionError(f"unexpected file type in cert archive: {member.name}")
            src = tf.extractfile(member)
            if src is None:
                raise AssertionError(f"cannot read entry in cert archive: {member.name}")
            (dst_dir / member.name).write_bytes(src.read())
            count += 1
    return count


def verify_cert_archive(
    archive_path: Path,
    check_dir_fn: Callable[[Path, str, int, bool], int],
    flt: str = "",
    jobs: int = 0,
    verbose: bool = False,
) -> int:
    """Extract, integrity-check, and Z3-proof-check a .tar.gz certificate archive."""
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        try:
            n_entries = extract_cert_archive(archive_path, work)
        except (AssertionError, tarfile.TarError, OSError) as exc:
            print(f"verify-cert: FAIL — {exc}", file=sys.stderr)
            return 1
        rc = check_dir_fn(work, flt, jobs, verbose)
        if rc == 0:
            arc_sha = _sha256_bytes(archive_path.read_bytes())[:16]
            print(
                f"verify-cert: ARCHIVE PASS — {archive_path.name} "
                f"({n_entries} entries, archive_sha256={arc_sha}..., "
                f"{time.monotonic() - t0:.2f}s)"
            )
        return rc
