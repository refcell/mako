"""Tamper-evident SMT-LIB2 proof-certificate auditing, lowering, manifests, and archives.

Every exported `.smt2` proof obligation is audited with a comment/string-aware SMT-LIB 2.6
S-expression parser, lowered free of non-portable Z3-only rotate symbols, hashed into a
canonical `manifest.json` (`mako-smt2-cert-v2`), and packed into a bit-for-bit reproducible
`.tar.gz` bundle (sorted members, mtime=0, uid/gid=0, deterministic gzip header) so any third
party can verify the entire proof bundle offline.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import z3

CERT_VERSION = "mako-smt2-cert-v2"
MANIFEST_NAME = "manifest.json"
MAX_ARCHIVE_MEMBER_BYTES = 128 * 1024 * 1024
MAX_PROOF_AUDIT_NODES = 25_000

ALLOWED_LOGICS = frozenset({
    "QF_BV", "QF_UFBV", "QF_ABV", "QF_AUFBV",
    "BV", "UFBV", "ABV", "AUFBV",
    "QF_BVFP", "QF_UFBVFP", "QF_ABVFP", "QF_AUFBVFP",
    "BVFP", "UFBVFP", "ABVFP", "AUFBVFP",
})
ALLOWED_COMMANDS = frozenset({
    "set-logic", "set-info", "declare-fun", "declare-const",
    "declare-sort", "define-fun", "assert", "check-sat",
})
SAFE_SET_INFO_KEYS = frozenset({
    ":status", ":smt-lib-version", ":source", ":category", ":license",
})
_UNPARSEABLE_Z3_SYMS = frozenset({"ext_rotate_right", "ext_rotate_left"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ROT_KINDS = frozenset({
    z3.Z3_OP_EXT_ROTATE_RIGHT,
    z3.Z3_OP_EXT_ROTATE_LEFT,
    z3.Z3_OP_ROTATE_RIGHT,
    z3.Z3_OP_ROTATE_LEFT,
})


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def parse_smt2_commands(text: str) -> List[List[Any]]:
    """Parse an SMT-LIB 2.6 script into top-level S-expression commands.

    Handles `;` line comments, `"..."` string literals (with `""` escapes), and `|...|`
    quoted symbols. Raises `ValueError` on malformed syntax, unbalanced parens, or bare
    top-level tokens.
    """
    n = len(text)
    i = 0
    cmds: List[List[Any]] = []
    stack: List[List[Any]] = []

    while i < n:
        ch = text[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == ";":
            nl = text.find("\n", i + 1)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "(":
            lst: List[Any] = []
            if stack:
                stack[-1].append(lst)
            stack.append(lst)
            i += 1
            continue
        if ch == ")":
            if not stack:
                raise ValueError("unmatched closing ')'")
            done = stack.pop()
            if not stack:
                cmds.append(done)
            i += 1
            continue
        if not stack:
            raise ValueError(f"bare top-level token starting with {ch!r}")
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == '"':
                    if j + 1 < n and text[j + 1] == '"':
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            else:
                raise ValueError("unterminated string literal")
            stack[-1].append(text[i:j])
            i = j
            continue
        if ch == "|":
            end = text.find("|", i + 1)
            if end < 0:
                raise ValueError("unterminated quoted symbol '|...|'")
            stack[-1].append(text[i : end + 1])
            i = end + 1
            continue
        j = i + 1
        while j < n and text[j] not in " \t\r\n();\"|":
            j += 1
        stack[-1].append(text[i:j])
        i = j

    if stack:
        raise ValueError(f"unclosed '(' ({len(stack)} open)")
    return cmds


def _is_trivial_false_expr(expr: Any) -> bool:
    """Reject trivial vacuous assertion shortcuts like `false`, `(not true)`, `(= true false)`."""
    while isinstance(expr, list) and len(expr) == 3 and expr[0] == "let":
        expr = expr[2]
    if expr == "false":
        return True
    if not isinstance(expr, list) or not expr:
        return False
    head = expr[0]
    if head == "not" and len(expr) == 2:
        inner = expr[1]
        if inner == "true":
            return True
        if isinstance(inner, list) and len(inner) == 3 and inner[0] in ("=", "bvule", "bvsle"):
            if inner[1] == inner[2]:
                return True
    if head == "=" and len(expr) == 3:
        if (expr[1] == "true" and expr[2] == "false") or (
            expr[1] == "false" and expr[2] == "true"
        ):
            return True
    if head == "distinct" and len(expr) == 3 and expr[1] == expr[2]:
        return True
    if head in ("bvult", "bvslt") and len(expr) == 3 and expr[1] == expr[2]:
        return True
    if head == "and" and len(expr) >= 2:
        if any(_is_trivial_false_expr(c) for c in expr[1:]):
            return True
    return False


def _scan_sexp_portability(node: Any, notes: Dict[str, int]) -> Optional[str]:
    """Walk an S-expression AST to reject unparseable Z3 symbols and track solver extensions."""
    stk: List[Any] = [node]
    while stk:
        cur = stk.pop()
        if isinstance(cur, str):
            if cur in _UNPARSEABLE_Z3_SYMS:
                return f"non-portable unparseable Z3 symbol '{cur}'"
            if cur == "fp.to_ieee_bv":
                notes["fp_to_ieee_bv"] = notes.get("fp_to_ieee_bv", 0) + 1
            continue
        if isinstance(cur, list) and cur:
            head = cur[0]
            if head == "as" and len(cur) >= 2 and cur[1] == "const":
                notes["as_const"] = notes.get("as_const", 0) + 1
            elif head == "lambda":
                notes["lambda"] = notes.get("lambda", 0) + 1
            stk.extend(cur)
    return None


def audit_smt2_script(
    fname: str, raw: bytes
) -> Tuple[Optional[str], Optional[str], Dict[str, int]]:
    """Audit one SMT-LIB 2.6 certificate for syntax, command allowlist, hygiene, and portability.

    Returns `(declared_logic, error_or_None, portability_notes)`.
    """
    notes: Dict[str, int] = {}
    if b"\x00" in raw:
        return None, f"[{fname}] NUL byte in SMT2 certificate", notes
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, f"[{fname}] invalid UTF-8: {exc}", notes
    try:
        cmds = parse_smt2_commands(text)
    except ValueError as exc:
        return None, f"[{fname}] malformed SMT-LIB2 syntax: {exc}", notes
    if not cmds:
        return None, f"[{fname}] empty SMT2 certificate", notes

    first = cmds[0]
    if len(first) != 2 or first[0] != "set-logic" or not isinstance(first[1], str):
        return None, f"[{fname}] first command must be (set-logic <LOGIC>)", notes
    logic = first[1]
    if logic not in ALLOWED_LOGICS:
        return None, f"[{fname}] disallowed SMT-LIB2 logic '{logic}'", notes

    last = cmds[-1]
    if last != ["check-sat"]:
        return logic, f"[{fname}] final command must be (check-sat)", notes

    assert_count = 0
    for idx, cmd in enumerate(cmds):
        if not cmd or not isinstance(cmd[0], str):
            return logic, f"[{fname}] command #{idx} has non-symbol head", notes
        head = cmd[0]
        if head not in ALLOWED_COMMANDS:
            return logic, f"[{fname}] forbidden SMT-LIB2 command '({head} ...)'", notes
        if head == "set-logic" and idx != 0:
            return logic, f"[{fname}] duplicate (set-logic ...) command", notes
        if head == "check-sat" and idx != len(cmds) - 1:
            return logic, f"[{fname}] duplicate or mid-script (check-sat) command", notes
        if head == "set-info":
            if len(cmd) != 3 or not isinstance(cmd[1], str) or cmd[1] not in SAFE_SET_INFO_KEYS:
                return logic, f"[{fname}] disallowed (set-info ...) metadata", notes
        elif head == "assert":
            if len(cmd) != 2:
                return logic, f"[{fname}] (assert ...) must have arity 1", notes
            assert_count += 1
            if _is_trivial_false_expr(cmd[1]):
                return logic, f"[{fname}] forbidden vacuous (assert ...) shortcut", notes
            port_err = _scan_sexp_portability(cmd[1], notes)
            if port_err is not None:
                return logic, f"[{fname}] {port_err}", notes
        elif head == "define-fun":
            port_err = _scan_sexp_portability(cmd, notes)
            if port_err is not None:
                return logic, f"[{fname}] {port_err}", notes

    if assert_count == 0:
        return logic, f"[{fname}] SMT2 certificate has zero assertions", notes
    return logic, None, notes


def _check_smt2_hygiene(fname: str, raw: bytes) -> Optional[str]:
    _, err, _ = audit_smt2_script(fname, raw)
    return err


def _has_rotate_op(expr: z3.ExprRef) -> bool:
    seen: set[int] = set()
    stk: List[z3.ExprRef] = [expr]
    while stk:
        cur = stk.pop()
        cid = cur.get_id()
        if cid in seen:
            continue
        seen.add(cid)
        if z3.is_quantifier(cur):
            stk.append(cur.body())
            continue
        if z3.is_app(cur):
            if cur.decl().kind() in _ROT_KINDS:
                return True
            stk.extend(cur.children())
    return False


def _lower_rotate(x: z3.BitVecRef, sh: Any, is_right: bool) -> z3.BitVecRef:
    w = x.size()
    if isinstance(sh, int):
        r = sh % w
        if r == 0:
            return x
        if is_right:
            return z3.Concat(z3.Extract(r - 1, 0, x), z3.Extract(w - 1, r, x))
        return z3.Concat(z3.Extract(w - 1 - r, 0, x), z3.Extract(w - 1, w - r, x))
    if z3.is_bv_value(sh):
        r = sh.as_long() % w
        if r == 0:
            return x
        if is_right:
            return z3.Concat(z3.Extract(r - 1, 0, x), z3.Extract(w - 1, r, x))
        return z3.Concat(z3.Extract(w - 1 - r, 0, x), z3.Extract(w - 1, w - r, x))
    if (w & (w - 1)) == 0:
        r_bv = sh & z3.BitVecVal(w - 1, w)
    else:
        r_bv = z3.URem(sh, z3.BitVecVal(w, w))
    rem = z3.BitVecVal(w, w) - r_bv
    zero = z3.BitVecVal(0, w)
    if is_right:
        return z3.If(r_bv == zero, x, z3.LShR(x, r_bv) | (x << rem))
    return z3.If(r_bv == zero, x, (x << r_bv) | z3.LShR(x, rem))


def lower_portable_smt2(expr: z3.ExprRef, _depth: int = 0) -> z3.ExprRef:
    """Rewrite non-standard Z3 rotate ops into bit-exact standard SMT-LIB 2.6 `QF_BV`.

    Z3 5.4.1's `s.to_smt2()` emits `(ext_rotate_right ...)` / `(ext_rotate_left ...)` for
    `z3.RotateRight`/`z3.RotateLeft`, which Z3 itself cannot re-parse via `from_string()`.
    """
    if not _has_rotate_op(expr):
        return expr
    memo: Dict[int, z3.ExprRef] = {}
    keep: List[z3.ExprRef] = []
    # Iterative post-order DAG rewrite (safe for deep crypto/SHA/Keccak ASTs).
    stk: List[Tuple[z3.ExprRef, bool]] = [(expr, False)]
    while stk:
        cur, expanded = stk.pop()
        cid = cur.get_id()
        if cid in memo:
            continue
        if z3.is_quantifier(cur):
            keep.append(cur)
            if not _has_rotate_op(cur.body()):
                memo[cid] = cur
                continue
            nv = cur.num_vars()
            bvs = [
                z3.Const(f"__smt2_qvar_{_depth}_{i}", cur.var_sort(i)) for i in range(nv)
            ]
            inst = z3.substitute_vars(cur.body(), *reversed(bvs))
            low_body = lower_portable_smt2(inst, _depth + 1)
            if cur.is_lambda():
                rebuilt: z3.ExprRef = z3.Lambda(bvs, low_body)
            elif cur.is_forall():
                rebuilt = z3.ForAll(bvs, low_body)
            else:
                rebuilt = z3.Exists(bvs, low_body)
            keep.append(rebuilt)
            memo[cid] = rebuilt
            continue
        if not z3.is_app(cur):
            keep.append(cur)
            memo[cid] = cur
            continue
        ch = cur.children()
        if not expanded:
            stk.append((cur, True))
            for c in reversed(ch):
                if c.get_id() not in memo:
                    stk.append((c, False))
            continue
        keep.append(cur)
        new_ch = [memo[c.get_id()] for c in ch]
        kind = cur.decl().kind()
        if kind == z3.Z3_OP_EXT_ROTATE_RIGHT:
            res: z3.ExprRef = _lower_rotate(new_ch[0], new_ch[1], is_right=True)
        elif kind == z3.Z3_OP_EXT_ROTATE_LEFT:
            res = _lower_rotate(new_ch[0], new_ch[1], is_right=False)
        elif kind == z3.Z3_OP_ROTATE_RIGHT:
            res = _lower_rotate(new_ch[0], cur.params()[0], is_right=True)
        elif kind == z3.Z3_OP_ROTATE_LEFT:
            res = _lower_rotate(new_ch[0], cur.params()[0], is_right=False)
        elif all(a.get_id() == b.get_id() for a, b in zip(ch, new_ch)):
            res = cur
        else:
            res = cur.decl()(*new_ch)
        keep.append(res)
        memo[cid] = res
    return memo[expr.get_id()]


def verify_z3_proof_object(fname: str, prf: Any, assertions: Sequence[Any]) -> str:
    """Validate a Z3 proof tree derives `false` solely from the file's non-trivial assertions."""
    if prf is None or not z3.is_app(prf) or not prf.children():
        raise AssertionError(f"[{fname}] Z3 proof certificate is missing or malformed")
    if not z3.is_false(prf.children()[-1]):
        raise AssertionError(f"[{fname}] Z3 proof certificate did not derive false")
    root_kind = prf.decl().kind()
    if root_kind in (z3.Z3_OP_PR_UNDEF, z3.Z3_OP_PR_TRUE, z3.Z3_OP_PR_ASSERTED):
        raise AssertionError(
            f"[{fname}] Z3 proof certificate has trivial/undefined root rule '{prf.decl().name()}'"
        )
    keep_asserts = list(assertions)
    cref = prf.ctx_ref()
    get_id = z3.Z3_get_ast_id
    get_kind = z3.Z3_get_ast_kind
    get_decl = z3.Z3_get_app_decl
    get_dk = z3.Z3_get_decl_kind
    get_nargs = z3.Z3_get_app_num_args
    get_arg = z3.Z3_get_app_arg
    app_k = z3.Z3_APP_AST
    pr_lo = z3.Z3_OP_PR_UNDEF
    pr_hi = z3.Z3_OP_PR_TH_LEMMA_ADD
    pr_asserted = z3.Z3_OP_PR_ASSERTED
    op_false = z3.Z3_OP_FALSE
    assert_ids = {get_id(cref, a.as_ast()) for a in keep_asserts}
    root_ast = prf.as_ast()
    seen: set[int] = {get_id(cref, root_ast)}
    stk: List[Any] = [root_ast]
    n_asserted = 0
    while stk and len(seen) < MAX_PROOF_AUDIT_NODES:
        cur = stk.pop()
        if get_kind(cref, cur) != app_k:
            continue
        k = get_dk(cref, get_decl(cref, cur))
        if k == pr_lo:
            raise AssertionError(f"[{fname}] Z3 proof contains undefined (PR_UNDEF) step")
        nargs = get_nargs(cref, cur)
        if k == pr_asserted:
            n_asserted += 1
            if nargs < 1:
                raise AssertionError(f"[{fname}] Z3 proof asserted step has no formula")
            arg0 = get_arg(cref, cur, 0)
            if get_kind(cref, arg0) == app_k and get_dk(cref, get_decl(cref, arg0)) == op_false:
                raise AssertionError(f"[{fname}] Z3 proof asserts literal false")
            if get_id(cref, arg0) not in assert_ids:
                raise AssertionError(
                    f"[{fname}] Z3 proof references asserted premise not in script"
                )
            continue
        for i in range(nargs - 1):
            ch = get_arg(cref, cur, i)
            chid = get_id(cref, ch)
            if chid in seen:
                continue
            if get_kind(cref, ch) == app_k:
                ck = get_dk(cref, get_decl(cref, ch))
                if pr_lo <= ck <= pr_hi:
                    seen.add(chid)
                    stk.append(ch)
    if n_asserted == 0 and len(seen) < MAX_PROOF_AUDIT_NODES:
        raise AssertionError(f"[{fname}] Z3 proof did not reference any script assertion")
    return prf.decl().name()


def compute_bundle_sha256(files_meta: Dict[str, Dict[str, Any]], funcs_meta: Dict[str, Any]) -> str:
    """Compute a deterministic canonical root SHA-256 over all certificate hashes & functions."""
    payload = json.dumps(
        {
            "version": CERT_VERSION,
            "files": {k: files_meta[k]["sha256"] for k in sorted(files_meta.keys())},
            "functions": {k: funcs_meta[k] for k in sorted(funcs_meta.keys())},
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return _sha256_bytes(payload)


def build_cert_manifest(
    smt2_dir: Path,
    func_digests: Dict[str, str],
    func_obs: Dict[str, int],
    z3_version: str,
    filtered: bool = False,
) -> Dict[str, Any]:
    """Hash and audit all emitted `.smt2` certificates and write `manifest.json`."""
    smt2_dir.mkdir(parents=True, exist_ok=True)
    smt2_files = sorted(p for p in smt2_dir.glob("*.smt2") if p.is_file())
    files_meta: Dict[str, Dict[str, Any]] = {}
    logic_counts: Dict[str, int] = {}
    ext_counts: Dict[str, int] = {}
    pure_count = 0
    total_bytes = 0
    for p in smt2_files:
        raw = p.read_bytes()
        logic, err, notes = audit_smt2_script(p.name, raw)
        if err is not None:
            raise AssertionError(err)
        assert logic is not None
        logic_counts[logic] = logic_counts.get(logic, 0) + 1
        if not notes:
            pure_count += 1
        for k, v in notes.items():
            ext_counts[k] = ext_counts.get(k, 0) + v
        total_bytes += len(raw)
        files_meta[p.name] = {
            "sha256": _sha256_bytes(raw),
            "bytes": len(raw),
            "logic": logic,
        }
    funcs_meta: Dict[str, Dict[str, Any]] = {}
    for fn in sorted(func_obs.keys()):
        dig = func_digests.get(fn, "")
        if not isinstance(dig, str) or not _HEX64_RE.match(dig):
            raise AssertionError(f"invalid function digest for {fn}: {dig!r}")
        obs = int(func_obs[fn])
        if obs < 0:
            raise AssertionError(f"negative obligation count for {fn}: {obs}")
        funcs_meta[fn] = {"digest": dig, "obligations": obs}
    expected_files = sum(int(v) for v in func_obs.values())
    if len(smt2_files) != expected_files:
        raise AssertionError(
            f"certificate count mismatch: emitted {len(smt2_files)} .smt2 files, "
            f"expected {expected_files}"
        )
    bundle_sha = compute_bundle_sha256(files_meta, funcs_meta)
    manifest: Dict[str, Any] = {
        "version": CERT_VERSION,
        "z3_version": z3_version,
        "filtered": filtered,
        "function_count": len(funcs_meta),
        "expected_files": expected_files,
        "total_bytes": total_bytes,
        "bundle_sha256": bundle_sha,
        "portability": {
            "logics": dict(sorted(logic_counts.items())),
            "pure_smtlib26_files": pure_count,
            "extensions": dict(sorted(ext_counts.items())),
        },
        "functions": funcs_meta,
        "files": files_meta,
    }
    (smt2_dir / MANIFEST_NAME).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def verify_cert_manifest(
    smt2_dir: Path,
    safe_flt: str = "",
    require_manifest: bool = True,
) -> Tuple[List[Path], Optional[str], List[str]]:
    """Fail-closed manifest, SHA-256, version, bundle-root, and SMT-LIB2 hygiene verification.

    Returns `(matching_smt2_files, bundle_sha256_or_None, errors)`.
    """
    errors: List[str] = []
    if not smt2_dir.exists():
        return [], None, [f"SMT2 directory does not exist: {smt2_dir}"]
    all_files = sorted(p for p in smt2_dir.glob("*.smt2") if p.is_file())
    if not all_files:
        return [], None, [f"no .smt2 files found in {smt2_dir}"]
    mpath = smt2_dir / MANIFEST_NAME
    if not mpath.exists():
        if require_manifest:
            return [], None, [f"missing required {MANIFEST_NAME} in {smt2_dir}"]
        matched = [p for p in all_files if not safe_flt or safe_flt in p.name]
        for p in matched:
            err = _check_smt2_hygiene(p.name, p.read_bytes())
            if err:
                errors.append(err)
        return matched, None, errors

    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [], None, [f"corrupt {MANIFEST_NAME}: {exc}"]
    if not isinstance(manifest, dict):
        return [], None, [f"{MANIFEST_NAME} root must be a JSON object"]
    ver = manifest.get("version")
    if ver != CERT_VERSION:
        return [], None, [
            f"unsupported {MANIFEST_NAME} version {ver!r} (expected {CERT_VERSION!r})"
        ]

    files_meta = manifest.get("files")
    funcs_meta = manifest.get("functions")
    if not isinstance(files_meta, dict) or not isinstance(funcs_meta, dict):
        return [], None, [f"{MANIFEST_NAME} missing valid 'files'/'functions' maps"]

    # Always verify manifest internal integrity (digests, counts, bundle_sha256) even when filtered.
    exp_obs = 0
    for fn, finfo in funcs_meta.items():
        if not isinstance(finfo, dict):
            errors.append(f"malformed function record in {MANIFEST_NAME}: {fn}")
            continue
        dig = finfo.get("digest", "")
        obs = finfo.get("obligations", -1)
        if not isinstance(dig, str) or not _HEX64_RE.match(dig):
            errors.append(f"invalid function digest in {MANIFEST_NAME}: {fn}")
        if not isinstance(obs, int) or obs < 0:
            errors.append(f"invalid obligation count in {MANIFEST_NAME}: {fn}")
        else:
            exp_obs += obs
    if manifest.get("expected_files") != exp_obs or len(files_meta) != exp_obs:
        errors.append(
            f"manifest count mismatch: expected_files={manifest.get('expected_files')}, "
            f"sum(obligations)={exp_obs}, files={len(files_meta)}"
        )

    want_bundle = manifest.get("bundle_sha256")
    try:
        got_bundle = compute_bundle_sha256(files_meta, funcs_meta)
    except (KeyError, TypeError) as exc:
        return [], None, [f"malformed file entry in {MANIFEST_NAME}: {exc}"]
    if want_bundle != got_bundle:
        errors.append(f"bundle_sha256 mismatch: manifest={want_bundle} computed={got_bundle}")

    disk_by_name = {p.name: p for p in all_files}
    if not safe_flt:
        missing = sorted(set(files_meta.keys()) - set(disk_by_name.keys()))
        extra = sorted(set(disk_by_name.keys()) - set(files_meta.keys()))
        if missing:
            errors.append(f"missing {len(missing)} certificate(s): {missing[0]}")
        if extra:
            errors.append(f"unexpected {len(extra)} extra certificate(s): {extra[0]}")

    check_names = sorted(
        k for k in files_meta.keys() if not safe_flt or safe_flt in k
    )
    matched_paths: List[Path] = []
    live_bytes = 0
    for fname in check_names:
        p = disk_by_name.get(fname)
        if p is None:
            errors.append(f"missing certificate listed in manifest: {fname}")
            continue
        meta = files_meta[fname]
        raw = p.read_bytes()
        live_bytes += len(raw)
        if meta.get("bytes") != len(raw):
            errors.append(f"[{fname}] size mismatch: manifest={meta.get('bytes')} got={len(raw)}")
        sha = _sha256_bytes(raw)
        if meta.get("sha256") != sha:
            errors.append(
                f"[{fname}] SHA-256 mismatch: manifest={meta.get('sha256')} got={sha}"
            )
        logic, err, _ = audit_smt2_script(fname, raw)
        if err:
            errors.append(err)
        elif "logic" in meta and meta["logic"] != logic:
            errors.append(f"[{fname}] logic mismatch: manifest={meta['logic']} got={logic}")
        matched_paths.append(p)

    if not safe_flt and not errors and manifest.get("total_bytes") != live_bytes:
        errors.append(
            f"total_bytes mismatch: manifest={manifest.get('total_bytes')} got={live_bytes}"
        )
    if not matched_paths and not errors:
        errors.append(f"no .smt2 files matched filter '{safe_flt}' in {smt2_dir}")
    return matched_paths, want_bundle if isinstance(want_bundle, str) else None, errors


def audit_cert_dir(smt2_dir: Path, flt: str = "") -> Dict[str, Any]:
    """Run a full integrity, hygiene, and SMT-LIB 2.6 solver-portability audit on a cert dir."""
    safe_flt = flt.replace("::", "__") if flt else ""
    files, bundle_sha, errors = verify_cert_manifest(smt2_dir, safe_flt)
    logics: Dict[str, int] = {}
    extensions: Dict[str, int] = {}
    pure_files = 0
    total_bytes = 0
    for p in files:
        raw = p.read_bytes()
        total_bytes += len(raw)
        logic, err, notes = audit_smt2_script(p.name, raw)
        if err and err not in errors:
            errors.append(err)
        if logic:
            logics[logic] = logics.get(logic, 0) + 1
        if not notes:
            pure_files += 1
        for k, v in notes.items():
            extensions[k] = extensions.get(k, 0) + v
    return {
        "version": CERT_VERSION,
        "total_files": len(files),
        "total_bytes": total_bytes,
        "bundle_sha256": bundle_sha,
        "logics": dict(sorted(logics.items())),
        "pure_smtlib26_files": pure_files,
        "extensions": dict(sorted(extensions.items())),
        "errors": errors,
    }


def pack_cert_archive(smt2_dir: Path, archive_path: Path) -> Tuple[int, str, str]:
    """Pack a verified certificate directory into a bit-for-bit reproducible `.tar.gz`."""
    files, bundle_sha, errors = verify_cert_manifest(smt2_dir)
    if errors:
        raise AssertionError(f"cannot pack invalid cert dir: {errors[0]}")
    assert bundle_sha is not None
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    members: List[Tuple[str, bytes]] = [(MANIFEST_NAME, (smt2_dir / MANIFEST_NAME).read_bytes())]
    for p in sorted(files, key=lambda q: q.name):
        members.append((p.name, p.read_bytes()))

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in members:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mtime = 0
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = tar_buf.getvalue()

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0, compresslevel=6) as gz:
        gz.write(tar_bytes)
    gz_bytes = gz_buf.getvalue()
    archive_path.write_bytes(gz_bytes)
    return len(files), bundle_sha, _sha256_bytes(gz_bytes)


def extract_cert_archive(archive_path: Path, dest_dir: Path) -> List[str]:
    """Safely extract a `.tar.gz` certificate bundle, rejecting traversal, dupes, and bad files."""
    if not archive_path.is_file():
        raise AssertionError(f"certificate archive not found: {archive_path}")
    extracted: List[str] = []
    seen: set[str] = set()
    with tarfile.open(archive_path, mode="r:gz") as tf:
        for member in tf.getmembers():
            name = member.name
            if (
                not member.isfile()
                or "/" in name
                or "\\" in name
                or name.startswith(".")
                or ".." in name
            ):
                raise AssertionError(f"unsafe archive member rejected: {name!r}")
            if name != MANIFEST_NAME and not name.endswith(".smt2"):
                raise AssertionError(f"unexpected archive member rejected: {name!r}")
            if name in seen:
                raise AssertionError(f"duplicate archive member rejected: {name!r}")
            if member.size > MAX_ARCHIVE_MEMBER_BYTES:
                raise AssertionError(f"oversized archive member rejected: {name!r}")
            seen.add(name)
            fh = tf.extractfile(member)
            if fh is None:
                raise AssertionError(f"unreadable archive member: {name!r}")
            data = fh.read()
            (dest_dir / name).write_bytes(data)
            extracted.append(name)
    if MANIFEST_NAME not in seen:
        raise AssertionError(f"archive missing required {MANIFEST_NAME}")
    if not any(n.endswith(".smt2") for n in seen):
        raise AssertionError("archive contains zero .smt2 certificates")
    return extracted


def verify_cert_archive(
    archive_path: Path,
    check_dir_fn: Callable[[Path, str, int, bool], int],
    flt: str = "",
    jobs: int = 0,
    verbose: bool = False,
) -> int:
    """Extract a `.tar.gz` certificate archive to a clean temp dir and verify every certificate."""
    arc_sha = _sha256_file(archive_path) if archive_path.is_file() else ""
    with tempfile.TemporaryDirectory(prefix="mako_cert_arc_") as td:
        tmp = Path(td)
        extract_cert_archive(archive_path, tmp)
        rc = check_dir_fn(tmp, flt, jobs, verbose)
        if rc == 0:
            print(f"verify: ARCHIVE-OK — {archive_path.name} (archive_sha256={arc_sha[:16]}...)")
        return rc
