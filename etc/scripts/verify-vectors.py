#!/usr/bin/env python3
"""Run official public Ethereum RLP & MPT test vectors directly against AArch64 libmako."""

from __future__ import annotations

import ctypes
import json
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _build_shared_lib(out_path: Path) -> ctypes.CDLL:
    objs = sorted((REPO_ROOT / "build" / "obj" / "lib").glob("*.o"))
    if not objs:
        raise RuntimeError("no compiled objects in build/obj/lib — run `just build` first")
    need_link = (not out_path.exists()) or any(
        o.stat().st_mtime > out_path.stat().st_mtime for o in objs
    )
    if need_link:
        cmd = ["clang", "-shared"]
        if platform.system() == "Darwin":
            cmd += ["-arch", "arm64"]
        cmd += [str(o) for o in objs] + ["-o", str(out_path)]
        subprocess.run(cmd, check=True)
    return ctypes.CDLL(str(out_path))


class _TrieEntry(ctypes.Structure):
    _fields_ = [
        ("key_ptr", ctypes.c_void_p),
        ("key_len", ctypes.c_uint64),
        ("val_ptr", ctypes.c_void_p),
        ("val_len", ctypes.c_uint64),
    ]


def _decode_rlp_tree(lib: ctypes.CDLL, data: bytes) -> Tuple[int, int]:
    """Recursively validate canonical RLP encoding using AArch64 mako_mpt_rlp_item."""
    if not data:
        return -5, 0
    buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
    is_list = ctypes.c_uint64(0)
    hdr = ctypes.c_uint64(0)
    pay = ctypes.c_uint64(0)
    rc = lib.mako_mpt_rlp_item(
        buf, len(data), ctypes.byref(is_list), ctypes.byref(hdr), ctypes.byref(pay)
    )
    if rc != 0:
        return rc, 0
    total = hdr.value + pay.value
    if is_list.value == 1:
        pos = hdr.value
        end = total
        while pos < end:
            sub_rc, sub_n = _decode_rlp_tree(lib, data[pos:end])
            if sub_rc != 0:
                return sub_rc, 0
            pos += sub_n
        if pos != end:
            return -5, 0
    return 0, total


def _parse_hex_or_ascii(val: Any) -> bytes:
    if val is None:
        return b""
    s = str(val)
    if s.startswith("0x"):
        h = s[2:]
        if len(h) % 2 == 1:
            h = "0" + h
        return bytes.fromhex(h)
    return s.encode("utf-8")


def _run_rlp_valid(lib: ctypes.CDLL, path: Path) -> int:
    cases = json.loads(path.read_text())
    passed = 0
    for name, case in cases.items():
        raw = bytes.fromhex(case["out"].removeprefix("0x"))
        rc, consumed = _decode_rlp_tree(lib, raw)
        if rc != 0 or consumed != len(raw):
            raise AssertionError(
                f"RLP valid vector '{name}' failed: rc={rc} consumed={consumed}/{len(raw)}"
            )
        # Cross-check top-level header with mako_rlp_decode_header as well.
        hdr_out = (ctypes.c_uint64 * 4)()
        buf = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw)
        rc2 = lib.mako_rlp_decode_header(hdr_out, buf, len(raw))
        if rc2 != 0 or hdr_out[1] + hdr_out[2] != len(raw):
            raise AssertionError(f"mako_rlp_decode_header failed on '{name}': rc={rc2}")
        passed += 1
    return passed


def _run_rlp_invalid(lib: ctypes.CDLL, path: Path) -> int:
    cases = json.loads(path.read_text())
    checked = 0
    for name, case in cases.items():
        if case.get("in") != "INVALID":
            continue
        raw = bytes.fromhex(case["out"].removeprefix("0x"))
        rc, consumed = _decode_rlp_tree(lib, raw)
        if rc == 0 and consumed == len(raw):
            raise AssertionError(f"invalid RLP vector '{name}' was wrongly accepted")
        checked += 1
    return checked


def _keccak256(lib: ctypes.CDLL, data: bytes) -> bytes:
    out = (ctypes.c_uint8 * 32)()
    buf = (ctypes.c_uint8 * max(1, len(data)))()
    if data:
        ctypes.memmove(buf, data, len(data))
    lib.mako_keccak256(out, buf, len(data))
    return bytes(out)


def _run_trie_file(lib: ctypes.CDLL, path: Path, secure: bool) -> int:
    cases = json.loads(path.read_text())
    scratch = (ctypes.c_uint8 * 55360)()
    passed = 0
    for name, case in cases.items():
        inp = case["in"]
        kv: dict[bytes, bytes] = {}
        if isinstance(inp, dict):
            items = list(inp.items())
        else:
            items = [(pair[0], pair[1]) for pair in inp]
        for k_raw, v_raw in items:
            kb = _parse_hex_or_ascii(k_raw)
            if secure:
                kb = _keccak256(lib, kb)
            vb = _parse_hex_or_ascii(v_raw)
            if vb:
                kv[kb] = vb
            else:
                kv.pop(kb, None)
        # Skip vectors with keys > 32 bytes (mako_trie_root_sorted targets <= 32B keys).
        if any(len(k) > 32 for k in kv):
            continue
        sorted_items = sorted(kv.items(), key=lambda p: p[0])
        entries = (_TrieEntry * max(1, len(sorted_items)))()
        keepalive: List[Any] = []
        for idx, (kb, vb) in enumerate(sorted_items):
            kbuf = (ctypes.c_uint8 * max(1, len(kb)))()
            if kb:
                ctypes.memmove(kbuf, kb, len(kb))
            vbuf = (ctypes.c_uint8 * max(1, len(vb)))()
            if vb:
                ctypes.memmove(vbuf, vb, len(vb))
            keepalive.extend([kbuf, vbuf])
            entries[idx].key_ptr = ctypes.addressof(kbuf)
            entries[idx].key_len = len(kb)
            entries[idx].val_ptr = ctypes.addressof(vbuf)
            entries[idx].val_len = len(vb)
        out_root = (ctypes.c_uint8 * 32)()
        rc = lib.mako_trie_root_sorted(out_root, entries, len(sorted_items), scratch)
        if rc != 0:
            raise AssertionError(f"trie vector '{name}' returned rc={rc}")
        got = bytes(out_root).hex()
        exp = case["root"].removeprefix("0x").lower()
        if got != exp:
            raise AssertionError(f"trie vector '{name}' root mismatch: got={got} exp={exp}")
        passed += 1
    return passed


def main() -> int:
    vec_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (REPO_ROOT / ".cache" / "vectors")
    if not (vec_dir / "rlptest.json").exists():
        print("vectors: no cached vectors in .cache/vectors (run `just vectors`)")
        return 0
    ext = "dylib" if platform.system() == "Darwin" else "so"
    lib = _build_shared_lib(vec_dir / f"libmako_vec.{ext}")
    lib.mako_mpt_rlp_item.restype = ctypes.c_int64
    lib.mako_rlp_decode_header.restype = ctypes.c_int64
    lib.mako_trie_root_sorted.restype = ctypes.c_int64

    n_rlp_ok = _run_rlp_valid(lib, vec_dir / "rlptest.json")
    n_rlp_bad = _run_rlp_invalid(lib, vec_dir / "invalidRLPTest.json")
    n_trie = _run_trie_file(lib, vec_dir / "trietest.json", secure=False)
    n_trie_any = _run_trie_file(lib, vec_dir / "trieanyorder.json", secure=False)
    n_trie_sec = _run_trie_file(lib, vec_dir / "trietest_secureTrie.json", secure=True)
    total = n_rlp_ok + n_rlp_bad + n_trie + n_trie_any + n_trie_sec
    print(
        f"vectors: PASS — {total} official Ethereum Foundation vectors "
        f"(RLP valid={n_rlp_ok}, RLP invalid={n_rlp_bad}, "
        f"MPT={n_trie}+{n_trie_any}, SecureMPT={n_trie_sec})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
