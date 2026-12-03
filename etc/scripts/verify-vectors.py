#!/usr/bin/env python3
"""Run official Ethereum RLP/MPT/Tx vectors + differential Crypto/Zlib/OP-Proof checks."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import platform
import subprocess
import sys
import zlib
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
        while pos < total:
            sub_rc, sub_n = _decode_rlp_tree(lib, data[pos:total])
            if sub_rc != 0:
                return sub_rc, 0
            pos += sub_n
        if pos != total:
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
            raise AssertionError(f"RLP valid '{name}' failed: rc={rc} {consumed}/{len(raw)}")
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
            raise AssertionError(f"invalid RLP '{name}' wrongly accepted")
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
        items = list(inp.items()) if isinstance(inp, dict) else [(p[0], p[1]) for p in inp]
        kv: dict[bytes, bytes] = {}
        for k_raw, v_raw in items:
            kb = _parse_hex_or_ascii(k_raw)
            if secure:
                kb = _keccak256(lib, kb)
            vb = _parse_hex_or_ascii(v_raw)
            if vb:
                kv[kb] = vb
            else:
                kv.pop(kb, None)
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
            raise AssertionError(f"trie '{name}' rc={rc}")
        got = bytes(out_root).hex()
        exp = case["root"].removeprefix("0x").lower()
        if got != exp:
            raise AssertionError(f"trie '{name}' mismatch: got={got} exp={exp}")
        passed += 1
    return passed


def _run_tx_tests(lib: ctypes.CDLL, vec_dir: Path) -> int:
    passed = 0
    tx_files = (
        "tx_vitalik_1.json", "tx_vitalik_2.json", "tx_vitalik_3.json",
        "tx_vitalik_4.json", "tx_vitalik_5.json",
        "tx_eip1559_bad_canon.json", "tx_eip1559_bad_prio.json",
    )
    for fname in tx_files:
        path = vec_dir / fname
        if not path.exists():
            continue
        cases = json.loads(path.read_text())
        for name, case in cases.items():
            cancun = case.get("result", {}).get("Cancun", {})
            raw = bytes.fromhex(case["txbytes"].removeprefix("0x"))
            tx_buf = (ctypes.c_uint8 * 384)()
            src_buf = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw)
            rc = lib.mako_tx_decode(tx_buf, src_buf, len(raw))
            if "exception" in cancun:
                if rc == 0:
                    raise AssertionError(f"invalid tx '{name}' wrongly accepted")
                passed += 1
                continue
            if "hash" not in cancun:
                continue
            if rc != 0:
                raise AssertionError(f"tx '{name}' decode failed: rc={rc}")
            got_hash = bytes(tx_buf[328:360]).hex()
            exp_hash = cancun["hash"].removeprefix("0x").lower()
            if got_hash != exp_hash:
                raise AssertionError(f"tx '{name}' hash mismatch: got={got_hash} exp={exp_hash}")
            passed += 1
    return passed


def _run_diff_crypto_and_zlib(lib: ctypes.CDLL) -> Tuple[int, int]:
    # Differential SHA-256 & HMAC-SHA256 against Python hashlib/hmac.
    n_crypto = 0
    for sz in (0, 1, 3, 55, 56, 63, 64, 65, 127, 128, 256, 1024):
        msg = bytes((i * 73 + 19) & 0xFF for i in range(sz))
        out = (ctypes.c_uint8 * 32)()
        mbuf = (ctypes.c_uint8 * max(1, sz))()
        if msg:
            ctypes.memmove(mbuf, msg, sz)
        lib.mako_sha256(out, mbuf, sz)
        if bytes(out) != hashlib.sha256(msg).digest():
            raise AssertionError(f"sha256 diff failed at len={sz}")
        key = b"mako-engine-jwt-secret-key-0123456789abcdef"[: (sz % 40) + 1]
        kbuf = (ctypes.c_uint8 * len(key)).from_buffer_copy(key)
        lib.mako_hmac_sha256(out, kbuf, len(key), mbuf, sz)
        if bytes(out) != hmac.new(key, msg, hashlib.sha256).digest():
            raise AssertionError(f"hmac_sha256 diff failed at len={sz}")
        n_crypto += 2

    # Differential RFC 1950 Zlib decompression against Python reference zlib.compress.
    n_zlib = 0
    payloads = [
        b"",
        b"a",
        b"mako base l2 pure aarch64 verified stack" * 4,
        bytes(range(256)),
        bytes((i * 31) & 0xFF for i in range(512)),
    ]
    for p in payloads:
        for level in (0, 1, 6, 9):
            comp = zlib.compress(p, level=level)
            cbuf = (ctypes.c_uint8 * len(comp)).from_buffer_copy(comp)
            obuf = (ctypes.c_uint8 * max(1, len(p) + 16))()
            rc = lib.mako_zlib_decompress(cbuf, len(comp), obuf, len(p) + 16)
            if rc != len(p) or bytes(obuf[:rc]) != p:
                raise AssertionError(f"zlib diff failed len={len(p)} level={level} rc={rc}")
            n_zlib += 1
    return n_crypto, n_zlib


def _run_op_proof_vectors(lib: ctypes.CDLL) -> int:
    checked = 0
    # 1. OutputV0 root matches keccak256(0x00*32 || state || withdraw || block_hash).
    st = bytes([0x11] * 32)
    wd = bytes([0x22] * 32)
    bh = bytes([0x33] * 32)
    out = (ctypes.c_uint8 * 32)()
    lib.mako_proof_output_root_v0(
        out,
        (ctypes.c_uint8 * 32).from_buffer_copy(st),
        (ctypes.c_uint8 * 32).from_buffer_copy(wd),
        (ctypes.c_uint8 * 32).from_buffer_copy(bh),
    )
    if bytes(out) != _keccak256(lib, bytes(32) + st + wd + bh):
        raise AssertionError("OutputV0 root mismatch")
    checked += 1

    # 2. OP Stack FDG LibPosition traceIndex + attack/defend bisection invariants.
    out_u64 = ctypes.c_uint64(0)
    for max_d in (2, 4, 8, 16):
        for g in (1, 2, 3, 4, 5, 6):
            if g.bit_length() - 1 > max_d:
                continue
            rc = lib.mako_fdg_trace_index(g, max_d, ctypes.byref(out_u64))
            d = g.bit_length() - 1
            exp_ti = (((g - (1 << d)) + 1) << (max_d - d)) - 1
            if rc != 0 or out_u64.value != exp_ti:
                raise AssertionError(
                    f"FDG traceIndex({g},{max_d}) got={out_u64.value} exp={exp_ti}"
                )
            checked += 1
    return checked


def main() -> int:
    vec_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (REPO_ROOT / ".cache" / "vectors")
    if not (vec_dir / "rlptest.json").exists():
        print("vectors: no cached vectors in .cache/vectors (run `just vectors`)")
        return 0
    ext = "dylib" if platform.system() == "Darwin" else "so"
    lib = _build_shared_lib(vec_dir / f"libmako_vec.{ext}")
    for fn in (
        "mako_mpt_rlp_item",
        "mako_rlp_decode_header",
        "mako_trie_root_sorted",
        "mako_tx_decode",
        "mako_zlib_decompress",
        "mako_fdg_trace_index",
    ):
        getattr(lib, fn).restype = ctypes.c_int64

    n_rlp_ok = _run_rlp_valid(lib, vec_dir / "rlptest.json")
    n_rlp_bad = _run_rlp_invalid(lib, vec_dir / "invalidRLPTest.json")
    n_trie = _run_trie_file(lib, vec_dir / "trietest.json", secure=False)
    n_trie_any = _run_trie_file(lib, vec_dir / "trieanyorder.json", secure=False)
    n_trie_sec = _run_trie_file(lib, vec_dir / "trietest_secureTrie.json", secure=True)
    n_tx = _run_tx_tests(lib, vec_dir)
    n_crypto, n_zlib = _run_diff_crypto_and_zlib(lib)
    n_op = _run_op_proof_vectors(lib)
    total = (
        n_rlp_ok + n_rlp_bad + n_trie + n_trie_any + n_trie_sec + n_tx + n_crypto + n_zlib + n_op
    )
    print(
        f"vectors: PASS — {total} vectors verified against AArch64 libmako "
        f"(RLP={n_rlp_ok}+{n_rlp_bad}, MPT={n_trie}+{n_trie_any}+{n_trie_sec}, "
        f"Tx={n_tx}, CryptoDiff={n_crypto}, ZlibDiff={n_zlib}, OPProof={n_op})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
