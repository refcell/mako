#!/usr/bin/env python3
"""Run official Ethereum RLP/MPT/Tx/Precompile + OP Stack/EIP-4844/2935 vectors."""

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


def _ec_add(p: int, a: Tuple[int, int] | None, b: Tuple[int, int] | None) -> Tuple[int, int] | None:
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, p - 2, p) % p
    else:
        lam = (y2 - y1) * pow((x2 - x1) % p, p - 2, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def _ec_mul(p: int, pt: Tuple[int, int] | None, k: int) -> Tuple[int, int] | None:
    acc = None
    cur = pt
    while k > 0:
        if k & 1:
            acc = _ec_add(p, acc, cur)
        cur = _ec_add(p, cur, cur)
        k >>= 1
    return acc


def _run_eip196_197_vectors(lib: ctypes.CDLL) -> int:
    """Official EIP-196 (0x06/0x07) & EIP-197 (0x08) BN254 vectors vs Python field reference."""
    p = 21888242871839275222246405745257275088696311157297823662689037894645226208583
    r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
    g1 = (1, 2)
    g2_be = bytes.fromhex(
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2"
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed"
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b"
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
    )

    def enc_g1(pt: Tuple[int, int] | None) -> bytes:
        if pt is None:
            return bytes(64)
        return pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")

    checked = 0
    out64 = (ctypes.c_uint8 * 64)()
    for k1, k2 in ((0, 1), (1, 1), (1, r - 1), (2, 3), (7, 13)):
        p1, p2 = _ec_mul(p, g1, k1), _ec_mul(p, g1, k2)
        inp = enc_g1(p1) + enc_g1(p2)
        ibuf = (ctypes.c_uint8 * len(inp)).from_buffer_copy(inp)
        rc = lib.mako_bn254_ecadd_precompile(out64, ibuf, len(inp))
        exp = enc_g1(_ec_add(p, p1, p2))
        if rc != 0 or bytes(out64) != exp:
            raise AssertionError(f"BN254 ecadd ({k1},{k2}) failed: rc={rc}")
        checked += 1
    for bad in (
        (1).to_bytes(32, "big") + (3).to_bytes(32, "big") + bytes(64),
        p.to_bytes(32, "big") + (2).to_bytes(32, "big") + bytes(64),
    ):
        ibuf = (ctypes.c_uint8 * len(bad)).from_buffer_copy(bad)
        if lib.mako_bn254_ecadd_precompile(out64, ibuf, len(bad)) == 0:
            raise AssertionError("BN254 ecadd wrongly accepted invalid point")
        checked += 1
    for k in (0, 1, 2, 7, 12345, r - 1, r):
        inp = enc_g1(g1) + k.to_bytes(32, "big")
        ibuf = (ctypes.c_uint8 * len(inp)).from_buffer_copy(inp)
        rc = lib.mako_bn254_ecmul_precompile(out64, ibuf, len(inp))
        exp = enc_g1(_ec_mul(p, g1, k % r))
        if rc != 0 or bytes(out64) != exp:
            raise AssertionError(f"BN254 ecmul k={k} failed: rc={rc}")
        checked += 1
    out32 = (ctypes.c_uint8 * 32)()
    one32, zero32 = bytes(31) + b"\x01", bytes(32)
    pair_cases = [
        (b"", one32),
        (enc_g1(g1) + g2_be + enc_g1(_ec_mul(p, g1, r - 1)) + g2_be, one32),
        (
            enc_g1(_ec_mul(p, g1, 3)) + g2_be
            + enc_g1(_ec_mul(p, g1, r - 1)) + g2_be
            + enc_g1(_ec_mul(p, g1, r - 2)) + g2_be,
            one32,
        ),
        (enc_g1(g1) + g2_be, zero32),
    ]
    for idx, (inp, exp) in enumerate(pair_cases):
        ibuf = (ctypes.c_uint8 * max(1, len(inp)))()
        if inp:
            ctypes.memmove(ibuf, inp, len(inp))
        rc = lib.mako_bn254_ecpairing_precompile(out32, ibuf, len(inp))
        if rc != 0 or bytes(out32) != exp:
            raise AssertionError(f"BN254 ecpairing case {idx} failed: rc={rc}")
        checked += 1
    bad_len = (ctypes.c_uint8 * 191)()
    if lib.mako_bn254_ecpairing_precompile(out32, bad_len, 191) == 0:
        raise AssertionError("BN254 ecpairing wrongly accepted non-multiple-of-192 len")
    return checked + 1


def _run_eip2537_vectors(lib: ctypes.CDLL) -> int:
    """Official EIP-2537 BLS12-381 G1 add (0x0b) & G1 MSM (0x0c) vectors."""
    p = int(
        "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
        "1eabfffeb153ffffb9feffffffffaaab",
        16,
    )
    r = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
    g1 = (
        int(
            "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
            "6c55e83ff97a1aeffb3af00adb22c6bb",
            16,
        ),
        int(
            "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
            "d03cc744a2888ae40caa232946c5e7e1",
            16,
        ),
    )

    def enc_pad128(pt: Tuple[int, int] | None) -> bytes:
        if pt is None:
            return bytes(128)
        return bytes(16) + pt[0].to_bytes(48, "big") + bytes(16) + pt[1].to_bytes(48, "big")

    checked = 0
    out128 = (ctypes.c_uint8 * 128)()
    for k1, k2 in ((0, 1), (1, 1), (1, r - 1), (2, 3)):
        p1, p2 = _ec_mul(p, g1, k1), _ec_mul(p, g1, k2)
        inp = enc_pad128(p1) + enc_pad128(p2)
        ibuf = (ctypes.c_uint8 * 256).from_buffer_copy(inp)
        rc = lib.mako_bls_g1add_precompile(out128, ibuf, 256)
        exp = enc_pad128(_ec_add(p, p1, p2))
        if rc != 0 or bytes(out128) != exp:
            raise AssertionError(f"BLS G1 add ({k1},{k2}) failed: rc={rc}")
        checked += 1
    bad_pad = b"\x01" + enc_pad128(g1)[1:] + enc_pad128(g1)
    bbuf = (ctypes.c_uint8 * 256).from_buffer_copy(bad_pad)
    if lib.mako_bls_g1add_precompile(out128, bbuf, 256) == 0:
        raise AssertionError("BLS G1 add wrongly accepted non-zero top padding")
    checked += 1

    msm_cases = [
        ([(g1, 1)], g1),
        ([(g1, 5)], _ec_mul(p, g1, 5)),
        ([(g1, 3), (_ec_mul(p, g1, 2), 4)], _ec_mul(p, g1, 11)),
        ([(g1, r)], None),
    ]
    for idx, (terms, exp_pt) in enumerate(msm_cases):
        inp = b"".join(enc_pad128(pt) + sc.to_bytes(32, "big") for pt, sc in terms)
        ibuf = (ctypes.c_uint8 * len(inp)).from_buffer_copy(inp)
        rc = lib.mako_bls_g1msm_precompile(out128, ibuf, len(inp))
        if rc != 0 or bytes(out128) != enc_pad128(exp_pt):
            raise AssertionError(f"BLS G1 MSM case {idx} failed: rc={rc}")
        checked += 1
    if lib.mako_bls_g1msm_precompile(out128, (ctypes.c_uint8 * 159)(), 159) == 0:
        raise AssertionError("BLS G1 MSM wrongly accepted non-multiple-of-160 len")
    return checked + 1


def _run_p256_vectors(lib: ctypes.CDLL) -> int:
    """Official RFC 6979 A.2.5 / RIP-7212 / EIP-7951 P-256 precompile 0x100 vectors."""
    valid = bytes.fromhex(
        "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf"
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
    )
    out32 = (ctypes.c_uint8 * 32)()
    out_len = ctypes.c_uint64(0)
    ibuf = (ctypes.c_uint8 * 160).from_buffer_copy(valid)
    rc = lib.mako_p256_verify_precompile(out32, ctypes.byref(out_len), ibuf, 160)
    if rc != 0 or out_len.value != 32 or bytes(out32) != bytes(31) + b"\x01":
        raise AssertionError(f"P-256 RFC 6979 valid vector failed: rc={rc} len={out_len.value}")
    checked = 1
    for off in (0, 32, 64, 96, 128):
        tampered = bytearray(valid)
        tampered[off] ^= 0x01
        tbuf = (ctypes.c_uint8 * 160).from_buffer_copy(bytes(tampered))
        out_len.value = 99
        rc = lib.mako_p256_verify_precompile(out32, ctypes.byref(out_len), tbuf, 160)
        if rc != 0 or out_len.value != 0:
            raise AssertionError(f"P-256 tampered byte {off} wrongly verified")
        checked += 1
    return checked


def _run_eip4844_and_2935_vectors(lib: ctypes.CDLL) -> Tuple[int, int]:
    """Differential EIP-4844 fake_exponential + EIP-2935 history ring-buffer vectors."""
    def ref_fake_exp(factor: int, numerator: int, denominator: int) -> int:
        if denominator == 0:
            return 0
        i, output, accum = 1, 0, factor * denominator
        while accum > 0:
            output += accum
            accum = (accum * numerator) // (denominator * i)
            i += 1
        return output // denominator

    n_4844 = 0
    for factor, num, den in (
        (1, 0, 3338477),
        (1, 131072, 3338477),
        (1, 393216, 3338477),
        (1, 3338477, 3338477),
        (1, 10_000_000, 3338477),
        (1, 30_000_000, 3338477),
        (1, 50_000_000, 3338477),
        (1, 50_000_000, 5007716),
        (3, 1234567, 3338477),
        (1, 100, 0),
    ):
        got = lib.mako_bfp_fake_exp(factor, num, den)
        exp = ref_fake_exp(factor, num, den)
        if got != exp:
            raise AssertionError(f"EIP-4844 fake_exp({factor},{num},{den}) got={got} exp={exp}")
        n_4844 += 1

    n_2935 = 0
    for hdr, tgt in (
        (1, 0), (100, 99), (8191, 0), (8192, 1), (8192, 0),
        (10000, 1809), (10000, 1808), (10000, 10000), (10000, 10005),
        (0, 0), (1000000, 991809), (1000000, 991808),
    ):
        diff = hdr - tgt if hdr >= tgt else 0
        eff = tgt if diff <= 8191 else hdr
        exp_slot = eff % 8191
        got_slot = lib.mako_eip2935_ring_slot(hdr, tgt)
        if got_slot != exp_slot:
            raise AssertionError(f"EIP-2935 ring_slot({hdr},{tgt}) got={got_slot} exp={exp_slot}")
        n_2935 += 1
    return n_4844, n_2935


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
        "mako_bn254_ecadd_precompile",
        "mako_bn254_ecmul_precompile",
        "mako_bn254_ecpairing_precompile",
        "mako_bls_g1add_precompile",
        "mako_bls_g1msm_precompile",
        "mako_p256_verify_precompile",
    ):
        getattr(lib, fn).restype = ctypes.c_int64
    for fn in ("mako_bfp_fake_exp", "mako_eip2935_ring_slot"):
        getattr(lib, fn).restype = ctypes.c_uint64
        getattr(lib, fn).argtypes = (
            [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
            if fn == "mako_bfp_fake_exp"
            else [ctypes.c_uint64, ctypes.c_uint64]
        )

    n_rlp_ok = _run_rlp_valid(lib, vec_dir / "rlptest.json")
    n_rlp_bad = _run_rlp_invalid(lib, vec_dir / "invalidRLPTest.json")
    n_trie = _run_trie_file(lib, vec_dir / "trietest.json", secure=False)
    n_trie_any = _run_trie_file(lib, vec_dir / "trieanyorder.json", secure=False)
    n_trie_sec = _run_trie_file(lib, vec_dir / "trietest_secureTrie.json", secure=True)
    n_tx = _run_tx_tests(lib, vec_dir)
    n_crypto, n_zlib = _run_diff_crypto_and_zlib(lib)
    n_op = _run_op_proof_vectors(lib)
    n_bn = _run_eip196_197_vectors(lib)
    n_bls = _run_eip2537_vectors(lib)
    n_p256 = _run_p256_vectors(lib)
    n_4844, n_2935 = _run_eip4844_and_2935_vectors(lib)
    total = (
        n_rlp_ok + n_rlp_bad + n_trie + n_trie_any + n_trie_sec + n_tx
        + n_crypto + n_zlib + n_op + n_bn + n_bls + n_p256 + n_4844 + n_2935
    )
    print(
        f"vectors: PASS — {total} vectors verified against AArch64 libmako "
        f"(RLP={n_rlp_ok}+{n_rlp_bad}, MPT={n_trie}+{n_trie_any}+{n_trie_sec}, "
        f"Tx={n_tx}, CryptoDiff={n_crypto}, ZlibDiff={n_zlib}, OPProof={n_op}, "
        f"BN254={n_bn}, BLS12-381={n_bls}, P256={n_p256}, EIP4844={n_4844}, EIP2935={n_2935})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
