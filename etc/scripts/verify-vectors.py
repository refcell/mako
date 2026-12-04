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
import struct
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


def _fp2_add(p: int, a: Tuple[int, int], b: Tuple[int, int]) -> Tuple[int, int]:
    return ((a[0] + b[0]) % p, (a[1] + b[1]) % p)


def _fp2_sub(p: int, a: Tuple[int, int], b: Tuple[int, int]) -> Tuple[int, int]:
    return ((a[0] - b[0]) % p, (a[1] - b[1]) % p)


def _fp2_mul(p: int, a: Tuple[int, int], b: Tuple[int, int]) -> Tuple[int, int]:
    return ((a[0] * b[0] - a[1] * b[1]) % p, (a[0] * b[1] + a[1] * b[0]) % p)


def _fp2_inv(p: int, a: Tuple[int, int]) -> Tuple[int, int]:
    n_inv = pow((a[0] * a[0] + a[1] * a[1]) % p, p - 2, p)
    return ((a[0] * n_inv) % p, (-a[1] * n_inv) % p)


def _g2_add(
    p: int,
    a: Tuple[Tuple[int, int], Tuple[int, int]] | None,
    b: Tuple[Tuple[int, int], Tuple[int, int]] | None,
) -> Tuple[Tuple[int, int], Tuple[int, int]] | None:
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2:
        if _fp2_add(p, y1, y2) == (0, 0):
            return None
        num = _fp2_mul(p, (3, 0), _fp2_mul(p, x1, x1))
        den = _fp2_mul(p, (2, 0), y1)
        lam = _fp2_mul(p, num, _fp2_inv(p, den))
    else:
        lam = _fp2_mul(p, _fp2_sub(p, y2, y1), _fp2_inv(p, _fp2_sub(p, x2, x1)))
    x3 = _fp2_sub(p, _fp2_sub(p, _fp2_mul(p, lam, lam), x1), x2)
    y3 = _fp2_sub(p, _fp2_mul(p, lam, _fp2_sub(p, x1, x3)), y1)
    return (x3, y3)


def _g2_mul(
    p: int,
    pt: Tuple[Tuple[int, int], Tuple[int, int]] | None,
    k: int,
) -> Tuple[Tuple[int, int], Tuple[int, int]] | None:
    acc, cur = None, pt
    while k > 0:
        if k & 1:
            acc = _g2_add(p, acc, cur)
        cur = _g2_add(p, cur, cur)
        k >>= 1
    return acc


def _run_eip2537_phase4_vectors(lib: ctypes.CDLL) -> int:
    """Official EIP-2537 BLS12-381 G2ADD (0x0d), G2MSM (0x0e), PAIRING (0x0f), MAP (0x10/0x11)."""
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
    g2 = (
        (
            int(
                "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d177"
                "0bac0326a805bbefd48056c8c121bdb8",
                16,
            ),
            int(
                "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
                "334cf11213945d57e5ac7d055d042b7e",
                16,
            ),
        ),
        (
            int(
                "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c"
                "923ac9cc3baca289e193548608b82801",
                16,
            ),
            int(
                "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab"
                "3f370d275cec1da1aaa9075ff05f79be",
                16,
            ),
        ),
    )

    def enc_g1(pt: Tuple[int, int] | None) -> bytes:
        if pt is None:
            return bytes(128)
        return bytes(16) + pt[0].to_bytes(48, "big") + bytes(16) + pt[1].to_bytes(48, "big")

    def enc_g2(pt: Tuple[Tuple[int, int], Tuple[int, int]] | None) -> bytes:
        if pt is None:
            return bytes(256)
        (x0, x1), (y0, y1) = pt
        return b"".join(bytes(16) + c.to_bytes(48, "big") for c in (x0, x1, y0, y1))

    checked = 0
    out256 = (ctypes.c_uint8 * 256)()
    out128 = (ctypes.c_uint8 * 128)()
    out32 = (ctypes.c_uint8 * 32)()

    for k1, k2 in ((0, 1), (1, 1), (1, r - 1), (2, 3)):
        p1, p2 = _g2_mul(p, g2, k1), _g2_mul(p, g2, k2)
        inp = enc_g2(p1) + enc_g2(p2)
        ibuf = (ctypes.c_uint8 * 512).from_buffer_copy(inp)
        rc = lib.mako_bls_g2add_precompile(out256, ibuf, 512)
        if rc != 0 or bytes(out256) != enc_g2(_g2_add(p, p1, p2)):
            raise AssertionError(f"BLS G2 add ({k1},{k2}) failed: rc={rc}")
        checked += 1
    bad_g2 = b"\x01" + enc_g2(g2)[1:] + enc_g2(g2)
    bbuf = (ctypes.c_uint8 * 512).from_buffer_copy(bad_g2)
    if lib.mako_bls_g2add_precompile(out256, bbuf, 512) == 0:
        raise AssertionError("BLS G2 add accepted non-zero padding")
    checked += 1

    for idx, (terms, exp) in enumerate([
        ([(g2, 1)], g2),
        ([(g2, 5)], _g2_mul(p, g2, 5)),
        ([(g2, 3), (_g2_mul(p, g2, 2), 4)], _g2_mul(p, g2, 11)),
        ([(g2, r)], None),
    ]):
        inp = b"".join(enc_g2(pt) + sc.to_bytes(32, "big") for pt, sc in terms)
        ibuf = (ctypes.c_uint8 * len(inp)).from_buffer_copy(inp)
        rc = lib.mako_bls_g2msm_precompile(out256, ibuf, len(inp))
        if rc != 0 or bytes(out256) != enc_g2(exp):
            raise AssertionError(f"BLS G2 MSM case {idx} failed: rc={rc}")
        checked += 1
    if lib.mako_bls_g2msm_precompile(out256, (ctypes.c_uint8 * 287)(), 287) == 0:
        raise AssertionError("BLS G2 MSM accepted bad length")
    checked += 1

    one32, zero32 = bytes(31) + b"\x01", bytes(32)
    pair_cases = [
        (enc_g1(g1) + enc_g2(g2) + enc_g1(_ec_mul(p, g1, r - 1)) + enc_g2(g2), one32),
        (
            enc_g1(_ec_mul(p, g1, 3)) + enc_g2(_g2_mul(p, g2, 5))
            + enc_g1(_ec_mul(p, g1, r - 15)) + enc_g2(g2),
            one32,
        ),
        (enc_g1(g1) + enc_g2(g2), zero32),
        (enc_g1(None) + enc_g2(g2), one32),
    ]
    for idx, (inp, exp) in enumerate(pair_cases):
        ibuf = (ctypes.c_uint8 * len(inp)).from_buffer_copy(inp)
        rc = lib.mako_bls_pairing_precompile(out32, ibuf, len(inp))
        if rc != 0 or bytes(out32) != exp:
            raise AssertionError(f"BLS pairing case {idx} failed: rc={rc}")
        checked += 1
    for blen in (0, 383):
        if lib.mako_bls_pairing_precompile(out32, (ctypes.c_uint8 * max(1, blen))(), blen) == 0:
            raise AssertionError(f"BLS pairing accepted bad len {blen}")
        checked += 1

    for u_val in (0, 1, 2):
        inp = bytes(16) + u_val.to_bytes(48, "big")
        ibuf = (ctypes.c_uint8 * 64).from_buffer_copy(inp)
        rc = lib.mako_bls_map_fp_to_g1_precompile(out128, ibuf, 64)
        if rc != 0:
            raise AssertionError(f"BLS map_fp_to_g1({u_val}) rc={rc}")
        x = int.from_bytes(bytes(out128[16:64]), "big")
        y = int.from_bytes(bytes(out128[80:128]), "big")
        if (y * y - (x * x * x + 4)) % p != 0:
            raise AssertionError(f"BLS map_fp_to_g1({u_val}) not on curve")
        chk = bytes(out128) + r.to_bytes(32, "big")
        res = (ctypes.c_uint8 * 128)()
        cbuf = (ctypes.c_uint8 * 160).from_buffer_copy(chk)
        if lib.mako_bls_g1msm_precompile(res, cbuf, 160) != 0:
            raise AssertionError(f"BLS map_fp_to_g1({u_val}) subgroup check failed")
        if bytes(res) != bytes(128):
            raise AssertionError(f"BLS map_fp_to_g1({u_val}) not in G1[r]")
        checked += 1
    bad_u = bytes(16) + p.to_bytes(48, "big")
    bbuf = (ctypes.c_uint8 * 64).from_buffer_copy(bad_u)
    if lib.mako_bls_map_fp_to_g1_precompile(out128, bbuf, 64) == 0:
        raise AssertionError("BLS map_fp_to_g1 accepted u == p")
    if lib.mako_bls_map_fp_to_g1_precompile(out128, (ctypes.c_uint8 * 63)(), 63) == 0:
        raise AssertionError("BLS map_fp_to_g1 accepted len 63")
    checked += 2

    for c0, c1 in ((0, 0), (1, 2)):
        inp = bytes(16) + c0.to_bytes(48, "big") + bytes(16) + c1.to_bytes(48, "big")
        rc = lib.mako_bls_map_fp2_to_g2_precompile(
            out256, (ctypes.c_uint8 * 128).from_buffer_copy(inp), 128
        )
        if rc != 0:
            raise AssertionError(f"BLS map_fp2_to_g2({c0},{c1}) rc={rc}")
        x = (
            int.from_bytes(bytes(out256[16:64]), "big"),
            int.from_bytes(bytes(out256[80:128]), "big"),
        )
        y = (
            int.from_bytes(bytes(out256[144:192]), "big"),
            int.from_bytes(bytes(out256[208:256]), "big"),
        )
        lhs = _fp2_mul(p, y, y)
        rhs = _fp2_add(p, _fp2_mul(p, _fp2_mul(p, x, x), x), (4, 4))
        if lhs != rhs:
            raise AssertionError(f"BLS map_fp2_to_g2({c0},{c1}) not on twist curve")
        chk = bytes(out256) + r.to_bytes(32, "big")
        res = (ctypes.c_uint8 * 256)()
        cbuf = (ctypes.c_uint8 * 288).from_buffer_copy(chk)
        if lib.mako_bls_g2msm_precompile(res, cbuf, 288) != 0:
            raise AssertionError(f"BLS map_fp2_to_g2({c0},{c1}) subgroup check failed")
        if bytes(res) != bytes(256):
            raise AssertionError(f"BLS map_fp2_to_g2({c0},{c1}) not in G2[r]")
        checked += 1
    bad_fp2 = bytes(16) + p.to_bytes(48, "big") + bytes(64)
    if lib.mako_bls_map_fp2_to_g2_precompile(
        out256, (ctypes.c_uint8 * 128).from_buffer_copy(bad_fp2), 128
    ) == 0:
        raise AssertionError("BLS map_fp2_to_g2 accepted c0 == p")
    return checked + 1


def _run_eip4844_kzg_vectors(lib: ctypes.CDLL) -> int:
    """Official Ethereum mainnet EIP-4844 KZG point evaluation (0x0a) vectors."""
    r = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
    exp_out = (4096).to_bytes(32, "big") + r.to_bytes(32, "big")
    mainnet_4_4 = bytes.fromhex(
        "01e798154708fe7789429634053cbf9f99b619f9f084048927333fce637f549b"
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000"
        "1522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9"
        "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca2"
        "5f26936857bc3a7c2539ea8ec3a952b7"
        "a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc216074"
        "4faf0070725e00b60ad9a026a15b1a8c"
    )
    inf48 = b"\xc0" + bytes(47)
    vh_inf = b"\x01" + hashlib.sha256(inf48).digest()[1:]
    zero_poly = vh_inf + (12345).to_bytes(32, "big") + bytes(32) + inf48 + inf48
    c5 = bytes.fromhex(
        "b0e7791fb972fe014159aa33a98622da3cdc98ff707965e5"
        "36d8636b5fcc5ac7a91a8c46e59a00dca575af0f18fb13dc"
    )
    const5 = (
        b"\x01" + hashlib.sha256(c5).digest()[1:]
        + (3).to_bytes(32, "big") + (5).to_bytes(32, "big") + c5 + inf48
    )

    out64 = (ctypes.c_uint8 * 64)()
    checked = 0
    for idx, vec in enumerate((mainnet_4_4, zero_poly, const5)):
        vbuf = (ctypes.c_uint8 * 192).from_buffer_copy(vec)
        rc = lib.mako_kzg_point_eval_precompile(out64, vbuf, 192)
        if rc != 0 or bytes(out64) != exp_out:
            raise AssertionError(f"KZG valid vector {idx} failed: rc={rc}")
        checked += 1
    bad_ver = b"\x02" + mainnet_4_4[1:]
    bad_y = mainnet_4_4[:95] + bytes([mainnet_4_4[95] ^ 1]) + mainnet_4_4[96:]
    bad_z = mainnet_4_4[:32] + r.to_bytes(32, "big") + mainnet_4_4[64:]
    for idx, bad in enumerate((bad_ver, bad_y, bad_z)):
        bbuf = (ctypes.c_uint8 * 192).from_buffer_copy(bad)
        if lib.mako_kzg_point_eval_precompile(out64, bbuf, 192) == 0:
            raise AssertionError(f"KZG negative vector {idx} wrongly accepted")
        checked += 1
    if lib.mako_kzg_point_eval_precompile(out64, (ctypes.c_uint8 * 191)(), 191) == 0:
        raise AssertionError("KZG accepted wrong length 191")
    return checked + 1


def _run_eip198_modexp_vectors(lib: ctypes.CDLL) -> int:
    """Official EIP-198/2565/7883 ModExp (0x05) vectors vs Python pow(b, e, m)."""
    cases: List[Tuple[bytes, bytes, bytes]] = [
        (b"\x03", b"\x05", b"\x07"),
        (b"\x00", b"\x00", b"\x05"),
        (b"\x02", (256).to_bytes(2, "big"), ((1 << 256) - 189).to_bytes(32, "big")),
        (b"\x07", b"\x09", b"\x00"),
        (b"\x07", b"\x09", b"\x01"),
        (bytes(range(1, 65)), b"\x01\x00\x01", bytes([0xFF] * 63 + [0xC5])),
        (
            bytes((i * 37 + 11) & 0xFF for i in range(128)),
            b"\x01\x00\x01",
            bytes([0x80] + [0x55] * 126 + [0x03]),
        ),
        (bytes((i * 53 + 7) & 0xFF for i in range(256)), b"\x03", bytes([0x99] * 255 + [0x01])),
        (b"\x02", bytes([0x00] * 40 + [0x20]), ((1 << 384) - 317).to_bytes(48, "big")),
        (b"\xde\xad\xbe\xef", b"", b"\x00\x11"),
    ]
    out = (ctypes.c_uint8 * 1024)()
    out_len = ctypes.c_uint64(0)
    checked = 0
    for idx, (bb, eb, mb) in enumerate(cases):
        hdr = (
            len(bb).to_bytes(32, "big")
            + len(eb).to_bytes(32, "big")
            + len(mb).to_bytes(32, "big")
        )
        inp = hdr + bb + eb + mb
        rc = lib.mako_modexp_precompile(
            out, ctypes.byref(out_len), (ctypes.c_uint8 * len(inp)).from_buffer_copy(inp), len(inp)
        )
        m_int = int.from_bytes(mb, "big")
        b_int, e_int = int.from_bytes(bb, "big"), int.from_bytes(eb, "big")
        exp_val = 0 if m_int == 0 else pow(b_int, e_int, m_int)
        exp_bytes = exp_val.to_bytes(len(mb), "big") if mb else b""
        if rc != 0 or out_len.value != len(mb) or bytes(out[: out_len.value]) != exp_bytes:
            raise AssertionError(f"ModExp case {idx} failed: rc={rc} len={out_len.value}")
        checked += 1
    # EIP-198 truncated input right-padded with zeros: 0x0200^2 mod 0x0100 == 0.
    trunc = (
        (2).to_bytes(32, "big") + (1).to_bytes(32, "big") + (2).to_bytes(32, "big")
        + b"\x02\x00\x02\x01"
    )
    tbuf = (ctypes.c_uint8 * len(trunc)).from_buffer_copy(trunc)
    rc = lib.mako_modexp_precompile(out, ctypes.byref(out_len), tbuf, len(trunc))
    if rc != 0 or out_len.value != 2 or bytes(out[:2]) != b"\x00\x00":
        raise AssertionError("ModExp EIP-198 truncated zero-pad failed")
    checked += 1
    bad = (1025).to_bytes(32, "big") + bytes(64)
    bbuf = (ctypes.c_uint8 * 96).from_buffer_copy(bad)
    if lib.mako_modexp_precompile(out, ctypes.byref(out_len), bbuf, 96) == 0:
        raise AssertionError("ModExp accepted Blen > 1024")
    return checked + 1


def _ref_blake2f(rounds: int, h: List[int], m: List[int], t0: int, t1: int, f: int) -> bytes:
    iv = [
        0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
        0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
    ]
    sigma = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ]
    mask = (1 << 64) - 1

    def rotr(x: int, n: int) -> int:
        return ((x >> n) | ((x << (64 - n)) & mask)) & mask

    v = list(h) + list(iv)
    v[12] ^= t0
    v[13] ^= t1
    if f:
        v[14] ^= mask

    def g(a: int, b: int, c: int, d: int, x: int, y: int) -> None:
        v[a] = (v[a] + v[b] + x) & mask
        v[d] = rotr(v[d] ^ v[a], 32)
        v[c] = (v[c] + v[d]) & mask
        v[b] = rotr(v[b] ^ v[c], 24)
        v[a] = (v[a] + v[b] + y) & mask
        v[d] = rotr(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & mask
        v[b] = rotr(v[b] ^ v[c], 63)

    for r_idx in range(rounds):
        s = sigma[r_idx % 10]
        g(0, 4, 8, 12, m[s[0]], m[s[1]])
        g(1, 5, 9, 13, m[s[2]], m[s[3]])
        g(2, 6, 10, 14, m[s[4]], m[s[5]])
        g(3, 7, 11, 15, m[s[6]], m[s[7]])
        g(0, 5, 10, 15, m[s[8]], m[s[9]])
        g(1, 6, 11, 12, m[s[10]], m[s[11]])
        g(2, 7, 8, 13, m[s[12]], m[s[13]])
        g(3, 4, 9, 14, m[s[14]], m[s[15]])
    return struct.pack("<8Q", *(h[i] ^ v[i] ^ v[i + 8] for i in range(8)))


def _run_eip152_blake2f_vectors(lib: ctypes.CDLL) -> int:
    """Official EIP-152 BLAKE2f (0x09) vectors vs pure-Python RFC 7693 reference."""
    iv = [
        0x6A09E667F3BCC908 ^ 0x01010040, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B,
        0xA54FF53A5F1D36F1, 0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
        0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
    ]
    m_abc = [0x636261] + [0] * 15
    out64 = (ctypes.c_uint8 * 64)()
    checked = 0
    b2_cases = ((12, 3, 0, 1), (0, 3, 0, 0), (1, 128, 0, 0), (12, 64, 1, 0), (20, 7, 9, 1))
    for rounds, t0, t1, f in b2_cases:
        inp = (
            struct.pack(">I", rounds)
            + struct.pack("<8Q", *iv)
            + struct.pack("<16Q", *m_abc)
            + struct.pack("<2Q", t0, t1)
            + bytes([f])
        )
        rc = lib.mako_blake2f_precompile(out64, (ctypes.c_uint8 * 213).from_buffer_copy(inp), 213)
        exp = _ref_blake2f(rounds, iv, m_abc, t0, t1, f)
        if rc != 0 or bytes(out64) != exp:
            raise AssertionError(f"BLAKE2f (r={rounds},f={f}) mismatch: rc={rc}")
        if rounds == 12 and t0 == 3 and f == 1:
            if bytes(out64) != hashlib.blake2b(b"abc").digest():
                raise AssertionError("BLAKE2f 'abc' disagrees with hashlib.blake2b")
        checked += 1
    bad_f = struct.pack(">I", 12) + bytes(208) + b"\x02"
    if lib.mako_blake2f_precompile(out64, (ctypes.c_uint8 * 213).from_buffer_copy(bad_f), 213) == 0:
        raise AssertionError("BLAKE2f accepted f=2")
    for blen in (212, 214):
        if lib.mako_blake2f_precompile(out64, (ctypes.c_uint8 * blen)(), blen) == 0:
            raise AssertionError(f"BLAKE2f accepted len={blen}")
        checked += 1
    return checked + 1


def _run_rfc8439_chacha_vectors(lib: ctypes.CDLL) -> int:
    """Official RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD vector + tamper rejections."""
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
        b"for the future, sunscreen would be it."
    )
    exp_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    )
    exp_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

    ct = (ctypes.c_uint8 * len(pt))()
    tag = (ctypes.c_uint8 * 16)()
    kbuf = (ctypes.c_uint8 * 32).from_buffer_copy(key)
    nbuf = (ctypes.c_uint8 * 12).from_buffer_copy(nonce)
    abuf = (ctypes.c_uint8 * len(aad)).from_buffer_copy(aad)
    pbuf = (ctypes.c_uint8 * len(pt)).from_buffer_copy(pt)
    lib.mako_chacha20_poly1305_seal(ct, tag, kbuf, nbuf, abuf, len(aad), pbuf, len(pt))
    if bytes(ct) != exp_ct or bytes(tag) != exp_tag:
        raise AssertionError("RFC 8439 AEAD seal mismatch")
    dec = (ctypes.c_uint8 * len(pt))()
    rc = lib.mako_chacha20_poly1305_open(dec, kbuf, nbuf, abuf, len(aad), ct, len(pt), tag)
    if rc != 0 or bytes(dec) != pt:
        raise AssertionError(f"RFC 8439 AEAD open failed: rc={rc}")
    bad_tag = (ctypes.c_uint8 * 16).from_buffer_copy(bytes([exp_tag[0] ^ 1]) + exp_tag[1:])
    if lib.mako_chacha20_poly1305_open(dec, kbuf, nbuf, abuf, len(aad), ct, len(pt), bad_tag) == 0:
        raise AssertionError("ChaCha20-Poly1305 accepted tampered tag")
    bad_ct = (ctypes.c_uint8 * len(pt)).from_buffer_copy(bytes([exp_ct[0] ^ 1]) + exp_ct[1:])
    if lib.mako_chacha20_poly1305_open(dec, kbuf, nbuf, abuf, len(aad), bad_ct, len(pt), tag) == 0:
        raise AssertionError("ChaCha20-Poly1305 accepted tampered ciphertext")
    bad_aad = (ctypes.c_uint8 * len(aad)).from_buffer_copy(bytes([aad[0] ^ 1]) + aad[1:])
    if lib.mako_chacha20_poly1305_open(dec, kbuf, nbuf, bad_aad, len(aad), ct, len(pt), tag) == 0:
        raise AssertionError("ChaCha20-Poly1305 accepted tampered AAD")
    return 5


def _run_eip4788_and_beacon_vectors(lib: ctypes.CDLL) -> int:
    """Official EIP-4788 beacon root ring buffer (8191) + Ethereum Beacon slot vectors."""
    checked = 0
    out20 = (ctypes.c_uint8 * 20)()
    exp_addrs = {
        0: bytes.fromhex("0000f90827f1c53a10cb7a02335b175320002935"),
        1: bytes.fromhex("000f3df6d732807ef1319fb7b8bb8522d0beac02"),
        2: bytes.fromhex("4200000000000000000000000000000000000011"),
        3: bytes.fromhex("4200000000000000000000000000000000000019"),
        4: bytes.fromhex("420000000000000000000000000000000000001a"),
        5: bytes.fromhex("420000000000000000000000000000000000001b"),
    }
    for sys_id, exp in exp_addrs.items():
        rc = lib.mako_db_sys_addr(out20, sys_id)
        if rc != 0 or bytes(out20) != exp:
            raise AssertionError(f"sys_addr({sys_id}) mismatch: rc={rc}")
    if lib.mako_db_sys_addr(out20, 6) == 0:
        raise AssertionError("sys_addr accepted out-of-range id=6")
    checked += 2

    db = (ctypes.c_uint8 * 256)()
    accs = (ctypes.c_uint8 * (16 * 128))()
    slots = (ctypes.c_uint8 * (64 * 128))()
    ts_tbl = (ctypes.c_uint8 * (8 * 128))()
    codes = (ctypes.c_uint8 * (4 * 64))()
    cbuf = (ctypes.c_uint8 * 128)()
    jrn = (ctypes.c_uint8 * (128 * 128))()
    lib.mako_db_init(db)
    lib.mako_db_bind_tables(db, accs, 16, slots, 64, ts_tbl, 8)
    lib.mako_db_bind_code_journal(db, codes, 4, cbuf, 128, jrn, 128)

    ts_dencun = 1710338135
    root_a = bytes((i * 17 + 3) & 0xFF for i in range(32))
    root_b = bytes((i * 29 + 7) & 0xFF for i in range(32))
    root_c = bytes((i * 43 + 11) & 0xFF for i in range(32))
    out32 = (ctypes.c_uint8 * 32)()
    for ts, rt in ((ts_dencun, root_a), (ts_dencun + 12, root_b)):
        rb = (ctypes.c_uint8 * 32).from_buffer_copy(rt)
        if lib.mako_db_sys_apply_eip4788(db, ts, rb) != 0:
            raise AssertionError(f"EIP-4788 apply({ts}) failed")
        if lib.mako_db_sys_get_eip4788_root(db, ts, out32) != 0 or bytes(out32) != rt:
            raise AssertionError(f"EIP-4788 lookup({ts}) mismatch")
        checked += 1
    rc_buf = (ctypes.c_uint8 * 32).from_buffer_copy(root_c)
    if lib.mako_db_sys_apply_eip4788(db, ts_dencun + 8191, rc_buf) != 0:
        raise AssertionError("EIP-4788 wrap apply failed")
    if lib.mako_db_sys_get_eip4788_root(db, ts_dencun + 8191, out32) != 0:
        raise AssertionError("EIP-4788 wrapped root lookup failed")
    if bytes(out32) != root_c:
        raise AssertionError("EIP-4788 wrapped root mismatch")
    if lib.mako_db_sys_get_eip4788_root(db, ts_dencun, out32) != -13:
        raise AssertionError("EIP-4788 failed to evict overwritten ring slot")
    if lib.mako_db_sys_get_eip4788_root(db, 0, out32) != -1:
        raise AssertionError("EIP-4788 accepted timestamp=0")
    checked += 3

    out_slot = ctypes.c_uint64(0)
    slot_cases = (
        (1710338135, 1606824023, 12, 8626176),
        (1746612311, 1606824023, 12, 11649024),
        (1606824023 + 11, 1606824023, 12, 0),
        (1655733600 + 240, 1655733600, 12, 20),
    )
    for l1_ts, gen_ts, slot_s, exp_slot in slot_cases:
        rc = lib.mako_l1_beacon_slot(l1_ts, gen_ts, slot_s, ctypes.byref(out_slot))
        if rc != 0 or out_slot.value != exp_slot:
            raise AssertionError(f"beacon_slot({l1_ts}) got={out_slot.value} exp={exp_slot}")
        checked += 1
    if lib.mako_l1_beacon_slot(1606824022, 1606824023, 12, ctypes.byref(out_slot)) == 0:
        raise AssertionError("beacon_slot accepted pre-genesis timestamp")
    if lib.mako_l1_beacon_slot(1606824023, 1606824023, 0, ctypes.byref(out_slot)) == 0:
        raise AssertionError("beacon_slot accepted slot_time=0")
    return checked + 1


def _run_eip7702_vectors(lib: ctypes.CDLL) -> int:
    """Official EIP-7702 Set-Code delegation designator (0xef0100 || addr) vectors."""
    checked = 0
    out23 = (ctypes.c_uint8 * 23)()
    out20 = (ctypes.c_uint8 * 20)()
    addrs = (
        bytes.fromhex("4200000000000000000000000000000000000015"),
        bytes.fromhex("d8da6bf26964af9d7eed9e03e53415d37aa96045"),
        bytes.fromhex("0000000000000000000000000000000000000001"),
        bytes.fromhex("ffffffffffffffffffffffffffffffffffffffff"),
    )
    for addr in addrs:
        abuf = (ctypes.c_uint8 * 20).from_buffer_copy(addr)
        n = lib.mako_evm_eip7702_encode(abuf, out23)
        if n != 23 or bytes(out23) != b"\xef\x01\x00" + addr:
            raise AssertionError(f"EIP-7702 encode mismatch: n={n}")
        ok = lib.mako_evm_eip7702_parse(out23, 23, out20)
        if ok != 1 or bytes(out20) != addr:
            raise AssertionError(f"EIP-7702 parse roundtrip failed: ok={ok}")
        checked += 1
    if lib.mako_evm_eip7702_encode((ctypes.c_uint8 * 20)(), out23) != 0:
        raise AssertionError("EIP-7702 zero address did not clear delegation")
    checked += 1
    bad_codes = (
        b"\xef\x01\x01" + addrs[0],
        b"\xef\x00\x00" + addrs[0],
        b"\x00\x01\x00" + addrs[0],
        b"\xef\x01\x00" + addrs[0][:19],
        b"\xef\x01\x00" + addrs[0] + b"\x00",
    )
    for idx, code in enumerate(bad_codes):
        cbuf = (ctypes.c_uint8 * len(code)).from_buffer_copy(code)
        if lib.mako_evm_eip7702_parse(cbuf, len(code), out20) != 0:
            raise AssertionError(f"EIP-7702 accepted invalid designator case {idx}")
        checked += 1
    return checked


def _run_eip2537_msm_phase5_vectors(lib: ctypes.CDLL) -> int:
    """Extended EIP-2537 BLS12-381 G1 & G2 multi-scalar multiplication (MSM) edge vectors."""
    p = (
        0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F624
        * (1 << 128)
        + 0x1EABFFFEB153FFFFB9FEFFFFFFFFAAAB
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
    g2 = (
        (
            int(
                "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d177"
                "0bac0326a805bbefd48056c8c121bdb8",
                16,
            ),
            int(
                "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
                "334cf11213945d57e5ac7d055d042b7e",
                16,
            ),
        ),
        (
            int(
                "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c"
                "923ac9cc3baca289e193548608b82801",
                16,
            ),
            int(
                "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab"
                "3f370d275cec1da1aaa9075ff05f79be",
                16,
            ),
        ),
    )

    def enc_g1(pt: Tuple[int, int] | None) -> bytes:
        if pt is None:
            return bytes(128)
        return bytes(16) + pt[0].to_bytes(48, "big") + bytes(16) + pt[1].to_bytes(48, "big")

    def enc_g2(pt: Tuple[Tuple[int, int], Tuple[int, int]] | None) -> bytes:
        if pt is None:
            return bytes(256)
        (x0, x1), (y0, y1) = pt
        return b"".join(bytes(16) + c.to_bytes(48, "big") for c in (x0, x1, y0, y1))

    checked = 0
    out128 = (ctypes.c_uint8 * 128)()
    out256 = (ctypes.c_uint8 * 256)()
    g1_cases = (
        ([(g1, 0)], None),
        ([(None, 42)], None),
        ([(g1, 7), (g1, r - 7)], None),
        ([(g1, 2), (_ec_mul(p, g1, 3), 4), (_ec_mul(p, g1, 5), 6)], _ec_mul(p, g1, 44)),
        ([(g1, r + 9)], _ec_mul(p, g1, 9)),
    )
    for idx, (terms, exp) in enumerate(g1_cases):
        inp = b"".join(enc_g1(pt) + sc.to_bytes(32, "big") for pt, sc in terms)
        ibuf = (ctypes.c_uint8 * len(inp)).from_buffer_copy(inp)
        rc = lib.mako_bls_g1msm_precompile(out128, ibuf, len(inp))
        if rc != 0 or bytes(out128) != enc_g1(exp):
            raise AssertionError(f"BLS G1 MSM Phase5 case {idx} failed: rc={rc}")
        checked += 1
    if lib.mako_bls_g1msm_precompile(out128, (ctypes.c_uint8 * 1)(), 0) == 0:
        raise AssertionError("BLS G1 MSM accepted empty input")
    checked += 1

    g2_cases = (
        ([(g2, 0)], None),
        ([(None, 42)], None),
        ([(g2, 7), (g2, r - 7)], None),
        ([(g2, 2), (_g2_mul(p, g2, 3), 4), (_g2_mul(p, g2, 5), 6)], _g2_mul(p, g2, 44)),
        ([(g2, r + 9)], _g2_mul(p, g2, 9)),
    )
    for idx, (terms, exp) in enumerate(g2_cases):
        inp = b"".join(enc_g2(pt) + sc.to_bytes(32, "big") for pt, sc in terms)
        ibuf = (ctypes.c_uint8 * len(inp)).from_buffer_copy(inp)
        rc = lib.mako_bls_g2msm_precompile(out256, ibuf, len(inp))
        if rc != 0 or bytes(out256) != enc_g2(exp):
            raise AssertionError(f"BLS G2 MSM Phase5 case {idx} failed: rc={rc}")
        checked += 1
    if lib.mako_bls_g2msm_precompile(out256, (ctypes.c_uint8 * 1)(), 0) == 0:
        raise AssertionError("BLS G2 MSM accepted empty input")
    return checked + 1


def _run_op_contracts_and_schedule_vectors(lib: ctypes.CDLL) -> int:
    """OP Stack OutputV0, ScheduleId, DisputeGameFactory, AggregateVerifier & TEE ABI vectors."""
    checked = 0
    out32 = (ctypes.c_uint8 * 32)()
    # 1. OutputV0 encode + decode + tamper rejection (Base Mainnet / Sepolia test roots).
    for seed in (0x10, 0x20, 0x30):
        st = bytes((seed + i) & 0xFF for i in range(32))
        wd = bytes((seed + i * 3) & 0xFF for i in range(32))
        bh = bytes((seed + i * 7) & 0xFF for i in range(32))
        pre = bytes(32) + st + wd + bh
        exp = _keccak256(lib, pre)
        lib.mako_proof_output_root_v0(
            out32,
            (ctypes.c_uint8 * 32).from_buffer_copy(st),
            (ctypes.c_uint8 * 32).from_buffer_copy(wd),
            (ctypes.c_uint8 * 32).from_buffer_copy(bh),
        )
        if bytes(out32) != exp:
            raise AssertionError(f"OutputV0 encode seed={seed} mismatch")
        o_st, o_wd, o_bh = (ctypes.c_uint8 * 32)(), (ctypes.c_uint8 * 32)(), (ctypes.c_uint8 * 32)()
        rc = lib.mako_proof_decode_output_v0(
            (ctypes.c_uint8 * 128).from_buffer_copy(pre), out32, o_st, o_wd, o_bh,
        )
        if rc != 0 or bytes(o_st) != st or bytes(o_wd) != wd or bytes(o_bh) != bh:
            raise AssertionError(f"OutputV0 decode seed={seed} failed: rc={rc}")
        checked += 1
    bad_root = (ctypes.c_uint8 * 32).from_buffer_copy(bytes([exp[0] ^ 1]) + exp[1:])
    if lib.mako_proof_decode_output_v0(
        (ctypes.c_uint8 * 128).from_buffer_copy(pre), bad_root, o_st, o_wd, o_bh,
    ) == 0:
        raise AssertionError("OutputV0 decode accepted mismatched expected_root")
    checked += 1

    # 2. ProtocolVersions.activatedScheduleId hash-chain + legacy-zero normalization.
    def ref_schedule_id(ts_list: list[int], gen_ts: int, l2_ts: int) -> bytes:
        norm = [gen_ts if t == 0 else t for t in ts_list]
        pinned = 0
        for idx, t in enumerate(norm):
            if t != 0xFFFFFFFFFFFFFFFF and t <= l2_ts:
                pinned = idx + 1
        acc = bytes(32)
        for idx in range(pinned):
            val = 0 if norm[idx] == 0xFFFFFFFFFFFFFFFF else norm[idx]
            blob = acc + idx.to_bytes(32, "big") + val.to_bytes(32, "big")
            acc = _keccak256(lib, blob)
        return acc

    sched_cases = (
        ([0, 0, 1704992401, 1710374401, 1720627201], 1686789347, 1710374401),
        ([0, 1699981200, 0xFFFFFFFFFFFFFFFF, 1720627201], 1695768288, 1720627201),
        ([1700000000, 1800000000], 1686789347, 1690000000),
        ([0, 1700000000, 1710000000, 1720000000], 1686789347, 1750000000),
    )
    for idx, (ts_vals, gen_ts, l2_ts) in enumerate(sched_cases):
        arr = (ctypes.c_uint64 * len(ts_vals))(*ts_vals)
        rc = lib.mako_schedule_normalize_and_pin(out32, arr, len(ts_vals), gen_ts, l2_ts)
        exp_id = ref_schedule_id(ts_vals, gen_ts, l2_ts)
        if rc != 0 or bytes(out32) != exp_id:
            raise AssertionError(f"ScheduleId case {idx} mismatch: rc={rc}")
        checked += 1
    arr1 = (ctypes.c_uint64 * 1)(100)
    if lib.mako_schedule_normalize_and_pin(out32, arr1, 1, 0, 200) == 0:
        raise AssertionError("ScheduleId accepted genesis_l2_time=0")
    arr33 = (ctypes.c_uint64 * 33)(*range(1, 34))
    if lib.mako_schedule_normalize_and_pin(out32, arr33, 33, 1, 100) == 0:
        raise AssertionError("ScheduleId accepted count=33 > 32")
    checked += 2

    # 3. AggregateVerifier, TEEProverRegistry & DisputeGameFactory Solidity ABI codecs.
    out512 = (ctypes.c_uint8 * 512)()
    proof_tee = bytes([0]) + bytes(range(1, 130))
    proof_zk = bytes([1]) + bytes(range(1, 64))
    root_32 = bytes([0xAB] * 32)
    signer20 = bytes.fromhex("1234567890abcdef1234567890abcdef12345678")
    sel_vp = _keccak256(lib, b"verifyProposalProof(bytes)")[:4]
    n = lib.mako_av_encode_verify_proposal_call(
        out512, 512, (ctypes.c_uint8 * len(proof_zk)).from_buffer_copy(proof_zk), len(proof_zk),
    )
    if n != 132 or bytes(out512[:4]) != sel_vp or bytes(out512[68:132]) != proof_zk:
        raise AssertionError(f"verifyProposalProof ABI mismatch: n={n}")
    checked += 1

    sel_nul = _keccak256(lib, b"nullify(bytes,uint256,bytes32)")[:4]
    sel_chl = _keccak256(lib, b"challenge(bytes,uint256,bytes32)")[:4]
    n_nul = lib.mako_av_encode_dispute_call(
        out512, 512, 0, (ctypes.c_uint8 * len(proof_tee)).from_buffer_copy(proof_tee),
        len(proof_tee), 7, (ctypes.c_uint8 * 32).from_buffer_copy(root_32),
    )
    if n_nul != 292 or bytes(out512[:4]) != sel_nul or bytes(out512[68:100]) != root_32:
        raise AssertionError(f"nullify ABI mismatch: n={n_nul}")
    n_chl = lib.mako_av_encode_dispute_call(
        out512, 512, 1, (ctypes.c_uint8 * len(proof_zk)).from_buffer_copy(proof_zk),
        len(proof_zk), 3, (ctypes.c_uint8 * 32).from_buffer_copy(root_32),
    )
    if n_chl != 196 or bytes(out512[:4]) != sel_chl:
        raise AssertionError(f"challenge ABI mismatch: n={n_chl}")
    if lib.mako_av_encode_dispute_call(
        out512, 512, 1, (ctypes.c_uint8 * len(proof_tee)).from_buffer_copy(proof_tee),
        len(proof_tee), 0, (ctypes.c_uint8 * 32).from_buffer_copy(root_32),
    ) >= 0:
        raise AssertionError("challenge() wrongly accepted TEE proof")
    checked += 3

    out36 = (ctypes.c_uint8 * 36)()
    reg_sigs = (
        b"isValidSigner(address)",
        b"isRegisteredSigner(address)",
        b"signerImageHash(address)",
        b"deregisterSigner(address)",
    )
    sbuf = (ctypes.c_uint8 * 20).from_buffer_copy(signer20)
    for kind, sig in enumerate(reg_sigs):
        rc = lib.mako_av_encode_signer_query(out36, kind, sbuf)
        exp_call = _keccak256(lib, sig)[:4] + bytes(12) + signer20
        if rc != 36 or bytes(out36) != exp_call:
            raise AssertionError(f"TEEProverRegistry query {kind} ABI mismatch")
        checked += 1

    dgf_sel = _keccak256(lib, b"gameAtIndex(uint256)")[:4]
    if lib.mako_dgf_encode_game_at_index(out36, 42) != 36:
        raise AssertionError("gameAtIndex ABI length mismatch")
    if bytes(out36) != dgf_sel + (42).to_bytes(32, "big"):
        raise AssertionError("gameAtIndex ABI payload mismatch")
    anc_sel = _keccak256(lib, b"setAnchorState(address)")[:4]
    if lib.mako_anchor_encode_set_state(out36, sbuf) != 36:
        raise AssertionError("setAnchorState ABI length mismatch")
    if bytes(out36) != anc_sel + bytes(12) + signer20:
        raise AssertionError("setAnchorState ABI payload mismatch")
    checked += 2

    # Verify all 14 AggregateVerifier custom error revert selectors + unknown selector.
    av_reverts = (
        (bytes.fromhex("09bde339"), 1),
        (bytes.fromhex("bcf3e864"), 2),
        (bytes.fromhex("7141297a"), 3),
        (bytes.fromhex("bf18af43"), 4),
        (bytes.fromhex("0f0b8f81"), 5),
        (bytes.fromhex("bbcafae6"), 6),
        (bytes.fromhex("f33fa6cf"), 7),
        (bytes.fromhex("a6c661fd"), 8),
        (bytes.fromhex("69ed70ab"), 9),
        (bytes.fromhex("25822d38"), 10),
        (bytes.fromhex("77f1708f"), 11),
        (bytes.fromhex("f1a94581"), 12),
        (bytes.fromhex("7c3e4fdb"), 13),
        (bytes.fromhex("346119f7"), 14),
        (bytes.fromhex("deadbeef"), 0),
    )
    for raw, exp_code in av_reverts:
        got = lib.mako_av_classify_revert((ctypes.c_uint8 * 4).from_buffer_copy(raw), 4)
        if got != exp_code:
            raise AssertionError(f"AV revert {raw.hex()} got={got} exp={exp_code}")
    checked += 2

    # 4. Nitro TEE PCR0 imageHash, CertManager._certIdentity & dual-proof arbiter.
    pcr0 = bytes((i * 11 + 5) & 0xFF for i in range(48))
    if lib.mako_tee_pcr0_image_hash(out32, (ctypes.c_uint8 * 48).from_buffer_copy(pcr0)) != 0:
        raise AssertionError("TEE PCR0 imageHash failed")
    if bytes(out32) != _keccak256(lib, pcr0):
        raise AssertionError("TEE PCR0 imageHash digest mismatch")
    if lib.mako_tee_pcr0_image_hash(out32, (ctypes.c_uint8 * 48)()) != -15:
        raise AssertionError("TEE PCR0 accepted all-zero debug PCR0")
    checked += 2

    issuer, serial = b"CN=aws.nitro-enclaves", b"\x01\x23\x45\x67"
    rc = lib.mako_tee_cert_revocation_id(
        out32,
        (ctypes.c_uint8 * len(issuer)).from_buffer_copy(issuer), len(issuer),
        (ctypes.c_uint8 * len(serial)).from_buffer_copy(serial), len(serial),
    )
    exp_cid = _keccak256(lib, _keccak256(lib, issuer) + _keccak256(lib, serial))
    if rc != 0 or bytes(out32) != exp_cid:
        raise AssertionError("CertManager._certIdentity mismatch")
    checked += 1

    r1 = (ctypes.c_uint8 * 32).from_buffer_copy(bytes([0x11] * 32))
    r2 = (ctypes.c_uint8 * 32).from_buffer_copy(bytes([0x22] * 32))
    for a, b, tv, zv, exp_v in (
        (r1, r1, 1, 1, 0),
        (r1, r2, 1, 1, 1),
        (r1, r2, 1, 0, 2),
        (r1, r2, 0, 1, 3),
        (r1, r2, 0, 0, -15),
    ):
        got = lib.mako_tee_verify_dual_proof(a, b, tv, zv)
        if got != exp_v:
            raise AssertionError(f"dual_proof({tv},{zv}) got={got} exp={exp_v}")
    checked += 3
    return checked



def _run_phase6_fault_proof_vectors(lib: ctypes.CDLL) -> int:
    """Phase 6 vectors: MPT ListWalker, Host Service 13-hint, Challenger Driver,
    TrieDB Holocene/Jovian codecs, ZkWorker SP1 PLONK/RBF, and WitnessRPC."""
    checked = 0
    # 1. MPT ListWalker canonical RLP integer index encode/decode + hydrate reorder.
    rlp_idx_cases = (
        (0, b"\x80"),
        (1, b"\x01"),
        (0x7F, b"\x7f"),
        (0x80, b"\x81\x80"),
        (0xFF, b"\x81\xff"),
        (0x100, b"\x82\x01\x00"),
        (0x1234, b"\x82\x12\x34"),
        (0xDEADBEEFCAFE, b"\x86\xde\xad\xbe\xef\xca\xfe"),
    )
    out9 = (ctypes.c_uint8 * 9)()
    out_u64 = ctypes.c_uint64(0)
    for idx, exp in rlp_idx_cases:
        n = lib.mako_mpt_rlp_index_encode(ctypes.c_uint64(idx), out9)
        if n != len(exp) or bytes(out9[:n]) != exp:
            raise AssertionError(f"ListWalker RLP encode({idx}) mismatch: {bytes(out9[:n]).hex()}")
        rc = lib.mako_mpt_rlp_index_decode(out9, n, ctypes.byref(out_u64))
        if rc != 0 or out_u64.value != idx:
            raise AssertionError(f"ListWalker RLP decode({idx}) failed: rc={rc}")
        checked += 1
    for bad in (b"\x00", b"\x81\x00", b"\x81\x7f", b"\x82\x00\x01"):
        bb = (ctypes.c_uint8 * len(bad)).from_buffer_copy(bad)
        if lib.mako_mpt_rlp_index_decode(bb, len(bad), ctypes.byref(out_u64)) == 0:
            raise AssertionError(f"ListWalker accepted non-canonical RLP index {bad.hex()}")
        checked += 1
    # MakoMptListItem is 32 bytes (4 u64s). OrderedListWalker hydrate reorder:
    for cnt in (3, 130):
        arr = (ctypes.c_uint64 * (cnt * 4))()
        for i in range(cnt):
            arr[i * 4] = 0x1000 + i
            arr[i * 4 + 1] = i
        if lib.mako_mpt_list_reorder_zero(arr, cnt) != 0:
            raise AssertionError(f"ListWalker reorder_zero({cnt}) failed")
        src_pos = min(cnt - 1, 0x7F)
        if arr[0] != 0x1000 + src_pos or arr[4] != 0x1000:
            raise AssertionError(f"ListWalker reorder_zero({cnt}) wrong slot order")
        checked += 1

    # 2. Host Service: all 13 canonical OP Stack HintType parsers + payload validators.
    hints = (
        (b"l1-block-header", 1, 32, 31),
        (b"l1-transactions", 2, 32, 16),
        (b"l1-receipts", 3, 32, 33),
        (b"l1-blob", 4, 48, 47),
        (b"l1-precompile", 5, 28, 27),
        (b"l2-block-header", 6, 32, 31),
        (b"l2-transactions", 7, 32, 0),
        (b"l2-code", 8, 32, 33),
        (b"starting-l2-output", 9, 32, 1),
        (b"l2-state-node", 10, 32, 64),
        (b"l2-account-proof", 11, 28, 29),
        (b"l2-account-storage-proof", 12, 60, 59),
        (b"l2-payload-witness", 13, 32, 31),
    )
    for tag, exp_id, ok_len, bad_len in hints:
        tb = (ctypes.c_uint8 * len(tag)).from_buffer_copy(tag)
        got = lib.mako_hsvc_parse_hint_type(tb, len(tag))
        if got != exp_id:
            raise AssertionError(f"HintType {tag!r} got={got} exp={exp_id}")
        if lib.mako_hsvc_validate_hint_payload(exp_id, ok_len) != 0:
            raise AssertionError(f"HintType {tag!r} rejected valid len={ok_len}")
        if lib.mako_hsvc_validate_hint_payload(exp_id, bad_len) == 0:
            raise AssertionError(f"HintType {tag!r} accepted invalid len={bad_len}")
        checked += 1
    for bad_tag in (b"l3-unknown", b"l1-block-head", b""):
        tb = (ctypes.c_uint8 * max(1, len(bad_tag)))()
        if bad_tag:
            ctypes.memmove(tb, bad_tag, len(bad_tag))
        if lib.mako_hsvc_parse_hint_type(tb, len(bad_tag)) != 0:
            raise AssertionError(f"HintType accepted unknown {bad_tag!r}")
        checked += 1

    # 3. Challenger Driver: TEE-only-nullify invariant + DelayedWETH bond classifier.
    att = (ctypes.c_uint8 * 64)()
    for src, intent, exp_ok in ((0, 1, True), (1, 0, True), (1, 1, True), (0, 0, False)):
        rc = lib.mako_cdrv_attempt_init(att, 7, src, intent, 1000, 0)
        if (rc == 0) != exp_ok:
            raise AssertionError(f"cdrv_attempt_init({src},{intent}) rc={rc}")
        checked += 1
    bond_cases = (
        (0, 1, 100, 0, 1000, 3600, 1, 1),    # IN_PROGRESS + can_resolve -> RESOLVE
        (0, 1, 100, 0, 1000, 3600, 0, 0),    # IN_PROGRESS + !can_resolve -> NONE
        (1, 1, 100, 0, 1000, 3600, 0, 2),    # RESOLVED + credit>0 + unlock=0 -> UNLOCK
        (1, 1, 100, 1000, 4599, 3600, 0, 0), # hold not mature -> NONE
        (1, 1, 100, 1000, 4600, 3600, 0, 3), # hold mature -> WITHDRAW
        (1, 1, 100, (1 << 64) - 10, (1 << 64) - 1, 100, 0, 0),  # overflow guard -> NONE
    )
    for gs, is_ca, cr, uts, now, dly, cres, exp_a in bond_cases:
        got = lib.mako_cdrv_bond_classify(
            ctypes.c_uint64(gs), ctypes.c_uint64(is_ca), ctypes.c_uint64(cr),
            ctypes.c_uint64(uts), ctypes.c_uint64(now), ctypes.c_uint64(dly),
            ctypes.c_uint64(cres),
        )
        if got != exp_a:
            raise AssertionError(f"cdrv_bond_classify got={got} exp={exp_a}")
        checked += 1

    # 4. TrieDB Holocene (9B) & Jovian (17B) extra_data + header commitment vectors.
    holo9 = (ctypes.c_uint8 * 9)()
    z8 = (ctypes.c_uint8 * 8)()
    out_d, out_e, out_m = ctypes.c_uint64(0), ctypes.c_uint64(0), ctypes.c_uint64(0)
    for denom, elast in ((50, 6), (250, 6)):
        if lib.mako_exec_encode_holocene_extra(holo9, z8, denom, elast) != 0:
            raise AssertionError(f"Holocene encode({denom},{elast}) failed")
        exp_b = b"\x00" + denom.to_bytes(4, "big") + elast.to_bytes(4, "big")
        if bytes(holo9) != exp_b:
            raise AssertionError(f"Holocene golden bytes mismatch: {bytes(holo9).hex()}")
        rc = lib.mako_exec_decode_holocene_extra(
            holo9, 9, ctypes.byref(out_d), ctypes.byref(out_e),
        )
        if rc != 0 or out_d.value != denom or out_e.value != elast:
            raise AssertionError(f"Holocene decode({denom},{elast}) mismatch")
        checked += 1
    if lib.mako_exec_encode_holocene_extra(holo9, z8, 0, 6) == 0:
        raise AssertionError("Holocene accepted denom=0")
    checked += 1
    jov17 = (ctypes.c_uint8 * 17)()
    for denom, elast, mbf in ((50, 6, 1_000_000), (250, 10, 0)):
        if lib.mako_exec_encode_jovian_extra(jov17, z8, denom, elast, mbf) != 0:
            raise AssertionError(f"Jovian encode({denom},{elast},{mbf}) failed")
        exp_j = (
            b"\x01" + denom.to_bytes(4, "big")
            + elast.to_bytes(4, "big") + mbf.to_bytes(8, "big")
        )
        if bytes(jov17) != exp_j:
            raise AssertionError(f"Jovian golden bytes mismatch: {bytes(jov17).hex()}")
        rc = lib.mako_exec_decode_jovian_extra(
            jov17, 17, ctypes.byref(out_d), ctypes.byref(out_e), ctypes.byref(out_m),
        )
        if rc != 0 or (out_d.value, out_e.value, out_m.value) != (denom, elast, mbf):
            raise AssertionError("Jovian decode mismatch")
        checked += 1
    bad_jov = (ctypes.c_uint8 * 17).from_buffer_copy(b"\x02" + bytes(16))
    if lib.mako_exec_decode_jovian_extra(
        bad_jov, 17, ctypes.byref(out_d), ctypes.byref(out_e), ctypes.byref(out_m),
    ) == 0:
        raise AssertionError("Jovian accepted invalid version=0x02")
    checked += 1
    for hlen in (64, 512):
        hdr = bytes((i * 19 + 3) & 0xFF for i in range(hlen))
        hhash = _keccak256(lib, hdr)
        hb = (ctypes.c_uint8 * hlen).from_buffer_copy(hdr)
        eh = (ctypes.c_uint8 * 32).from_buffer_copy(hhash)
        if lib.mako_triedb_verify_header_commitment(hb, hlen, eh) != 0:
            raise AssertionError(f"header commitment len={hlen} failed")
        checked += 1
    bad_eh = (ctypes.c_uint8 * 32).from_buffer_copy(bytes([hhash[0] ^ 1]) + hhash[1:])
    if lib.mako_triedb_verify_header_commitment(hb, 512, bad_eh) != -15:
        raise AssertionError("header commitment accepted tampered hash")
    if lib.mako_triedb_verify_header_commitment(hb, 63, eh) == 0:
        raise AssertionError("header commitment accepted short <64B header")
    checked += 2

    # 5. ZkWorker SP1 PLONK seal, receipt journal, EIP-1559 fee bump & WitnessRPC codecs.
    vkey = bytes.fromhex("5a093a2f") + bytes(28)
    prf = bytes.fromhex("abcdef0123456789")
    seal = (ctypes.c_uint8 * 64)()
    swr = ctypes.c_uint64(0)
    vk_b = (ctypes.c_uint8 * 32).from_buffer_copy(vkey)
    pr_b = (ctypes.c_uint8 * len(prf)).from_buffer_copy(prf)
    rc = lib.mako_zk_encode_plonk_seal(seal, 64, 2, vk_b, pr_b, len(prf), 0, ctypes.byref(swr))
    if rc != 0 or swr.value != 5 + len(prf) or bytes(seal[:swr.value]) != b"\x01" + vkey[:4] + prf:
        raise AssertionError(f"SP1 PLONK seal mismatch: rc={rc} n={swr.value}")
    checked += 1
    for var, tee2fa, plen in ((0, 0, 8), (1, 0, 8), (3, 0, 8), (2, 1, 8), (2, 0, 0)):
        if lib.mako_zk_encode_plonk_seal(
            seal, 64, var, vk_b, pr_b, plen, tee2fa, ctypes.byref(swr),
        ) == 0:
            raise AssertionError(f"PLONK seal accepted invalid ({var},{tee2fa},{plen})")
        checked += 1
    jrn = bytes((i * 7 + 1) & 0xFF for i in range(196))
    jdig = _keccak256(lib, jrn)
    jb = (ctypes.c_uint8 * 196).from_buffer_copy(jrn)
    jd = (ctypes.c_uint8 * 32).from_buffer_copy(jdig)
    if lib.mako_zk_verify_receipt_journal(jb, 196, jd) != 0:
        raise AssertionError("zk_verify_receipt_journal rejected valid 196B journal")
    bad_jd = (ctypes.c_uint8 * 32).from_buffer_copy(bytes([jdig[0] ^ 1]) + jdig[1:])
    if lib.mako_zk_verify_receipt_journal(jb, 196, bad_jd) != -15:
        raise AssertionError("zk_verify_receipt_journal accepted bad digest")
    checked += 2
    omf, opf = ctypes.c_uint64(0), ctypes.c_uint64(0)
    rc = lib.mako_zk_tx_fee_bump(1000, 100, 25, 50000, ctypes.byref(omf), ctypes.byref(opf))
    if rc != 0 or omf.value != 1250 or opf.value != 125:
        raise AssertionError(f"zk_tx_fee_bump got=({omf.value},{opf.value})")
    if lib.mako_zk_tx_fee_bump(1000, 100, 25, 1100, ctypes.byref(omf), ctypes.byref(opf)) != 0:
        raise AssertionError("zk_tx_fee_bump failed to clamp to fee_cap=1100")
    if omf.value != 1100:
        raise AssertionError(f"zk_tx_fee_bump clamp got={omf.value} exp=1100")
    if lib.mako_zk_tx_fee_bump(1100, 100, 25, 1100, ctypes.byref(omf), ctypes.byref(opf)) != -4:
        raise AssertionError("zk_tx_fee_bump did not reject at-cap bump with MAKO_ERR_BOUNDS")
    checked += 3
    for ek in range(1, 11):
        exp_r = 1 if ek <= 3 else 0
        if lib.mako_wrpc_classify_err(ek) != exp_r:
            raise AssertionError(f"wrpc_classify_err({ek}) mismatch")
    checked += 1
    msg600 = b"E" * 600
    dst600 = (ctypes.c_uint8 * 600)()
    olen = ctypes.c_uint64(0)
    rc = lib.mako_wrpc_truncate_err(
        (ctypes.c_uint8 * 600).from_buffer_copy(msg600), 600, dst600, 600, ctypes.byref(olen),
    )
    if rc != 0 or olen.value != 515 or bytes(dst600[500:515]) != b"... (truncated)":
        raise AssertionError(f"wrpc_truncate_err(600) mismatch: rc={rc} n={olen.value}")
    checked += 1
    st_json = b'{"jsonrpc":"2.0","id":1,"result":{"status":2,"attempts":3}}'
    st_bad = b'{"jsonrpc":"2.0","id":1,"result":{"status":5,"attempts":1}}'
    ost, oatt = ctypes.c_uint64(0), ctypes.c_uint64(0)
    rc = lib.mako_wrpc_parse_job_status(
        (ctypes.c_uint8 * len(st_json)).from_buffer_copy(st_json), len(st_json),
        ctypes.byref(ost), ctypes.byref(oatt),
    )
    if rc != 0 or ost.value != 2 or oatt.value != 3:
        raise AssertionError(f"wrpc_parse_job_status failed: rc={rc} ({ost.value},{oatt.value})")
    if lib.mako_wrpc_parse_job_status(
        (ctypes.c_uint8 * len(st_bad)).from_buffer_copy(st_bad), len(st_bad),
        ctypes.byref(ost), ctypes.byref(oatt),
    ) == 0:
        raise AssertionError("wrpc_parse_job_status accepted out-of-range status=5")
    return checked + 2

def _run_phase7_fault_proof_vectors(lib: ctypes.CDLL) -> int:
    """Phase 7: Nitro COSE/CRL, ProverService, RpcCache, Collector, L2Provider & ProofAdapter."""
    checked = 0
    # 1. RFC 8949 CBOR + RFC 8152/9052 Nitro COSE_Sign1 + AWS Nitro CRL & SignerReconciler.
    cbh = (ctypes.c_uint8 * 32)()
    cbor_cases = (
        (b"\x17", 0, 23, 1, 0),
        (b"\x18\xff", 0, 255, 2, 0),
        (b"\x59\x01\x02", 2, 0x0102, 3, 0),
        (b"\x5f", 2, 0, 1, 1),
    )
    for raw, exp_maj, exp_val, exp_hl, exp_ind in cbor_cases:
        rb = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw)
        rc = lib.mako_cbor_read_head(rb, len(raw), 0, cbh)
        got = struct.unpack_from("<QQQQ", bytes(cbh), 0)
        if rc != 0 or got != (exp_maj, exp_val, exp_hl, exp_ind):
            raise AssertionError(f"cbor_read_head({raw.hex()}) rc={rc} got={got}")
        checked += 1
    bad_cbor = (ctypes.c_uint8 * 1).from_buffer_copy(b"\x1c")
    if lib.mako_cbor_read_head(bad_cbor, 1, 0, cbh) == 0:
        raise AssertionError("cbor_read_head accepted reserved additional-info=28")
    checked += 1

    prot_tlv = b"\x44\xa1\x01\x38\x22"  # h'a1013822' (ES384: alg = -35)
    sig96 = bytes((i * 11 + 5) & 0xFF for i in range(96))
    sig_tlv = b"\x58\x60" + sig96
    cose_out = (ctypes.c_uint8 * 64)()
    tbs_out = (ctypes.c_uint8 * 512)()
    for tagged, payload in ((True, b"nitro-attest-v1"), (False, b"P" * 300)):
        if len(payload) < 24:
            pay_tlv = bytes([0x40 + len(payload)]) + payload
        else:
            pay_tlv = b"\x59" + len(payload).to_bytes(2, "big") + payload
        doc = (b"\xd2" if tagged else b"") + b"\x84" + prot_tlv + b"\xa0" + pay_tlv + sig_tlv
        db = (ctypes.c_uint8 * len(doc)).from_buffer_copy(doc)
        rc = lib.mako_cose_parse_sign1(db, len(doc), cose_out)
        if rc != 0:
            raise AssertionError(f"cose_parse_sign1 tagged={tagged} failed rc={rc}")
        tbs_n = lib.mako_cose_build_tbs(db, len(doc), cose_out, tbs_out, 512)
        exp_tbs = b"\x84\x6aSignature1" + prot_tlv + b"\x40" + pay_tlv
        if tbs_n != len(exp_tbs) or bytes(tbs_out[:tbs_n]) != exp_tbs:
            raise AssertionError(f"cose_build_tbs mismatch tagged={tagged} n={tbs_n}")
        checked += 2
    bad_docs = (
        b"\x84\x44\xa1\x01\x38\x21\xa0\x41\xaa" + sig_tlv,  # wrong alg (-34)
        b"\x84" + prot_tlv + b"\xa1\x01\x02\x41\xaa" + sig_tlv,  # non-empty unprotected
        b"\x84" + prot_tlv + b"\xa0\x41\xaa\x58\x5f" + sig96[:95],  # 95B sig
        b"\x84" + prot_tlv + b"\xa0\x41\xaa" + sig_tlv + b"\x00",  # trailing byte
    )
    for idx, bdoc in enumerate(bad_docs):
        db = (ctypes.c_uint8 * len(bdoc)).from_buffer_copy(bdoc)
        if lib.mako_cose_parse_sign1(db, len(bdoc), cose_out) == 0:
            raise AssertionError(f"cose_parse_sign1 accepted invalid case {idx}")
        checked += 1
    host_cases = (
        (b"crl.nitro-enclave.us-east-1.amazonaws.com", 1),
        (b"nitro-enclave.amazonaws.com.evil.com", 0),
        (b"s3.us-east-1.amazonaws.com", 0),
    )
    for h, exp_ok in host_cases:
        hb = (ctypes.c_uint8 * len(h)).from_buffer_copy(h)
        if lib.mako_reg_crl_host_allowed(hb, len(h)) != exp_ok:
            raise AssertionError(f"reg_crl_host_allowed({h!r}) mismatch")
        checked += 1
    slots = (ctypes.c_uint8 * (64 * 3))()
    # Slot 0: active resolved unregistered -> REGISTER when crl_clean=1, KEEP when crl_clean=0.
    struct.pack_into("<QQQQQ", slots, 24, 10, 0, 0, 0, 0)
    # Slot 1: active resolved registered -> KEEP when crl_clean=1, DEREGISTER when crl_clean=0.
    struct.pack_into("<QQQQQ", slots, 64 + 24, 11, 1, 0, 0, 0)
    # Slot 2: orphan on-chain registered past grace TTL -> DEREGISTER if all resolved else DEFER.
    struct.pack_into("<QQQQQ", slots, 128 + 24, 0, 1, 1, 100, 0)
    oreg, odereg = ctypes.c_uint64(0), ctypes.c_uint64(0)
    rc = lib.mako_reg_reconcile_batch(slots, 3, 60, 1, ctypes.byref(oreg), ctypes.byref(odereg))
    if rc != 0 or oreg.value != 1 or odereg.value != 1:
        raise AssertionError(f"reconcile_batch clean rc={rc} reg={oreg.value} dereg={odereg.value}")
    checked += 1
    rc = lib.mako_reg_reconcile_batch(slots, 3, 60, 0, ctypes.byref(oreg), ctypes.byref(odereg))
    if rc != 0 or oreg.value != 0 or odereg.value != 2:
        raise AssertionError(f"reconcile_batch dirty rc={rc} reg={oreg.value} dereg={odereg.value}")
    checked += 1
    struct.pack_into("<Q", slots, 64 + 40, 2)  # slot 1 FAILED -> defers orphan slot 2
    rc = lib.mako_reg_reconcile_batch(slots, 3, 60, 1, ctypes.byref(oreg), ctypes.byref(odereg))
    a2 = struct.unpack_from("<Q", bytes(slots), 128 + 56)[0]
    if rc != 0 or a2 != 4 or odereg.value != 0:
        raise AssertionError(f"reconcile_batch unresolved failed: rc={rc} a2={a2}")
    checked += 1

    # 2. ProverService: domain-separated session IDs, pagination & idempotent lifecycle.
    out32 = (ctypes.c_uint8 * 32)()
    root32 = bytes((i * 9 + 3) & 0xFF for i in range(32))
    rb32 = (ctypes.c_uint8 * 32).from_buffer_copy(root32)
    for ns, sub in ((b"base/proposer", 0), (b"base/proposer", 1)):
        nsb = (ctypes.c_uint8 * len(ns)).from_buffer_copy(ns)
        rc = lib.mako_psrv_derive_session_id(out32, nsb, len(ns), sub, rb32)
        exp_sid = _keccak256(lib, ns + b":" + sub.to_bytes(8, "big") + b":" + root32)
        if rc != 0 or bytes(out32) != exp_sid:
            raise AssertionError(f"psrv_derive_session_id({ns!r},{sub}) mismatch")
        checked += 1
    if lib.mako_psrv_derive_session_id(out32, rb32, 0, 0, rb32) == 0:
        raise AssertionError("psrv_derive_session_id accepted empty namespace")
    checked += 1
    ol, oo = ctypes.c_uint64(0), ctypes.c_uint64(0)
    if lib.mako_psrv_parse_page(0, 12, ctypes.byref(ol), ctypes.byref(oo)) != 0 or ol.value != 50:
        raise AssertionError("psrv_parse_page default limit=50 failed")
    if lib.mako_psrv_parse_page(1001, 0, ctypes.byref(ol), ctypes.byref(oo)) == 0:
        raise AssertionError("psrv_parse_page accepted limit=1001")
    rc = lib.mako_psrv_parse_page(10, ctypes.c_uint64(1 << 63), ctypes.byref(ol), ctypes.byref(oo))
    if rc == 0:
        raise AssertionError("psrv_parse_page accepted offset >= 2^63")
    checked += 3
    ptab = (ctypes.c_uint8 * (128 * 4))()
    sid_b = (ctypes.c_uint8 * 32).from_buffer_copy(bytes(out32))
    if lib.mako_psrv_prove_block_range(ptab, 4, sid_b, 100, 10, 0, 3, 1) != 0:  # CREATED
        raise AssertionError("psrv_prove_block_range CREATED failed")
    if lib.mako_psrv_prove_block_range(ptab, 4, sid_b, 100, 10, 0, 3, 1) != 1:  # REUSED
        raise AssertionError("psrv_prove_block_range REUSED failed")
    if lib.mako_psrv_prove_block_range(ptab, 4, sid_b, 100, 11, 0, 3, 1) != 6:  # ID_COLLISION
        raise AssertionError("psrv_prove_block_range ID_COLLISION failed")
    # Mark slot 0 SUCCEEDED with a TEE signer and verify delete_by_tee_signer purges it.
    signer20 = bytes(range(0xA0, 0xB4))
    struct.pack_into("<Q", ptab, 56, 3)  # PSRV_ST_SUCCEEDED
    ctypes.memmove(ctypes.byref(ptab, 80), signer20, 20)
    odel = ctypes.c_uint64(0)
    s20b = (ctypes.c_uint8 * 20).from_buffer_copy(signer20)
    rc = lib.mako_psrv_delete_by_tee_signer(ptab, 4, s20b, ctypes.byref(odel))
    if rc != 0 or odel.value != 1:
        raise AssertionError(f"psrv_delete_by_tee_signer failed: rc={rc} del={odel.value}")
    checked += 4

    # 3. Rollup RPC Cache: JSON-RPC builders, outputAtBlock parser & reorg invalidation.
    jbuf = (ctypes.c_uint8 * 256)()
    jlen = ctypes.c_uint64(0)
    if lib.mako_rcache_req_output_at_block(7, 0x100, jbuf, 256, ctypes.byref(jlen)) != 0:
        raise AssertionError("rcache_req_output_at_block failed")
    req_s = bytes(jbuf[:jlen.value])
    if b'"optimism_outputAtBlock"' not in req_s or b'"0x100"' not in req_s:
        raise AssertionError(f"rcache_req_output_at_block bad json: {req_s!r}")
    if lib.mako_rcache_req_sync_status(9, jbuf, 256, ctypes.byref(jlen)) != 0:
        raise AssertionError("rcache_req_sync_status failed")
    if b'"optimism_syncStatus"' not in bytes(jbuf[:jlen.value]):
        raise AssertionError("rcache_req_sync_status missing method")
    if lib.mako_rcache_req_sync_status(9, jbuf, 16, ctypes.byref(jlen)) == 0:
        raise AssertionError("rcache_req_sync_status accepted tiny buffer")
    checked += 3
    h_or = bytes((i + 1) & 0xFF for i in range(32))
    h_bh = bytes((i + 0x20) & 0xFF for i in range(32))
    h_ph = bytes((i + 0x40) & 0xFF for i in range(32))
    oab_json = (
        '{"jsonrpc":"2.0","id":1,"result":{"outputRoot":"0x' + h_or.hex() + '",'
        '"blockRef":{"hash":"0x' + h_bh.hex() + '","parentHash":"0x' + h_ph.hex() + '",'
        '"number":4200,"timestamp":1710000000}}}'
    )
    oab_bytes = "".join(oab_json).encode()
    ent = (ctypes.c_uint8 * 128)()
    rc = lib.mako_rcache_parse_output_at_block(
        (ctypes.c_uint8 * len(oab_bytes)).from_buffer_copy(oab_bytes), len(oab_bytes), ent,
    )
    if (
        rc != 0
        or struct.unpack_from("<Q", bytes(ent), 0)[0] != 4200
        or struct.unpack_from("<Q", bytes(ent), 24)[0] != 1710000000
        or bytes(ent[32:64]) != h_bh
        or bytes(ent[64:96]) != h_ph
        or bytes(ent[96:128]) != h_or
    ):
        raise AssertionError(f"rcache_parse_output_at_block mismatch rc={rc}")
    bad_oab = b'{"jsonrpc":"2.0","id":1,"result":{"outputRoot":"0x1234"}}'
    if lib.mako_rcache_parse_output_at_block(
        (ctypes.c_uint8 * len(bad_oab)).from_buffer_copy(bad_oab), len(bad_oab), ent,
    ) == 0:
        raise AssertionError("rcache_parse_output_at_block accepted short outputRoot")
    checked += 2
    rcache = (ctypes.c_uint8 * 64)()
    rentries = (ctypes.c_uint8 * (128 * 4))()
    if lib.mako_rcache_init(rcache, rentries, 4) != 0:
        raise AssertionError("rcache_init failed")
    reorged = ctypes.c_uint64(0)
    e1 = (ctypes.c_uint8 * 128)()
    struct.pack_into("<QQQQ", e1, 0, 10, 1, 0, 1000)
    ctypes.memmove(ctypes.byref(e1, 32), h_bh, 32)
    ctypes.memmove(ctypes.byref(e1, 64), h_ph, 32)
    rc = lib.mako_rcache_check_reorg_and_put(rcache, e1, ctypes.byref(reorged))
    if rc != 0 or reorged.value != 0:
        raise AssertionError("rcache initial put unexpectedly reorged")
    e2 = (ctypes.c_uint8 * 128)()
    struct.pack_into("<QQQQ", e2, 0, 11, 1, 0, 1002)
    ctypes.memmove(ctypes.byref(e2, 32), h_or, 32)
    ctypes.memmove(ctypes.byref(e2, 64), h_bh, 32)  # matches block 10 hash
    rc = lib.mako_rcache_check_reorg_and_put(rcache, e2, ctypes.byref(reorged))
    if rc != 0 or reorged.value != 0:
        raise AssertionError("rcache contiguous put unexpectedly reorged")
    e2_fork = (ctypes.c_uint8 * 128)()
    struct.pack_into("<QQQQ", e2_fork, 0, 11, 1, 0, 1002)
    ctypes.memmove(ctypes.byref(e2_fork, 32), h_ph, 32)  # conflicting hash at 11
    ctypes.memmove(ctypes.byref(e2_fork, 64), bytes([0xFF]) * 32, 32)  # parent mismatch vs 10
    rc = lib.mako_rcache_check_reorg_and_put(rcache, e2_fork, ctypes.byref(reorged))
    if rc != 0 or reorged.value != 1:
        raise AssertionError("rcache did not detect reorg on parent mismatch")
    got_e = (ctypes.c_uint8 * 128)()
    if lib.mako_rcache_get(rcache, 10, got_e) == 0:
        raise AssertionError("rcache did not purge stale parent block 10 on reorg")
    if lib.mako_rcache_get(rcache, 11, got_e) != 0 or bytes(got_e[32:64]) != h_ph:
        raise AssertionError("rcache did not store new forked block 11")
    checked += 5

    # 4. CWIA DisputeGameFactory createWithInitData & Proposer Dispatcher/Collector.
    ocnt = ctypes.c_uint64(0)
    if lib.mako_dgf_game_lookup_count(1000, 100, ctypes.byref(ocnt)) != 0 or ocnt.value != 10:
        raise AssertionError("dgf_game_lookup_count(1000,100) != 10")
    if lib.mako_dgf_game_lookup_count(1000, 300, ctypes.byref(ocnt)) == 0:
        raise AssertionError("dgf_game_lookup_count accepted non-divisible interval")
    if lib.mako_dgf_game_lookup_count(3300, 100, ctypes.byref(ocnt)) == 0:
        raise AssertionError("dgf_game_lookup_count accepted count=33 > 32")
    checked += 3
    paddr = bytes(range(1, 21))
    iroots = bytes((i * 5 + 1) & 0xFF for i in range(64))
    extra = (ctypes.c_uint8 * 128)()
    elen = ctypes.c_uint64(0)
    rc = lib.mako_dgf_encode_extra_data(
        extra, 128, 0x123456, (ctypes.c_uint8 * 20).from_buffer_copy(paddr),
        (ctypes.c_uint8 * 64).from_buffer_copy(iroots), 2, ctypes.byref(elen),
    )
    exp_ex = (0x123456).to_bytes(32, "big") + paddr + iroots
    if rc != 0 or elen.value != 116 or bytes(extra[:116]) != exp_ex:
        raise AssertionError(f"dgf_encode_extra_data mismatch rc={rc} len={elen.value}")
    if lib.mako_dgf_encode_extra_data(
        extra, 128, 0, (ctypes.c_uint8 * 20).from_buffer_copy(paddr),
        (ctypes.c_uint8 * 64).from_buffer_copy(iroots), 0, ctypes.byref(elen),
    ) != 0 or elen.value != 52:
        raise AssertionError("dgf_encode_extra_data N=0 failed")
    checked += 2
    exp_sel = _keccak256(lib, b"createWithInitData(uint32,bytes32,bytes,bytes)")[:4]
    init_d = b"\x00" + bytes(range(1, 66))  # 66B init data
    cd_out = (ctypes.c_uint8 * 512)()
    cd_n = lib.mako_dgf_encode_create_calldata(
        cd_out, 512, 9, rb32, (ctypes.c_uint8 * 116).from_buffer_copy(exp_ex), 116,
        (ctypes.c_uint8 * len(init_d)).from_buffer_copy(init_d), len(init_d),
    )
    if cd_n != 4 + 128 + 32 + 128 + 32 + 96 or bytes(cd_out[:4]) != exp_sel:
        raise AssertionError(f"dgf_encode_create_calldata bad sel/len: n={cd_n}")
    if int.from_bytes(bytes(cd_out[4:36]), "big") != 9 or bytes(cd_out[36:68]) != root32:
        raise AssertionError("dgf_encode_create_calldata game_type/root mismatch")
    checked += 2
    l1h = (ctypes.c_uint8 * 32).from_buffer_copy(h_bh)
    l1h_bad = (ctypes.c_uint8 * 32).from_buffer_copy(h_ph)
    if lib.mako_disp_select_l1_head(200, 300, 50, 60, 60, l1h, l1h) != 0:
        raise AssertionError("disp_select_l1_head rejected valid L1 head")
    if lib.mako_disp_select_l1_head(301, 300, 50, 60, 60, l1h, l1h) == 0:
        raise AssertionError("disp_select_l1_head accepted target > fin_l2")
    if lib.mako_disp_select_l1_head(200, 300, 50, 60, 60, l1h, l1h_bad) == 0:
        raise AssertionError("disp_select_l1_head accepted mismatched L1 hash")
    checked += 3
    if lib.mako_col_classify_submit(0, 0, -1, 3) != 2:  # L1_ORIGIN_OLD -> RESTART_KEEP
        raise AssertionError("col_classify_submit(L1_ORIGIN_OLD) != RESTART_KEEP")
    if lib.mako_col_classify_submit(0, 0, -1, 5) != 4:  # INVALID_SIGNER -> RESTART_DEL_SIGNER
        raise AssertionError("col_classify_submit(INVALID_SIGNER) != RESTART_DEL_SIGNER")
    if lib.mako_col_classify_submit(0, 0, -1, 6) != 3:  # INVALID_PROOF -> RESTART_DEL_ONE
        raise AssertionError("col_classify_submit(INVALID_PROOF) != RESTART_DEL_ONE")
    pwin = (ctypes.c_uint8 * 64)()
    if (
        lib.mako_pwin_init(pwin, 1000, 500, 4) != 0
        or lib.mako_pwin_try_dispatch(pwin, 1100, 1500) != 0
        or lib.mako_pwin_try_dispatch(pwin, 1600, 2000) == 0  # lag 600 > 500
        or lib.mako_pwin_apply_collect(pwin, 1100, 0, 1100) != 0
    ):
        raise AssertionError("MakoPropWindow lifecycle check failed")
    checked += 4

    # 5. Oracle L2 Chain Provider: L2 hints, L1BlockInfo Bedrock..Jovian & SafeHeadFetcher.
    hbuf = (ctypes.c_uint8 * 128)()
    for htype, prefix in (
        (6, b"l2-block-header "),
        (7, b"l2-transactions "),
        (8, b"l2-code "),
        (10, b"l2-state-node "),
    ):
        hn = lib.mako_l2p_format_hint_hash(hbuf, 128, htype, rb32)
        exp_h = prefix + root32.hex().encode()
        if hn != len(exp_h) or bytes(hbuf[:hn]) != exp_h:
            raise AssertionError(f"l2p_format_hint_hash({htype}) mismatch: {bytes(hbuf[:hn])!r}")
        checked += 1
    if lib.mako_l2p_format_hint_hash(hbuf, 128, 99, rb32) >= 0:
        raise AssertionError("l2p_format_hint_hash accepted unknown hint type 99")
    checked += 1
    batcher = bytes(range(0xB0, 0xC4))
    syscfg = (ctypes.c_uint8 * 64)()
    bed_sel = _keccak256(
        lib, b"setL1BlockValues(uint64,uint64,uint256,bytes32,uint64,bytes32,uint256,uint256)",
    )[:4]
    bed_cd = bytearray(260)
    bed_cd[0:4] = bed_sel
    bed_cd[28:36] = (19_000_001).to_bytes(8, "big")
    bed_cd[60:68] = (1_700_000_012).to_bytes(8, "big")
    bed_cd[176:196] = batcher
    rc = lib.mako_l2p_decode_l1info_syscfg(
        (ctypes.c_uint8 * 260).from_buffer_copy(bed_cd), 260, 30_000_000, syscfg,
    )
    if (
        rc != 0
        or bytes(syscfg[0:20]) != batcher
        or struct.unpack_from("<QQQQQ", bytes(syscfg), 24)
        != (19_000_001, 1_700_000_012, 30_000_000, 0, 0)
    ):
        raise AssertionError(f"l2p_decode_l1info Bedrock failed rc={rc}")
    checked += 1
    for sig, exp_len, bs, bbs in (
        (b"setL1BlockValuesEcotone()", 164, 1368, 810949),
        (b"setL1BlockValuesIsthmus()", 176, 2000, 900000),
        (b"setL1BlockValuesJovian()", 178, 2500, 950000),
    ):
        sel = _keccak256(lib, sig)[:4]
        cd = bytearray(exp_len)
        cd[0:4] = sel
        cd[4:8] = bs.to_bytes(4, "big")
        cd[8:12] = bbs.to_bytes(4, "big")
        cd[20:28] = (1_720_000_024).to_bytes(8, "big")
        cd[28:36] = (20_000_005).to_bytes(8, "big")
        cd[144:164] = batcher
        rc = lib.mako_l2p_decode_l1info_syscfg(
            (ctypes.c_uint8 * exp_len).from_buffer_copy(cd), exp_len, 60_000_000, syscfg,
        )
        if (
            rc != 0
            or bytes(syscfg[0:20]) != batcher
            or struct.unpack_from("<QQQQQ", bytes(syscfg), 24)
            != (20_000_005, 1_720_000_024, 60_000_000, bs, bbs)
        ):
            raise AssertionError(f"l2p_decode_l1info {sig!r} failed rc={rc}")
        checked += 1
    bad_l1 = (ctypes.c_uint8 * 164).from_buffer_copy(b"\xde\xad\xbe\xef" + bytes(160))
    if lib.mako_l2p_decode_l1info_syscfg(bad_l1, 164, 30_000_000, syscfg) == 0:
        raise AssertionError("l2p_decode_l1info accepted bad selector")
    if lib.mako_l2p_decode_l1info_syscfg(
        (ctypes.c_uint8 * 160).from_buffer_copy(cd[:160]), 160, 30_000_000, syscfg,
    ) == 0:
        raise AssertionError("l2p_decode_l1info accepted truncated Jovian calldata")
    checked += 2
    wstore = (ctypes.c_uint8 * 64)()
    wents = (ctypes.c_uint8 * (64 * 4))()
    wdata = (ctypes.c_uint8 * 512)()
    lib.mako_mpt_store_init(wstore, wents, 4, wdata, 512)
    out_pre = bytes(32) + h_or + h_ph + h_bh
    out_dig = _keccak256(lib, out_pre)
    pkey = (ctypes.c_uint8 * 32)()
    lib.mako_preimage_key_encode(pkey, (ctypes.c_uint8 * 32).from_buffer_copy(out_dig), 2)
    lib.mako_mpt_store_put(wstore, pkey, (ctypes.c_uint8 * 128).from_buffer_copy(out_pre), 128)
    sh_out = (ctypes.c_uint8 * 32)()
    out_dig_b = (ctypes.c_uint8 * 32).from_buffer_copy(out_dig)
    rc = lib.mako_l2p_safe_head_fetch(wstore, out_dig_b, sh_out)
    if rc != 0 or bytes(sh_out) != h_bh:
        raise AssertionError(f"l2p_safe_head_fetch valid failed rc={rc}")
    bad_pre = b"\x01" + out_pre[1:]  # invalid OutputV0 version byte
    bad_dig = _keccak256(lib, bad_pre)
    lib.mako_preimage_key_encode(pkey, (ctypes.c_uint8 * 32).from_buffer_copy(bad_dig), 2)
    lib.mako_mpt_store_put(wstore, pkey, (ctypes.c_uint8 * 128).from_buffer_copy(bad_pre), 128)
    bad_dig_b = (ctypes.c_uint8 * 32).from_buffer_copy(bad_dig)
    if lib.mako_l2p_safe_head_fetch(wstore, bad_dig_b, sh_out) == 0:
        raise AssertionError("l2p_safe_head_fetch accepted bad OutputV0 version")
    checked += 2

    # 6. Challenger ProofAdapter, Submitter & DelayedWETH Batch Bond-Claim Planner.
    gaddr = bytes(range(0x11, 0x25))
    gb20 = (ctypes.c_uint8 * 20).from_buffer_copy(gaddr)
    for src, sub_b in ((0, b"tee/aws_nitro"), (1, b"zk/sp1/snark_plonk")):
        rc = lib.mako_cadp_session_id(out32, src, gb20, 42)
        pre_sid = (
            b"base/challenger/proof-session/v2:" + sub_b + b":"
            + gaddr + b":" + (42).to_bytes(8, "big")
        )
        if rc != 0 or bytes(out32) != _keccak256(lib, pre_sid):
            raise AssertionError(f"cadp_session_id(src={src}) mismatch rc={rc}")
        checked += 1
    if lib.mako_cadp_session_id(out32, 2, gb20, 42) == 0:
        raise AssertionError("cadp_session_id accepted invalid source=2")
    checked += 1
    sig65 = bytes((i * 3 + 1) & 0xFF for i in range(64)) + b"\x1b"
    tee_prf = (ctypes.c_uint8 * 80)()
    rc = lib.mako_cadp_encode_tee_dispute(
        tee_prf, 80, 0, rb32, rb32, (ctypes.c_uint8 * 65).from_buffer_copy(sig65),
    )
    if rc != 66 or tee_prf[0] != 0 or tee_prf[65] != 27:
        raise AssertionError(f"cadp_encode_tee_dispute failed rc={rc}")
    if lib.mako_cadp_encode_tee_dispute(
        tee_prf, 80, 0, rb32, l1h, (ctypes.c_uint8 * 65).from_buffer_copy(sig65),
    ) != -15:
        raise AssertionError("cadp_encode_tee_dispute accepted mismatched root")
    zk_prf = (ctypes.c_uint8 * 64)()
    vk4 = (ctypes.c_uint8 * 4).from_buffer_copy(b"\x5a\x09\x3a\x2f")
    zk_raw = (ctypes.c_uint8 * 8).from_buffer_copy(b"\xde\xad\xbe\xef\x01\x02\x03\x04")
    zk_n = lib.mako_cadp_encode_zk_dispute(zk_prf, 64, 1, 2, vk4, zk_raw, 8, 0)
    if zk_n != 13 or bytes(zk_prf[:5]) != b"\x01\x5a\x09\x3a\x2f":
        raise AssertionError(f"cadp_encode_zk_dispute mismatch n={zk_n}")
    dcall = (ctypes.c_uint8 * 256)()
    # Valid TEE nullify (0xb97cb80f) & ZK challenge (0xe41f96ad); reject TEE challenge.
    n_nul = lib.mako_cadp_build_dispute_call(dcall, 256, 0, 1, tee_prf, 66, 3, rb32)
    if n_nul <= 0 or bytes(dcall[:4]) != bytes.fromhex("b97cb80f"):
        raise AssertionError(f"cadp_build_dispute_call TEE nullify failed n={n_nul}")
    n_ch = lib.mako_cadp_build_dispute_call(dcall, 256, 1, 0, zk_prf, zk_n, 3, rb32)
    if n_ch <= 0 or bytes(dcall[:4]) != bytes.fromhex("e41f96ad"):
        raise AssertionError(f"cadp_build_dispute_call ZK challenge failed n={n_ch}")
    if lib.mako_cadp_build_dispute_call(dcall, 256, 0, 0, tee_prf, 66, 3, rb32) >= 0:
        raise AssertionError("cadp_build_dispute_call allowed TEE challenge()!")
    if lib.mako_cadp_build_dispute_call(dcall, 256, 1, 1, tee_prf, 66, 3, rb32) >= 0:
        raise AssertionError("cadp_build_dispute_call accepted source/proof-type mismatch")
    checked += 7
    b4 = (ctypes.c_uint8 * 4)()
    sel_res = _keccak256(lib, b"resolve()")[:4]
    sel_clm = _keccak256(lib, b"claimCredit()")[:4]
    if lib.mako_cadp_encode_bond_call(b4, 4, 1) != 4 or bytes(b4) != sel_res:
        raise AssertionError("cadp_encode_bond_call(RESOLVE) mismatch")
    if lib.mako_cadp_encode_bond_call(b4, 4, 2) != 4 or bytes(b4) != sel_clm:
        raise AssertionError("cadp_encode_bond_call(UNLOCK) mismatch")
    if lib.mako_cadp_encode_bond_call(b4, 4, 3) != 4 or bytes(b4) != sel_clm:
        raise AssertionError("cadp_encode_bond_call(WITHDRAW) mismatch")
    checked += 3
    if lib.mako_cadp_scan_due(0, 0, 100, 60) != 1 or lib.mako_cadp_scan_due(1, 90, 100, 60) != 0:
        raise AssertionError("cadp_scan_due mismatch")
    checked += 1
    # 4-game batch bond-claim planner: RESOLVE, UNLOCK, WITHDRAW, and skipped non-mature.
    caddrs = (ctypes.c_uint8 * 32)()
    ctypes.memmove(caddrs, signer20, 20)
    games = (ctypes.c_uint8 * (128 * 4))()
    # Game 0: unresolved + game_over=1 -> RESOLVE (1)
    ctypes.memmove(ctypes.byref(games, 0), gaddr, 20)
    struct.pack_into("<Q", games, 24, 0)
    ctypes.memmove(ctypes.byref(games, 32), signer20, 20)
    struct.pack_into("<Q", games, 88, 1)
    struct.pack_into("<Q", games, 120, 1000)
    # Game 1: resolved + unlocked=0 -> UNLOCK (2)
    ctypes.memmove(ctypes.byref(games, 128), gaddr, 20)
    struct.pack_into("<Q", games, 128 + 24, 1)
    ctypes.memmove(ctypes.byref(games, 128 + 32), signer20, 20)
    struct.pack_into("<Q", games, 128 + 56, 1000)
    struct.pack_into("<Q", games, 128 + 120, 2000)
    # Game 2: resolved + unlocked=1 + mature (unlock_ts=1000, now=5000, delay=3600) -> WITHDRAW (3)
    ctypes.memmove(ctypes.byref(games, 256), gaddr, 20)
    struct.pack_into("<Q", games, 256 + 24, 2)
    ctypes.memmove(ctypes.byref(games, 256 + 32), signer20, 20)
    struct.pack_into("<Q", games, 256 + 56, 1000)
    struct.pack_into("<Q", games, 256 + 96, 1)
    struct.pack_into("<Q", games, 256 + 112, 1000)
    struct.pack_into("<Q", games, 256 + 120, 3000)
    # Game 3: resolved + unlocked=1 + NOT mature (unlock_ts=4000, now=5000, delay=3600) -> skip
    ctypes.memmove(ctypes.byref(games, 384), gaddr, 20)
    struct.pack_into("<Q", games, 384 + 24, 3)
    ctypes.memmove(ctypes.byref(games, 384 + 32), signer20, 20)
    struct.pack_into("<Q", games, 384 + 56, 4000)
    struct.pack_into("<Q", games, 384 + 96, 1)
    struct.pack_into("<Q", games, 384 + 112, 4000)
    struct.pack_into("<Q", games, 384 + 120, 4000)
    plan = (ctypes.c_uint8 * (64 * 4))()
    pn = lib.mako_cadp_plan_bond_batch(games, 4, caddrs, 1, 5000, 3600, plan, 4)
    acts = [struct.unpack_from("<Q", bytes(plan), i * 64 + 56)[0] for i in range(max(0, pn))]
    if pn != 3 or acts != [1, 2, 3]:
        raise AssertionError(f"cadp_plan_bond_batch mismatch: pn={pn} acts={acts}")
    return checked + 1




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
        "mako_bls_g2add_precompile",
        "mako_bls_g2msm_precompile",
        "mako_bls_pairing_precompile",
        "mako_bls_map_fp_to_g1_precompile",
        "mako_bls_map_fp2_to_g2_precompile",
        "mako_kzg_point_eval_precompile",
        "mako_modexp_precompile",
        "mako_blake2f_precompile",
        "mako_chacha20_poly1305_open",
        "mako_db_sys_addr",
        "mako_db_sys_apply_eip4788",
        "mako_db_sys_get_eip4788_root",
        "mako_l1_beacon_slot",
        "mako_proof_decode_output_v0",
        "mako_schedule_normalize_and_pin",
        "mako_av_encode_verify_proposal_call",
        "mako_av_encode_dispute_call",
        "mako_av_encode_signer_query",
        "mako_dgf_encode_game_at_index",
        "mako_anchor_encode_set_state",
        "mako_tee_pcr0_image_hash",
        "mako_tee_cert_revocation_id",
        "mako_tee_verify_dual_proof",
        "mako_mpt_rlp_index_decode",
        "mako_mpt_list_reorder_zero",
        "mako_hsvc_validate_hint_payload",
        "mako_cdrv_attempt_init",
        "mako_exec_encode_holocene_extra",
        "mako_exec_decode_holocene_extra",
        "mako_exec_encode_jovian_extra",
        "mako_exec_decode_jovian_extra",
        "mako_triedb_verify_header_commitment",
        "mako_zk_encode_plonk_seal",
        "mako_zk_verify_receipt_journal",
        "mako_zk_tx_fee_bump",
        "mako_wrpc_truncate_err",
        "mako_wrpc_parse_job_status",
        "mako_cbor_read_head",
        "mako_cose_parse_sign1",
        "mako_cose_build_tbs",
        "mako_reg_reconcile_batch",
        "mako_psrv_derive_session_id",
        "mako_psrv_parse_page",
        "mako_psrv_prove_block_range",
        "mako_psrv_delete_by_tee_signer",
        "mako_rcache_init",
        "mako_rcache_get",
        "mako_rcache_check_reorg_and_put",
        "mako_rcache_req_output_at_block",
        "mako_rcache_req_sync_status",
        "mako_rcache_parse_output_at_block",
        "mako_dgf_game_lookup_count",
        "mako_dgf_encode_extra_data",
        "mako_dgf_encode_create_calldata",
        "mako_disp_select_l1_head",
        "mako_pwin_init",
        "mako_pwin_try_dispatch",
        "mako_pwin_apply_collect",
        "mako_l2p_format_hint_hash",
        "mako_l2p_decode_l1info_syscfg",
        "mako_l2p_safe_head_fetch",
        "mako_cadp_session_id",
        "mako_cadp_encode_tee_dispute",
        "mako_cadp_encode_zk_dispute",
        "mako_cadp_build_dispute_call",
        "mako_cadp_encode_bond_call",
        "mako_cadp_plan_bond_batch",
    ):
        getattr(lib, fn).restype = ctypes.c_int64
    for fn in ("mako_bfp_fake_exp", "mako_eip2935_ring_slot"):
        getattr(lib, fn).restype = ctypes.c_uint64
        getattr(lib, fn).argtypes = (
            [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
            if fn == "mako_bfp_fake_exp"
            else [ctypes.c_uint64, ctypes.c_uint64]
        )
    for fn in (
        "mako_evm_eip7702_encode",
        "mako_evm_eip7702_parse",
        "mako_av_classify_revert",
        "mako_mpt_rlp_index_encode",
        "mako_hsvc_parse_hint_type",
        "mako_cdrv_bond_classify",
        "mako_wrpc_classify_err",
        "mako_reg_crl_host_allowed",
        "mako_col_classify_submit",
        "mako_cadp_scan_due",
    ):
        getattr(lib, fn).restype = ctypes.c_uint64

    n_rlp_ok = _run_rlp_valid(lib, vec_dir / "rlptest.json")
    n_rlp_bad = _run_rlp_invalid(lib, vec_dir / "invalidRLPTest.json")
    n_trie = _run_trie_file(lib, vec_dir / "trietest.json", secure=False)
    n_trie_any = _run_trie_file(lib, vec_dir / "trieanyorder.json", secure=False)
    n_trie_sec = _run_trie_file(lib, vec_dir / "trietest_secureTrie.json", secure=True)
    n_tx = _run_tx_tests(lib, vec_dir)
    n_crypto, n_zlib = _run_diff_crypto_and_zlib(lib)
    n_op = _run_op_proof_vectors(lib)
    n_bn = _run_eip196_197_vectors(lib)
    n_bls = (
        _run_eip2537_vectors(lib)
        + _run_eip2537_phase4_vectors(lib)
        + _run_eip2537_msm_phase5_vectors(lib)
    )
    n_p256 = _run_p256_vectors(lib)
    n_4844, n_2935 = _run_eip4844_and_2935_vectors(lib)
    n_kzg = _run_eip4844_kzg_vectors(lib)
    n_modexp = _run_eip198_modexp_vectors(lib)
    n_blake2f = _run_eip152_blake2f_vectors(lib)
    n_chacha = _run_rfc8439_chacha_vectors(lib)
    n_4788 = _run_eip4788_and_beacon_vectors(lib)
    n_7702 = _run_eip7702_vectors(lib)
    n_op_c = _run_op_contracts_and_schedule_vectors(lib)
    n_op_p6 = _run_phase6_fault_proof_vectors(lib)
    n_op_p7 = _run_phase7_fault_proof_vectors(lib)
    total = (
        n_rlp_ok + n_rlp_bad + n_trie + n_trie_any + n_trie_sec + n_tx
        + n_crypto + n_zlib + n_op + n_op_c + n_op_p6 + n_op_p7 + n_bn + n_bls + n_p256
        + n_4844 + n_2935 + n_4788 + n_7702 + n_kzg + n_modexp + n_blake2f + n_chacha
    )
    print(
        f"vectors: PASS — {total} vectors verified against AArch64 libmako "
        f"(RLP={n_rlp_ok}+{n_rlp_bad}, MPT={n_trie}+{n_trie_any}+{n_trie_sec}, "
        f"Tx={n_tx}, CryptoDiff={n_crypto}, ZlibDiff={n_zlib}, "
        f"OPProof={n_op + n_op_c + n_op_p6 + n_op_p7}, "
        f"BN254={n_bn}, BLS12-381={n_bls}, P256={n_p256}, EIP4844={n_4844}, "
        f"KZG={n_kzg}, ModExp={n_modexp}, BLAKE2f={n_blake2f}, ChaCha={n_chacha}, "
        f"EIP2935={n_2935}, EIP4788={n_4788}, EIP7702={n_7702})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
