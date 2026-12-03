#!/usr/bin/env python3
"""End-to-end live smoke verification for the native 200ms mako Base L2 devnet."""

from __future__ import annotations

import base64
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from devnet_runtime import BLOB_BYTES, MakoAsm, rpc_call  # noqa: E402

L1_URL = "http://127.0.0.1:18545"
SEQ_URL = "http://127.0.0.1:19545"
ENG_URL = "http://127.0.0.1:19551"
BAT_URL = "http://127.0.0.1:19560"
VER_URL = "http://127.0.0.1:19645"

# Public well-known accounts derived from "test test ... junk" (never private keys).
USER_A = "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65"
USER_B = "0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc"
ONE_ETH = 10**18


def _wait_ready(url: str, name: str, timeout_s: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            return rpc_call(url, "dev_status", [])
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"service {name} at {url} did not become ready")


def _check_parity(asm: MakoAsm, upto: int) -> None:
    for num in range(0, upto + 1):
        sb = rpc_call(SEQ_URL, "eth_getBlockByNumber", [num])
        vb = rpc_call(VER_URL, "eth_getBlockByNumber", [num])
        if num > 0:
            assert sb["l1InfoTx"].startswith("0x7e"), f"block #{num} missing 0x7e tx"
            assert sb["l1InfoTx"] == vb["l1InfoTx"], f"0x7e tx mismatch at #{num}"
        ok = asm.verify_roots(
            bytes.fromhex(sb["stateRoot"][2:]),
            bytes.fromhex(vb["stateRoot"][2:]),
            bytes.fromhex(sb["hash"][2:]),
            bytes.fromhex(vb["hash"][2:]),
        )
        assert ok, f"MPT stateRoot/hash mismatch at L2 block #{num}"


def _verify_external_codecs(asm: MakoAsm) -> str:
    """Cross-verify pure-ASM zlib & Brotli against stdlib zlib & external brotli -d."""
    samples = [
        b"",
        b"mako-base-l2-batcher",
        b"\x00" * 4096,
        (b"\x00" * 32 + bytes(range(32))) * 32,
        bytes((i * 73 + 19) & 0xFF for i in range(2048)),
    ]
    for s in samples:
        z_asm = asm.zlib_compress(s)
        assert zlib.decompress(z_asm) == s, "Python zlib.decompress rejected mako_zlib_compress"
        for strat, lvl in (
            (zlib.Z_DEFAULT_STRATEGY, 0),
            (zlib.Z_FIXED, 6),
            (zlib.Z_DEFAULT_STRATEGY, 6),
            (zlib.Z_DEFAULT_STRATEGY, 9),
        ):
            co = zlib.compressobj(level=lvl, strategy=strat)
            z_py = co.compress(s) + co.flush()
            assert asm.zlib_decompress(z_py, len(s) + 64) == s, "mako_zlib_decompress mismatch"

    brotli_bin = shutil.which("brotli")
    if brotli_bin:
        for s in samples:
            b_ch = asm.brotli_channel_compress(s)
            assert b_ch[0] == 0x01, "missing OP Stack 0x01 Brotli channel version byte"
            proc = subprocess.run([brotli_bin, "-d"], input=b_ch[1:], capture_output=True)
            assert proc.returncode == 0, f"brotli -d failed: {proc.stderr}"
            assert proc.stdout == s, "brotli -d output mismatch"
        return "zlib + brotli -d"
    return "zlib (brotli CLI not in PATH)"


def _verify_multiblob_live(asm: MakoAsm) -> None:
    """Pack 180KB (>130,043B single-blob cap -> 2 EIP-4844 blobs), validate on L1, unpack."""
    payload = bytes(((i * 131) ^ (i >> 5)) & 0xFF for i in range(180_000))
    blobs = asm.pack_multi_blob(payload, max_blobs=6)
    assert len(blobs) == 2 * BLOB_BYTES, f"expected 2 blobs, got {len(blobs)} bytes"
    # Validate all 8,192 field elements against BLS12-381 scalar modulus r via pure ASM
    for idx in range(2):
        chunk = blobs[idx * BLOB_BYTES : (idx + 1) * BLOB_BYTES]
        assert asm.validate_blob_fields(chunk), f"blob {idx} failed BLS12-381 < r check"
    unpacked = asm.unpack_multi_blob(blobs, 2, len(payload))
    assert unpacked == payload, "multi-blob consensus unpack mismatch"


def main() -> int:
    lib_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("build/libmako_devnet.dylib")
    asm = MakoAsm(lib_path)

    print("smoke: 1/9 checking live devnet services...")
    l1_st = _wait_ready(L1_URL, "l1-node")
    seq_st = _wait_ready(SEQ_URL, "l2-seq-el")
    _wait_ready(BAT_URL, "batcher")
    ver_st = _wait_ready(VER_URL, "l2-verifier")
    assert l1_st["chainId"] == 900
    assert seq_st["chainId"] == 901
    assert ver_st["chainId"] == 901

    print("smoke: 2/9 verifying Engine API HS256 JWT enforcement...")
    req = urllib.request.Request(
        ENG_URL,
        data=b'{"jsonrpc":"2.0","id":1,"method":"engine_forkchoiceUpdatedV3","params":[{}]}',
        headers={"Content-Type": "application/json"},
    )
    try:
        urllib.request.urlopen(req, timeout=3)
        raise AssertionError("Engine API accepted unauthenticated request!")
    except urllib.error.HTTPError as err:
        assert err.code == 401

    print("smoke: 3/9 verifying native 200ms L2 cadence & Jovian 0x7e deposit tx...")
    h0 = int(rpc_call(SEQ_URL, "eth_blockNumber", []), 0)
    t0 = time.monotonic()
    time.sleep(1.0)
    h1 = int(rpc_call(SEQ_URL, "eth_blockNumber", []), 0)
    dt = time.monotonic() - t0
    produced = h1 - h0
    assert produced >= 3, f"expected >=3 L2 blocks in ~1.0s @ 200ms, got {produced}"
    blk = rpc_call(SEQ_URL, "eth_getBlockByNumber", [h1])
    assert blk["l1InfoTx"].startswith("0x7e"), "missing 0x7e Jovian L1BlockInfo tx"
    print(f"       produced {produced} full L2 blocks in {dt:.2f}s (avg {dt*1000/produced:.1f} ms)")

    print("smoke: 4/9 submitting L1 deposit (+5 ETH -> User B) & L2 user tx (User A -> User B)...")
    bal_a_before = int(rpc_call(SEQ_URL, "eth_getBalance", [USER_A]), 0)
    bal_b_before = int(rpc_call(SEQ_URL, "eth_getBalance", [USER_B]), 0)
    dep_amt = 5 * ONE_ETH
    tx_amt = 1 * ONE_ETH
    rpc_call(L1_URL, "dev_deposit", [USER_B, dep_amt])
    tx_res = rpc_call(SEQ_URL, "dev_sendTx", [USER_A, USER_B, tx_amt, 1])
    print(f"       submitted L1 deposit + L2 user tx {tx_res['txHash'][:18]}...")

    target_l2 = 0
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        ba = int(rpc_call(SEQ_URL, "eth_getBalance", [USER_A]), 0)
        bb = int(rpc_call(SEQ_URL, "eth_getBalance", [USER_B]), 0)
        if ba == bal_a_before - tx_amt and bb == bal_b_before + dep_amt + tx_amt:
            target_l2 = int(rpc_call(SEQ_URL, "eth_blockNumber", []), 0)
            break
        time.sleep(0.1)
    assert target_l2 > 0, "Sequencer did not reflect deposit + tx"
    print(f"       Sequencer included deposit + user tx by L2 block #{target_l2}")

    print("smoke: 5/9 waiting for batcher EIP-4844 blob submission & L2 verifier derivation...")
    deadline = time.monotonic() + 12.0
    ver_safe = 0
    while time.monotonic() < deadline:
        vst = rpc_call(VER_URL, "dev_status", [])
        ver_safe = int(vst["safeHead"])
        if ver_safe >= target_l2:
            break
        time.sleep(0.2)
    assert ver_safe >= target_l2, f"Verifier safeHead {ver_safe} < {target_l2}"

    print("smoke: 6/9 verifying bit-for-bit identical MPT state roots & L2 block hashes...")
    _check_parity(asm, target_l2)
    ver_a = int(rpc_call(VER_URL, "eth_getBalance", [USER_A]), 0)
    ver_b = int(rpc_call(VER_URL, "eth_getBalance", [USER_B]), 0)
    assert ver_a == bal_a_before - tx_amt
    assert ver_b == bal_b_before + dep_amt + tx_amt

    print("smoke: 7/9 triggering live L1 reorg & verifying batcher requeue + verifier recovery...")
    reorg = rpc_call(L1_URL, "dev_reorg", [2])
    print(
        f"       L1 reorg epoch={reorg['reorgEpoch']} orphanedBlobs={reorg['orphanedBlobs']} "
        f"survivingBlobs={reorg['survivingBlobs']}"
    )
    deadline = time.monotonic() + 12.0
    recovered = False
    while time.monotonic() < deadline:
        bst = rpc_call(BAT_URL, "dev_status", [])
        vst = rpc_call(VER_URL, "dev_status", [])
        if (
            int(bst["reorgEpoch"]) == int(reorg["reorgEpoch"])
            and int(vst["reorgEpoch"]) == int(reorg["reorgEpoch"])
            and int(vst["safeHead"]) >= target_l2
        ):
            recovered = True
            break
        time.sleep(0.2)
    assert recovered, "Batcher/Verifier did not recover after L1 reorg"
    _check_parity(asm, target_l2)

    print("smoke: 8/9 verifying external RFC 1950/1951 zlib & RFC 7932 brotli -d interop...")
    codecs_checked = _verify_external_codecs(asm)
    print(f"       external codec interop passed ({codecs_checked})")

    print("smoke: 9/9 verifying 180KB multi-blob (2x EIP-4844, 8192 FEs < r) round-trip...")
    _verify_multiblob_live(asm)
    print(
        f"smoke: PASS — {target_l2 + 1} safe L2 blocks, real MPT roots, Jovian 0x7e deposits, "
        f"L1 reorg recovery, external {codecs_checked} interop, and 180KB 2-blob round-trip!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
