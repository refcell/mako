#!/usr/bin/env python3
"""End-to-end live smoke verification for the native 200ms mako Base L2 devnet."""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from devnet_runtime import MakoAsm, rpc_call  # noqa: E402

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


def main() -> int:
    lib_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("build/libmako_devnet.dylib")
    asm = MakoAsm(lib_path)

    print("smoke: 1/6 checking live devnet services...")
    l1_st = _wait_ready(L1_URL, "l1-node")
    seq_st = _wait_ready(SEQ_URL, "l2-seq-el")
    bat_st = _wait_ready(BAT_URL, "batcher")
    ver_st = _wait_ready(VER_URL, "l2-verifier")
    assert l1_st["chainId"] == 900, f"expected L1 900, got {l1_st}"
    assert seq_st["chainId"] == 901, f"expected L2 901, got {seq_st}"
    assert ver_st["chainId"] == 901, f"expected verifier L2 901, got {ver_st}"

    print("smoke: 2/6 verifying Engine API HS256 JWT enforcement...")
    req = urllib.request.Request(
        ENG_URL,
        data=b'{"jsonrpc":"2.0","id":1,"method":"engine_forkchoiceUpdatedV3","params":[{}]}',
        headers={"Content-Type": "application/json"},
    )
    try:
        urllib.request.urlopen(req, timeout=3)
        raise AssertionError("Engine API accepted unauthenticated request!")
    except urllib.error.HTTPError as err:
        assert err.code == 401, f"expected HTTP 401, got {err.code}"

    print("smoke: 3/6 verifying native 200ms L2 block production cadence (zero flashblocks)...")
    h0 = int(rpc_call(SEQ_URL, "eth_blockNumber", []), 0)
    t0 = time.monotonic()
    time.sleep(1.0)
    h1 = int(rpc_call(SEQ_URL, "eth_blockNumber", []), 0)
    dt = time.monotonic() - t0
    produced = h1 - h0
    assert produced >= 3, f"expected >=3 L2 blocks in ~1.0s @ 200ms cadence, got {produced}"
    avg_ms = (dt * 1000.0) / produced
    print(f"       produced {produced} full L2 blocks in {dt:.2f}s (avg {avg_ms:.1f} ms/block)")

    print("smoke: 4/6 submitting L1 deposit (+5 ETH -> User B) & L2 user tx (User A -> User B)...")
    bal_a_before = int(rpc_call(SEQ_URL, "eth_getBalance", [USER_A]), 0)
    bal_b_before = int(rpc_call(SEQ_URL, "eth_getBalance", [USER_B]), 0)
    dep_amt = 5 * ONE_ETH
    tx_amt = 1 * ONE_ETH
    rpc_call(L1_URL, "dev_deposit", [USER_B, dep_amt])
    tx_res = rpc_call(SEQ_URL, "dev_sendTx", [USER_A, USER_B, tx_amt, 1])
    print(f"       submitted L1 deposit + L2 user tx {tx_res['txHash'][:18]}...")

    # Wait until Sequencer reflects BOTH deposit (+5 ETH) and user tx (+1 ETH)
    target_l2 = 0
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        ba = int(rpc_call(SEQ_URL, "eth_getBalance", [USER_A]), 0)
        bb = int(rpc_call(SEQ_URL, "eth_getBalance", [USER_B]), 0)
        if ba == bal_a_before - tx_amt and bb == bal_b_before + dep_amt + tx_amt:
            target_l2 = int(rpc_call(SEQ_URL, "eth_blockNumber", []), 0)
            break
        time.sleep(0.1)
    assert target_l2 > 0, "Sequencer did not reflect L1 deposit + user tx within timeout"
    print(f"       Sequencer included deposit + user tx by L2 block #{target_l2}")

    print("smoke: 5/6 waiting for batcher EIP-4844 blob submission & L2 verifier derivation...")
    deadline = time.monotonic() + 12.0
    ver_safe = 0
    while time.monotonic() < deadline:
        vst = rpc_call(VER_URL, "dev_status", [])
        ver_safe = int(vst["safeHead"])
        if ver_safe >= target_l2:
            break
        time.sleep(0.2)
    assert ver_safe >= target_l2, f"Verifier safe head {ver_safe} < target L2 {target_l2}"
    bst = rpc_call(BAT_URL, "dev_status", [])
    l1_st = rpc_call(L1_URL, "dev_status", [])
    print(
        f"       batcher submitted {bst['submittedBlobs']} EIP-4844 blobs to L1 "
        f"(L1 blobs={l1_st['blobs']}), verifier derived safe L2 #{ver_safe}"
    )

    print("smoke: 6/6 verifying bit-for-bit identical L2 block hashes & state roots (pure ASM)...")
    for num in range(0, target_l2 + 1):
        sb = rpc_call(SEQ_URL, "eth_getBlockByNumber", [num])
        vb = rpc_call(VER_URL, "eth_getBlockByNumber", [num])
        ok = asm.verify_roots(
            bytes.fromhex(sb["stateRoot"][2:]),
            bytes.fromhex(vb["stateRoot"][2:]),
            bytes.fromhex(sb["hash"][2:]),
            bytes.fromhex(vb["hash"][2:]),
        )
        assert ok, f"root/hash mismatch at L2 block #{num}: seq={sb} ver={vb}"
    ver_a = int(rpc_call(VER_URL, "eth_getBalance", [USER_A]), 0)
    ver_b = int(rpc_call(VER_URL, "eth_getBalance", [USER_B]), 0)
    assert ver_a == bal_a_before - tx_amt, "Verifier User A balance mismatch"
    assert ver_b == bal_b_before + dep_amt + tx_amt, "Verifier User B balance mismatch"
    print(
        f"smoke: PASS — {target_l2 + 1} safe L2 blocks derived from L1 EIP-4844 blobs with "
        f"100% identical block hashes, state roots, and post-deposit/tx balances!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
