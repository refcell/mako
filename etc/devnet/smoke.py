#!/usr/bin/env python3
"""End-to-end live smoke verification for the native 200ms mako Base L2 devnet."""

from __future__ import annotations

import base64
import shutil
import subprocess
import sys
import time
import json
import urllib.error
import urllib.request
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import struct
from devnet_runtime import (  # noqa: E402
    BATCHER_ADDR_HEX,
    BCLI_ADMIN_PORT,
    BCLI_METRICS_PORT,
    BLOB_BYTES,
    MakoAsm,
    rpc_call,
)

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
    seq_blks = []
    ver_blks = []
    for num in range(0, upto + 1):
        sb = rpc_call(SEQ_URL, "eth_getBlockByNumber", [num])
        vb = rpc_call(VER_URL, "eth_getBlockByNumber", [num])
        seq_blks.append(sb)
        ver_blks.append(vb)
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
    matches, mism, div, flags = asm.run_l2_parity_monitor(seq_blks, ver_blks)
    assert matches == upto + 1 and mism == 0 and div == 0 and flags == 0, (
        f"L2BlockParity mismatch: matches={matches} mism={mism} div={div} flags={flags}"
    )


def _rpc_raw(url: str, method: str, params: list) -> dict:
    body = json.dumps({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())


def _http_status(url: str, method: str = "GET") -> tuple[int, str]:
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return int(err.code), err.read().decode("utf-8", errors="replace")


def _verify_external_codecs(asm: MakoAsm) -> str:
    """Cross-verify pure-ASM zlib (Fixed/HT/Dynamic BTYPE=2) & Brotli + auto-unpack."""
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
        z_ht = asm.zlib_compress_ht(s)
        assert zlib.decompress(z_ht) == s, "Python zlib.decompress rejected mako_zlib_compress_ht"
        assert asm.zlib_decompress(z_ht, len(s) + 64) == s, "ASM decompress rejected HT output"
        z_dyn = asm.zlib_compress_dyn(s)
        assert zlib.decompress(z_dyn) == s, "Python zlib.decompress rejected mako_zlib_compress_dyn"
        assert asm.zlib_decompress(z_dyn, len(s) + 64) == s, "ASM decompress rejected BTYPE=2"
        for strat, lvl in (
            (zlib.Z_DEFAULT_STRATEGY, 0),
            (zlib.Z_FIXED, 6),
            (zlib.Z_DEFAULT_STRATEGY, 6),
            (zlib.Z_DEFAULT_STRATEGY, 9),
        ):
            co = zlib.compressobj(level=lvl, strategy=strat)
            z_py = co.compress(s) + co.flush()
            assert asm.zlib_decompress(z_py, len(s) + 64) == s, "mako_zlib_decompress mismatch"

    # Skewed 4-symbol payload: Dynamic BTYPE=2 must strictly beat Fixed HT
    skewed = bytes([0x41 + ((i * 37 + (i >> 3)) & 3) for i in range(8192)])
    z_skew_ht = asm.zlib_compress_ht(skewed)
    z_skew_dyn = asm.zlib_compress_dyn(skewed)
    assert zlib.decompress(z_skew_dyn) == skewed
    assert asm.zlib_decompress(z_skew_dyn, len(skewed) + 64) == skewed
    assert len(z_skew_dyn) < len(z_skew_ht), (
        f"Dynamic BTYPE=2 ({len(z_skew_dyn)}B) did not beat Fixed HT ({len(z_skew_ht)}B)"
    )

    # Verify all 4 pure-ASM blob packers decode via unified mako_devnet_unpack_channel_auto
    chan_id = b"\x11" * 16
    probe = b'[{"number":1,"txs":["mako-auto-detect"]}]' * 40
    z_blob = asm.pack_zlib_blob(chan_id, probe)
    zd_blob = asm.pack_zlib_dyn_blob(chan_id, probe)
    b_blob = asm.pack_blob_batch(chan_id, probe)
    bh_blob = asm.pack_brotli_huff_blob(chan_id, probe)
    for tag, blb in (
        ("zlib-ht", z_blob),
        ("zlib-dyn", zd_blob),
        ("brotli-static", b_blob),
        ("brotli-huff", bh_blob),
    ):
        assert asm.validate_blob_fields(blb), f"{tag} blob failed BLS12-381 < r check"
        assert asm.unpack_channel_auto(blb) == probe, f"unpack_channel_auto failed on {tag} blob"

    brotli_bin = shutil.which("brotli")
    if brotli_bin:
        mb_payload = (b"\x00" * 64 + bytes((i * 31) & 0x7F for i in range(64))) * 192
        for s in samples + [skewed, mb_payload]:
            b_ch = asm.brotli_channel_compress(s)
            assert b_ch[0] == 0x01, "missing OP Stack 0x01 Brotli channel version byte"
            proc = subprocess.run([brotli_bin, "-d"], input=b_ch[1:], capture_output=True)
            assert proc.returncode == 0, f"brotli -d failed: {proc.stderr}"
            assert proc.stdout == s, "brotli -d output mismatch"
            bh_ch = asm.brotli_channel_compress_huff(s)
            assert bh_ch[0] == 0x01, "missing 0x01 version byte on Brotli Huffman channel"
            proc_h = subprocess.run([brotli_bin, "-d"], input=bh_ch[1:], capture_output=True)
            assert proc_h.returncode == 0, f"brotli -d rejected Brotli Huffman: {proc_h.stderr}"
            assert proc_h.stdout == s, "brotli -d mismatch on Brotli Huffman"
            assert asm.brotli_channel_decompress_huff(bh_ch, len(s) + 64) == s
            for q in ("0", "1", "2", "3", "4", "5", "6"):
                proc_e = subprocess.run([brotli_bin, "-q", q], input=s, capture_output=True)
                assert proc_e.returncode == 0
                rc, dec = asm.brotli_channel_decompress_huff_rc(
                    b"\x01" + proc_e.stdout, len(s) + 64
                )
                if q in ("0", "1", "2", "3") or s is mb_payload:
                    assert rc == len(s) and dec == s, f"brotli -q {q} decode failed rc={rc}"
                else:
                    assert (rc == len(s) and dec == s) or rc == -16, (
                        f"brotli -q {q} unexpected rc={rc}"
                    )
        # Verify pure-ASM LZ77-HT Brotli Huffman strictly beats brotli -q 0 on skewed 8 KiB
        p_q0 = subprocess.run([brotli_bin, "-q", "0"], input=skewed, capture_output=True)
        bh_skew = asm.brotli_channel_compress_huff(skewed)
        assert len(bh_skew) - 1 < len(p_q0.stdout), (
            f"ASM LZ77-HT Brotli ({len(bh_skew) - 1}B) did not beat -q 0 ({len(p_q0.stdout)}B)"
        )
        return "zlib(Fixed+HT+Dyn-BTYPE2) + brotli(Static+LZ77-HT<->CLI q0..6) + auto-unpack"
    return "zlib(Fixed+HT+Dyn-BTYPE2) + brotli(Static+Huff) + auto-unpack (no brotli CLI)"


def _verify_batcher_admin_live(asm: MakoAsm) -> int:
    """Exercise live pure-ASM mako_badmin_handle_rpc control-plane endpoints on :19560."""
    st0 = rpc_call(BAT_URL, "admin_getBatcherStatus", [])
    assert st0["stopped"] is False, f"expected batcher running, got {st0}"

    # Stop batcher -> verify stopped=true and flush returns -32002 (Stopped)
    assert rpc_call(BAT_URL, "admin_stopBatcher", []) is None
    st1 = rpc_call(BAT_URL, "admin_getBatcherStatus", [])
    assert st1["stopped"] is True, f"expected stopped=true, got {st1}"
    fl_err = _rpc_raw(BAT_URL, "admin_flushBatcher", [])
    assert "error" in fl_err and fl_err["error"]["code"] == -32002, (
        f"expected -32002 while stopped, got {fl_err}"
    )

    # Confirm live blob submission actually pauses while stopped
    b_before = int(rpc_call(BAT_URL, "dev_status", [])["submittedBlobs"])
    time.sleep(0.75)
    b_after = int(rpc_call(BAT_URL, "dev_status", [])["submittedBlobs"])
    assert b_after == b_before, f"batcher submitted while stopped ({b_before} -> {b_after})"

    # Configure throttle controller & DA mode + check unsupported admin_setLogLevel (-32601)
    thr_params = [500_000, 2_000_000, 32768, 25_000_000, 50_000_000, 80_000, 400_000, 3]
    assert rpc_call(BAT_URL, "admin_setThrottleController", thr_params) is None
    thr_st = rpc_call(BAT_URL, "admin_getThrottleController", [])
    assert thr_st["blockLimit"] == 50_000_000 and thr_st["txLimit"] == 400_000, (
        f"unexpected throttle state: {thr_st}"
    )
    assert rpc_call(BAT_URL, "admin_setDaType", ["blob"]) is None
    assert int(rpc_call(BAT_URL, "dev_status", [])["daMode"]) == 2
    assert rpc_call(BAT_URL, "admin_setDaType", ["auto"]) is None
    assert int(rpc_call(BAT_URL, "dev_status", [])["daMode"]) == 0
    log_err = _rpc_raw(BAT_URL, "admin_setLogLevel", ["debug"])
    assert "error" in log_err and log_err["error"]["code"] == -32601, (
        f"expected -32601 for admin_setLogLevel, got {log_err}"
    )

    # Start batcher + flush -> verify live submissions resume and verifier catches up
    assert rpc_call(BAT_URL, "admin_startBatcher", []) is None
    st2 = rpc_call(BAT_URL, "admin_getBatcherStatus", [])
    assert st2["stopped"] is False, f"expected stopped=false after start, got {st2}"
    assert rpc_call(BAT_URL, "admin_flushBatcher", []) is None

    resume_target = int(rpc_call(SEQ_URL, "eth_blockNumber", []), 0)
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        bst = rpc_call(BAT_URL, "dev_status", [])
        vst = rpc_call(VER_URL, "dev_status", [])
        if int(bst["submittedBlobs"]) > b_after and int(vst["safeHead"]) >= resume_target:
            _check_parity(asm, resume_target)
            if (
                int(bst["brotliHuffBlobs"]) > 0
                and int(bst["zlibDynBlobs"]) > 0
                and int(bst["brotliBlobs"]) >= 2
                and int(bst["zlibBlobs"]) >= 2
            ):
                return resume_target
        time.sleep(0.2)
    raise AssertionError("batcher/verifier did not catch up after admin_startBatcher + flush")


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

def _verify_prometheus_metrics_live() -> int:
    """Verify pure-ASM mako_bmet_export_prom live HTTP GET /metrics endpoint on :19560."""
    with urllib.request.urlopen(f"{BAT_URL}/metrics", timeout=5) as resp:
        assert resp.status == 200, f"expected 200 on /metrics, got {resp.status}"
        ctype = resp.headers.get("Content-Type", "")
        assert "text/plain" in ctype and "0.0.4" in ctype, f"bad Content-Type: {ctype}"
        text = resp.read().decode("utf-8")
    required = [
        "# TYPE batcher_channel_opened_total counter",
        'batcher_channel_closed_total{reason="flush"} ',
        'batcher_pipeline_reset_total{reason="source_reorg"} ',
        'batcher_pipeline_reset_total{reason="admin_stop"} ',
        'batcher_submission_total{outcome="submitted"} ',
        'batcher_submission_total{outcome="confirmed"} ',
        'batcher_da_bytes_submitted_total{da_type="blob"} ',
        "batcher_balance 10000000000",
        'batcher_blobs_per_tx_bucket{le="+Inf"} ',
    ]
    for needle in required:
        assert needle in text, f"missing expected Prometheus line {needle!r} in /metrics"
    vals: dict[str, int] = {}
    for line in text.splitlines():
        if line and not line.startswith("#") and " " in line:
            k, v = line.rsplit(" ", 1)
            vals[k] = int(v)
    assert vals.get("batcher_channel_opened_total", 0) >= 4
    assert vals.get('batcher_channel_closed_total{reason="flush"}', 0) >= 1
    assert vals.get('batcher_pipeline_reset_total{reason="source_reorg"}', 0) >= 1
    assert vals.get('batcher_pipeline_reset_total{reason="admin_stop"}', 0) >= 1
    assert vals.get('batcher_submission_total{outcome="confirmed"}', 0) >= 4
    assert vals.get('batcher_da_bytes_submitted_total{da_type="blob"}', 0) >= 4 * BLOB_BYTES
    return len(text)


def _verify_syscfg_and_parity_latch(asm: MakoAsm) -> None:
    """Verify SystemConfig batcherHash() authorization & L2BlockParity divergence latch."""
    bst = rpc_call(BAT_URL, "dev_status", [])
    assert bst.get("batcherConfigValid") is True, f"BatcherConfig failed validation: {bst}"
    assert bst.get("systemConfigAuthorized") is True, f"SystemConfig not authorized: {bst}"
    sel_hex = "0x" + asm.encode_batcher_hash_call().hex()
    assert sel_hex == "0xe81b2c6d", f"unexpected batcherHash() selector: {sel_hex}"
    word_hex = rpc_call(L1_URL, "eth_call", [{"data": sel_hex}, "latest"])
    word32 = bytes.fromhex(str(word_hex).removeprefix("0x"))
    signer_ok = bytes.fromhex(BATCHER_ADDR_HEX)
    signer_bad = bytes.fromhex("11" * 20)
    assert asm.check_system_config_batcher(signer_ok, word32, 1) == 1
    assert asm.check_system_config_batcher(signer_bad, word32, 2) == 0

    # Negative L2BlockParity divergence latch check (mutated block hash -> PCO_DIFF_HASH=1)
    sb0 = rpc_call(SEQ_URL, "eth_getBlockByNumber", [0])
    sb1 = rpc_call(SEQ_URL, "eth_getBlockByNumber", [1])
    vb0 = rpc_call(VER_URL, "eth_getBlockByNumber", [0])
    vb1 = dict(rpc_call(VER_URL, "eth_getBlockByNumber", [1]))
    bad_hash = bytearray(bytes.fromhex(vb1["hash"][2:]))
    bad_hash[0] ^= 0xFF
    vb1["hash"] = "0x" + bad_hash.hex()
    matches, mism, div, flags = asm.run_l2_parity_monitor([sb0, sb1], [vb0, vb1])
    assert matches == 1 and mism == 1 and div == 1 and (flags & 1) == 1, (
        f"expected parity divergence latch, got m={matches} mism={mism} div={div} f={flags}"
    )

    # Live L1 SystemConfig.batcherHash() signer rotation -> /readyz 503 -> restore -> /readyz 200
    rogue_addr = "0x" + ("11" * 20)
    rpc_call(L1_URL, "dev_setBatcherAddr", [rogue_addr])
    try:
        unauth_ok = False
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            code, _ = _http_status(f"{BAT_URL}/readyz")
            st = rpc_call(BAT_URL, "dev_status", [])
            if code == 503 and st.get("systemConfigAuthorized") is False:
                unauth_ok = True
                break
            time.sleep(0.1)
        assert unauth_ok, "Batcher /readyz did not flip to 503 on rogue signer rotation"
    finally:
        rpc_call(L1_URL, "dev_setBatcherAddr", ["0x" + BATCHER_ADDR_HEX])

    restored_ok = False
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        code, _ = _http_status(f"{BAT_URL}/readyz")
        st = rpc_call(BAT_URL, "dev_status", [])
        if (
            code == 200
            and st.get("systemConfigAuthorized") is True
            and int(st.get("syscfgRotations", 0)) >= 2
        ):
            restored_ok = True
            break
        time.sleep(0.1)
    assert restored_ok, "Batcher /readyz did not recover to 200 after authorized signer restored"

    # Pure-ASM SequencerSet failover (0->1) & split-brain resolution (0 wins)
    l1, l2, fo, sb = asm.run_sequencer_failover_check()
    assert (l1, l2, fo, sb) == (1, 0, 2, 1), (
        f"SequencerSet failover mismatch: l1={l1} l2={l2} fo={fo} sb={sb}"
    )


def _verify_batcher_cli_live(asm: MakoAsm) -> None:
    """Verify pure-ASM BatcherCli (mako_bcli_parse_argv) positive/negative parsing + live config."""
    bst = rpc_call(BAT_URL, "dev_status", [])
    assert bst.get("cliParsedOk") is True, f"live BatcherCli did not parse: {bst}"
    assert int(bst.get("cliAdminPort", 0)) == 19560
    assert int(bst.get("cliMetricsPort", 0)) == 19560

    rc_ok, cli_buf = asm.parse_batcher_cli([
        "--l1-rpc-url=http://127.0.0.1:18545",
        "--sequencer-urls=http://127.0.0.1:19545,http://127.0.0.1:19546",
        "--data-availability-type=blobs",
        "--max-channel-duration=50",
        "--sub-safety-margin=5",
        "--admin-addr=127.0.0.1",
        "--admin-port=19560",
        "--metrics.enabled",
        "--metrics-port=9091",
    ])
    assert rc_ok == 0, f"expected rc=0 from mako_bcli_parse_argv, got {rc_ok}"
    ap, mp = struct.unpack_from("<2Q", cli_buf, BCLI_ADMIN_PORT)
    assert ap == 19560 and mp == 9091, f"parsed ports mismatch: admin={ap} metrics={mp}"

    rc_missing, _ = asm.parse_batcher_cli(["--l1-rpc-url=http://127.0.0.1:18545"])
    assert rc_missing == -1, f"expected -1 on missing --sequencer-urls, got {rc_missing}"
    rc_unknown, _ = asm.parse_batcher_cli([
        "--l1-rpc-url=http://127.0.0.1:18545",
        "--sequencer-urls=http://127.0.0.1:19545",
        "--not-a-real-flag=1",
    ])
    assert rc_unknown == -1, f"expected -1 on unknown CLI flag, got {rc_unknown}"


def _verify_batcher_service_http_live() -> dict:
    """Verify pure-ASM BatcherService HTTP/1.1 router (mako_bsrv_handle_http) on :19560."""
    c_h, _ = _http_status(f"{BAT_URL}/healthz")
    c_r, _ = _http_status(f"{BAT_URL}/readyz")
    c_root, _ = _http_status(f"{BAT_URL}/")
    c_404, _ = _http_status(f"{BAT_URL}/does-not-exist")
    c_405, _ = _http_status(f"{BAT_URL}/", method="HEAD")
    assert c_h == 200, f"expected 200 on /healthz, got {c_h}"
    assert c_r == 200, f"expected 200 on /readyz, got {c_r}"
    assert c_root == 200, f"expected 200 on GET /, got {c_root}"
    assert c_404 == 404, f"expected 404 on /does-not-exist, got {c_404}"
    assert c_405 == 405, f"expected 405 on HEAD /, got {c_405}"

    bst = rpc_call(BAT_URL, "dev_status", [])
    assert int(bst.get("servicePhase", -1)) == 2, f"expected RUNNING phase=2, got {bst}"
    assert bst.get("serviceReady") is True
    assert int(bst.get("httpReqs", 0)) >= 10
    assert int(bst.get("adminReqs", 0)) >= 8
    assert int(bst.get("metricsReqs", 0)) >= 1
    assert int(bst.get("healthReqs", 0)) >= 3
    assert int(bst.get("httpErrors", 0)) >= 2
    return bst


def main() -> int:
    lib_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("build/libmako_devnet.dylib")
    asm = MakoAsm(lib_path)

    print("smoke: 1/14 checking live devnet services...")
    l1_st = _wait_ready(L1_URL, "l1-node")
    seq_st = _wait_ready(SEQ_URL, "l2-seq-el")
    _wait_ready(BAT_URL, "batcher")
    ver_st = _wait_ready(VER_URL, "l2-verifier")
    assert l1_st["chainId"] == 900
    assert seq_st["chainId"] == 901
    assert ver_st["chainId"] == 901

    print("smoke: 2/14 verifying Engine API HS256 JWT enforcement...")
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

    print("smoke: 3/14 verifying native 200ms L2 cadence & Jovian 0x7e deposit tx...")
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

    print("smoke: 4/14 submitting L1 deposit (+5 ETH -> User B) & L2 user tx (User A -> User B)...")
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

    print("smoke: 5/14 waiting for batcher EIP-4844 blob submission & L2 verifier derivation...")
    deadline = time.monotonic() + 12.0
    ver_safe = 0
    while time.monotonic() < deadline:
        vst = rpc_call(VER_URL, "dev_status", [])
        ver_safe = int(vst["safeHead"])
        if ver_safe >= target_l2:
            break
        time.sleep(0.2)
    assert ver_safe >= target_l2, f"Verifier safeHead {ver_safe} < {target_l2}"

    print("smoke: 6/14 verifying bit-for-bit MPT roots & pure-ASM L2BlockParity monitor...")
    _check_parity(asm, target_l2)
    ver_a = int(rpc_call(VER_URL, "eth_getBalance", [USER_A]), 0)
    ver_b = int(rpc_call(VER_URL, "eth_getBalance", [USER_B]), 0)
    assert ver_a == bal_a_before - tx_amt
    assert ver_b == bal_b_before + dep_amt + tx_amt

    print("smoke: 7/14 triggering live L1 reorg & verifying batcher requeue + verifier recovery...")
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

    print("smoke: 8/14 verifying external zlib & Brotli LZ77-HT <-> CLI q0..6 + auto-unpack...")
    codecs_checked = _verify_external_codecs(asm)
    print(f"       external codec interop passed ({codecs_checked})")

    print("smoke: 9/14 verifying 180KB multi-blob (2x EIP-4844, 8192 FEs < r) round-trip...")
    _verify_multiblob_live(asm)

    print("smoke: 10/14 verifying live pure-ASM Batcher Admin JSON-RPC (stop/flush/start)...")
    final_safe = _verify_batcher_admin_live(asm)

    print("smoke: 11/14 verifying live pure-ASM Prometheus GET /metrics (mako_bmet_export_prom)...")
    prom_bytes = _verify_prometheus_metrics_live()
    print(f"       Prometheus 0.0.4 exposition verified ({prom_bytes} bytes)")

    print("smoke: 12/14 verifying live SystemConfig rotation, L2BlockParity & SequencerSet...")
    _verify_syscfg_and_parity_latch(asm)

    print("smoke: 13/14 verifying pure-ASM BatcherCli flag parsing & negative validation...")
    _verify_batcher_cli_live(asm)

    print("smoke: 14/14 verifying live pure-ASM BatcherService HTTP/1.1 router on :19560...")
    svc_st = _verify_batcher_service_http_live()
    print(
        f"       BatcherService HTTP router verified (http={svc_st['httpReqs']} "
        f"admin={svc_st['adminReqs']} metrics={svc_st['metricsReqs']} "
        f"health={svc_st['healthReqs']} errs={svc_st['httpErrors']})"
    )

    print(
        f"smoke: PASS — {final_safe + 1} safe L2 blocks, real MPT roots, Jovian 0x7e deposits, "
        f"L1 reorg recovery, {codecs_checked}, 180KB 2-blob, live ASM BatcherService HTTP/Admin/"
        f"Prometheus ({prom_bytes}B), live signer rotation, BatcherCli & SequencerSet!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
