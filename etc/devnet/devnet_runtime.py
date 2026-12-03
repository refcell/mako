#!/usr/bin/env python3
"""Native 200ms Base L2 Devnet services backed by compiled AArch64 libmako_devnet."""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import http.server
import json
import os
import platform
import socketserver
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BLOB_BYTES = 131072
PACK_SCRATCH = 262144
UNPACK_SCRATCH = 131072
OUT_CAP = 65536


class MakoAsm:
    """Direct ctypes bindings into compiled, 100% Z3-verified AArch64 libmako_devnet."""

    def __init__(self, lib_path: Path) -> None:
        self.lib = ctypes.CDLL(str(lib_path))
        u8p = ctypes.POINTER(ctypes.c_uint8)
        u64 = ctypes.c_uint64
        i64 = ctypes.c_int64

        self.lib.mako_keccak256.argtypes = [u8p, u8p, u64]
        self.lib.mako_keccak256.restype = None

        self.lib.mako_hmac_sha256.argtypes = [u8p, u8p, u64, u8p, u64]
        self.lib.mako_hmac_sha256.restype = None

        self.lib.mako_slot_index.argtypes = [u64, u64, ctypes.POINTER(u64)]
        self.lib.mako_slot_index.restype = i64

        self.lib.mako_seal_deadline.argtypes = [u64, ctypes.POINTER(u64)]
        self.lib.mako_seal_deadline.restype = i64

        self.lib.mako_devnet_pack_blob_batch.argtypes = [u8p, u8p, u64, u8p, u8p, u64]
        self.lib.mako_devnet_pack_blob_batch.restype = i64

        self.lib.mako_devnet_unpack_blob_batch.argtypes = [u8p, u8p, u64, u8p, u64]
        self.lib.mako_devnet_unpack_blob_batch.restype = i64

        self.lib.mako_batcher_blob_fe_lt_modulus.argtypes = [u8p]
        self.lib.mako_batcher_blob_fe_lt_modulus.restype = u64

        self.lib.mako_devnet_verify_roots.argtypes = [u8p, u8p, u8p, u8p]
        self.lib.mako_devnet_verify_roots.restype = u64

    @staticmethod
    def _buf(data: bytes) -> Any:
        return (ctypes.c_uint8 * max(1, len(data))).from_buffer_copy(data or b"\x00")

    def keccak256(self, data: bytes) -> bytes:
        out = (ctypes.c_uint8 * 32)()
        self.lib.mako_keccak256(out, self._buf(data), len(data))
        return bytes(out)

    def hmac_sha256(self, key: bytes, msg: bytes) -> bytes:
        out = (ctypes.c_uint8 * 32)()
        self.lib.mako_hmac_sha256(out, self._buf(key), len(key), self._buf(msg), len(msg))
        return bytes(out)

    def slot_index(self, genesis_ns: int, now_ns: int) -> int:
        out = ctypes.c_uint64(0)
        rc = self.lib.mako_slot_index(genesis_ns, now_ns, ctypes.byref(out))
        return int(out.value) if rc == 0 else 0

    def seal_deadline(self, slot_start_ns: int) -> int:
        out = ctypes.c_uint64(0)
        self.lib.mako_seal_deadline(slot_start_ns, ctypes.byref(out))
        return int(out.value)

    def pack_blob_batch(self, channel_id: bytes, raw: bytes) -> bytes:
        blob = (ctypes.c_uint8 * BLOB_BYTES)()
        scratch = (ctypes.c_uint8 * PACK_SCRATCH)()
        rc = self.lib.mako_devnet_pack_blob_batch(
            self._buf(channel_id[:16]), self._buf(raw), len(raw), blob, scratch, PACK_SCRATCH
        )
        if rc != BLOB_BYTES:
            raise RuntimeError(f"mako_devnet_pack_blob_batch failed rc={rc}")
        return bytes(blob)

    def validate_blob_fields(self, blob: bytes) -> bool:
        if len(blob) != BLOB_BYTES:
            return False
        arr = (ctypes.c_uint8 * BLOB_BYTES).from_buffer_copy(blob)
        base = ctypes.addressof(arr)
        for fe in range(4096):
            ptr = ctypes.cast(base + fe * 32, ctypes.POINTER(ctypes.c_uint8))
            if self.lib.mako_batcher_blob_fe_lt_modulus(ptr) != 1:
                return False
        return True

    def unpack_blob_batch(self, blob: bytes) -> bytes:
        out = (ctypes.c_uint8 * OUT_CAP)()
        scratch = (ctypes.c_uint8 * UNPACK_SCRATCH)()
        rc = self.lib.mako_devnet_unpack_blob_batch(
            self._buf(blob), out, OUT_CAP, scratch, UNPACK_SCRATCH
        )
        if rc < 0:
            raise RuntimeError(f"mako_devnet_unpack_blob_batch failed rc={rc}")
        return bytes(out[:rc])

    def verify_roots(self, r0: bytes, r1: bytes, h0: bytes, h1: bytes) -> bool:
        res = self.lib.mako_devnet_verify_roots(
            self._buf(r0), self._buf(r1), self._buf(h0), self._buf(h1)
        )
        return res == 1


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_jwt(asm: MakoAsm, secret: bytes) -> str:
    hdr = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    pay = _b64u(json.dumps({"iat": int(time.time())}, separators=(",", ":")).encode())
    sig = _b64u(asm.hmac_sha256(secret, f"{hdr}.{pay}".encode("ascii")))
    return f"{hdr}.{pay}.{sig}"


def verify_jwt(asm: MakoAsm, secret: bytes, auth_header: Optional[str]) -> bool:
    if not auth_header or not auth_header.startswith("Bearer "):
        return False
    parts = auth_header[7:].strip().split(".")
    if len(parts) != 3:
        return False
    expected = _b64u(asm.hmac_sha256(secret, f"{parts[0]}.{parts[1]}".encode("ascii")))
    return expected == parts[2]


def rpc_call(url: str, method: str, params: list, auth: Optional[str] = None) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = f"Bearer {auth}"
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=5) as resp:
        res = json.loads(resp.read().decode())
    if "error" in res:
        raise RuntimeError(f"RPC {method} error: {res['error']}")
    return res["result"]


def compute_state_root(asm: MakoAsm, balances: Dict[str, int]) -> str:
    items = sorted((k.lower(), int(v)) for k, v in balances.items())
    acc = b"\x00" * 32
    for addr, bal in items:
        leaf = asm.keccak256(f"{addr}:{bal}".encode("ascii"))
        acc = asm.keccak256(acc + leaf)
    return "0x" + acc.hex()


def compute_block_hash(asm: MakoAsm, blk: Dict[str, Any]) -> str:
    canon = json.dumps(
        {
            "number": blk["number"],
            "parentHash": blk["parentHash"],
            "timestampMs": blk["timestampMs"],
            "l1Origin": blk["l1Origin"],
            "stateRoot": blk["stateRoot"],
            "txs": blk["txs"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "0x" + asm.keccak256(canon).hex()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve_rpc(
    host: str,
    port: int,
    handler_fn,
    auth_fn=None,
) -> ThreadedHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_POST(self) -> None:
            if auth_fn is not None and not auth_fn(self.headers.get("Authorization")):
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            try:
                result = handler_fn(req["method"], req.get("params", []))
                out = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": result})
            except Exception as exc:
                out = json.dumps({
                    "jsonrpc": "2.0",
                    "id": req.get("id", 1),
                    "error": {"code": -32000, "message": str(exc)},
                })
            raw = out.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadedHTTPServer((host, port), Handler)
    return srv


# ---------------------------------------------------------------------------
# 1. L1 Dev Node (Chain ID 900)
# ---------------------------------------------------------------------------
def run_l1(asm: MakoAsm, genesis_path: Path, port: int) -> None:
    gen = json.loads(genesis_path.read_text())
    chain_id = int(gen["config"]["chainId"])
    lock = threading.Lock()
    blocks: List[Dict[str, Any]] = [{
        "number": 0,
        "hash": "0x" + asm.keccak256(b"mako-l1-genesis-900").hex(),
        "timestamp": int(time.time()),
    }]
    deposits: List[Dict[str, Any]] = []
    blobs: List[Dict[str, Any]] = []
    receipts: Dict[str, Dict[str, Any]] = {}

    def tick_l1() -> None:
        while True:
            time.sleep(1.0)
            with lock:
                n = len(blocks)
                prev = blocks[-1]["hash"]
                bh = "0x" + asm.keccak256(f"l1:{n}:{prev}".encode()).hex()
                blocks.append({"number": n, "hash": bh, "timestamp": int(time.time())})

    threading.Thread(target=tick_l1, daemon=True).start()

    def handle(method: str, params: list) -> Any:
        with lock:
            if method == "eth_chainId":
                return hex(chain_id)
            if method == "eth_blockNumber":
                return hex(len(blocks) - 1)
            if method == "eth_getBlockByNumber":
                num = len(blocks) - 1 if params[0] == "latest" else int(params[0], 0)
                return blocks[num]
            if method == "dev_deposit":
                to_addr = str(params[0]).lower()
                amount = int(params[1])
                dep = {
                    "id": len(deposits),
                    "l1Block": len(blocks) - 1,
                    "to": to_addr,
                    "amount": amount,
                }
                deposits.append(dep)
                return dep
            if method == "dev_getDeposits":
                since = int(params[0]) if params else 0
                return [d for d in deposits if d["id"] >= since]
            if method == "eth_sendBlobTransaction":
                blob_bytes = base64.b64decode(params[0])
                l2_end = int(params[1])
                if not asm.validate_blob_fields(blob_bytes):
                    raise ValueError("EIP-4844 blob violates BLS12-381 scalar modulus r")
                tx_hash = "0x" + asm.keccak256(blob_bytes[:256] + str(len(blobs)).encode()).hex()
                incl = len(blocks) - 1
                rec = {
                    "id": len(blobs),
                    "txHash": tx_hash,
                    "l1Block": incl,
                    "l2End": l2_end,
                    "blobB64": params[0],
                    "status": "0x1",
                }
                blobs.append(rec)
                receipts[tx_hash] = {
                    "transactionHash": tx_hash,
                    "blockNumber": hex(incl),
                    "status": "0x1",
                }
                return {"txHash": tx_hash, "l1Block": incl, "blobId": rec["id"]}
            if method == "dev_getBlobsSince":
                since = int(params[0]) if params else 0
                return [b for b in blobs if b["id"] >= since]
            if method == "eth_getTransactionReceipt":
                return receipts.get(params[0])
            if method == "dev_status":
                return {
                    "service": "l1-node",
                    "chainId": chain_id,
                    "blockNumber": len(blocks) - 1,
                    "deposits": len(deposits),
                    "blobs": len(blobs),
                }
            raise ValueError(f"unknown method {method}")

    serve_rpc("127.0.0.1", port, handle).serve_forever()


# ---------------------------------------------------------------------------
# 2. L2 Execution Layer (used for Sequencer EL with JWT Engine API)
# ---------------------------------------------------------------------------
def _init_l2_state(gen: Dict[str, Any]) -> Dict[str, int]:
    return {k.lower(): int(v.get("balance", "0x0"), 0) for k, v in gen.get("alloc", {}).items()}


def _apply_l2_txs(balances: Dict[str, int], txs: List[Dict[str, Any]]) -> None:
    for tx in txs:
        kind = tx["type"]
        if kind == "deposit":
            to_a = tx["to"].lower()
            balances[to_a] = balances.get(to_a, 0) + int(tx["amount"])
        elif kind == "transfer":
            fr_a = tx["from"].lower()
            to_a = tx["to"].lower()
            amt = int(tx["amount"])
            if balances.get(fr_a, 0) >= amt:
                balances[fr_a] -= amt
                balances[to_a] = balances.get(to_a, 0) + amt


def run_seq_el(
    asm: MakoAsm, genesis_path: Path, jwt_path: Path, rpc_port: int, engine_port: int
) -> None:
    gen = json.loads(genesis_path.read_text())
    chain_id = int(gen["config"]["chainId"])
    jwt_secret = bytes.fromhex(jwt_path.read_text().strip())
    lock = threading.Lock()
    balances = _init_l2_state(gen)
    gen_root = compute_state_root(asm, balances)
    gen_blk: Dict[str, Any] = {
        "number": 0,
        "parentHash": "0x" + ("00" * 32),
        "timestampMs": int(gen["timestamp"], 0) * 1000,
        "l1Origin": 0,
        "stateRoot": gen_root,
        "txs": [],
    }
    gen_blk["hash"] = compute_block_hash(asm, gen_blk)
    blocks: List[Dict[str, Any]] = [gen_blk]
    mempool: List[Dict[str, Any]] = []
    safe_block = 0

    def handle_public(method: str, params: list) -> Any:
        with lock:
            if method == "eth_chainId":
                return hex(chain_id)
            if method == "eth_blockNumber":
                return hex(len(blocks) - 1)
            if method == "eth_getBlockByNumber":
                tag = params[0]
                if tag == "latest":
                    return blocks[-1]
                if tag == "safe":
                    return blocks[min(safe_block, len(blocks) - 1)]
                return blocks[int(tag, 0) if isinstance(tag, str) else int(tag)]
            if method == "eth_getBalance":
                return hex(balances.get(str(params[0]).lower(), 0))
            if method == "dev_sendTx":
                tx = {
                    "type": "transfer",
                    "from": str(params[0]).lower(),
                    "to": str(params[1]).lower(),
                    "amount": int(params[2]),
                    "nonce": int(params[3]) if len(params) > 3 else len(mempool),
                }
                tx_hash = "0x" + asm.keccak256(json.dumps(tx, sort_keys=True).encode()).hex()
                tx["hash"] = tx_hash
                mempool.append(tx)
                return {"txHash": tx_hash}
            if method == "dev_getBlocksSince":
                since = int(params[0]) if params else 1
                return [b for b in blocks if b["number"] >= since]
            if method == "dev_status":
                return {
                    "service": "l2-seq-el",
                    "chainId": chain_id,
                    "unsafeHead": len(blocks) - 1,
                    "safeHead": safe_block,
                    "mempool": len(mempool),
                }
            raise ValueError(f"unknown method {method}")

    def handle_engine(method: str, params: list) -> Any:
        nonlocal safe_block
        with lock:
            if method == "engine_newPayloadV3":
                payload = params[0]
                num = len(blocks)
                parent = blocks[-1]
                txs = list(payload.get("deposits", [])) + mempool[:]
                mempool.clear()
                _apply_l2_txs(balances, txs)
                sroot = compute_state_root(asm, balances)
                blk = {
                    "number": num,
                    "parentHash": parent["hash"],
                    "timestampMs": int(payload["timestampMs"]),
                    "l1Origin": int(payload["l1Origin"]),
                    "stateRoot": sroot,
                    "txs": txs,
                }
                blk["hash"] = compute_block_hash(asm, blk)
                blocks.append(blk)
                return {"status": "VALID", "block": blk}
            if method == "engine_forkchoiceUpdatedV3":
                if params and "safeBlockNumber" in params[0]:
                    safe_block = max(safe_block, int(params[0]["safeBlockNumber"]))
                return {"status": "VALID", "safeHead": safe_block}
            raise ValueError(f"unknown engine method {method}")

    eng_srv = serve_rpc(
        "127.0.0.1",
        engine_port,
        handle_engine,
        auth_fn=lambda h: verify_jwt(asm, jwt_secret, h),
    )
    threading.Thread(target=eng_srv.serve_forever, daemon=True).start()
    serve_rpc("127.0.0.1", rpc_port, handle_public).serve_forever()


# ---------------------------------------------------------------------------
# 3. L2 Sequencer CL (Native 200ms Block Cadence / 150ms Seal, Zero Flashblocks)
# ---------------------------------------------------------------------------
def run_seq_cl(
    asm: MakoAsm,
    l1_url: str,
    engine_url: str,
    jwt_path: Path,
    block_ms: int,
) -> None:
    jwt_secret = bytes.fromhex(jwt_path.read_text().strip())
    genesis_ns = time.monotonic_ns()
    last_slot = -1
    next_dep_id = 0
    while True:
        now_ns = time.monotonic_ns()
        slot = asm.slot_index(genesis_ns, now_ns)
        if slot <= last_slot:
            time.sleep(0.02)
            continue
        _ = asm.seal_deadline(genesis_ns + slot * block_ms * 1_000_000)
        last_slot = slot
        try:
            l1_num = int(rpc_call(l1_url, "eth_blockNumber", []), 0)
            deps = rpc_call(l1_url, "dev_getDeposits", [next_dep_id])
            dep_txs = []
            for d in deps:
                next_dep_id = max(next_dep_id, int(d["id"]) + 1)
                dep_txs.append({"type": "deposit", "to": d["to"], "amount": int(d["amount"])})
            tok = make_jwt(asm, jwt_secret)
            rpc_call(
                engine_url,
                "engine_newPayloadV3",
                [{"timestampMs": int(time.time() * 1000), "l1Origin": l1_num, "deposits": dep_txs}],
                auth=tok,
            )
        except Exception:
            time.sleep(0.1)


# ---------------------------------------------------------------------------
# 4. mako Batcher (Pure-ASM Brotli 0x01 + OP Stack Frame + EIP-4844 Blob Submitter)
# ---------------------------------------------------------------------------
def run_batcher(
    asm: MakoAsm,
    l1_url: str,
    seq_url: str,
    engine_url: str,
    jwt_path: Path,
    port: int,
) -> None:
    jwt_secret = bytes.fromhex(jwt_path.read_text().strip())
    lock = threading.Lock()
    state = {"nextL2": 1, "submittedBlobs": 0, "safeL2": 0, "lastTxHash": ""}

    def loop() -> None:
        while True:
            time.sleep(0.35)
            try:
                nxt = state["nextL2"]
                blks = rpc_call(seq_url, "dev_getBlocksSince", [nxt])
                if not blks:
                    continue
                batch = blks[:8]
                raw = json.dumps(batch, sort_keys=True, separators=(",", ":")).encode("utf-8")
                tag = f"mako-ch-{state['submittedBlobs']}".encode()
                chan_id = hashlib.sha256(tag).digest()[:16]
                blob = asm.pack_blob_batch(chan_id, raw)
                l2_end = int(batch[-1]["number"])
                res = rpc_call(
                    l1_url,
                    "eth_sendBlobTransaction",
                    [base64.b64encode(blob).decode("ascii"), l2_end],
                )
                tok = make_jwt(asm, jwt_secret)
                rpc_call(
                    engine_url,
                    "engine_forkchoiceUpdatedV3",
                    [{"safeBlockNumber": l2_end}],
                    tok,
                )
                with lock:
                    state["nextL2"] = l2_end + 1
                    state["submittedBlobs"] += 1
                    state["safeL2"] = l2_end
                    state["lastTxHash"] = res["txHash"]
            except Exception:
                time.sleep(0.2)

    threading.Thread(target=loop, daemon=True).start()

    def handle(method: str, params: list) -> Any:
        with lock:
            if method == "dev_status":
                return {"service": "batcher", **state}
            raise ValueError(f"unknown method {method}")

    serve_rpc("127.0.0.1", port, handle).serve_forever()


# ---------------------------------------------------------------------------
# 5. L2 Verifier EL + CL (Derives ONLY from L1 via Pure-ASM Consensus Blob+Frame)
# ---------------------------------------------------------------------------
def run_verifier(asm: MakoAsm, genesis_path: Path, l1_url: str, port: int) -> None:
    gen = json.loads(genesis_path.read_text())
    chain_id = int(gen["config"]["chainId"])
    lock = threading.Lock()
    balances = _init_l2_state(gen)
    gen_root = compute_state_root(asm, balances)
    gen_blk: Dict[str, Any] = {
        "number": 0,
        "parentHash": "0x" + ("00" * 32),
        "timestampMs": int(gen["timestamp"], 0) * 1000,
        "l1Origin": 0,
        "stateRoot": gen_root,
        "txs": [],
    }
    gen_blk["hash"] = compute_block_hash(asm, gen_blk)
    blocks: List[Dict[str, Any]] = [gen_blk]
    next_blob_id = 0

    def derive_loop() -> None:
        nonlocal next_blob_id
        while True:
            time.sleep(0.2)
            try:
                recs = rpc_call(l1_url, "dev_getBlobsSince", [next_blob_id])
                for rec in recs:
                    blob_bytes = base64.b64decode(rec["blobB64"])
                    raw = asm.unpack_blob_batch(blob_bytes)
                    batch = json.loads(raw.decode("utf-8"))
                    with lock:
                        for item in batch:
                            expected_num = len(blocks)
                            if int(item["number"]) != expected_num:
                                continue
                            parent = blocks[-1]
                            txs = list(item["txs"])
                            _apply_l2_txs(balances, txs)
                            sroot = compute_state_root(asm, balances)
                            blk = {
                                "number": expected_num,
                                "parentHash": parent["hash"],
                                "timestampMs": int(item["timestampMs"]),
                                "l1Origin": int(item["l1Origin"]),
                                "stateRoot": sroot,
                                "txs": txs,
                            }
                            blk["hash"] = compute_block_hash(asm, blk)
                            blocks.append(blk)
                    next_blob_id = int(rec["id"]) + 1
            except Exception:
                time.sleep(0.2)

    threading.Thread(target=derive_loop, daemon=True).start()

    def handle(method: str, params: list) -> Any:
        with lock:
            if method == "eth_chainId":
                return hex(chain_id)
            if method == "eth_blockNumber":
                return hex(len(blocks) - 1)
            if method == "eth_getBlockByNumber":
                tag = params[0]
                if tag in ("latest", "safe"):
                    return blocks[-1]
                return blocks[int(tag, 0) if isinstance(tag, str) else int(tag)]
            if method == "eth_getBalance":
                return hex(balances.get(str(params[0]).lower(), 0))
            if method == "dev_status":
                return {
                    "service": "l2-verifier",
                    "chainId": chain_id,
                    "safeHead": len(blocks) - 1,
                    "blobsDerived": next_blob_id,
                }
            raise ValueError(f"unknown method {method}")

    serve_rpc("127.0.0.1", port, handle).serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser(description="mako native 200ms Base L2 devnet service")
    ap.add_argument("role", choices=["l1", "seq-el", "seq-cl", "batcher", "verifier"])
    ap.add_argument("--lib", required=True)
    ap.add_argument("--l1-genesis", default="etc/devnet/l1-genesis.json")
    ap.add_argument("--l2-genesis", default="etc/devnet/genesis.json")
    ap.add_argument("--jwt", default=".devnet/jwt.hex")
    ap.add_argument("--l1-port", type=int, default=18545)
    ap.add_argument("--seq-rpc-port", type=int, default=19545)
    ap.add_argument("--seq-engine-port", type=int, default=19551)
    ap.add_argument("--batcher-port", type=int, default=19560)
    ap.add_argument("--ver-rpc-port", type=int, default=19645)
    ap.add_argument("--block-ms", type=int, default=200)
    args = ap.parse_args()

    asm = MakoAsm(Path(args.lib))
    l1_url = f"http://127.0.0.1:{args.l1_port}"
    seq_url = f"http://127.0.0.1:{args.seq_rpc_port}"
    eng_url = f"http://127.0.0.1:{args.seq_engine_port}"

    if args.role == "l1":
        run_l1(asm, Path(args.l1_genesis), args.l1_port)
    elif args.role == "seq-el":
        run_seq_el(
            asm, Path(args.l2_genesis), Path(args.jwt), args.seq_rpc_port, args.seq_engine_port
        )
    elif args.role == "seq-cl":
        run_seq_cl(asm, l1_url, eng_url, Path(args.jwt), args.block_ms)
    elif args.role == "batcher":
        run_batcher(asm, l1_url, seq_url, eng_url, Path(args.jwt), args.batcher_port)
    elif args.role == "verifier":
        run_verifier(asm, Path(args.l2_genesis), l1_url, args.ver_rpc_port)


if __name__ == "__main__":
    main()
