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
import socketserver
import struct
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

BLOB_BYTES = 131072
PACK_SCRATCH = 262144
UNPACK_SCRATCH = 147456
ZLIB_PACK_SCRATCH = 327680
BH_PACK_SCRATCH = 327680
ZDYN_PACK_SCRATCH = 393216
BHUFF_WS_BYTES = 16384
HT_BYTES = 65536
DYNENC_WS_BYTES = 11008
BMET_SIZE = 1024
BCFG_SIZE = 256
PMON_SIZE = 128
BSNP_SIZE = 96
PCO_SIZE = 32
BSYC_SIZE = 128
BMET_REASON_SOFT_TARGET = 0
BMET_REASON_FLUSH = 3
BMET_RESET_SOURCE_REORG = 0
BMET_RESET_ADMIN_STOP = 5
BMET_OUTCOME_SUBMITTED = 0
BMET_OUTCOME_CONFIRMED = 1
BMET_DA_BLOB = 0
BATCHER_ADDR_HEX = "3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
DRV_SIZE = 256
CM_TOTAL_SIZE = 1408
SUB_SIZE = 1648
THR_CFG_SIZE = 64
BFP_SIZE = 32
BST_SIZE = 48
DRV_UNSAFE_L2 = 48
DRV_SAFE_L2 = 56
DRV_CURRENT_L1 = 64
DRV_LIVE_L1 = 72
DRV_DA_MODE = 104
DRV_DA_BACKLOG = 144
OUT_CAP = 65536
TRIE_BLD_SIZE = 55360
L1INFO_SIZE = 192
L1INFO_JOVIAN = 3


class MakoTrieEntry(ctypes.Structure):
    _fields_ = [
        ("key_ptr", ctypes.c_uint64),
        ("key_len", ctypes.c_uint64),
        ("val_ptr", ctypes.c_uint64),
        ("val_len", ctypes.c_uint64),
    ]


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

        self.lib.mako_trie_root_sorted.argtypes = [
            u8p, ctypes.POINTER(MakoTrieEntry), u64, u8p
        ]
        self.lib.mako_trie_root_sorted.restype = i64

        self.lib.mako_l1info_build_deposit_tx.argtypes = [u8p, u64, u8p, u64]
        self.lib.mako_l1info_build_deposit_tx.restype = i64

        self.lib.mako_devnet_pack_blob_batch.argtypes = [u8p, u8p, u64, u8p, u8p, u64]
        self.lib.mako_devnet_pack_blob_batch.restype = i64

        self.lib.mako_devnet_unpack_blob_batch.argtypes = [u8p, u8p, u64, u8p, u64]
        self.lib.mako_devnet_unpack_blob_batch.restype = i64

        self.lib.mako_batcher_blob_fe_lt_modulus.argtypes = [u8p]
        self.lib.mako_batcher_blob_fe_lt_modulus.restype = u64

        self.lib.mako_devnet_verify_roots.argtypes = [u8p, u8p, u8p, u8p]
        self.lib.mako_devnet_verify_roots.restype = u64

        self.lib.mako_zlib_compress.argtypes = [u8p, u64, u8p, u64]
        self.lib.mako_zlib_compress.restype = i64

        self.lib.mako_zlib_decompress.argtypes = [u8p, u64, u8p, u64]
        self.lib.mako_zlib_decompress.restype = i64

        self.lib.mako_brotli_channel_compress.argtypes = [u8p, u64, u8p, u64]
        self.lib.mako_brotli_channel_compress.restype = i64

        self.lib.mako_egress_pack_multi_blob.argtypes = [u8p, u64, u8p, u64, u8p]
        self.lib.mako_egress_pack_multi_blob.restype = i64

        self.lib.mako_egress_unpack_multi_blob.argtypes = [u8p, u64, u8p, u64, u8p]
        self.lib.mako_egress_unpack_multi_blob.restype = i64

        self.lib.mako_devnet_pack_zlib_blob.argtypes = [u8p, u8p, u64, u8p, u8p, u64]
        self.lib.mako_devnet_pack_zlib_blob.restype = i64

        self.lib.mako_devnet_unpack_channel_auto.argtypes = [u8p, u8p, u64, u8p, u64]
        self.lib.mako_devnet_unpack_channel_auto.restype = i64

        self.lib.mako_zlib_compress_ht.argtypes = [u8p, u64, u8p, u64, u8p]
        self.lib.mako_zlib_compress_ht.restype = i64

        self.lib.mako_zlib_compress_dyn.argtypes = [u8p, u64, u8p, u64, u8p, u8p]
        self.lib.mako_zlib_compress_dyn.restype = i64

        self.lib.mako_devnet_pack_brotli_huff_blob.argtypes = [u8p, u8p, u64, u8p, u8p, u64]
        self.lib.mako_devnet_pack_brotli_huff_blob.restype = i64

        self.lib.mako_devnet_pack_zlib_dyn_blob.argtypes = [u8p, u8p, u64, u8p, u8p, u64]
        self.lib.mako_devnet_pack_zlib_dyn_blob.restype = i64

        self.lib.mako_brotli_channel_compress_huff.argtypes = [u8p, u64, u8p, u64, u8p]
        self.lib.mako_brotli_channel_compress_huff.restype = i64

        self.lib.mako_brotli_channel_decompress_huff.argtypes = [u8p, u64, u8p, u64, u8p]
        self.lib.mako_brotli_channel_decompress_huff.restype = i64

        self.lib.mako_bmet_init.argtypes = [u8p]
        self.lib.mako_bmet_init.restype = None

        self.lib.mako_bmet_record_channel_opened.argtypes = [u8p]
        self.lib.mako_bmet_record_channel_opened.restype = None

        self.lib.mako_bmet_record_channel_closed.argtypes = [u8p, u64, u64, u64, u64]
        self.lib.mako_bmet_record_channel_closed.restype = i64

        self.lib.mako_bmet_record_reset.argtypes = [u8p, u64]
        self.lib.mako_bmet_record_reset.restype = i64

        self.lib.mako_bmet_record_submission.argtypes = [u8p, u64, u64, u64, u64, u64]
        self.lib.mako_bmet_record_submission.restype = i64

        self.lib.mako_bmet_record_channel_io.argtypes = [u8p, u64, u64, u64, u64]
        self.lib.mako_bmet_record_channel_io.restype = None

        self.lib.mako_bmet_set_gauges.argtypes = [u8p, i64, i64, i64, u64]
        self.lib.mako_bmet_set_gauges.restype = None

        self.lib.mako_bmet_set_balance.argtypes = [u8p, i64]
        self.lib.mako_bmet_set_balance.restype = None

        self.lib.mako_bmet_export_prom.argtypes = [u8p, u8p, u64, ctypes.POINTER(u64)]
        self.lib.mako_bmet_export_prom.restype = i64

        self.lib.mako_bcfg_default.argtypes = [u8p]
        self.lib.mako_bcfg_default.restype = None

        self.lib.mako_bcfg_validate.argtypes = [u8p]
        self.lib.mako_bcfg_validate.restype = i64

        self.lib.mako_bsyc_encode_batcher_hash_call.argtypes = [u8p]
        self.lib.mako_bsyc_encode_batcher_hash_call.restype = u64

        self.lib.mako_bsyc_init.argtypes = [u8p, u8p, u64, u64, u64]
        self.lib.mako_bsyc_init.restype = i64

        self.lib.mako_bsyc_apply_batcher_hash.argtypes = [u8p, u8p, u64]
        self.lib.mako_bsyc_apply_batcher_hash.restype = i64

        self.lib.mako_bpar_init.argtypes = [u8p, u64, u64]
        self.lib.mako_bpar_init.restype = i64

        self.lib.mako_bpar_plan_tick.argtypes = [
            u8p, u64, u64, u64, u64, ctypes.POINTER(u64), ctypes.POINTER(u64)
        ]
        self.lib.mako_bpar_plan_tick.restype = u64

        self.lib.mako_bpar_compare_snaps.argtypes = [u8p, u8p, u64, u8p]
        self.lib.mako_bpar_compare_snaps.restype = u64

        self.lib.mako_bpar_record_result.argtypes = [u8p, u8p]
        self.lib.mako_bpar_record_result.restype = u64

        self.lib.mako_cm_init.argtypes = [u8p, u8p, u8p, u8p]
        self.lib.mako_cm_init.restype = i64

        self.lib.mako_submit_init.argtypes = [u8p, u8p, u64, u64, u64, u64, u64, u64]
        self.lib.mako_submit_init.restype = i64

        self.lib.mako_bfp_init.argtypes = [u8p, u64, u64, u64]
        self.lib.mako_bfp_init.restype = i64

        self.lib.mako_drv_init.argtypes = [u8p, u8p, u8p, u8p, u8p, u8p, u64, u8p]
        self.lib.mako_drv_init.restype = i64

        self.lib.mako_drv_get_status.argtypes = [u8p, u8p]
        self.lib.mako_drv_get_status.restype = None

        self.lib.mako_drv_apply_throttle.argtypes = [u8p]
        self.lib.mako_drv_apply_throttle.restype = u64

        self.lib.mako_badmin_handle_rpc.argtypes = [u8p, u8p, u64, u8p, u64]
        self.lib.mako_badmin_handle_rpc.restype = i64

        self.lib.mako_channel_load_u64.argtypes = [u8p, u64]
        self.lib.mako_channel_load_u64.restype = u64

        self.lib.mako_channel_store_u64.argtypes = [u8p, u64, u64]
        self.lib.mako_channel_store_u64.restype = None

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

    def mpt_state_root(self, balances: Dict[str, int]) -> bytes:
        """Compute exact Ethereum Modified Merkle Patricia Trie root via mako_trie_root_sorted."""
        kv_pairs = []
        for addr_hex, bal in balances.items():
            addr_b = bytes.fromhex(addr_hex.lower().removeprefix("0x").zfill(40))
            key32 = self.keccak256(addr_b)
            val_b = int(bal).to_bytes(32, "big")
            kv_pairs.append((key32, val_b))
        kv_pairs.sort(key=lambda kv: kv[0])
        n = len(kv_pairs)
        entries = (MakoTrieEntry * max(1, n))()
        keep_alive = []
        for i, (k, v) in enumerate(kv_pairs):
            kb = self._buf(k)
            vb = self._buf(v)
            keep_alive.extend((kb, vb))
            entries[i].key_ptr = ctypes.addressof(kb)
            entries[i].key_len = len(k)
            entries[i].val_ptr = ctypes.addressof(vb)
            entries[i].val_len = len(v)
        out_root = (ctypes.c_uint8 * 32)()
        scratch = (ctypes.c_uint8 * TRIE_BLD_SIZE)()
        rc = self.lib.mako_trie_root_sorted(out_root, entries, n, scratch)
        if rc != 0:
            raise RuntimeError(f"mako_trie_root_sorted failed rc={rc}")
        return bytes(out_root)

    def build_l1_info_deposit_tx(
        self, l1_hash: bytes, l1_num: int, l1_time: int, seq_num: int, batcher_addr: bytes
    ) -> bytes:
        """Build real EIP-2718 0x7e Jovian L1BlockInfo system deposit tx in pure ASM."""
        info = bytearray(L1INFO_SIZE)
        info[0:32] = l1_hash[:32].ljust(32, b"\x00")
        struct.pack_into("<QQQQ", info, 96, l1_num, l1_time, 1_000_000_000, seq_num)
        info[152:172] = batcher_addr[:20].ljust(20, b"\x00")
        info[186] = L1INFO_JOVIAN
        dst = (ctypes.c_uint8 * 512)()
        rc = self.lib.mako_l1info_build_deposit_tx(dst, 512, self._buf(bytes(info)), 1)
        if rc <= 0:
            raise RuntimeError(f"mako_l1info_build_deposit_tx failed rc={rc}")
        return bytes(dst[:rc])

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

    def zlib_compress(self, data: bytes) -> bytes:
        cap = len(data) + 1024
        out = (ctypes.c_uint8 * cap)()
        rc = self.lib.mako_zlib_compress(self._buf(data), len(data), out, cap)
        if rc < 0:
            raise RuntimeError(f"mako_zlib_compress failed rc={rc}")
        return bytes(out[:rc])

    def zlib_decompress(self, data: bytes, cap: int) -> bytes:
        out = (ctypes.c_uint8 * max(1, cap))()
        rc = self.lib.mako_zlib_decompress(self._buf(data), len(data), out, cap)
        if rc < 0:
            raise RuntimeError(f"mako_zlib_decompress failed rc={rc}")
        return bytes(out[:rc])

    def brotli_channel_compress(self, data: bytes) -> bytes:
        cap = len(data) + 1024
        out = (ctypes.c_uint8 * cap)()
        rc = self.lib.mako_brotli_channel_compress(self._buf(data), len(data), out, cap)
        if rc < 0:
            raise RuntimeError(f"mako_brotli_channel_compress failed rc={rc}")
        return bytes(out[:rc])

    def pack_multi_blob(self, frames: bytes, max_blobs: int = 6) -> bytes:
        blobs = (ctypes.c_uint8 * (max_blobs * BLOB_BYTES))()
        scratch = (ctypes.c_uint8 * BLOB_BYTES)()
        n = self.lib.mako_egress_pack_multi_blob(
            self._buf(frames), len(frames), blobs, max_blobs, scratch
        )
        if n < 0:
            raise RuntimeError(f"mako_egress_pack_multi_blob failed rc={n}")
        return bytes(blobs[: n * BLOB_BYTES])

    def unpack_multi_blob(self, blobs: bytes, nblobs: int, out_cap: int) -> bytes:
        out = (ctypes.c_uint8 * out_cap)()
        scratch = (ctypes.c_uint8 * BLOB_BYTES)()
        rc = self.lib.mako_egress_unpack_multi_blob(
            self._buf(blobs), nblobs, out, out_cap, scratch
        )
        if rc < 0:
            raise RuntimeError(f"mako_egress_unpack_multi_blob failed rc={rc}")
        return bytes(out[:rc])

    def pack_zlib_blob(self, channel_id: bytes, raw: bytes) -> bytes:
        blob = (ctypes.c_uint8 * BLOB_BYTES)()
        scratch = (ctypes.c_uint8 * ZLIB_PACK_SCRATCH)()
        rc = self.lib.mako_devnet_pack_zlib_blob(
            self._buf(channel_id[:16]), self._buf(raw), len(raw), blob, scratch, ZLIB_PACK_SCRATCH
        )
        if rc != BLOB_BYTES:
            raise RuntimeError(f"mako_devnet_pack_zlib_blob failed rc={rc}")
        return bytes(blob)

    def unpack_channel_auto(self, blob: bytes) -> bytes:
        out = (ctypes.c_uint8 * OUT_CAP)()
        scratch = (ctypes.c_uint8 * UNPACK_SCRATCH)()
        rc = self.lib.mako_devnet_unpack_channel_auto(
            self._buf(blob), out, OUT_CAP, scratch, UNPACK_SCRATCH
        )
        if rc < 0:
            raise RuntimeError(f"mako_devnet_unpack_channel_auto failed rc={rc}")
        return bytes(out[:rc])

    def zlib_compress_ht(self, data: bytes) -> bytes:
        cap = len(data) + 1024
        out = (ctypes.c_uint8 * cap)()
        ht = (ctypes.c_uint8 * HT_BYTES)()
        rc = self.lib.mako_zlib_compress_ht(self._buf(data), len(data), out, cap, ht)
        if rc < 0:
            raise RuntimeError(f"mako_zlib_compress_ht failed rc={rc}")
        return bytes(out[:rc])

    def zlib_compress_dyn(self, data: bytes) -> bytes:
        cap = len(data) + 1024
        out = (ctypes.c_uint8 * cap)()
        ht = (ctypes.c_uint8 * HT_BYTES)()
        ws = (ctypes.c_uint8 * DYNENC_WS_BYTES)()
        rc = self.lib.mako_zlib_compress_dyn(self._buf(data), len(data), out, cap, ht, ws)
        if rc < 0:
            raise RuntimeError(f"mako_zlib_compress_dyn failed rc={rc}")
        return bytes(out[:rc])

    def pack_brotli_huff_blob(self, channel_id: bytes, raw: bytes) -> bytes:
        blob = (ctypes.c_uint8 * BLOB_BYTES)()
        scratch = (ctypes.c_uint8 * BH_PACK_SCRATCH)()
        rc = self.lib.mako_devnet_pack_brotli_huff_blob(
            self._buf(channel_id[:16]), self._buf(raw), len(raw), blob, scratch, BH_PACK_SCRATCH
        )
        if rc != BLOB_BYTES:
            raise RuntimeError(f"mako_devnet_pack_brotli_huff_blob failed rc={rc}")
        return bytes(blob)

    def pack_zlib_dyn_blob(self, channel_id: bytes, raw: bytes) -> bytes:
        blob = (ctypes.c_uint8 * BLOB_BYTES)()
        scratch = (ctypes.c_uint8 * ZDYN_PACK_SCRATCH)()
        rc = self.lib.mako_devnet_pack_zlib_dyn_blob(
            self._buf(channel_id[:16]), self._buf(raw), len(raw), blob, scratch, ZDYN_PACK_SCRATCH
        )
        if rc != BLOB_BYTES:
            raise RuntimeError(f"mako_devnet_pack_zlib_dyn_blob failed rc={rc}")
        return bytes(blob)

    def brotli_channel_compress_huff(self, data: bytes) -> bytes:
        cap = len(data) + 1024
        out = (ctypes.c_uint8 * cap)()
        ws = (ctypes.c_uint8 * BHUFF_WS_BYTES)()
        rc = self.lib.mako_brotli_channel_compress_huff(self._buf(data), len(data), out, cap, ws)
        if rc < 0:
            raise RuntimeError(f"mako_brotli_channel_compress_huff failed rc={rc}")
        return bytes(out[:rc])

    def brotli_channel_decompress_huff(self, data: bytes, cap: int) -> bytes:
        out = (ctypes.c_uint8 * max(1, cap))()
        ws = (ctypes.c_uint8 * BHUFF_WS_BYTES)()
        rc = self.lib.mako_brotli_channel_decompress_huff(
            self._buf(data), len(data), out, cap, ws
        )
        if rc < 0:
            raise RuntimeError(f"mako_brotli_channel_decompress_huff failed rc={rc}")
        return bytes(out[:rc])

    def validate_default_batcher_config(self) -> bool:
        cfg = (ctypes.c_uint8 * BCFG_SIZE)()
        self.lib.mako_bcfg_default(cfg)
        return self.lib.mako_bcfg_validate(cfg) == 0

    def encode_batcher_hash_call(self) -> bytes:
        out4 = (ctypes.c_uint8 * 4)()
        n = self.lib.mako_bsyc_encode_batcher_hash_call(out4)
        if n != 4:
            raise RuntimeError(f"mako_bsyc_encode_batcher_hash_call failed n={n}")
        return bytes(out4)

    def check_system_config_batcher(self, signer20: bytes, word32: bytes, l1_epoch: int) -> int:
        cfg = (ctypes.c_uint8 * BSYC_SIZE)()
        rc = self.lib.mako_bsyc_init(cfg, self._buf(signer20[:20]), 30_000_000, 130_000, 1_500_000)
        if rc != 0:
            raise RuntimeError(f"mako_bsyc_init failed rc={rc}")
        return int(self.lib.mako_bsyc_apply_batcher_hash(cfg, self._buf(word32[:32]), l1_epoch))

    def _pack_l2_snap(self, blk: Dict[str, Any]) -> tuple[Any, Any]:
        tx_hashes = bytearray()
        for tx in blk.get("txs", []):
            h = str(tx.get("hash", ""))
            if h.startswith("0x") and len(h) == 66:
                tx_hashes.extend(bytes.fromhex(h[2:]))
            else:
                tx_hashes.extend(self.keccak256(json.dumps(tx, sort_keys=True).encode()))
        tx_buf = self._buf(bytes(tx_hashes)) if tx_hashes else (ctypes.c_uint8 * 32)()
        tx_cnt = len(blk.get("txs", []))
        snap = bytearray(BSNP_SIZE)
        struct.pack_into(
            "<QQQQ",
            snap,
            0,
            int(blk["number"]),
            int(blk["timestampMs"]) // 1000,
            ctypes.addressof(tx_buf),
            tx_cnt,
        )
        snap[32:64] = bytes.fromhex(blk["hash"][2:])
        snap[64:96] = bytes.fromhex(blk["parentHash"][2:])
        return self._buf(bytes(snap)), tx_buf

    def run_l2_parity_monitor(
        self, seq_blocks: List[Dict[str, Any]], ver_blocks: List[Dict[str, Any]]
    ) -> tuple[int, int, int, int]:
        """Run pure-ASM L2BlockParity monitor over seq/ver blocks -> (matches,mism,div,flags)."""
        mon = (ctypes.c_uint8 * PMON_SIZE)()
        n = min(len(seq_blocks), len(ver_blocks))
        if n == 0:
            return 0, 0, 0, 0
        rc = self.lib.mako_bpar_init(mon, 0, max(1, n))
        if rc != 0:
            raise RuntimeError(f"mako_bpar_init failed rc={rc}")
        first_out = ctypes.c_uint64(0)
        last_out = ctypes.c_uint64(0)
        cnt = self.lib.mako_bpar_plan_tick(
            mon, n - 1, n - 1, n - 1, n - 1, ctypes.byref(first_out), ctypes.byref(last_out)
        )
        last_flags = 0
        out = (ctypes.c_uint8 * PCO_SIZE)()
        for idx in range(int(first_out.value), int(first_out.value) + int(cnt)):
            s_snap, _s_tx = self._pack_l2_snap(seq_blocks[idx])
            v_snap, _v_tx = self._pack_l2_snap(ver_blocks[idx])
            self.lib.mako_bpar_compare_snaps(s_snap, v_snap, idx, out)
            flags = struct.unpack_from("<Q", bytes(out), 8)[0]
            if flags:
                last_flags = int(flags)
            self.lib.mako_bpar_record_result(mon, out)
        matches, mism, _miss, div = struct.unpack_from("<4Q", bytes(mon), 64)
        return int(matches), int(mism), int(div), last_flags


class MakoBatcherMetrics:
    """Zero-heap pure-ASM BatcherMetrics telemetry & Prometheus 0.0.4 exporter."""

    def __init__(self, asm: MakoAsm) -> None:
        self.asm = asm
        self.buf = (ctypes.c_uint8 * BMET_SIZE)()
        asm.lib.mako_bmet_init(self.buf)

    def set_balance(self, gwei: int) -> None:
        self.asm.lib.mako_bmet_set_balance(self.buf, gwei)

    def set_gauges(self, pending_frames: int, pending_blocks: int, in_flight: int, ws: int) -> None:
        self.asm.lib.mako_bmet_set_gauges(self.buf, pending_frames, pending_blocks, in_flight, ws)

    def record_reset(self, reason: int) -> None:
        self.asm.lib.mako_bmet_record_reset(self.buf, reason)

    def record_blob_batch(
        self, raw_len: int, l2_blocks: int, reason: int = BMET_REASON_SOFT_TARGET
    ) -> None:
        comp_est = max(1, min(raw_len, 130020))
        comp_bps = min(10000, max(1, (comp_est * 10000) // max(1, raw_len)))
        fill_bps = min(10000, max(1, (comp_est * 10000) // 130044))
        self.asm.lib.mako_bmet_record_channel_opened(self.buf)
        self.asm.lib.mako_bmet_record_channel_io(self.buf, raw_len, comp_est, 1, 0)
        self.asm.lib.mako_bmet_record_channel_closed(self.buf, reason, comp_bps, 1, l2_blocks)
        self.asm.lib.mako_bmet_record_submission(
            self.buf, BMET_OUTCOME_SUBMITTED, BMET_DA_BLOB, BLOB_BYTES, 1, fill_bps
        )
        self.asm.lib.mako_bmet_record_submission(
            self.buf, BMET_OUTCOME_CONFIRMED, BMET_DA_BLOB, 0, 0, 0
        )

    def export_prometheus(self) -> bytes:
        out = (ctypes.c_uint8 * 16384)()
        out_len = ctypes.c_uint64(0)
        rc = self.asm.lib.mako_bmet_export_prom(self.buf, out, 16384, ctypes.byref(out_len))
        if rc != 0:
            raise RuntimeError(f"mako_bmet_export_prom failed rc={rc}")
        return bytes(out[: int(out_len.value)])


class MakoBatcherDriver:
    """Zero-heap pure-ASM BatchDriver + Admin JSON-RPC 2.0 state backed by libmako_devnet."""

    def __init__(self, asm: MakoAsm) -> None:
        self.asm = asm
        self.drv = (ctypes.c_uint8 * DRV_SIZE)()
        self.cm = (ctypes.c_uint8 * CM_TOTAL_SIZE)()
        self.sub = (ctypes.c_uint8 * SUB_SIZE)()
        self.bfp = (ctypes.c_uint8 * BFP_SIZE)()
        self.fbuf = (ctypes.c_uint8 * 2048)()
        self.vt = (ctypes.c_uint8 * 128)()
        self.raw_arena = (ctypes.c_uint8 * (8 * 4096))()
        self.comp_arena = (ctypes.c_uint8 * (8 * 4096))()

        cm_cfg_b = struct.pack("<9Q", 130000, 130000, 100000, 50, 5, 1, 0xDEADBEEF, 4096, 4096)
        self.cm_cfg = asm._buf(cm_cfg_b)
        rc = asm.lib.mako_cm_init(self.cm, self.cm_cfg, self.raw_arena, self.comp_arena)
        if rc != 0:
            raise RuntimeError(f"mako_cm_init failed rc={rc}")

        rc = asm.lib.mako_submit_init(
            self.sub, self.vt, 1, 16, 5_000_000_000, 1_000_000_000, 1_000_000, 100_000_000_000
        )
        if rc != 0:
            raise RuntimeError(f"mako_submit_init failed rc={rc}")

        rc = asm.lib.mako_bfp_init(self.bfp, 1_000_000, 100_000_000_000, 90)
        if rc != 0:
            raise RuntimeError(f"mako_bfp_init failed rc={rc}")

        thr_b = struct.pack(
            "<8Q", 1_000_000, 4_000_000, 32768, 30_000_000, 60_000_000, 100_000, 500_000, 2
        )
        self.thr_cfg = (ctypes.c_uint8 * THR_CFG_SIZE).from_buffer_copy(thr_b)
        params_b = struct.pack("<3Q", 0, 0, 0)
        self.init_params = asm._buf(params_b)
        rc = asm.lib.mako_drv_init(
            self.drv, self.cm, self.sub, self.thr_cfg, self.bfp, self.fbuf, 2048, self.init_params
        )
        if rc != 0:
            raise RuntimeError(f"mako_drv_init failed rc={rc}")

    def handle_admin_rpc(self, raw_req: bytes) -> bytes:
        resp = (ctypes.c_uint8 * 1024)()
        rc = self.asm.lib.mako_badmin_handle_rpc(
            self.drv, self.asm._buf(raw_req), len(raw_req), resp, 1024
        )
        if rc < 0:
            raise RuntimeError(f"mako_badmin_handle_rpc failed rc={rc}")
        return bytes(resp[:rc])

    def is_stopped(self) -> bool:
        st = (ctypes.c_uint8 * BST_SIZE)()
        self.asm.lib.mako_drv_get_status(self.drv, st)
        stopped = struct.unpack_from("<Q", bytes(st), 0)[0]
        return stopped != 0

    def da_mode(self) -> int:
        return int(self.asm.lib.mako_channel_load_u64(self.drv, DRV_DA_MODE))

    def sync_heads(self, safe_l2: int, unsafe_l2: int, current_l1: int, backlog: int = 0) -> None:
        self.asm.lib.mako_channel_store_u64(self.drv, DRV_SAFE_L2, safe_l2)
        self.asm.lib.mako_channel_store_u64(self.drv, DRV_UNSAFE_L2, unsafe_l2)
        self.asm.lib.mako_channel_store_u64(self.drv, DRV_CURRENT_L1, current_l1)
        self.asm.lib.mako_channel_store_u64(self.drv, DRV_LIVE_L1, current_l1)
        self.asm.lib.mako_channel_store_u64(self.drv, DRV_DA_BACKLOG, backlog)
        self.asm.lib.mako_drv_apply_throttle(self.drv)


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
    return "0x" + asm.mpt_state_root(balances).hex()


def compute_block_hash(asm: MakoAsm, blk: Dict[str, Any]) -> str:
    canon = json.dumps(
        {
            "number": blk["number"],
            "parentHash": blk["parentHash"],
            "timestampMs": blk["timestampMs"],
            "l1Origin": blk["l1Origin"],
            "l1InfoTx": blk["l1InfoTx"],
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
    host: str, port: int, handler_fn, auth_fn=None, raw_handler_fn=None, get_handler_fn=None
) -> ThreadedHTTPServer:
    orig_handler = handler_fn

    def _wrapped(method: str, params: list) -> Any:
        if method == "dev_shutdown":
            threading.Timer(0.05, lambda: os._exit(0)).start()
            return {"status": "stopping"}
        return orig_handler(method, params)

    handler_fn = _wrapped
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            if get_handler_fn is None:
                self.send_response(404)
                self.end_headers()
                return
            status, ctype, payload = get_handler_fn(self.path)
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:
            if auth_fn is not None and not auth_fn(self.headers.get("Authorization")):
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw_req = self.rfile.read(length)
            req = json.loads(raw_req.decode("utf-8"))
            raw = None
            if raw_handler_fn is not None:
                raw = raw_handler_fn(raw_req, req)
            if raw is None:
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

    return ThreadedHTTPServer((host, port), Handler)


# ---------------------------------------------------------------------------
# 1. L1 Dev Node (Chain ID 900, supports live L1 reorg simulation)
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
    reorg_epoch = 0

    def tick_l1() -> None:
        while True:
            time.sleep(0.8)
            with lock:
                n = len(blocks)
                prev = blocks[-1]["hash"]
                bh = "0x" + asm.keccak256(f"l1:{reorg_epoch}:{n}:{prev}".encode()).hex()
                blocks.append({"number": n, "hash": bh, "timestamp": int(time.time())})

    threading.Thread(target=tick_l1, daemon=True).start()

    def handle(method: str, params: list) -> Any:
        nonlocal reorg_epoch, blobs
        with lock:
            if method == "eth_chainId":
                return hex(chain_id)
            if method == "eth_blockNumber":
                return hex(len(blocks) - 1)
            if method == "eth_getBlockByNumber":
                num = len(blocks) - 1 if params[0] == "latest" else int(params[0], 0)
                return blocks[min(num, len(blocks) - 1)]
            if method == "dev_deposit":
                dep = {
                    "id": len(deposits),
                    "l1Block": len(blocks) - 1,
                    "to": str(params[0]).lower(),
                    "amount": int(params[1]),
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
                tx_hash = "0x" + asm.keccak256(
                    blob_bytes[:256] + f"{reorg_epoch}:{len(blobs)}".encode()
                ).hex()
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
            if method == "dev_reorg":
                # Drop last `depth` L1 blocks & orphan any blobs included after new tip.
                depth = max(1, int(params[0])) if params else 1
                new_tip = max(0, (len(blocks) - 1) - depth)
                del blocks[new_tip + 1:]
                surviving = [b for b in blobs if int(b["l1Block"]) <= new_tip]
                orphaned = len(blobs) - len(surviving)
                for i, b in enumerate(surviving):
                    b["id"] = i
                blobs = surviving
                reorg_epoch += 1
                # Immediately mine a fresh canonical L1 block on the new fork
                n = len(blocks)
                bh = "0x" + asm.keccak256(f"l1-reorg:{reorg_epoch}:{n}".encode()).hex()
                blocks.append({"number": n, "hash": bh, "timestamp": int(time.time())})
                return {
                    "reorgEpoch": reorg_epoch,
                    "newTip": new_tip,
                    "orphanedBlobs": orphaned,
                    "survivingBlobs": len(blobs),
                }
            if method == "dev_getBlobsSince":
                since = int(params[0]) if params else 0
                return {
                    "reorgEpoch": reorg_epoch,
                    "blobs": [b for b in blobs if b["id"] >= since],
                }
            if method == "eth_getTransactionReceipt":
                return receipts.get(params[0])
            if method == "eth_call":
                call_obj = params[0] if params and isinstance(params[0], dict) else {}
                data_hex = str(call_obj.get("data", "")).lower()
                if data_hex.startswith("0xe81b2c6d"):
                    return "0x" + ("00" * 12) + BATCHER_ADDR_HEX
                return "0x" + ("00" * 32)
            if method == "dev_status":
                return {
                    "service": "l1-node",
                    "chainId": chain_id,
                    "blockNumber": len(blocks) - 1,
                    "deposits": len(deposits),
                    "blobs": len(blobs),
                    "reorgEpoch": reorg_epoch,
                }
            raise ValueError(f"unknown method {method}")

    serve_rpc("127.0.0.1", port, handle).serve_forever()


# ---------------------------------------------------------------------------
# 2. L2 Execution Layer (Sequencer EL with JWT Engine API + Real Ethereum MPT)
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
        "l1InfoTx": "0x",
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
                l1_info_hex = str(payload["l1InfoTx"])
                if not l1_info_hex.startswith("0x7e"):
                    raise ValueError("missing EIP-2718 0x7e L1BlockInfo system deposit tx")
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
                    "l1InfoTx": l1_info_hex,
                    "stateRoot": sroot,
                    "txs": txs,
                }
                blk["hash"] = compute_block_hash(asm, blk)
                blocks.append(blk)
                return {"status": "VALID", "block": blk}
            if method == "engine_forkchoiceUpdatedV3":
                if params and "safeBlockNumber" in params[0]:
                    safe_block = int(params[0]["safeBlockNumber"])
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
# 3. L2 Sequencer CL (Native 200ms Cadence + Pure-ASM Jovian 0x7e Deposit Tx)
# ---------------------------------------------------------------------------
def run_seq_cl(
    asm: MakoAsm,
    l1_url: str,
    engine_url: str,
    jwt_path: Path,
    block_ms: int,
) -> None:
    jwt_secret = bytes.fromhex(jwt_path.read_text().strip())
    batcher_addr = bytes.fromhex("3c44cdddb6a900fa2b585dd299e03d12fa4293bc")
    genesis_ns = time.monotonic_ns()
    last_slot = -1
    next_dep_id = 0
    seq_num = 0
    last_l1_num = -1
    while True:
        now_ns = time.monotonic_ns()
        slot = asm.slot_index(genesis_ns, now_ns)
        if slot <= last_slot:
            time.sleep(0.02)
            continue
        _ = asm.seal_deadline(genesis_ns + slot * block_ms * 1_000_000)
        last_slot = slot
        try:
            l1_blk = rpc_call(l1_url, "eth_getBlockByNumber", ["latest"])
            l1_num = int(l1_blk["number"])
            l1_hash = bytes.fromhex(l1_blk["hash"][2:])
            l1_time = int(l1_blk["timestamp"])
            if l1_num != last_l1_num:
                seq_num = 0
                last_l1_num = l1_num
            else:
                seq_num += 1
            l1_info_tx = asm.build_l1_info_deposit_tx(
                l1_hash, l1_num, l1_time, seq_num, batcher_addr
            )
            deps = rpc_call(l1_url, "dev_getDeposits", [next_dep_id])
            dep_txs = []
            for d in deps:
                next_dep_id = max(next_dep_id, int(d["id"]) + 1)
                dep_txs.append({"type": "deposit", "to": d["to"], "amount": int(d["amount"])})
            tok = make_jwt(asm, jwt_secret)
            rpc_call(
                engine_url,
                "engine_newPayloadV3",
                [{
                    "timestampMs": int(time.time() * 1000),
                    "l1Origin": l1_num,
                    "l1InfoTx": "0x" + l1_info_tx.hex(),
                    "deposits": dep_txs,
                }],
                auth=tok,
            )
        except Exception:
            time.sleep(0.1)


# ---------------------------------------------------------------------------
# 4. mako Batcher (Pure-ASM EIP-4844 Blob Submitter + L1 Reorg Requeue)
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
    driver = MakoBatcherDriver(asm)
    metrics = MakoBatcherMetrics(asm)
    metrics.set_balance(10_000_000_000)
    batcher_cfg_ok = asm.validate_default_batcher_config()
    signer20 = bytes.fromhex(BATCHER_ADDR_HEX)
    syscfg_selector_hex = "0x" + asm.encode_batcher_hash_call().hex()
    flush_event = threading.Event()
    state = {
        "nextL2": 1,
        "submittedBlobs": 0,
        "brotliBlobs": 0,
        "brotliHuffBlobs": 0,
        "zlibBlobs": 0,
        "zlibDynBlobs": 0,
        "safeL2": 0,
        "reorgEpoch": 0,
        "reorgsRecovered": 0,
        "lastTxHash": "",
        "batcherConfigValid": batcher_cfg_ok,
        "systemConfigAuthorized": False,
        "pendingFlushMetric": False,
    }

    def loop() -> None:
        while True:
            flush_event.wait(timeout=0.3)
            flush_event.clear()
            try:
                # Reconcile against L1 reorgs first
                l1_resp = rpc_call(l1_url, "dev_getBlobsSince", [0])
                l1_epoch = int(l1_resp["reorgEpoch"])
                l1_num = int(rpc_call(l1_url, "eth_blockNumber", []), 0)
                seq_num = int(rpc_call(seq_url, "eth_blockNumber", []), 0)
                if not state["systemConfigAuthorized"]:
                    bh_hex = rpc_call(l1_url, "eth_call", [{"data": syscfg_selector_hex}, "latest"])
                    word32 = bytes.fromhex(str(bh_hex).removeprefix("0x"))
                    auth_ok = asm.check_system_config_batcher(signer20, word32, l1_num) == 1
                    with lock:
                        state["systemConfigAuthorized"] = auth_ok
                if l1_epoch != state["reorgEpoch"]:
                    surviving = l1_resp["blobs"]
                    new_safe = int(surviving[-1]["l2End"]) if surviving else 0
                    with lock:
                        state["reorgEpoch"] = l1_epoch
                        state["safeL2"] = new_safe
                        state["nextL2"] = new_safe + 1
                        state["reorgsRecovered"] += 1
                        driver.sync_heads(new_safe, seq_num, l1_num)
                        metrics.record_reset(BMET_RESET_SOURCE_REORG)
                    tok = make_jwt(asm, jwt_secret)
                    rpc_call(
                        engine_url,
                        "engine_forkchoiceUpdatedV3",
                        [{"safeBlockNumber": new_safe}],
                        tok,
                    )

                with lock:
                    driver.sync_heads(state["safeL2"], seq_num, l1_num)
                    if driver.is_stopped():
                        continue
                    nxt = state["nextL2"]
                    sub_idx = state["submittedBlobs"]
                    reorg_ep = state["reorgEpoch"]

                blks = rpc_call(seq_url, "dev_getBlocksSince", [nxt])
                if not blks:
                    continue
                batch = blks[:6]
                raw = json.dumps(batch, sort_keys=True, separators=(",", ":")).encode("utf-8")
                tag = f"mako-ch-{reorg_ep}-{sub_idx}".encode()
                chan_id = hashlib.sha256(tag).digest()[:16]
                codec_mode = sub_idx % 4
                if codec_mode == 0:
                    blob = asm.pack_brotli_huff_blob(chan_id, raw)
                elif codec_mode == 1:
                    blob = asm.pack_zlib_dyn_blob(chan_id, raw)
                elif codec_mode == 2:
                    blob = asm.pack_blob_batch(chan_id, raw)
                else:
                    blob = asm.pack_zlib_blob(chan_id, raw)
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
                    if codec_mode == 0:
                        state["brotliBlobs"] += 1
                        state["brotliHuffBlobs"] += 1
                    elif codec_mode == 1:
                        state["zlibBlobs"] += 1
                        state["zlibDynBlobs"] += 1
                    elif codec_mode == 2:
                        state["brotliBlobs"] += 1
                    else:
                        state["zlibBlobs"] += 1
                    reason = (
                        BMET_REASON_FLUSH
                        if state["pendingFlushMetric"]
                        else BMET_REASON_SOFT_TARGET
                    )
                    state["pendingFlushMetric"] = False
                    metrics.record_blob_batch(len(raw), len(batch), reason=reason)
                    metrics.set_gauges(0, max(0, seq_num - l2_end), 0, 1)
                    state["safeL2"] = l2_end
                    state["lastTxHash"] = res["txHash"]
                    driver.sync_heads(l2_end, max(seq_num, l2_end), l1_num)
            except Exception:
                time.sleep(0.2)

    threading.Thread(target=loop, daemon=True).start()

    def handle_raw(raw_req: bytes, req: Dict[str, Any]) -> Optional[bytes]:
        method = str(req.get("method", ""))
        if not method.startswith("admin_"):
            return None
        with lock:
            resp = driver.handle_admin_rpc(raw_req)
            if method == "admin_flushBatcher" and b'"error"' not in resp:
                flush_event.set()
                state["pendingFlushMetric"] = True
            if method == "admin_stopBatcher" and b'"error"' not in resp:
                metrics.record_reset(BMET_RESET_ADMIN_STOP)
            return resp

    def handle(method: str, params: list) -> Any:
        with lock:
            if method == "dev_status":
                return {
                    "service": "batcher",
                    "stopped": driver.is_stopped(),
                    "daMode": driver.da_mode(),
                    **state,
                }
            raise ValueError(f"unknown method {method}")

    def handle_get(path: str) -> tuple[int, str, bytes]:
        if path.split("?")[0] == "/metrics":
            with lock:
                body = metrics.export_prometheus()
            return 200, "text/plain; version=0.0.4; charset=utf-8", body
        return 404, "text/plain; charset=utf-8", b"not found\n"

    serve_rpc(
        "127.0.0.1", port, handle, raw_handler_fn=handle_raw, get_handler_fn=handle_get
    ).serve_forever()


# ---------------------------------------------------------------------------
# 5. L2 Verifier EL + CL (Derives ONLY from L1 + Re-derives on L1 Reorg)
# ---------------------------------------------------------------------------
def run_verifier(asm: MakoAsm, genesis_path: Path, l1_url: str, port: int) -> None:
    gen = json.loads(genesis_path.read_text())
    chain_id = int(gen["config"]["chainId"])
    lock = threading.Lock()
    reorg_epoch = 0
    next_blob_id = 0
    reorgs_handled = 0

    def _reset_state() -> tuple[Dict[str, int], List[Dict[str, Any]]]:
        bals = _init_l2_state(gen)
        groot = compute_state_root(asm, bals)
        gblk: Dict[str, Any] = {
            "number": 0,
            "parentHash": "0x" + ("00" * 32),
            "timestampMs": int(gen["timestamp"], 0) * 1000,
            "l1Origin": 0,
            "l1InfoTx": "0x",
            "stateRoot": groot,
            "txs": [],
        }
        gblk["hash"] = compute_block_hash(asm, gblk)
        return bals, [gblk]

    balances, blocks = _reset_state()

    def derive_loop() -> None:
        nonlocal balances, blocks, next_blob_id, reorg_epoch, reorgs_handled
        while True:
            time.sleep(0.2)
            try:
                resp = rpc_call(l1_url, "dev_getBlobsSince", [next_blob_id])
                l1_epoch = int(resp["reorgEpoch"])
                if l1_epoch != reorg_epoch:
                    # Full deterministic re-derivation from genesis on L1 reorg!
                    full = rpc_call(l1_url, "dev_getBlobsSince", [0])
                    nbals, nblks = _reset_state()
                    for rec in full["blobs"]:
                        raw = asm.unpack_channel_auto(base64.b64decode(rec["blobB64"]))
                        for item in json.loads(raw.decode("utf-8")):
                            if int(item["number"]) != len(nblks):
                                continue
                            _apply_l2_txs(nbals, list(item["txs"]))
                            sroot = compute_state_root(asm, nbals)
                            blk = {
                                "number": len(nblks),
                                "parentHash": nblks[-1]["hash"],
                                "timestampMs": int(item["timestampMs"]),
                                "l1Origin": int(item["l1Origin"]),
                                "l1InfoTx": str(item["l1InfoTx"]),
                                "stateRoot": sroot,
                                "txs": list(item["txs"]),
                            }
                            blk["hash"] = compute_block_hash(asm, blk)
                            nblks.append(blk)
                    with lock:
                        balances = nbals
                        blocks = nblks
                        reorg_epoch = int(full["reorgEpoch"])
                        next_blob_id = len(full["blobs"])
                        reorgs_handled += 1
                    continue

                for rec in resp["blobs"]:
                    raw = asm.unpack_channel_auto(base64.b64decode(rec["blobB64"]))
                    batch = json.loads(raw.decode("utf-8"))
                    with lock:
                        for item in batch:
                            expected_num = len(blocks)
                            if int(item["number"]) != expected_num:
                                continue
                            if not str(item["l1InfoTx"]).startswith("0x7e"):
                                raise ValueError("derived block missing 0x7e L1BlockInfo tx")
                            parent = blocks[-1]
                            txs = list(item["txs"])
                            _apply_l2_txs(balances, txs)
                            sroot = compute_state_root(asm, balances)
                            blk = {
                                "number": expected_num,
                                "parentHash": parent["hash"],
                                "timestampMs": int(item["timestampMs"]),
                                "l1Origin": int(item["l1Origin"]),
                                "l1InfoTx": str(item["l1InfoTx"]),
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
                    "reorgEpoch": reorg_epoch,
                    "reorgsHandled": reorgs_handled,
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
    ap.add_argument("--stop-file", default=".devnet/stop")
    args = ap.parse_args()

    stop_path = Path(args.stop_file)
    def _watch_stop() -> None:
        while True:
            if stop_path.exists():
                os._exit(0)
            time.sleep(0.1)
    threading.Thread(target=_watch_stop, daemon=True).start()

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
