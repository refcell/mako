"""Formal Z3 specifications for src/execution/rpc/logs_proof.S (37 functions).

Verifies:
  - Extension state binding & configuration (bind_ext, ext_init, ext_bind_proof, ext_set_peers)
  - Phase 2 method routing (MIDs 25..28: web3_sha3, net_peerCount, eth_getLogs, eth_getProof)
  - web3_sha3 & net_peerCount handlers
  - Bounded log storage, EIP-234 blockHash/range resolution, log JSON serializer, & eth_getLogs
  - EIP-1186 eth_getProof parameter decoding, StateDB/MPT proof generation, & JSON serialization
  - Phase 2 extended dispatcher (mako_ethrpc_dispatch_ext2)
"""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

# Error & JSON-RPC status codes
_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)
_ERR_NOT_FOUND = bv64(-13)
_ERR_FULL = bv64(-14)
_RPC_ERR_INVP = bv64(-32602)
_RPC_ERR_INT = bv64(-32603)
_ETH_ERR_NF = bv64(-32001)
_ETH_ERR_LIMIT = bv64(-32005)

# Struct sizes & offsets (mirrored from rpc.inc, trie.inc, db.inc, rpc_defs.inc)
_JW_SIZE = 24
_ETHS_SIZE = 320
_ETHS_DB = 0
_ETHS_BLOCKS = 16
_ETHS_BLOCK_LEN = 32
_ETHS_HEAD_IDX = 40
_ETHS_SAFE_IDX = 48
_ETHS_FIN_IDX = 56
_ETHS_SCRATCH = 192
_ETHS_SCRATCH_CAP = 200
_ETHS_EXT = 248

_ETHEXT_LOGS = 0
_ETHEXT_LOG_CAP = 8
_ETHEXT_LOG_LEN = 16
_ETHEXT_PEER_COUNT = 24
_ETHEXT_PROOF_SR = 32
_ETHEXT_PROOF_NODES = 40
_ETHEXT_PROOF_MAX_NODES = 48
_ETHEXT_PROOF_ARENA = 56
_ETHEXT_PROOF_ARENA_CAP = 64
_ETHEXT_LOG_DATA = 72
_ETHEXT_LOG_DATA_CAP = 80
_ETHEXT_LOG_DATA_USED = 88
_ETHEXT_SIZE = 96

_LOG_NUM_TOPICS = 24
_LOG_TOPICS = 32
_LOG_DATA = 160
_LOG_DATA_LEN = 168
_ETH_LOG_BLK_HASH = 176
_ETH_LOG_TX_HASH = 208
_ETH_LOG_BLK_NUM = 240
_ETH_LOG_FLAGS = 264
_ETH_LOG_SIZE = 272
_ETH_BLK_SIZE = 832
_HDR_NUMBER = 8
_FLT_FLAGS = 0
_FLT_BLOCK_HASH = 40
_FLT_SIZE = 1520

_DB_ACC_PTR = 0
_DB_ACC_LEN = 16
_DB_ACC_FLAGS = 20
_DB_ACC_NONCE = 24
_DB_ACC_SIZE = 128
_DB_STATE_SIZE = 160
_DB_SR_ACCT_MPT = 0
_DB_SR_STOR_MPT = 24
_DB_SR_STOR_NODES = 32
_DB_SR_STOR_MAX = 40
_DB_SR_SIZE = 48

_EP_ACC_ADDR = 0
_EP_ACC_EXISTS = 24
_EP_ACC_NONCE = 32
_EP_ACC_PCOUNT = 40
_EP_ACC_PNODES = 144
_EP_ACC_MAX_NODES = 152
_EP_ACC_ARENA = 160
_EP_ACC_ARENA_CAP = 168
_EP_ACC_SIZE = 192

_EP_STOR_KEY = 0
_EP_STOR_VAL = 32
_EP_STOR_PCOUNT = 72
_EP_STOR_PNODES = 80
_EP_STOR_MAX_NODES = 88
_EP_STOR_ARENA = 96
_EP_STOR_ARENA_CAP = 104
_EP_STOR_SIZE = 128

_MAX_LOGS = 256
_MAX_BLKS = 64
_MAX_KEYS = 16
_MAX_PNODES = 64

# Fixed disjoint symbolic memory bases
_A_SRV = 0x2000_0000
_A_EXT = 0x2100_0000
_A_LOGS = 0x2200_0000
_A_LDATA = 0x2300_0000
_A_LOG = 0x2400_0000
_A_BLKS = 0x2500_0000
_A_PAR = 0x2600_0000
_A_OUT = 0x2700_0000
_A_SCR = 0x2800_0000
_A_FLT = 0x2900_0000
_A_DB = 0x2A00_0000
_A_ACCTS = 0x2B00_0000
_A_SR = 0x2C00_0000
_A_AMPT = 0x2D00_0000
_A_SMPT = 0x2E00_0000
_A_SNODES = 0x2F00_0000
_A_PNODES = 0x3000_0000
_A_PARENA = 0x3100_0000
_A_AP = 0x3200_0000
_A_SP = 0x3300_0000
_A_KEYS = 0x3400_0000
_A_ADDR = 0x3500_0000
_A_TMP1 = 0x3600_0000
_A_TMP2 = 0x3700_0000
_A_TMP3 = 0x3800_0000
_A_STR = 0x3A00_0000

_RODATA_SYMS = [
    ("mako_ethrpc_s_m_web3_sha3", 9),
    ("mako_ethrpc_s_m_net_peers", 13),
    ("mako_ethrpc_s_m_get_logs", 11),
    ("mako_ethrpc_s_m_get_proof", 12),
    ("mako_ethrpc_s_address", 7),
    ("mako_ethrpc_s_topics", 6),
    ("mako_ethrpc_s_data", 4),
    ("mako_ethrpc_s_blk_num", 11),
    ("mako_ethrpc_s_tx_hash", 15),
    ("mako_ethrpc_s_tx_index", 16),
    ("mako_ethrpc_s_blk_hash", 9),
    ("mako_ethrpc_s_log_index", 8),
    ("mako_ethrpc_s_removed", 7),
    ("mako_ethrpc_s_false", 5),
    ("mako_ethrpc_s_true", 4),
    ("mako_ethrpc_s_acct_proof", 12),
    ("mako_ethrpc_s_balance", 7),
    ("mako_ethrpc_s_code_hash", 8),
    ("mako_ethrpc_s_nonce", 5),
    ("mako_ethrpc_s_stor_hash", 11),
    ("mako_ethrpc_s_stor_proof", 12),
    ("mako_ethrpc_s_key", 3),
    ("mako_ethrpc_s_value", 5),
    ("mako_ethrpc_s_proof", 5),
    ("mako_ethrpc_s_fh_end", 2),
]


def _reg(name: str, base: int, size, writable: bool) -> MemRegion:
    sz = bv64(size) if isinstance(size, int) else size
    return MemRegion(name, bv64(base), sz, writable=writable)


def _add_rodata(st: SymState) -> None:
    addr = _A_STR
    for sym, slen in _RODATA_SYMS:
        st.sym_addrs[sym] = bv64(addr)
        st.regions.append(MemRegion(sym, bv64(addr), bv64(slen), writable=False))
        addr += 64


def _chk_mem(st: SymState, addr, size, wr: bool, obligations: list, tag: str) -> None:
    stack_base = st.stack_top - bv64(st.stack_limit)
    spans = [(stack_base, bv64(st.stack_limit))]
    for reg in st.regions:
        if (not wr) or reg.writable:
            spans.append((reg.base, reg.length))
    allowed = [
        z3.And(z3.UGE(addr, b), z3.ULE(size, ln), z3.ULE(addr - b, ln - size))
        for b, ln in spans
    ]
    cond = z3.Or(size == bv64(0), z3.Or(*allowed))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"{tag}_{len(obligations)}:mem", z3.Implies(pcond, cond)))


def _call_handler(st: SymState, target: str, obligations: list) -> None:
    tag = f"{target}_{st.steps}"

    def _chk(ptr, sz, wr: bool) -> None:
        _chk_mem(st, ptr, sz, wr, obligations, f"{tag}_0x{st.pc:x}")

    if target == "mako_bytes_zero":
        _chk(st.regs[0], st.regs[1], True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_http_copy_bytes":
        _chk(st.regs[0], st.regs[2], True)
        _chk(st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_slice_eq":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], st.regs[3], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"seq_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_get_peer_count":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"gpc_{tag}", 64)
        return

    if target in ("mako_json_w_byte", "mako_json_w_hex_u64"):
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jwb_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_json_w_raw":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jwr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_key":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wk_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_kv_u64":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wku_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_kv_bytes":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], st.regs[2], False)
        _chk(st.regs[3], st.regs[4], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wkb_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_hex_bytes":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"whb_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_hex_u256":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"whu_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_param_open":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(8), True)
        cur = z3.BitVec(f"po_c_{tag}", 64)
        st.path_conds.append(z3.ULE(cur, st.regs[1]))
        st.mem = st.mem.store(st.regs[2], cur, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"po_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_param_req":
        buf, plen, curp, offp, lenp = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        _chk(buf, plen, False)
        _chk(curp, bv64(8), True)
        _chk(offp, bv64(8), True)
        _chk(lenp, bv64(8), True)
        off = z3.BitVec(f"pr_o_{tag}", 64)
        el = z3.BitVec(f"pr_l_{tag}", 64)
        nc = z3.BitVec(f"pr_c_{tag}", 64)
        st.path_conds.extend([z3.ULE(off, plen), z3.ULE(el, plen - off), z3.ULE(nc, plen)])
        st.mem = st.mem.store(offp, off, 8)
        st.mem = st.mem.store(lenp, el, 8)
        st.mem = st.mem.store(curp, nc, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP))
        st.regs[0] = rv
        return

    if target == "mako_json_arr_init":
        _chk(st.regs[0], st.regs[2], False)
        _chk(st.regs[3], bv64(8), True)
        nc = z3.BitVec(f"ai_c_{tag}", 64)
        st.path_conds.append(z3.ULE(nc, st.regs[2]))
        st.mem = st.mem.store(st.regs[3], nc, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ai_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_json_arr_next":
        buf, blen, curp, offp, lenp = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        _chk(buf, blen, False)
        _chk(curp, bv64(8), True)
        _chk(offp, bv64(8), True)
        _chk(lenp, bv64(8), True)
        off = z3.BitVec(f"an_o_{tag}", 64)
        el = z3.BitVec(f"an_l_{tag}", 64)
        nc = z3.BitVec(f"an_c_{tag}", 64)
        st.path_conds.extend([z3.ULE(off, blen), z3.ULE(el, blen - off), z3.ULE(nc, blen)])
        st.mem = st.mem.store(offp, off, 8)
        st.mem = st.mem.store(lenp, el, 8)
        st.mem = st.mem.store(curp, nc, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"an_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_INVALID, rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_exec_eng_parse_hex_bytes_q":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], st.regs[3], True)
        cap = st.regs[3]
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"phb_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == _ERR_INVALID, rv == _ERR_BOUNDS, z3.ULE(rv, cap))
        )
        st.regs[0] = rv
        return

    if target == "mako_keccak256":
        _chk(st.regs[0], bv64(32), True)
        _chk(st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_alloc_log_slot":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(8), True)
        _chk(st.regs[2], bv64(8), True)
        idx = z3.BitVec(f"als_i_{tag}", 64)
        st.path_conds.append(z3.ULT(idx, bv64(_MAX_LOGS)))
        st.mem = st.mem.store(st.regs[1], bv64(_A_EXT), 8)
        st.mem = st.mem.store(st.regs[2], idx, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"als_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(_A_LOGS) + idx * bv64(_ETH_LOG_SIZE)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_copy_log_data":
        _chk(st.regs[0], bv64(_ETHEXT_SIZE), True)
        _chk(st.regs[1], bv64(_ETH_LOG_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_blk_num_at":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"bna_{tag}", 64)
        return

    if target == "mako_ethrpc_tag_nums":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(8), True)
        _chk(st.regs[2], bv64(8), True)
        _chk(st.regs[3], bv64(8), True)
        st.mem = st.mem.store(st.regs[1], z3.BitVec(f"tn_l_{tag}", 64), 8)
        st.mem = st.mem.store(st.regs[2], z3.BitVec(f"tn_s_{tag}", 64), 8)
        st.mem = st.mem.store(st.regs[3], z3.BitVec(f"tn_f_{tag}", 64), 8)
        clobber_caller_saved(st, tag)
        return

    if target in ("mako_ethrpc_write_log_topics", "mako_ethrpc_write_log_p1",
                  "mako_ethrpc_write_log_rec"):
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], bv64(_ETH_LOG_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wlog_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_trie_eq32":
        _chk(st.regs[0], bv64(32), False)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"eq32_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_log_count":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"lcnt_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(_MAX_LOGS)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_log_slot":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        idx = st.regs[1]
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"lsl_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                rv == bv64(0),
                z3.And(
                    z3.ULT(idx, bv64(_MAX_LOGS)),
                    rv == bv64(_A_LOGS) + idx * bv64(_ETH_LOG_SIZE),
                ),
            )
        )
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_log_matches_blk":
        _chk(st.regs[0], bv64(_FLT_SIZE), False)
        _chk(st.regs[1], bv64(_ETH_LOG_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"lmb_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_flt_matches_log":
        _chk(st.regs[0], bv64(_FLT_SIZE), False)
        _chk(st.regs[1], bv64(176), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fml_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_find_block_by_hash":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fbbh_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, bv64(_MAX_BLKS))))
        st.regs[0] = rv
        return

    if target == "mako_flt_resolve_range":
        _chk(st.regs[0], bv64(_FLT_SIZE), False)
        _chk(st.regs[5], bv64(8), True)
        _chk(st.regs[6], bv64(8), True)
        st.mem = st.mem.store(st.regs[5], z3.BitVec(f"rr_f_{tag}", 64), 8)
        st.mem = st.mem.store(st.regs[6], z3.BitVec(f"rr_t_{tag}", 64), 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_flt_parse_json":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(_FLT_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fpj_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID, rv == _ERR_FULL))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_resolve_log_filter":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(_FLT_SIZE), False)
        _chk(st.regs[2], bv64(8), True)
        _chk(st.regs[3], bv64(8), True)
        st.mem = st.mem.store(st.regs[2], z3.BitVec(f"rlf_f_{tag}", 64), 8)
        st.mem = st.mem.store(st.regs[3], z3.BitVec(f"rlf_t_{tag}", 64), 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rlf_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == _OK, rv == _RPC_ERR_INVP, rv == _ETH_ERR_NF, rv == _ETH_ERR_LIMIT)
        )
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_emit_filtered_logs":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(_FLT_SIZE), False)
        _chk(st.regs[4], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"efl_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target in ("mako_ethrpc_parse_u256_q", "mako_ethrpc_parse_b256_q",
                  "mako_ethrpc_parse_stor_key_q"):
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(32), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pk_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_u256_from_be":
        _chk(st.regs[0], bv64(32), True)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_exec_eng_parse_addr_q":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(20), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"paq_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_parse_block_tag":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(16), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pbt_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_parse_proof_keys":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(_MAX_KEYS * 32), True)
        _chk(st.regs[4], bv64(8), True)
        cnt = z3.BitVec(f"ppk_c_{tag}", 64)
        st.path_conds.append(z3.ULE(cnt, bv64(_MAX_KEYS)))
        st.mem = st.mem.store(st.regs[4], cnt, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ppk_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP, rv == _ETH_ERR_LIMIT))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_parse_proof_params":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(20), True)
        _chk(st.regs[3], bv64(_MAX_KEYS * 32), True)
        _chk(st.regs[4], bv64(8), True)
        cnt = z3.BitVec(f"ppp_c_{tag}", 64)
        st.path_conds.append(z3.ULE(cnt, bv64(_MAX_KEYS)))
        st.mem = st.mem.store(st.regs[4], cnt, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ppp_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP, rv == _ETH_ERR_LIMIT))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_get_proof_ctx":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(8), True)
        _chk(st.regs[2], bv64(_EP_ACC_SIZE), True)
        st.mem = st.mem.store(st.regs[1], bv64(_A_SR), 8)
        st.mem = st.mem.store(st.regs[2] + bv64(_EP_ACC_PNODES), bv64(_A_PNODES), 8)
        st.mem = st.mem.store(st.regs[2] + bv64(_EP_ACC_MAX_NODES), bv64(_MAX_PNODES), 8)
        st.mem = st.mem.store(st.regs[2] + bv64(_EP_ACC_ARENA), bv64(_A_PARENA), 8)
        st.mem = st.mem.store(st.regs[2] + bv64(_EP_ACC_ARENA_CAP), bv64(4096), 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"gpcx_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INT))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_bind_stor_proof_buf":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(_EP_STOR_SIZE), True)
        st.mem = st.mem.store(st.regs[1] + bv64(_EP_STOR_PNODES), bv64(_A_PNODES), 8)
        st.mem = st.mem.store(st.regs[1] + bv64(_EP_STOR_MAX_NODES), bv64(_MAX_PNODES), 8)
        st.mem = st.mem.store(st.regs[1] + bv64(_EP_STOR_ARENA), bv64(_A_PARENA), 8)
        st.mem = st.mem.store(st.regs[1] + bv64(_EP_STOR_ARENA_CAP), bv64(4096), 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"bspb_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INT))
        st.regs[0] = rv
        return

    if target == "mako_db_find_account":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), False)
        _chk(st.regs[1], bv64(20), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"dfa_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, bv64(64))))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_db_acct_ptr":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), False)
        idx = st.regs[1]
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"dap_{tag}", 64)
        st.path_conds.append(
            z3.Or(
                rv == bv64(0),
                z3.And(z3.ULT(idx, bv64(64)), rv == bv64(_A_ACCTS) + (idx << 7)),
            )
        )
        st.regs[0] = rv
        return

    if target == "mako_db_account_is_empty":
        _chk(st.regs[0], bv64(_DB_ACC_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"daie_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_db_copy32":
        _chk(st.regs[0], bv64(32), True)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_trie_set_empty_account":
        _chk(st.regs[0], bv64(_EP_ACC_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_db_compute_state_root":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), True)
        _chk(st.regs[1], bv64(32), True)
        _chk(st.regs[2], bv64(_DB_SR_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"dcsr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_FULL, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_db_compute_storage_root":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), False)
        _chk(st.regs[1], bv64(20), False)
        _chk(st.regs[2], bv64(32), True)
        _chk(st.regs[3], bv64(5552), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"dcstr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_FULL, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_fill_acct_fields":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), False)
        _chk(st.regs[1], bv64(32), False)
        _chk(st.regs[2], bv64(_EP_ACC_SIZE), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_trie_gen_account_proof":
        _chk(st.regs[0], bv64(5552), True)
        _chk(st.regs[1], bv64(_EP_ACC_SIZE), True)
        cnt = z3.BitVec(f"gap_c_{tag}", 64)
        st.path_conds.append(z3.ULE(cnt, bv64(_MAX_PNODES)))
        st.mem = st.mem.store(st.regs[1] + bv64(_EP_ACC_PCOUNT), cnt, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"gap_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_BOUNDS, rv == _ERR_INVALID, rv == cnt))
        st.regs[0] = rv
        return

    if target == "mako_trie_gen_storage_proof":
        _chk(st.regs[0], bv64(5552), True)
        _chk(st.regs[1], bv64(_EP_STOR_SIZE), True)
        cnt = z3.BitVec(f"gsp_c_{tag}", 64)
        st.path_conds.append(z3.ULE(cnt, bv64(_MAX_PNODES)))
        st.mem = st.mem.store(st.regs[1] + bv64(_EP_STOR_PCOUNT), cnt, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"gsp_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_BOUNDS, rv == _ERR_INVALID, rv == cnt))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_populate_acct_proof":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), True)
        _chk(st.regs[1], bv64(_DB_SR_SIZE), False)
        _chk(st.regs[2], bv64(_EP_ACC_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pap_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_FULL, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_proof_nodes":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], bv64(_MAX_PNODES * 16), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wpn_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_acct_proof_hdr":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], bv64(_EP_ACC_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"waph_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_read_slot_be":
        _chk(st.regs[0], bv64(_DB_STATE_SIZE), False)
        _chk(st.regs[1], bv64(20), False)
        _chk(st.regs[2], bv64(32), False)
        _chk(st.regs[3], bv64(32), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_write_stor_proof_item":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], bv64(_EP_STOR_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wspi_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_emit_storage_proof_one":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(_DB_SR_SIZE), False)
        _chk(st.regs[2], bv64(20), False)
        _chk(st.regs[3], bv64(32), False)
        _chk(st.regs[4], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"espo_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INT, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_emit_storage_proofs":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(_DB_SR_SIZE), False)
        _chk(st.regs[2], bv64(20), False)
        _chk(st.regs[3], bv64(_MAX_KEYS * 32), False)
        _chk(st.regs[5], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"esps_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INT, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_handle_net_peer_count":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"hnpc_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target in ("mako_ethrpc_handle_web3_sha3", "mako_ethrpc_handle_get_logs",
                  "mako_ethrpc_handle_get_proof"):
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], st.regs[2], False)
        _chk(st.regs[3], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"h2_{tag}", 64)
        st.path_conds.append(z3.Or(
            rv == _OK, rv == _RPC_ERR_INVP, rv == _RPC_ERR_INT,
            rv == _ETH_ERR_NF, rv == _ETH_ERR_LIMIT, rv == _ERR_BOUNDS,
        ))
        st.regs[0] = rv
        return

    raise AssertionError(f"Unmodeled call in rpc_logs_proof_spec: {target}")


# =============================================================================
# Group A -- Extension State Binding, Routing & Simple Methods (1..8)
# =============================================================================

def _setup_bind_ext(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regions.append(_reg("srv", _A_SRV, _ETHS_SIZE, True))


register_spec(ProofSpec(
    name="mako_ethrpc_bind_ext",
    setup=_setup_bind_ext,
    postcond=lambda e, r: load_le(r.mem, bv64(_A_SRV + _ETHS_EXT), 8) == e.regs[1],
))


def _setup_ext_init(st: SymState) -> None:
    st.regs[0] = bv64(_A_EXT)
    st.regions.append(_reg("ext", _A_EXT, _ETHEXT_SIZE, True))


register_spec(ProofSpec(
    name="mako_ethrpc_ext_init",
    setup=_setup_ext_init,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_LOGS), 8) == e.regs[1],
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_LOG_CAP), 8) == e.regs[2],
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_LOG_DATA), 8) == e.regs[3],
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_LOG_DATA_CAP), 8) == e.regs[4],
    ),
    call_handler=_call_handler,
))


register_spec(ProofSpec(
    name="mako_ethrpc_ext_bind_proof",
    setup=_setup_ext_init,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_PROOF_SR), 8) == e.regs[1],
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_PROOF_NODES), 8) == e.regs[2],
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_PROOF_MAX_NODES), 8) == e.regs[3],
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_PROOF_ARENA), 8) == e.regs[4],
        load_le(r.mem, bv64(_A_EXT + _ETHEXT_PROOF_ARENA_CAP), 8) == e.regs[5],
    ),
))


register_spec(ProofSpec(
    name="mako_ethrpc_ext_set_peers",
    setup=_setup_ext_init,
    postcond=lambda e, r: load_le(r.mem, bv64(_A_EXT + _ETHEXT_PEER_COUNT), 8) == e.regs[1],
))


def _setup_route_ext2(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_PAR)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(128)))
    st.regions.append(_reg("name", _A_PAR, st.regs[1], False))


register_spec(ProofSpec(
    name="mako_ethrpc_route_ext2",
    setup=_setup_route_ext2,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        z3.And(z3.UGE(r.regs[0], bv64(25)), z3.ULE(r.regs[0], bv64(28))),
    ),
    call_handler=_call_handler,
))


def _setup_get_peer_count(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    ext = z3.BitVec("gpc_ext", 64)
    st.path_conds.append(z3.Or(ext == bv64(0), ext == bv64(_A_EXT)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EXT), ext, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("ext", _A_EXT, _ETHEXT_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_get_peer_count",
    setup=_setup_get_peer_count,
    postcond=lambda e, r: z3.If(
        load_le(e.mem, bv64(_A_SRV + _ETHS_EXT), 8) == bv64(0),
        r.regs[0] == bv64(0),
        r.regs[0] == load_le(e.mem, bv64(_A_EXT + _ETHEXT_PEER_COUNT), 8),
    ),
))


def _setup_handle_net_peer_count(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_OUT)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_handle_net_peer_count",
    setup=_setup_handle_net_peer_count,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_handle_web3_sha3(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    scr = z3.BitVec("ws_scr", 64)
    scap = z3.BitVec("ws_scap", 64)
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(4096)),
        z3.Or(scr == bv64(0), scr == bv64(_A_SCR)),
        z3.ULE(scap, bv64(4096)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_SCRATCH), scr, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_SCRATCH_CAP), scap, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("scr", _A_SCR, 4096, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_handle_web3_sha3",
    setup=_setup_handle_web3_sha3,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP, r.regs[0] == _RPC_ERR_INT,
        r.regs[0] == _ETH_ERR_LIMIT, r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
))


# =============================================================================
# Group B -- Log Storage & eth_getLogs (9..22)
# =============================================================================

def _setup_alloc_log_slot(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_TMP2)
    ext = z3.BitVec("als_ext", 64)
    logs = z3.BitVec("als_logs", 64)
    cap = z3.BitVec("als_cap", 64)
    llen = z3.BitVec("als_len", 64)
    st.path_conds.extend([
        z3.Or(ext == bv64(0), ext == bv64(_A_EXT)),
        z3.Or(logs == bv64(0), logs == bv64(_A_LOGS)),
        z3.ULE(cap, bv64(_MAX_LOGS)),
        z3.ULE(llen, bv64(512)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EXT), ext, 8)
    st.mem = st.mem.store(bv64(_A_EXT + _ETHEXT_LOGS), logs, 8)
    st.mem = st.mem.store(bv64(_A_EXT + _ETHEXT_LOG_CAP), cap, 8)
    st.mem = st.mem.store(bv64(_A_EXT + _ETHEXT_LOG_LEN), llen, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("ext", _A_EXT, _ETHEXT_SIZE, False),
        _reg("ext_out", _A_TMP1, 8, True),
        _reg("idx_out", _A_TMP2, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_alloc_log_slot",
    setup=_setup_alloc_log_slot,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        z3.And(
            load_le(r.mem, bv64(_A_TMP1), 8) == bv64(_A_EXT),
            z3.ULT(load_le(r.mem, bv64(_A_TMP2), 8), bv64(_MAX_LOGS)),
            r.regs[0] == bv64(_A_LOGS) + load_le(r.mem, bv64(_A_TMP2), 8) * bv64(_ETH_LOG_SIZE),
        ),
    ),
))


def _setup_copy_log_data(st: SymState) -> None:
    st.regs[0] = bv64(_A_EXT)
    st.regs[1] = bv64(_A_LOG)
    sptr = z3.BitVec("cld_sp", 64)
    slen = z3.BitVec("cld_sl", 64)
    aptr = z3.BitVec("cld_ap", 64)
    acap = z3.BitVec("cld_ac", 64)
    used = z3.BitVec("cld_u", 64)
    st.path_conds.extend([
        z3.Or(sptr == bv64(0), sptr == bv64(_A_SCR)),
        z3.ULE(slen, bv64(1024)),
        z3.Or(aptr == bv64(0), aptr == bv64(_A_LDATA)),
        z3.ULE(acap, bv64(4096)),
        z3.ULE(used, bv64(8192)),
    ])
    st.mem = st.mem.store(bv64(_A_LOG + _LOG_DATA), sptr, 8)
    st.mem = st.mem.store(bv64(_A_LOG + _LOG_DATA_LEN), slen, 8)
    st.mem = st.mem.store(bv64(_A_EXT + _ETHEXT_LOG_DATA), aptr, 8)
    st.mem = st.mem.store(bv64(_A_EXT + _ETHEXT_LOG_DATA_CAP), acap, 8)
    st.mem = st.mem.store(bv64(_A_EXT + _ETHEXT_LOG_DATA_USED), used, 8)
    st.regions.extend([
        _reg("ext", _A_EXT, _ETHEXT_SIZE, True),
        _reg("dst", _A_LOG, _ETH_LOG_SIZE, True),
        _reg("src", _A_SCR, 1024, False),
        _reg("arena", _A_LDATA, 4096, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_copy_log_data",
    setup=_setup_copy_log_data,
    postcond=lambda e, r: z3.BoolVal(True),
    call_handler=_call_handler,
))


def _setup_store_log(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_LOG)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("ext", _A_EXT, _ETHEXT_SIZE, True),
        _reg("logs", _A_LOGS, _MAX_LOGS * _ETH_LOG_SIZE, True),
        _reg("rec", _A_LOG, _ETH_LOG_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_store_log",
    setup=_setup_store_log,
    postcond=lambda e, r: z3.Or(r.regs[0] == _ERR_FULL, z3.ULT(r.regs[0], bv64(_MAX_LOGS))),
    call_handler=_call_handler,
))


def _setup_log_count(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    ext = z3.BitVec("lc_ext", 64)
    logs = z3.BitVec("lc_logs", 64)
    st.path_conds.extend([
        z3.Or(ext == bv64(0), ext == bv64(_A_EXT)),
        z3.Or(logs == bv64(0), logs == bv64(_A_LOGS)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EXT), ext, 8)
    st.mem = st.mem.store(bv64(_A_EXT + _ETHEXT_LOGS), logs, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("ext", _A_EXT, _ETHEXT_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_log_count",
    setup=_setup_log_count,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(_MAX_LOGS)),
))


register_spec(ProofSpec(
    name="mako_ethrpc_log_slot",
    setup=_setup_log_count,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        z3.And(
            z3.ULT(e.regs[1], bv64(_MAX_LOGS)),
            r.regs[0] == bv64(_A_LOGS) + e.regs[1] * bv64(_ETH_LOG_SIZE),
        ),
    ),
))


def _setup_blk_num_at(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    blks = z3.BitVec("bna_blks", 64)
    blen = z3.BitVec("bna_blen", 64)
    st.path_conds.extend([
        z3.Or(blks == bv64(0), blks == bv64(_A_BLKS)),
        z3.ULE(blen, bv64(_MAX_BLKS)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCKS), blks, 8)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCK_LEN), blen, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("blks", _A_BLKS, _MAX_BLKS * _ETH_BLK_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_blk_num_at",
    setup=_setup_blk_num_at,
    postcond=lambda e, r: z3.If(
        z3.Or(
            load_le(e.mem, bv64(_A_SRV + _ETHS_BLOCKS), 8) == bv64(0),
            z3.UGE(e.regs[1], load_le(e.mem, bv64(_A_SRV + _ETHS_BLOCK_LEN), 8)),
        ),
        r.regs[0] == bv64(0),
        r.regs[0] == load_le(
            e.mem, bv64(_A_BLKS) + e.regs[1] * bv64(_ETH_BLK_SIZE) + bv64(_HDR_NUMBER), 8
        ),
    ),
))


def _setup_tag_nums(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_TMP2)
    st.regs[3] = bv64(_A_TMP3)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("lat", _A_TMP1, 8, True),
        _reg("saf", _A_TMP2, 8, True),
        _reg("fin", _A_TMP3, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_tag_nums",
    setup=_setup_tag_nums,
    postcond=lambda e, r: z3.BoolVal(True),
    call_handler=_call_handler,
))


def _setup_write_log(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_OUT)
    st.regs[1] = bv64(_A_LOG)
    dptr = z3.BitVec("wl_dp", 64)
    dlen = z3.BitVec("wl_dl", 64)
    st.path_conds.extend([
        z3.Or(dptr == bv64(0), dptr == bv64(_A_LDATA)),
        z3.ULE(dlen, bv64(1024)),
    ])
    st.mem = st.mem.store(bv64(_A_LOG + _LOG_DATA), dptr, 8)
    st.mem = st.mem.store(bv64(_A_LOG + _LOG_DATA_LEN), dlen, 8)
    st.regions.extend([
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("rec", _A_LOG, _ETH_LOG_SIZE, False),
        _reg("ldata", _A_LDATA, 1024, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_log_topics",
    setup=_setup_write_log,
    loops=(LoopInvariant(
        label=".Lwlt_loop",
        invariant=lambda e, s: z3.And(
            s.regs[19] == bv64(_A_OUT),
            s.regs[20] == bv64(_A_LOG),
            z3.ULE(s.regs[21], bv64(4)),
            z3.ULE(s.regs[22], s.regs[21]),
            s.sp == e.sp - bv64(48),
            load_le(s.mem, e.sp - bv64(48), 8) == e.regs[29],
            load_le(s.mem, e.sp - bv64(40), 8) == e.regs[30],
            load_le(s.mem, e.sp - bv64(32), 8) == e.regs[19],
            load_le(s.mem, e.sp - bv64(24), 8) == e.regs[20],
            load_le(s.mem, e.sp - bv64(16), 8) == e.regs[21],
            load_le(s.mem, e.sp - bv64(8), 8) == e.regs[22],
        ),
        variant=lambda e, s: s.regs[21] - s.regs[22],
        havoc_regs=tuple(range(0, 19)) + (22, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


register_spec(ProofSpec(
    name="mako_ethrpc_write_log_p1",
    setup=_setup_write_log,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


register_spec(ProofSpec(
    name="mako_ethrpc_write_log_rec",
    setup=_setup_write_log,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_log_matches_blk(st: SymState) -> None:
    st.regs[0] = bv64(_A_FLT)
    st.regs[1] = bv64(_A_LOG)
    st.regions.extend([
        _reg("flt", _A_FLT, _FLT_SIZE, False),
        _reg("rec", _A_LOG, _ETH_LOG_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_log_matches_blk",
    setup=_setup_log_matches_blk,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(1)),
    call_handler=_call_handler,
))


def _setup_emit_filtered_logs(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_FLT)
    st.regs[4] = bv64(_A_OUT)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("flt", _A_FLT, _FLT_SIZE, False),
        _reg("logs", _A_LOGS, _MAX_LOGS * _ETH_LOG_SIZE, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_emit_filtered_logs",
    setup=_setup_emit_filtered_logs,
    loops=(LoopInvariant(
        label=".Lefl_loop",
        invariant=lambda e, s: z3.And(
            s.regs[19] == bv64(_A_SRV),
            s.regs[20] == bv64(_A_FLT),
            s.regs[23] == bv64(_A_OUT),
            z3.ULE(s.regs[24], bv64(_MAX_LOGS)),
            z3.ULE(s.regs[25], s.regs[24]),
            s.sp == e.sp - bv64(96),
            load_le(s.mem, e.sp - bv64(96), 8) == e.regs[29],
            load_le(s.mem, e.sp - bv64(88), 8) == e.regs[30],
            load_le(s.mem, e.sp - bv64(80), 8) == e.regs[19],
            load_le(s.mem, e.sp - bv64(72), 8) == e.regs[20],
            load_le(s.mem, e.sp - bv64(64), 8) == e.regs[21],
            load_le(s.mem, e.sp - bv64(56), 8) == e.regs[22],
            load_le(s.mem, e.sp - bv64(48), 8) == e.regs[23],
            load_le(s.mem, e.sp - bv64(40), 8) == e.regs[24],
            load_le(s.mem, e.sp - bv64(32), 8) == e.regs[25],
            load_le(s.mem, e.sp - bv64(24), 8) == e.regs[26],
            load_le(s.mem, e.sp - bv64(16), 8) == e.regs[27],
        ),
        variant=lambda e, s: s.regs[24] - s.regs[25],
        havoc_regs=tuple(range(0, 19)) + (25, 26, 27, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_resolve_log_filter(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_FLT)
    st.regs[2] = bv64(_A_TMP1)
    st.regs[3] = bv64(_A_TMP2)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("flt", _A_FLT, _FLT_SIZE, False),
        _reg("from_out", _A_TMP1, 8, True),
        _reg("to_out", _A_TMP2, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_resolve_log_filter",
    setup=_setup_resolve_log_filter,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP,
        r.regs[0] == _ETH_ERR_NF, r.regs[0] == _ETH_ERR_LIMIT,
    ),
    call_handler=_call_handler,
))


def _setup_handle_params(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_handle_get_logs",
    setup=_setup_handle_params,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP,
        r.regs[0] == _ETH_ERR_NF, r.regs[0] == _ETH_ERR_LIMIT,
        r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
    stack_limit=2048,
))


# =============================================================================
# Group C -- EIP-1186 eth_getProof (23..36)
# =============================================================================

def _setup_parse_stor_key_q(st: SymState) -> None:
    st.regs[0] = bv64(_A_PAR)
    st.regs[2] = bv64(_A_TMP1)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(256)))
    st.regions.extend([
        _reg("tok", _A_PAR, st.regs[1], False),
        _reg("out", _A_TMP1, 32, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_stor_key_q",
    setup=_setup_parse_stor_key_q,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_INVALID),
    call_handler=_call_handler,
))


def _setup_parse_proof_keys(st: SymState) -> None:
    st.regs[0] = bv64(_A_PAR)
    st.regs[2] = bv64(_A_KEYS)
    st.regs[4] = bv64(_A_TMP1)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))
    st.regions.extend([
        _reg("tok", _A_PAR, st.regs[1], False),
        _reg("keys", _A_KEYS, _MAX_KEYS * 32, True),
        _reg("cnt_out", _A_TMP1, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_proof_keys",
    setup=_setup_parse_proof_keys,
    loops=(LoopInvariant(
        label=".Lppk_loop",
        invariant=lambda e, s: z3.And(
            s.regs[19] == bv64(_A_PAR),
            s.regs[20] == e.regs[1],
            z3.ULE(e.regs[1], bv64(4096)),
            s.regs[21] == bv64(_A_KEYS),
            z3.ULE(s.regs[22], bv64(_MAX_KEYS)),
            s.regs[23] == bv64(_A_TMP1),
            z3.ULE(s.regs[24], s.regs[22]),
            s.sp == e.sp - bv64(96),
            load_le(s.mem, e.sp - bv64(96), 8) == e.regs[29],
            load_le(s.mem, e.sp - bv64(88), 8) == e.regs[30],
            load_le(s.mem, e.sp - bv64(80), 8) == e.regs[19],
            load_le(s.mem, e.sp - bv64(72), 8) == e.regs[20],
            load_le(s.mem, e.sp - bv64(64), 8) == e.regs[21],
            load_le(s.mem, e.sp - bv64(56), 8) == e.regs[22],
            load_le(s.mem, e.sp - bv64(48), 8) == e.regs[23],
            load_le(s.mem, e.sp - bv64(40), 8) == e.regs[24],
        ),
        variant=lambda e, s: s.regs[22] - s.regs[24],
        havoc_regs=tuple(range(0, 19)) + (24, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.Or(
        z3.And(r.regs[0] == _OK, z3.ULE(load_le(r.mem, bv64(_A_TMP1), 8), bv64(_MAX_KEYS))),
        r.regs[0] == _RPC_ERR_INVP,
        r.regs[0] == _ETH_ERR_LIMIT,
    ),
    call_handler=_call_handler,
))


def _setup_parse_proof_params(st: SymState) -> None:
    st.regs[0] = bv64(_A_PAR)
    st.regs[2] = bv64(_A_ADDR)
    st.regs[3] = bv64(_A_KEYS)
    st.regs[4] = bv64(_A_TMP1)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))
    st.regions.extend([
        _reg("params", _A_PAR, st.regs[1], False),
        _reg("addr", _A_ADDR, 20, True),
        _reg("keys", _A_KEYS, _MAX_KEYS * 32, True),
        _reg("cnt_out", _A_TMP1, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_proof_params",
    setup=_setup_parse_proof_params,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP, r.regs[0] == _ETH_ERR_LIMIT
    ),
    call_handler=_call_handler,
))


def _setup_get_proof_ctx(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_AP)
    ext = z3.BitVec("gpcx_ext", 64)
    st.path_conds.append(z3.Or(ext == bv64(0), ext == bv64(_A_EXT)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EXT), ext, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("ext", _A_EXT, _ETHEXT_SIZE, False),
        _reg("sr_out", _A_TMP1, 8, True),
        _reg("ap", _A_AP, _EP_ACC_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_get_proof_ctx",
    setup=_setup_get_proof_ctx,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INT),
))


def _setup_bind_stor_proof_buf(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_SP)
    ext = z3.BitVec("bspb_ext", 64)
    st.path_conds.append(z3.Or(ext == bv64(0), ext == bv64(_A_EXT)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_EXT), ext, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("ext", _A_EXT, _ETHEXT_SIZE, False),
        _reg("sp", _A_SP, _EP_STOR_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_bind_stor_proof_buf",
    setup=_setup_bind_stor_proof_buf,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INT),
))


def _setup_db_acct_ptr(st: SymState) -> None:
    st.regs[0] = bv64(_A_DB)
    aptr = z3.BitVec("dap_ptr", 64)
    alen = z3.BitVec("dap_len", 64)
    st.path_conds.extend([
        z3.Or(aptr == bv64(0), aptr == bv64(_A_ACCTS)),
        z3.ULE(alen, bv64(64)),
    ])
    st.mem = st.mem.store(bv64(_A_DB + _DB_ACC_PTR), aptr, 8)
    st.mem = st.mem.store(bv64(_A_DB + _DB_ACC_LEN), alen, 8)
    st.regions.append(_reg("db", _A_DB, _DB_STATE_SIZE, False))


register_spec(ProofSpec(
    name="mako_ethrpc_db_acct_ptr",
    setup=_setup_db_acct_ptr,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        z3.And(z3.ULT(e.regs[1], bv64(64)), r.regs[0] == bv64(_A_ACCTS) + (e.regs[1] << 7)),
    ),
))


def _setup_fill_acct_fields(st: SymState) -> None:
    st.regs[0] = bv64(_A_DB)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_AP)
    st.regions.extend([
        _reg("db", _A_DB, _DB_STATE_SIZE, False),
        _reg("accts", _A_ACCTS, 64 * _DB_ACC_SIZE, False),
        _reg("stor_root", _A_TMP1, 32, False),
        _reg("ap", _A_AP, _EP_ACC_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_fill_acct_fields",
    setup=_setup_fill_acct_fields,
    postcond=lambda e, r: z3.BoolVal(True),
    call_handler=_call_handler,
))


def _setup_populate_acct_proof(st: SymState) -> None:
    st.regs[0] = bv64(_A_DB)
    st.regs[1] = bv64(_A_SR)
    st.regs[2] = bv64(_A_AP)
    st.mem = st.mem.store(bv64(_A_SR + _DB_SR_ACCT_MPT), bv64(_A_AMPT), 8)
    st.mem = st.mem.store(bv64(_A_SR + _DB_SR_STOR_MPT), bv64(_A_SMPT), 8)
    st.mem = st.mem.store(bv64(_A_SR + _DB_SR_STOR_NODES), bv64(_A_SNODES), 8)
    st.mem = st.mem.store(bv64(_A_SR + _DB_SR_STOR_MAX), bv64(64), 8)
    st.regions.extend([
        _reg("db", _A_DB, _DB_STATE_SIZE, True),
        _reg("sr", _A_SR, _DB_SR_SIZE, False),
        _reg("ampt", _A_AMPT, 5552, True),
        _reg("smpt", _A_SMPT, 5552, True),
        _reg("ap", _A_AP, _EP_ACC_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_populate_acct_proof",
    setup=_setup_populate_acct_proof,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _ERR_FULL,
        r.regs[0] == _ERR_BOUNDS, r.regs[0] == _ERR_INVALID,
    ),
    call_handler=_call_handler,
))


def _setup_write_proof_nodes_sym(st: SymState) -> None:
    st.regs[0] = bv64(_A_OUT)
    st.regs[1] = bv64(_A_PNODES)
    st.regions.extend([
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("pnodes", _A_PNODES, _MAX_PNODES * 16, False),
        _reg("parena", _A_PARENA, 4096, False),
    ])


def _wpn_call_handler(st: SymState, target: str, obligations: list) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_ethrpc_write_hex_bytes":
        _chk_mem(st, st.regs[0], bv64(_JW_SIZE), True, obligations, f"{tag}_w")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wpnh_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return
    _call_handler(st, target, obligations)


register_spec(ProofSpec(
    name="mako_ethrpc_write_proof_nodes",
    setup=_setup_write_proof_nodes_sym,
    loops=(LoopInvariant(
        label=".Lwpn_loop",
        invariant=lambda e, s: z3.And(
            s.regs[19] == bv64(_A_OUT),
            s.regs[20] == bv64(_A_PNODES),
            z3.ULE(s.regs[21], bv64(_MAX_PNODES)),
            z3.ULE(s.regs[22], s.regs[21]),
            s.sp == e.sp - bv64(48),
            load_le(s.mem, e.sp - bv64(48), 8) == e.regs[29],
            load_le(s.mem, e.sp - bv64(40), 8) == e.regs[30],
            load_le(s.mem, e.sp - bv64(32), 8) == e.regs[19],
            load_le(s.mem, e.sp - bv64(24), 8) == e.regs[20],
            load_le(s.mem, e.sp - bv64(16), 8) == e.regs[21],
            load_le(s.mem, e.sp - bv64(8), 8) == e.regs[22],
        ),
        variant=lambda e, s: s.regs[21] - s.regs[22],
        havoc_regs=tuple(range(0, 19)) + (22, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_wpn_call_handler,
))


def _setup_write_acct_proof_hdr(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_OUT)
    st.regs[1] = bv64(_A_AP)
    st.mem = st.mem.store(bv64(_A_AP + _EP_ACC_PNODES), bv64(_A_PNODES), 8)
    st.regions.extend([
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("ap", _A_AP, _EP_ACC_SIZE, False),
        _reg("pnodes", _A_PNODES, _MAX_PNODES * 16, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_acct_proof_hdr",
    setup=_setup_write_acct_proof_hdr,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_write_stor_proof_item(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_OUT)
    st.regs[1] = bv64(_A_SP)
    st.mem = st.mem.store(bv64(_A_SP + _EP_STOR_PNODES), bv64(_A_PNODES), 8)
    st.regions.extend([
        _reg("out", _A_OUT, _JW_SIZE, True),
        _reg("sp", _A_SP, _EP_STOR_SIZE, False),
        _reg("pnodes", _A_PNODES, _MAX_PNODES * 16, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_stor_proof_item",
    setup=_setup_write_stor_proof_item,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_emit_stor_proof_one(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_SR)
    st.regs[2] = bv64(_A_ADDR)
    st.regs[3] = bv64(_A_KEYS)
    st.regs[4] = bv64(_A_OUT)
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_DB), bv64(_A_DB), 8)
    st.mem = st.mem.store(bv64(_A_SR + _DB_SR_STOR_MPT), bv64(_A_SMPT), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("db", _A_DB, _DB_STATE_SIZE, False),
        _reg("sr", _A_SR, _DB_SR_SIZE, False),
        _reg("smpt", _A_SMPT, 5552, True),
        _reg("addr", _A_ADDR, 20, False),
        _reg("key", _A_KEYS, 32, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_emit_storage_proof_one",
    setup=_setup_emit_stor_proof_one,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INT, r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
    stack_limit=512,
))


def _setup_emit_stor_proofs(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_SR)
    st.regs[2] = bv64(_A_ADDR)
    st.regs[3] = bv64(_A_KEYS)
    st.regs[5] = bv64(_A_OUT)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("sr", _A_SR, _DB_SR_SIZE, False),
        _reg("addr", _A_ADDR, 20, False),
        _reg("keys", _A_KEYS, _MAX_KEYS * 32, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_emit_storage_proofs",
    setup=_setup_emit_stor_proofs,
    loops=(LoopInvariant(
        label=".Lesps_loop",
        invariant=lambda e, s: z3.And(
            s.regs[19] == bv64(_A_SRV),
            s.regs[20] == bv64(_A_SR),
            s.regs[21] == bv64(_A_ADDR),
            s.regs[22] == bv64(_A_KEYS),
            z3.ULE(s.regs[23], bv64(_MAX_KEYS)),
            s.regs[24] == bv64(_A_OUT),
            z3.ULE(s.regs[25], s.regs[23]),
            s.sp == e.sp - bv64(80),
            load_le(s.mem, e.sp - bv64(80), 8) == e.regs[29],
            load_le(s.mem, e.sp - bv64(72), 8) == e.regs[30],
            load_le(s.mem, e.sp - bv64(64), 8) == e.regs[19],
            load_le(s.mem, e.sp - bv64(56), 8) == e.regs[20],
            load_le(s.mem, e.sp - bv64(48), 8) == e.regs[21],
            load_le(s.mem, e.sp - bv64(40), 8) == e.regs[22],
            load_le(s.mem, e.sp - bv64(32), 8) == e.regs[23],
            load_le(s.mem, e.sp - bv64(24), 8) == e.regs[24],
            load_le(s.mem, e.sp - bv64(16), 8) == e.regs[25],
        ),
        variant=lambda e, s: s.regs[23] - s.regs[25],
        havoc_regs=tuple(range(0, 19)) + (25, 29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INT, r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
))


def _setup_handle_get_proof(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    db = z3.BitVec("hgp_db", 64)
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(4096)),
        z3.Or(db == bv64(0), db == bv64(_A_DB)),
    ])
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_DB), db, 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("db", _A_DB, _DB_STATE_SIZE, True),
        _reg("sr", _A_SR, _DB_SR_SIZE, False),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_handle_get_proof",
    setup=_setup_handle_get_proof,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP, r.regs[0] == _RPC_ERR_INT,
        r.regs[0] == _ETH_ERR_LIMIT, r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
    stack_limit=1024,
))


# =============================================================================
# Group D -- Phase 2 Extended Dispatcher (37)
# =============================================================================

def _setup_dispatch_ext2(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[2] = bv64(_A_PAR)
    st.regs[4] = bv64(_A_OUT)
    st.path_conds.extend([
        z3.UGE(st.regs[1], bv64(25)),
        z3.ULE(st.regs[1], bv64(28)),
        z3.ULE(st.regs[3], bv64(4096)),
    ])
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("params", _A_PAR, st.regs[3], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_dispatch_ext2",
    setup=_setup_dispatch_ext2,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP, r.regs[0] == _RPC_ERR_INT,
        r.regs[0] == _ETH_ERR_NF, r.regs[0] == _ETH_ERR_LIMIT, r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
))
