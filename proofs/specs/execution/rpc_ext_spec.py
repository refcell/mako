"""Formal Z3 specs for src/execution/rpc/ext.S (27 functions, 100% coverage).

Verifies extended Ethereum JSON-RPC 2.0 handlers (eth_syncing, eth_blobBaseFee,
eth_protocolVersion, net_listening, eth_getBlockTransactionCountByNumber,
eth_getBlockTransactionCountByHash, eth_getBlockReceipts, eth_feeHistory) and
the bounded JSON-RPC 2.0 single/batch request dispatch engine.
"""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    register_spec,
)

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)
_ERR_NOT_FOUND = bv64(-13)
_RPC_ERR_PARSE = bv64(-32700)
_RPC_ERR_INVR = bv64(-32600)
_RPC_ERR_MNF = bv64(-32601)
_RPC_ERR_INVP = bv64(-32602)
_RPC_ERR_INT = bv64(-32603)
_ETH_ERR_NF = bv64(-32001)
_ETH_ERR_LIMIT = bv64(-32005)
_ETH_ERR_REVERT = bv64(-32000)

_ETHS_SIZE = 320
_ETHS_BLOCKS = 16
_ETHS_RECEIPTS = 64
_ETHS_RCPT_CAP = 72
_ETHS_RCPT_LEN = 80
_ETHS_PRIO_FEE = 120

_ETH_BLK_SIZE = 832
_ETH_BLK_HASH = 720
_ETH_BLK_TX_COUNT = 800
_HDR_NUMBER = 8
_HDR_GAS_LIMIT = 16
_HDR_GAS_USED = 24
_HDR_BASE_FEE = 40

_ETH_RCPT_SIZE = 480
_ETH_RCPT_FLAGS = 120
_ETH_RCPT_BLK_HASH = 32

_JW_SIZE = 24
_JW_LEN = 16

_RPC_REQ_SIZE = 64
_RPC_REQ_METHOD_OFF = 0
_RPC_REQ_METHOD_LEN = 8
_RPC_REQ_PARAMS_OFF = 16
_RPC_REQ_PARAMS_LEN = 24
_RPC_REQ_ID_OFF = 32
_RPC_REQ_ID_LEN = 40
_RPC_REQ_FLAGS = 48

_TAG_SIZE = 16
_MAX_BLK = 16
_MAX_RCPT = 16
_MAX_FEE_HIST = 256
_MAX_REWARD_PCT = 16
_MAX_BATCH = 64

_A_SRV = 0x20000000
_A_PAR = 0x21000000
_A_OUT = 0x22000000
_A_TMP1 = 0x23000000
_A_TMP2 = 0x24000000
_A_TMP3 = 0x25000000
_A_TMP4 = 0x26000000
_A_BLKS = 0x28000000
_A_RCPTS = 0x29000000
_A_RODATA = 0x30000000

_RO_SYMS = (
    "mako_ethrpc_s_m_syncing",
    "mako_ethrpc_s_m_blob_bf",
    "mako_ethrpc_s_m_proto_ver",
    "mako_ethrpc_s_m_net_listen",
    "mako_ethrpc_s_m_blk_txc_num",
    "mako_ethrpc_s_m_blk_txc_hash",
    "mako_ethrpc_s_m_blk_rcpts",
    "mako_ethrpc_s_m_fee_hist",
    "mako_ethrpc_s_false",
    "mako_ethrpc_s_true",
    "mako_ethrpc_s_one_qty",
    "mako_ethrpc_s_proto_hex",
    "mako_ethrpc_s_null",
    "mako_ethrpc_s_fh_oldest",
    "mako_ethrpc_s_fh_bf",
    "mako_ethrpc_s_fh_ratio",
    "mako_ethrpc_s_fh_blob_bf",
    "mako_ethrpc_s_fh_blob_r",
    "mako_ethrpc_s_fh_reward",
    "mako_ethrpc_s_fh_end",
)


def _reg(name: str, base: int, size, writable: bool) -> MemRegion:
    sz = bv64(size) if isinstance(size, int) else size
    return MemRegion(name, bv64(base), sz, writable=writable)


def _add_rodata(st: SymState) -> None:
    st.regions.append(_reg("rodata", _A_RODATA, 0x2000, False))
    for i, sym in enumerate(_RO_SYMS):
        st.sym_addrs[sym] = bv64(_A_RODATA + i * 64)


def _saved_slots(e: SymState, s: SymState, frame_off: int, regs: tuple[int, ...]) -> list:
    base = e.sp - bv64(frame_off)
    return [
        load_le(s.mem, base + bv64(i * 8), 8) == e.regs[r]
        for i, r in enumerate(regs)
    ]


def _call_handler(
    st: SymState, target: str, obligations: list
) -> None:
    tag = f"{target}_{st.steps}"

    def _chk(addr, size, wr: bool) -> None:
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

    if target == "mako_ethrpc_slice_eq":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], st.regs[3], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"seq_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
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

    if target in ("mako_json_w_byte", "mako_json_w_hex_u64"):
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jwb_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_json_w_init":
        jw, buf, cap = st.regs[0], st.regs[1], st.regs[2]
        _chk(jw, bv64(_JW_SIZE), True)
        st.mem = st.mem.store(jw, buf, 8)
        st.mem = st.mem.store(jw + bv64(8), cap, 8)
        st.mem = st.mem.store(jw + bv64(_JW_LEN), bv64(0), 8)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_db_copy32":
        _chk(st.regs[0], bv64(32), True)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_b256_eq":
        _chk(st.regs[0], bv64(32), False)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"beq_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_param_open":
        pbuf, plen, curp = st.regs[0], st.regs[1], st.regs[2]
        _chk(pbuf, plen, False)
        _chk(curp, bv64(8), True)
        cur = z3.BitVec(f"po_c_{tag}", 64)
        st.path_conds.append(z3.ULE(cur, plen))
        st.mem = st.mem.store(curp, cur, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"po_r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_param_req":
        pbuf, plen, curp, offp, lenp = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        _chk(pbuf, plen, False)
        _chk(curp, bv64(8), True)
        _chk(offp, bv64(8), True)
        _chk(lenp, bv64(8), True)
        off = z3.BitVec(f"pr_o_{tag}", 64)
        ln = z3.BitVec(f"pr_l_{tag}", 64)
        cur = z3.BitVec(f"pr_c_{tag}", 64)
        st.path_conds.extend([
            z3.ULE(off, plen),
            z3.ULE(ln, plen - off),
            z3.ULE(cur, plen),
        ])
        st.mem = st.mem.store(curp, cur, 8)
        st.mem = st.mem.store(offp, off, 8)
        st.mem = st.mem.store(lenp, ln, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pr_r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_parse_block_tag":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(_TAG_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pbt_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_parse_b256_q":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(32), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pb2_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_resolve_block_tag":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(_TAG_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rbt_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, bv64(_MAX_BLK))))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_find_block_by_hash":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fbh_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, bv64(_MAX_BLK))))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_find_block_by_num":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fbn_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _ERR_NOT_FOUND, z3.ULT(rv, bv64(_MAX_BLK))))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_blk_tx_count":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"btc_{tag}", 64)
        return

    if target == "mako_ethrpc_copy_blk_hash":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[2], bv64(32), True)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_blk_fee_fields":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        for r in (2, 3, 4, 5):
            _chk(st.regs[r], bv64(8), True)
            v = z3.BitVec(f"bff_{r}_{tag}", 64)
            st.mem = st.mem.store(st.regs[r], v, 8)
        clobber_caller_saved(st, tag)
        return

    if target == "mako_ethrpc_resolve_blk_param":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], st.regs[2], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rbp_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == _ERR_NOT_FOUND, rv == _RPC_ERR_INVP, z3.ULT(rv, bv64(_MAX_BLK)))
        )
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_rcpt_scan_lim":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rsl_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(1024)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_rcpt_matches_blk":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[2], bv64(32), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rmb_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_receipt":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        _chk(st.regs[1], bv64(_ETH_RCPT_SIZE), False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wrc_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_rcpt_at":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[2], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wra_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_write_blk_rcpts":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], bv64(32), False)
        _chk(st.regs[2], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wbr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target in ("mako_dec_to_u64", "mako_exec_eng_parse_hex_u64_q", "mako_ethrpc_parse_u64_flex"):
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(8), True)
        val = z3.BitVec(f"u64_{tag}", 64)
        st.mem = st.mem.store(st.regs[2], val, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"u64r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID, rv == bv64(-2)))
        st.regs[0] = rv
        return

    if target == "mako_u128_div_u64_quot":
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"divq_{tag}", 64)
        st.regs[1] = bv64(0)
        return

    if target == "mako_u64_divmod10":
        remp = st.regs[1]
        _chk(remp, bv64(8), True)
        rem = z3.BitVec(f"dm10r_{tag}", 64)
        st.path_conds.append(z3.ULT(rem, bv64(10)))
        st.mem = st.mem.store(remp, rem, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.BitVec(f"dm10q_{tag}", 64)
        return

    if target == "mako_ethrpc_write_ratio_4dp":
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"wr4_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_json_arr_init":
        _chk(st.regs[0], st.regs[2], False)
        _chk(st.regs[3], bv64(8), True)
        cur = z3.BitVec(f"jai_c_{tag}", 64)
        st.path_conds.append(z3.ULE(cur, st.regs[2]))
        st.mem = st.mem.store(st.regs[3], cur, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jai_r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_json_arr_next":
        pbuf, plen, curp, offp, lenp = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        )
        _chk(pbuf, plen, False)
        _chk(curp, bv64(8), True)
        _chk(offp, bv64(8), True)
        _chk(lenp, bv64(8), True)
        off = z3.BitVec(f"jan_o_{tag}", 64)
        ln = z3.BitVec(f"jan_l_{tag}", 64)
        cur = z3.BitVec(f"jan_c_{tag}", 64)
        st.path_conds.extend([
            z3.ULE(off, plen),
            z3.ULE(ln, plen - off),
            z3.ULE(cur, plen),
        ])
        st.mem = st.mem.store(curp, cur, 8)
        st.mem = st.mem.store(offp, off, 8)
        st.mem = st.mem.store(lenp, ln, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"jan_r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1), rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_count_percentiles":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(8), True)
        cnt = z3.BitVec(f"cp_c_{tag}", 64)
        st.path_conds.append(z3.ULE(cnt, bv64(_MAX_REWARD_PCT)))
        st.mem = st.mem.store(st.regs[2], cnt, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"cp_r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_parse_opt_percentiles":
        _chk(st.regs[0], st.regs[1], False)
        _chk(st.regs[2], bv64(8), True)
        _chk(st.regs[3], bv64(8), True)
        _chk(st.regs[4], bv64(8), True)
        hr = z3.BitVec(f"pop_h_{tag}", 64)
        np = z3.BitVec(f"pop_n_{tag}", 64)
        st.path_conds.extend([
            z3.Or(hr == bv64(0), hr == bv64(1)),
            z3.ULE(np, bv64(_MAX_REWARD_PCT)),
        ])
        st.mem = st.mem.store(st.regs[3], hr, 8)
        st.mem = st.mem.store(st.regs[4], np, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"pop_r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP))
        st.regs[0] = rv
        return

    if target == "mako_eip1559_calc_base_fee":
        _chk(st.regs[5], bv64(8), True)
        nbf = z3.BitVec(f"nbf_{tag}", 64)
        st.mem = st.mem.store(st.regs[5], nbf, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"nbfr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_INVALID))
        st.regs[0] = rv
        return

    if target in (
        "mako_ethrpc_fh_write_basefees",
        "mako_ethrpc_fh_write_ratios",
        "mako_ethrpc_fh_write_blobs",
        "mako_ethrpc_fh_write_reward_row",
        "mako_ethrpc_fh_write_rewards",
        "mako_ethrpc_fh_emit_body",
    ):
        if target in ("mako_ethrpc_fh_write_basefees", "mako_ethrpc_fh_write_ratios",
                      "mako_ethrpc_fh_emit_body"):
            _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        jw_idx = {
            "mako_ethrpc_fh_write_basefees": 4,
            "mako_ethrpc_fh_write_ratios": 3,
            "mako_ethrpc_fh_write_blobs": 1,
            "mako_ethrpc_fh_write_reward_row": 2,
            "mako_ethrpc_fh_write_rewards": 3,
            "mako_ethrpc_fh_emit_body": 6,
        }[target]
        _chk(st.regs[jw_idx], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fhw_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_handle_ext_meta":
        _chk(st.regs[1], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"hem_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target in (
        "mako_ethrpc_handle_blk_txc_num",
        "mako_ethrpc_handle_blk_txc_hash",
        "mako_ethrpc_handle_get_blk_rcpts",
        "mako_ethrpc_handle_fee_history",
    ):
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[1], st.regs[2], False)
        _chk(st.regs[3], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"hxh_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_INVP, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_dispatch_ext2":
        _chk(st.regs[0], bv64(_ETHS_SIZE), False)
        _chk(st.regs[2], st.regs[3], False)
        _chk(st.regs[4], bv64(_JW_SIZE), True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"dx2_{tag}", 64)
        st.path_conds.append(z3.Or(
            rv == _OK, rv == _RPC_ERR_INVP, rv == _RPC_ERR_INT,
            rv == _ETH_ERR_NF, rv == _ETH_ERR_LIMIT, rv == _ERR_BOUNDS,
        ))
        st.regs[0] = rv
        return

    if target == "mako_rpc_parse_req":
        buf, off, blen, req = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        _chk(buf, blen, False)
        _chk(req, bv64(_RPC_REQ_SIZE), True)
        mo = z3.BitVec(f"mo_{tag}", 64)
        ml = z3.BitVec(f"ml_{tag}", 64)
        io = z3.BitVec(f"io_{tag}", 64)
        il = z3.BitVec(f"il_{tag}", 64)
        fl = z3.BitVec(f"fl_{tag}", 64)
        st.path_conds.extend([
            z3.ULE(mo, blen),
            z3.ULE(ml, blen - mo),
            z3.ULE(io, blen),
            z3.ULE(il, blen - io),
        ])
        st.mem = st.mem.store(req + bv64(_RPC_REQ_FLAGS), fl, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_METHOD_OFF), mo, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_METHOD_LEN), ml, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_ID_OFF), io, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_ID_LEN), il, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rpr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _RPC_ERR_PARSE, rv == _RPC_ERR_INVR))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_route_method":
        _chk(st.regs[0], st.regs[1], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rtm_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(24)))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_dispatch":
        _chk(st.regs[0], bv64(_ETHS_SIZE), True)
        _chk(st.regs[2], st.regs[3], False)
        _chk(st.regs[4], bv64(_RPC_REQ_SIZE), False)
        _chk(st.regs[5], bv64(_JW_SIZE), True)
        wlen = z3.BitVec(f"dspl_{tag}", 64)
        wcap = load_le(st.mem, st.regs[5] + bv64(8), 8)
        st.path_conds.append(z3.ULE(wlen, wcap))
        st.mem = st.mem.store(st.regs[5] + bv64(_JW_LEN), wlen, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"dspr_{tag}", 64)
        st.path_conds.append(
            z3.Or(rv == _OK, rv == _RPC_ERR_MNF, rv == _RPC_ERR_INVP,
                  rv == _ETH_ERR_REVERT, rv == _ERR_BOUNDS)
        )
        st.regs[0] = rv
        return

    if target in ("mako_rpc_write_result", "mako_rpc_write_error"):
        _chk(st.regs[0], bv64(_JW_SIZE), True)
        if target == "mako_rpc_write_result":
            _chk(st.regs[3], st.regs[4], False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"rwr_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    if target == "mako_json_skip_ws":
        buf, off, blen = st.regs[0], st.regs[1], st.regs[2]
        _chk(buf, blen, False)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ws_{tag}", 64)
        st.path_conds.append(z3.ULE(rv, blen))
        st.regs[0] = rv
        return

    if target == "mako_rpc_batch_next":
        buf, pos, blen, ioffp, ilenp, nposp = (
            st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[5]
        )
        _chk(buf, blen, False)
        _chk(ioffp, bv64(8), True)
        _chk(ilenp, bv64(8), True)
        _chk(nposp, bv64(8), True)
        ioff = z3.BitVec(f"bn_o_{tag}", 64)
        ilen = z3.BitVec(f"bn_l_{tag}", 64)
        npos = z3.BitVec(f"bn_n_{tag}", 64)
        st.path_conds.extend([
            z3.ULE(ioff, blen),
            z3.ULE(ilen, blen - ioff),
            z3.ULE(npos, blen),
        ])
        st.mem = st.mem.store(ioffp, ioff, 8)
        st.mem = st.mem.store(ilenp, ilen, 8)
        st.mem = st.mem.store(nposp, npos, 8)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"bn_r_{tag}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1), rv == _RPC_ERR_PARSE))
        st.regs[0] = rv
        return

    if target == "mako_ethrpc_handle_one":
        _chk(st.regs[0], bv64(_ETHS_SIZE), True)
        _chk(st.regs[1], st.regs[2], False)
        _chk(st.regs[3], bv64(_JW_SIZE), True)
        _chk(st.regs[4], st.regs[5], True)
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ho_{tag}", 64)
        st.path_conds.append(z3.Or(rv == _OK, rv == _ERR_BOUNDS))
        st.regs[0] = rv
        return

    raise AssertionError(f"unexpected call target in rpc_ext_spec: {target}")


# =============================================================================
# Group A -- Extended Router & Metadata Handlers
# =============================================================================

def _setup_route_ext(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_PAR)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(256)))
    st.regions.append(_reg("name", _A_PAR, st.regs[1], False))


register_spec(ProofSpec(
    name="mako_ethrpc_route_ext",
    setup=_setup_route_ext,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(0),
        z3.And(z3.UGE(r.regs[0], bv64(17)), z3.ULE(r.regs[0], bv64(24))),
    ),
    call_handler=_call_handler,
))


def _setup_ext_meta(st: SymState) -> None:
    _add_rodata(st)
    st.path_conds.extend([
        z3.UGE(st.regs[0], bv64(17)),
        z3.ULE(st.regs[0], bv64(20)),
    ])
    st.regs[1] = bv64(_A_OUT)
    st.regions.append(_reg("out", _A_OUT, _JW_SIZE, True))


register_spec(ProofSpec(
    name="mako_ethrpc_handle_ext_meta",
    setup=_setup_ext_meta,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


# =============================================================================
# Group B -- Block Field Helpers & Block Tx-Count / Receipts Handlers
# =============================================================================

def _setup_blk_access(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.path_conds.append(z3.ULT(st.regs[1], bv64(_MAX_BLK)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_BLOCKS), bv64(_A_BLKS), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("blks", _A_BLKS, _MAX_BLK * _ETH_BLK_SIZE, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_blk_tx_count",
    setup=_setup_blk_access,
    postcond=lambda e, r: r.regs[0] == load_le(
        e.mem, bv64(_A_BLKS) + e.regs[1] * bv64(_ETH_BLK_SIZE) + bv64(_ETH_BLK_TX_COUNT), 8
    ),
    call_handler=_call_handler,
))


def _setup_copy_blk_hash(st: SymState) -> None:
    _setup_blk_access(st)
    st.regs[2] = bv64(_A_OUT)
    st.regions.append(_reg("out", _A_OUT, 32, True))


register_spec(ProofSpec(
    name="mako_ethrpc_copy_blk_hash",
    setup=_setup_copy_blk_hash,
    postcond=lambda e, r: z3.BoolVal(True),
    call_handler=_call_handler,
))


def _setup_blk_fee_fields(st: SymState) -> None:
    _setup_blk_access(st)
    st.regs[2] = bv64(_A_TMP1)
    st.regs[3] = bv64(_A_TMP2)
    st.regs[4] = bv64(_A_TMP3)
    st.regs[5] = bv64(_A_TMP4)
    st.regions.extend([
        _reg("o_num", _A_TMP1, 8, True),
        _reg("o_bf", _A_TMP2, 8, True),
        _reg("o_gu", _A_TMP3, 8, True),
        _reg("o_gl", _A_TMP4, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_blk_fee_fields",
    setup=_setup_blk_fee_fields,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, bv64(_A_TMP1), 8) == load_le(
            e.mem, bv64(_A_BLKS) + e.regs[1] * bv64(_ETH_BLK_SIZE) + bv64(_HDR_NUMBER), 8
        ),
        load_le(r.mem, bv64(_A_TMP2), 8) == load_le(
            e.mem, bv64(_A_BLKS) + e.regs[1] * bv64(_ETH_BLK_SIZE) + bv64(_HDR_BASE_FEE), 8
        ),
        load_le(r.mem, bv64(_A_TMP3), 8) == load_le(
            e.mem, bv64(_A_BLKS) + e.regs[1] * bv64(_ETH_BLK_SIZE) + bv64(_HDR_GAS_USED), 8
        ),
        load_le(r.mem, bv64(_A_TMP4), 8) == load_le(
            e.mem, bv64(_A_BLKS) + e.regs[1] * bv64(_ETH_BLK_SIZE) + bv64(_HDR_GAS_LIMIT), 8
        ),
    ),
    call_handler=_call_handler,
))


def _setup_param_hdlr(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(4096)))
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("params", _A_PAR, st.regs[2], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


for _fn in (
    "mako_ethrpc_handle_blk_txc_num",
    "mako_ethrpc_handle_blk_txc_hash",
    "mako_ethrpc_handle_get_blk_rcpts",
    "mako_ethrpc_handle_fee_history",
):
    register_spec(ProofSpec(
        name=_fn,
        setup=_setup_param_hdlr,
        postcond=lambda e, r: z3.Or(
            r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP, r.regs[0] == _ERR_BOUNDS
        ),
        call_handler=_call_handler,
    ))


def _setup_resolve_blk_param(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.path_conds.append(z3.ULE(st.regs[2], bv64(256)))
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("tok", _A_PAR, st.regs[2], False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_resolve_blk_param",
    setup=_setup_resolve_blk_param,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _ERR_NOT_FOUND,
        r.regs[0] == _RPC_ERR_INVP,
        z3.ULT(r.regs[0], bv64(_MAX_BLK)),
    ),
    call_handler=_call_handler,
))


def _setup_rcpt_matches(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[2] = bv64(_A_TMP1)
    st.path_conds.append(z3.ULT(st.regs[1], bv64(_MAX_RCPT)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_RECEIPTS), bv64(_A_RCPTS), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("rcpts", _A_RCPTS, _MAX_RCPT * _ETH_RCPT_SIZE, False),
        _reg("bhash", _A_TMP1, 32, False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_rcpt_matches_blk",
    setup=_setup_rcpt_matches,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
    call_handler=_call_handler,
))


def _setup_write_rcpt_at(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[2] = bv64(_A_OUT)
    st.path_conds.append(z3.ULT(st.regs[1], bv64(_MAX_RCPT)))
    st.mem = st.mem.store(bv64(_A_SRV + _ETHS_RECEIPTS), bv64(_A_RCPTS), 8)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("rcpts", _A_RCPTS, _MAX_RCPT * _ETH_RCPT_SIZE, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_rcpt_at",
    setup=_setup_write_rcpt_at,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_rcpt_scan_lim(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regions.append(_reg("srv", _A_SRV, _ETHS_SIZE, False))


register_spec(ProofSpec(
    name="mako_ethrpc_rcpt_scan_lim",
    setup=_setup_rcpt_scan_lim,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(1024)),
    call_handler=_call_handler,
))


def _setup_write_blk_rcpts(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_TMP1)
    st.regs[2] = bv64(_A_OUT)
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("bhash", _A_TMP1, 32, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_blk_rcpts",
    setup=_setup_write_blk_rcpts,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
    loops=(
        LoopInvariant(
            label=".Lwbr_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(64),
                s.regs[19] == bv64(_A_SRV),
                s.regs[20] == bv64(_A_TMP1),
                s.regs[21] == bv64(_A_OUT),
                z3.ULE(s.regs[22], bv64(1024)),
                z3.ULE(s.regs[23], s.regs[22]),
                *_saved_slots(e, s, 64, (29, 30, 19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, s: s.regs[22] - s.regs[23],
            havoc_regs=tuple(range(25)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# =============================================================================
# Group C -- EIP-1559 + EIP-4844 eth_feeHistory Helpers
# =============================================================================

def _setup_parse_u64_flex(st: SymState) -> None:
    st.regs[0] = bv64(_A_PAR)
    st.regs[2] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(64)))
    st.regions.extend([
        _reg("tok", _A_PAR, st.regs[1], False),
        _reg("out", _A_OUT, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_u64_flex",
    setup=_setup_parse_u64_flex,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_INVALID),
    call_handler=_call_handler,
))


def _setup_write_ratio_4dp(st: SymState) -> None:
    st.regs[0] = bv64(_A_OUT)
    st.regions.append(_reg("out", _A_OUT, _JW_SIZE, True))


register_spec(ProofSpec(
    name="mako_ethrpc_write_ratio_4dp",
    setup=_setup_write_ratio_4dp,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_count_percentiles(st: SymState) -> None:
    st.regs[0] = bv64(_A_PAR)
    st.regs[2] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(1024)))
    st.regions.extend([
        _reg("tok", _A_PAR, st.regs[1], False),
        _reg("cnt", _A_OUT, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_count_percentiles",
    setup=_setup_count_percentiles,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _RPC_ERR_INVP,
        z3.And(
            r.regs[0] == _OK,
            z3.ULE(load_le(r.mem, bv64(_A_OUT), 8), bv64(_MAX_REWARD_PCT)),
        ),
    ),
    call_handler=_call_handler,
    loops=(
        LoopInvariant(
            label=".Lcp_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(96),
                s.regs[19] == bv64(_A_PAR),
                s.regs[20] == e.regs[1],
                s.regs[21] == bv64(_A_OUT),
                z3.ULE(s.regs[22], bv64(_MAX_REWARD_PCT)),
                *_saved_slots(e, s, 64, (29, 30, 19, 20, 21, 22)),
            ),
            variant=lambda e, s: bv64(_MAX_REWARD_PCT) - s.regs[22],
            havoc_regs=tuple(range(23)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_fh_write_basefees(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[4] = bv64(_A_OUT)
    st.path_conds.extend([
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(_MAX_FEE_HIST)),
        z3.ULT(st.regs[3], bv64(_MAX_BLK)),
    ])
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_fh_write_basefees",
    setup=_setup_fh_write_basefees,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfhb_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(128),
                s.regs[19] == bv64(_A_SRV),
                s.regs[20] == e.regs[1],
                s.regs[21] == e.regs[2],
                s.regs[22] == e.regs[3],
                s.regs[23] == bv64(_A_OUT),
                z3.ULE(s.regs[24], s.regs[21]),
                *_saved_slots(e, s, 80, (29, 30, 19, 20, 21, 22, 23, 24)),
            ),
            variant=lambda e, s: s.regs[21] - s.regs[24],
            havoc_regs=tuple(range(25)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_fh_write_ratios(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[3] = bv64(_A_OUT)
    st.path_conds.extend([
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(_MAX_FEE_HIST)),
    ])
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_fh_write_ratios",
    setup=_setup_fh_write_ratios,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfhr_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(112),
                s.regs[19] == bv64(_A_SRV),
                s.regs[20] == e.regs[1],
                s.regs[21] == e.regs[2],
                s.regs[22] == bv64(_A_OUT),
                z3.ULE(s.regs[23], s.regs[21]),
                *_saved_slots(e, s, 80, (29, 30, 19, 20, 21, 22, 23)),
            ),
            variant=lambda e, s: s.regs[21] - s.regs[23],
            havoc_regs=tuple(range(24)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_fh_write_blobs(st: SymState) -> None:
    _add_rodata(st)
    st.regs[1] = bv64(_A_OUT)
    st.path_conds.extend([
        z3.UGE(st.regs[0], bv64(1)),
        z3.ULE(st.regs[0], bv64(_MAX_FEE_HIST)),
    ])
    st.regions.append(_reg("out", _A_OUT, _JW_SIZE, True))


register_spec(ProofSpec(
    name="mako_ethrpc_fh_write_blobs",
    setup=_setup_fh_write_blobs,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfbl_bf_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(48),
                s.regs[19] == e.regs[0],
                s.regs[20] == bv64(_A_OUT),
                s.regs[22] == e.regs[0] + bv64(1),
                z3.ULE(s.regs[21], s.regs[22]),
                *_saved_slots(e, s, 48, (29, 30, 19, 20, 21, 22)),
            ),
            variant=lambda e, s: s.regs[22] - s.regs[21],
            havoc_regs=tuple(range(23)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
        LoopInvariant(
            label=".Lfbl_r_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(48),
                s.regs[19] == e.regs[0],
                s.regs[20] == bv64(_A_OUT),
                z3.ULE(s.regs[21], s.regs[19]),
                *_saved_slots(e, s, 48, (29, 30, 19, 20, 21, 22)),
            ),
            variant=lambda e, s: s.regs[19] - s.regs[21],
            havoc_regs=tuple(range(23)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_fh_write_reward_row(st: SymState) -> None:
    st.regs[2] = bv64(_A_OUT)
    st.path_conds.append(z3.ULE(st.regs[0], bv64(_MAX_REWARD_PCT)))
    st.regions.append(_reg("out", _A_OUT, _JW_SIZE, True))


register_spec(ProofSpec(
    name="mako_ethrpc_fh_write_reward_row",
    setup=_setup_fh_write_reward_row,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfrr_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(48),
                s.regs[19] == e.regs[0],
                s.regs[20] == e.regs[1],
                s.regs[21] == bv64(_A_OUT),
                z3.ULE(s.regs[22], s.regs[19]),
                *_saved_slots(e, s, 48, (29, 30, 19, 20, 21, 22)),
            ),
            variant=lambda e, s: s.regs[19] - s.regs[22],
            havoc_regs=tuple(range(23)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_fh_write_rewards(st: SymState) -> None:
    _add_rodata(st)
    st.regs[3] = bv64(_A_OUT)
    st.path_conds.extend([
        z3.UGE(st.regs[0], bv64(1)),
        z3.ULE(st.regs[0], bv64(_MAX_FEE_HIST)),
        z3.ULE(st.regs[1], bv64(_MAX_REWARD_PCT)),
    ])
    st.regions.append(_reg("out", _A_OUT, _JW_SIZE, True))


register_spec(ProofSpec(
    name="mako_ethrpc_fh_write_rewards",
    setup=_setup_fh_write_rewards,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
    loops=(
        LoopInvariant(
            label=".Lfrw_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(64),
                s.regs[19] == e.regs[0],
                s.regs[20] == e.regs[1],
                s.regs[21] == e.regs[2],
                s.regs[22] == bv64(_A_OUT),
                z3.ULE(s.regs[23], s.regs[19]),
                *_saved_slots(e, s, 64, (29, 30, 19, 20, 21, 22, 23)),
            ),
            variant=lambda e, s: s.regs[19] - s.regs[23],
            havoc_regs=tuple(range(24)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


def _setup_fh_emit_body(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_SRV)
    st.regs[6] = bv64(_A_OUT)
    st.path_conds.extend([
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(_MAX_FEE_HIST)),
        z3.ULT(st.regs[3], bv64(_MAX_BLK)),
        z3.ULE(st.regs[5], bv64(_MAX_REWARD_PCT)),
    ])
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_fh_emit_body",
    setup=_setup_fh_emit_body,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


def _setup_parse_opt_pct(st: SymState) -> None:
    _add_rodata(st)
    st.regs[0] = bv64(_A_PAR)
    st.regs[2] = bv64(_A_TMP1)
    st.regs[3] = bv64(_A_TMP2)
    st.regs[4] = bv64(_A_TMP3)
    st.path_conds.append(z3.ULE(st.regs[1], bv64(4096)))
    st.regions.extend([
        _reg("params", _A_PAR, st.regs[1], False),
        _reg("cur", _A_TMP1, 8, True),
        _reg("has_r", _A_TMP2, 8, True),
        _reg("n_pct", _A_TMP3, 8, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_opt_percentiles",
    setup=_setup_parse_opt_pct,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP),
    call_handler=_call_handler,
))


# =============================================================================
# Group D -- Extended Dispatcher & JSON-RPC 2.0 Single / Batch Engine
# =============================================================================

def _setup_dispatch_ext(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[2] = bv64(_A_PAR)
    st.regs[4] = bv64(_A_OUT)
    st.path_conds.extend([
        z3.UGE(st.regs[1], bv64(17)),
        z3.ULE(st.regs[1], bv64(28)),
        z3.ULE(st.regs[3], bv64(4096)),
    ])
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, False),
        _reg("params", _A_PAR, st.regs[3], False),
        _reg("out", _A_OUT, _JW_SIZE, True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_dispatch_ext",
    setup=_setup_dispatch_ext,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == _OK, r.regs[0] == _RPC_ERR_INVP, r.regs[0] == _RPC_ERR_INT,
        r.regs[0] == _ETH_ERR_NF, r.regs[0] == _ETH_ERR_LIMIT, r.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_call_handler,
))


def _setup_handle_one_or_batch(st: SymState) -> None:
    st.regs[0] = bv64(_A_SRV)
    st.regs[1] = bv64(_A_PAR)
    st.regs[3] = bv64(_A_OUT)
    st.regs[4] = bv64(_A_TMP1)
    st.path_conds.extend([
        z3.ULE(st.regs[2], bv64(4096)),
        z3.ULE(st.regs[5], bv64(4096)),
    ])
    st.regions.extend([
        _reg("srv", _A_SRV, _ETHS_SIZE, True),
        _reg("req", _A_PAR, st.regs[2], False),
        _reg("resp_w", _A_OUT, _JW_SIZE, True),
        _reg("tmp", _A_TMP1, st.regs[5], True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_handle_one",
    setup=_setup_handle_one_or_batch,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
))


register_spec(ProofSpec(
    name="mako_ethrpc_handle_batch",
    setup=_setup_handle_one_or_batch,
    postcond=lambda e, r: z3.Or(r.regs[0] == _OK, r.regs[0] == _ERR_BOUNDS),
    call_handler=_call_handler,
    loops=(
        LoopInvariant(
            label=".Lhb_loop",
            invariant=lambda e, s: z3.And(
                s.sp == e.sp - bv64(128),
                s.regs[19] == bv64(_A_SRV),
                s.regs[20] == bv64(_A_PAR),
                s.regs[21] == e.regs[2],
                s.regs[22] == bv64(_A_OUT),
                s.regs[23] == bv64(_A_TMP1),
                s.regs[24] == e.regs[5],
                z3.ULE(s.regs[25], s.regs[21]),
                z3.ULE(s.regs[26], bv64(_MAX_BATCH)),
                *_saved_slots(e, s, 96, (29, 30, 19, 20, 21, 22, 23, 24, 25, 26, 27)),
            ),
            variant=lambda e, s: bv64(_MAX_BATCH) - s.regs[26],
            havoc_regs=tuple(range(28)) + (29, 30),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))
