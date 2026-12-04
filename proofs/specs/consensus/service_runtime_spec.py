"""Formal verification specs for src/consensus/service/runtime.S (29 functions).

Covers:
  Part 1 (11 fns): Engine HTTP/JWT Transport & TaskQueue Executor over IoVtable
  Part 2 (10 fns): Bounded L1OriginSelector Prefetch Cache & PrefetchedChainProvider
  Part 3 ( 8 fns): Unified Standalone ConsensusNode Driver
"""
from __future__ import annotations

import z3
from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

# ---------------------------------------------------------------------------
# Canonical ABI / layout constants matching include/mako/errno.inc & consensus.inc
# ---------------------------------------------------------------------------
MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_BOUNDS = -4
MAKO_ERR_IO = -12
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_CRYPTO = -15

MAKO_ENG_STATUS_VALID = 0
MAKO_ENG_STATUS_INVALID = 1
MAKO_ENG_STATUS_SYNCING = 2
MAKO_ENG_STATUS_ACCEPTED = 3
MAKO_ENG_STATUS_INVALID_HASH = 4

MAKO_ENGX_OUT_OK = 0
MAKO_ENGX_OUT_RETRY = 1
MAKO_ENGX_OUT_DEFER = 2
MAKO_ENGX_OUT_FLUSH = 3
MAKO_ENGX_OUT_RESET = 4
MAKO_ENGX_OUT_CRIT = 5

MAKO_ETQ_EXEC_IDLE = 0
MAKO_ETQ_EXEC_DONE = 1
MAKO_ETQ_EXEC_RESET = 2
MAKO_ETQ_EXEC_RETRY = 3

MAKO_ETASK_FINALIZE = 1
MAKO_ETASK_CONSOLIDATE = 2
MAKO_ETASK_INSERT_UNSAFE = 3
MAKO_ETASK_BUILD = 4
MAKO_ETASK_RESET = 5

MAKO_ESEV_FLUSH = 2

ENGX_IO = 0
ENGX_HANDLE = 8
ENGX_HCFG = 16
EHTTP_HOST_PTR = 0
EHTTP_HOST_LEN = 8
EHTTP_SECRET_PTR = 16
EHTTP_NOW_SECS = 24
EHTTP_REQ_ID = 32
EHTTP_SCRATCH_PTR = 40
EHTTP_SCRATCH_CAP = 48
ENGX_TX_BUF = 72
ENGX_TX_CAP = 80
ENGX_RX_BUF = 88
ENGX_RX_CAP = 96
ENGX_REQS_SENT = 104
ENGX_REQS_OK = 112
ENGX_REQS_ERR = 120
ENGX_SIZE = 128

RPC_RESP_RESULT_OFF = 16
RPC_RESP_RESULT_LEN = 24
RPC_RESP_FLAGS = 56
RPC_RESP_FLAG_OK = 1

ETASK_KIND = 0
ETASK_ARG0 = 16
ETQ_LEN = 0
ETQ_RESET_COUNT = 24
ETQ_SIZE = 4128

ENG_UNSAFE_HEAD = 0
ENG_SAFE_HEAD = 256
ENG_NEED_RESET = 536
ENG_SIZE = 576
ENGF_STATUS = 0
ENGST_STATUS = 0
ENGF_HAS_PAYLOAD_ID = 64
ENGF_PAYLOAD_ID = 72
ENGATTR_TIMESTAMP = 0
ENGATTR_SIZE = 144
ENGP_SIZE = 624
FCU_SIZE = 96
RCFG_SIZE = 320
BINFO_HASH = 0
BINFO_PARENT_HASH = 32
BINFO_NUMBER = 64
BINFO_TIMESTAMP = 72
BINFO_SIZE = 80
L2BINFO_NUMBER = 64
L2BINFO_TIMESTAMP = 72
L2BINFO_L1_HASH = 80
L2BINFO_SIZE = 128
SYNC_SIZE = 912

MAKO_OSEL_IDLE = 0
MAKO_OSEL_INFLIGHT = 1
MAKO_OSEL_READY = 2
MAKO_OSEL_ERR_NOT_ENOUGH_DATA = -111
MAKO_OSEL_ERR_ORPHANED = -112
OSEL_HAS_CURRENT = 0
OSEL_NEXT_STATE = 8
OSEL_HAS_VIEW = 16
OSEL_NEXT_HAS_RCPTS = 24
OSEL_BUF_HITS = 32
OSEL_BUF_MISSES = 40
OSEL_ORPHAN_COUNT = 48
OSEL_ADVANCE_COUNT = 56
OSEL_VIEW_HASH = 64
OSEL_READY_VIEW = 96
OSEL_INFLIGHT_PARENT = 128
OSEL_CURRENT = 160
OSEL_NEXT = 240
OSEL_SIZE = 320

MAKO_SDRV_F_RUNNING = 1
MAKO_SDRV_F_STOP_REQ = 2
MAKO_SDRV_F_STANDALONE = 4
SDRV_NODE = 0
SDRV_COND = 8
SDRV_ETQ = 16
SDRV_ENGX = 24
SDRV_OSEL = 32
SDRV_L1W = 40
SDRV_L1C = 48
SDRV_L2C = 56
SDRV_EXT_RPC = 64
SDRV_FLAGS = 72
SDRV_TICKS = 80
SDRV_TASKS_EXEC = 88
SDRV_BLOCKS_BUILT = 96
SDRV_L1_REORGS = 104
SDRV_LAST_ACT = 112
SDRV_LAST_ERR = 120
SDRV_SNAPSHOT_ORIGIN = 128
SDRV_BOUNDARY_SEQ = 208
SDRV_LAST_TICK_NS = 216
SDRV_SIZE = 224

CNODE_CFG = 0
CNODE_IO = 8
CNODE_HEAD_L1 = 128
CNODE_ENG = 784
CNODE_SEQ = 1360
CNODE_SIZE = 38576
COND_SEAL_STATE = 112
COND_SIZE = 192
L1W_HEAD_L1 = 64
L1W_SAFE_L1 = 144
L1W_FINALIZED_L1 = 224
L1W_SIZE = 2944
L1C_SIZE = 3616
L2C_SIZE = 8736
OPRPC_EXT_SIZE = 104

MAKO_L1W_DUP = 0
MAKO_L1W_ADVANCED = 1
MAKO_L1W_REORG = 2
MAKO_CNODE_ACT_NONE = 0
MAKO_CNODE_ACT_RESET = 1
MAKO_CNODE_ACT_SEQ_BUILD = 2
MAKO_FORK_DENIM = 10


def _pin_stack(st: SymState) -> None:
    st.path_conds.append(z3.UGE(st.stack_top - bv64(st.stack_limit), bv64(0x80000000)))
    st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))


def _ret_sym(st: SymState, tag: str) -> z3.BitVecRef:
    sym = z3.BitVec(f"{tag}_{st.pc}", 64)
    clobber_caller_saved(st, tag)
    st.regs[0] = sym
    return sym


# ===========================================================================
# Part 1: Engine HTTP/JWT Transport & TaskQueue Executor over IoVtable (11 fns)
# ===========================================================================

# 1. mako_engx_ns_to_sec
register_spec(ProofSpec(
    name="mako_engx_ns_to_sec",
    postcond=lambda entry, st: st.regs[0] == z3.UDiv(entry.regs[0], bv64(1_000_000_000)),
))


# 2. mako_engx_classify_err
def _post_classify(entry: SymState, st: SymState) -> z3.BoolRef:
    rc, es = entry.regs[0], entry.regs[1]
    expected = z3.If(
        rc == bv64(MAKO_ERR_CRYPTO), bv64(MAKO_ENGX_OUT_CRIT),
        z3.If(
            rc == bv64(MAKO_ERR_IO), bv64(MAKO_ENGX_OUT_RETRY),
            z3.If(
                rc < bv64(0), bv64(MAKO_ENGX_OUT_FLUSH),
                z3.If(
                    es == bv64(MAKO_ENG_STATUS_SYNCING), bv64(MAKO_ENGX_OUT_DEFER),
                    z3.If(
                        z3.Or(es == bv64(MAKO_ENG_STATUS_INVALID),
                              es == bv64(MAKO_ENG_STATUS_INVALID_HASH)),
                        bv64(MAKO_ENGX_OUT_RESET),
                        bv64(MAKO_ENGX_OUT_OK),
                    ),
                ),
            ),
        ),
    )
    return st.regs[0] == expected


register_spec(ProofSpec(
    name="mako_engx_classify_err",
    postcond=_post_classify,
))


# 3. mako_engx_init
def _setup_engx_init(st: SymState) -> None:
    _pin_stack(st)
    base = bv64(0x10000000)
    st.regs[0] = base
    st.regions.append(MemRegion("engx", base, ENGX_SIZE, writable=True))


def _post_engx_init(entry: SymState, st: SymState) -> z3.BoolRef:
    b = entry.regs[0]
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, b + bv64(ENGX_IO), 8) == entry.regs[1],
        load_le(st.mem, b + bv64(ENGX_HANDLE), 8) == entry.regs[2],
        load_le(st.mem, b + bv64(ENGX_HCFG + EHTTP_HOST_PTR), 8) == entry.regs[3],
        load_le(st.mem, b + bv64(ENGX_HCFG + EHTTP_HOST_LEN), 8) == entry.regs[4],
        load_le(st.mem, b + bv64(ENGX_HCFG + EHTTP_SECRET_PTR), 8) == entry.regs[5],
        load_le(st.mem, b + bv64(ENGX_HCFG + EHTTP_NOW_SECS), 8) == bv64(0),
        load_le(st.mem, b + bv64(ENGX_HCFG + EHTTP_REQ_ID), 8) == bv64(1),
        load_le(st.mem, b + bv64(ENGX_REQS_SENT), 8) == bv64(0),
        load_le(st.mem, b + bv64(ENGX_REQS_OK), 8) == bv64(0),
        load_le(st.mem, b + bv64(ENGX_REQS_ERR), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_engx_init",
    setup=_setup_engx_init,
    postcond=_post_engx_init,
))


# 4. mako_engx_bind_bufs
def _post_engx_bind(entry: SymState, st: SymState) -> z3.BoolRef:
    b = entry.regs[0]
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, b + bv64(ENGX_TX_BUF), 8) == entry.regs[1],
        load_le(st.mem, b + bv64(ENGX_TX_CAP), 8) == entry.regs[2],
        load_le(st.mem, b + bv64(ENGX_RX_BUF), 8) == entry.regs[3],
        load_le(st.mem, b + bv64(ENGX_RX_CAP), 8) == entry.regs[4],
        load_le(st.mem, b + bv64(ENGX_HCFG + EHTTP_SCRATCH_PTR), 8) == entry.regs[5],
        load_le(st.mem, b + bv64(ENGX_HCFG + EHTTP_SCRATCH_CAP), 8) == entry.regs[6],
    )


register_spec(ProofSpec(
    name="mako_engx_bind_bufs",
    setup=_setup_engx_init,
    postcond=_post_engx_bind,
))


# 5. mako_engx_http_roundtrip
_RT_SEND = z3.BitVec("rt_send", 64)
_RT_RECV = z3.BitVec("rt_recv", 64)
_RT_PARSE_RC = z3.BitVec("rt_parse_rc", 64)
_RT_STATUS = z3.BitVec("rt_status", 64)
_RT_BOFF = z3.BitVec("rt_boff", 64)
_RT_BLEN = z3.BitVec("rt_blen", 64)


def _setup_roundtrip(st: SymState) -> None:
    _pin_stack(st)
    x_b, off_b, len_b = bv64(0x10000000), bv64(0x20000000), bv64(0x20001000)
    st.regs[0], st.regs[2], st.regs[3] = x_b, off_b, len_b
    st.regions.extend([
        MemRegion("engx", x_b, ENGX_SIZE, writable=True),
        MemRegion("out_off", off_b, 8, writable=True),
        MemRegion("out_len", len_b, 8, writable=True),
    ])


def _ch_roundtrip(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_io_net_send":
        clobber_caller_saved(st, "ns")
        st.regs[0] = _RT_SEND
    elif target == "mako_io_net_recv":
        clobber_caller_saved(st, "nr")
        st.regs[0] = _RT_RECV
    elif target == "mako_http_parse_response":
        s_ptr, o_ptr, l_ptr = st.regs[2], st.regs[3], st.regs[4]
        clobber_caller_saved(st, "hp")
        st.mem = st.mem.store(s_ptr, _RT_STATUS, 8)
        st.mem = st.mem.store(o_ptr, _RT_BOFF, 8)
        st.mem = st.mem.store(l_ptr, _RT_BLEN, 8)
        st.regs[0] = _RT_PARSE_RC
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_roundtrip(entry: SymState, st: SymState) -> z3.BoolRef:
    x_b = entry.regs[0]
    req_len = entry.regs[1]
    tx_cap = load_le(entry.mem, x_b + bv64(ENGX_TX_CAP), 8)
    rx_cap = load_le(entry.mem, x_b + bv64(ENGX_RX_CAP), 8)
    ok_bounds = z3.And(z3.ULE(req_len, tx_cap), rx_cap != bv64(0))
    ok_send = _RT_SEND == req_len
    ok_recv = z3.And(z3.Extract(63, 63, _RT_RECV) == z3.BitVecVal(0, 1),
                     _RT_RECV != bv64(0), z3.ULE(_RT_RECV, rx_cap))
    ok_parse = _RT_PARSE_RC == bv64(0)
    is_auth = z3.Or(_RT_STATUS == bv64(401), _RT_STATUS == bv64(403))
    ok_200 = _RT_STATUS == bv64(200)
    ok_slice = z3.And(z3.ULE(_RT_BOFF, _RT_RECV), z3.ULE(_RT_BLEN, _RT_RECV - _RT_BOFF))
    all_ok = z3.And(ok_bounds, ok_send, ok_recv, ok_parse, ok_200, ok_slice)
    sent0 = load_le(entry.mem, x_b + bv64(ENGX_REQS_SENT), 8)
    ok0 = load_le(entry.mem, x_b + bv64(ENGX_REQS_OK), 8)
    err0 = load_le(entry.mem, x_b + bv64(ENGX_REQS_ERR), 8)
    return z3.And(
        z3.Implies(z3.Not(ok_bounds), st.regs[0] == bv64(MAKO_ERR_BOUNDS)),
        z3.Implies(ok_bounds, load_le(st.mem, x_b + bv64(ENGX_REQS_SENT), 8) == sent0 + bv64(1)),
        z3.Implies(all_ok, z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, entry.regs[2], 8) == _RT_BOFF,
            load_le(st.mem, entry.regs[3], 8) == _RT_BLEN,
            load_le(st.mem, x_b + bv64(ENGX_REQS_OK), 8) == ok0 + bv64(1),
        )),
        z3.Implies(z3.And(ok_bounds, ok_send, ok_recv, ok_parse, is_auth), z3.And(
            st.regs[0] == bv64(MAKO_ERR_CRYPTO),
            load_le(st.mem, x_b + bv64(ENGX_REQS_ERR), 8) == err0 + bv64(1),
        )),
        z3.Implies(z3.And(ok_bounds, z3.Not(all_ok)), z3.And(
            st.regs[0] < bv64(0),
            load_le(st.mem, x_b + bv64(ENGX_REQS_ERR), 8) == err0 + bv64(1),
        )),
    )


register_spec(ProofSpec(
    name="mako_engx_http_roundtrip",
    setup=_setup_roundtrip,
    call_handler=_ch_roundtrip,
    postcond=_post_roundtrip,
))


# 6, 7, 8. mako_engx_send_fcu / send_new_payload / send_get_payload
_SF_SEC = z3.BitVec("sf_sec", 64)
_SF_BLD = z3.BitVec("sf_bld", 64)
_SF_RT = z3.BitVec("sf_rt", 64)
_SF_BOFF = z3.BitVec("sf_boff", 64)
_SF_BLEN = z3.BitVec("sf_blen", 64)
_SF_RPC = z3.BitVec("sf_rpc", 64)
_SF_RFLG = z3.BitVec("sf_rflg", 64)
_SF_ROFF = z3.BitVec("sf_roff", 64)
_SF_RLEN = z3.BitVec("sf_rlen", 64)
_SF_ENG = z3.BitVec("sf_eng", 64)


def _setup_send_fcu(st: SymState) -> None:
    _pin_stack(st)
    x_b, cfg_b, fcs_b = bv64(0x10000000), bv64(0x20000000), bv64(0x20001000)
    out_b = bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[5] = x_b, cfg_b, fcs_b, out_b
    st.regions.extend([
        MemRegion("engx", x_b, ENGX_SIZE, writable=True),
        MemRegion("rcfg", cfg_b, RCFG_SIZE, writable=False),
        MemRegion("fcs", fcs_b, FCU_SIZE, writable=False),
        MemRegion("out", out_b, 80, writable=True),
    ])


def _ch_send_common(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_io_clock_ns":
        _ret_sym(st, "clk")
    elif target == "mako_engx_ns_to_sec":
        clobber_caller_saved(st, "n2s")
        st.regs[0] = _SF_SEC
    elif target in ("mako_eng_http_build_fcu", "mako_eng_http_build_new_payload",
                    "mako_eng_http_build_get_payload"):
        clobber_caller_saved(st, "bld")
        st.regs[0] = _SF_BLD
    elif target == "mako_engx_http_roundtrip":
        o_p, l_p = st.regs[2], st.regs[3]
        clobber_caller_saved(st, "rt")
        st.mem = st.mem.store(o_p, _SF_BOFF, 8)
        st.mem = st.mem.store(l_p, _SF_BLEN, 8)
        st.regs[0] = _SF_RT
    elif target == "mako_rpc_parse_resp":
        out_p = st.regs[3]
        clobber_caller_saved(st, "rpc")
        st.mem = st.mem.store(out_p + bv64(RPC_RESP_RESULT_OFF), _SF_ROFF, 8)
        st.mem = st.mem.store(out_p + bv64(RPC_RESP_RESULT_LEN), _SF_RLEN, 8)
        st.mem = st.mem.store(out_p + bv64(RPC_RESP_FLAGS), _SF_RFLG, 8)
        st.regs[0] = _SF_RPC
    elif target in ("mako_eng_parse_fcu_resp", "mako_eng_parse_payload_status"):
        clobber_caller_saved(st, "ep")
        st.regs[0] = _SF_ENG
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_send_eng(entry: SymState, st: SymState) -> z3.BoolRef:
    x_b = entry.regs[0]
    bld_ok = z3.Extract(63, 63, _SF_BLD) == z3.BitVecVal(0, 1)
    rt_ok = z3.Extract(63, 63, _SF_RT) == z3.BitVecVal(0, 1)
    rpc_ok = _SF_RPC == bv64(0)
    flg_ok = _SF_RFLG == bv64(RPC_RESP_FLAG_OK)
    return z3.And(
        load_le(st.mem, x_b + bv64(ENGX_HCFG + EHTTP_NOW_SECS), 8) == _SF_SEC,
        z3.Implies(z3.Not(bld_ok), st.regs[0] == _SF_BLD),
        z3.Implies(z3.And(bld_ok, z3.Not(rt_ok)), st.regs[0] == _SF_RT),
        z3.Implies(z3.And(bld_ok, rt_ok, z3.Not(rpc_ok)), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.And(bld_ok, rt_ok, rpc_ok, z3.Not(flg_ok)), st.regs[0] == bv64(MAKO_ERR_IO)),
        z3.Implies(z3.And(bld_ok, rt_ok, rpc_ok, flg_ok), st.regs[0] == _SF_ENG),
    )


register_spec(ProofSpec(
    name="mako_engx_send_fcu",
    setup=_setup_send_fcu,
    call_handler=_ch_send_common,
    postcond=_post_send_eng,
))


def _setup_send_np(st: SymState) -> None:
    _pin_stack(st)
    x_b, cfg_b, pl_b, out_b = bv64(0x10000000), bv64(0x20000000), bv64(0x20001000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = x_b, cfg_b, pl_b, out_b
    st.regions.extend([
        MemRegion("engx", x_b, ENGX_SIZE, writable=True),
        MemRegion("rcfg", cfg_b, RCFG_SIZE, writable=False),
        MemRegion("pl", pl_b, ENGP_SIZE, writable=False),
        MemRegion("out", out_b, 64, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_engx_send_new_payload",
    setup=_setup_send_np,
    call_handler=_ch_send_common,
    postcond=_post_send_eng,
))


def _setup_send_gp(st: SymState) -> None:
    _pin_stack(st)
    x_b, cfg_b, o_b, l_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x30001000)
    st.regs[0], st.regs[1], st.regs[4], st.regs[5] = x_b, cfg_b, o_b, l_b
    st.regions.extend([
        MemRegion("engx", x_b, ENGX_SIZE, writable=True),
        MemRegion("rcfg", cfg_b, RCFG_SIZE, writable=False),
        MemRegion("out_off", o_b, 8, writable=True),
        MemRegion("out_len", l_b, 8, writable=True),
    ])


def _post_send_gp(entry: SymState, st: SymState) -> z3.BoolRef:
    x_b = entry.regs[0]
    bld_ok = z3.Extract(63, 63, _SF_BLD) == z3.BitVecVal(0, 1)
    rt_ok = z3.Extract(63, 63, _SF_RT) == z3.BitVecVal(0, 1)
    rpc_ok = _SF_RPC == bv64(0)
    flg_ok = _SF_RFLG == bv64(RPC_RESP_FLAG_OK)
    sl_ok = z3.And(z3.ULE(_SF_ROFF, _SF_BLEN), z3.ULE(_SF_RLEN, _SF_BLEN - _SF_ROFF))
    all_ok = z3.And(bld_ok, rt_ok, rpc_ok, flg_ok, sl_ok)
    return z3.And(
        load_le(st.mem, x_b + bv64(ENGX_HCFG + EHTTP_NOW_SECS), 8) == _SF_SEC,
        z3.Implies(all_ok, z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, entry.regs[4], 8) == _SF_BOFF + _SF_ROFF,
            load_le(st.mem, entry.regs[5], 8) == _SF_RLEN,
        )),
        z3.Implies(z3.And(bld_ok, rt_ok, rpc_ok, flg_ok, z3.Not(sl_ok)),
                   st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.And(bld_ok, rt_ok, rpc_ok, z3.Not(flg_ok)), st.regs[0] == bv64(MAKO_ERR_IO)),
        z3.Implies(z3.And(bld_ok, rt_ok, z3.Not(rpc_ok)), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.Not(bld_ok), st.regs[0] == _SF_BLD),
        z3.Implies(z3.And(bld_ok, z3.Not(rt_ok)), st.regs[0] == _SF_RT),
    )


register_spec(ProofSpec(
    name="mako_engx_send_get_payload",
    setup=_setup_send_gp,
    call_handler=_ch_send_common,
    postcond=_post_send_gp,
))


# 9. mako_etq_exec_fcu_task
_EF_CLS = z3.BitVec("ef_cls", 64)
_EF_POP = z3.BitVec("ef_pop", 64)
_EF_ERR = z3.BitVec("ef_err", 64)


def _setup_exec_fcu(st: SymState) -> None:
    _pin_stack(st)
    q_b, e_b, x_b, c_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = q_b, e_b, x_b, c_b
    st.regions.extend([
        MemRegion("etq", q_b, ETQ_SIZE, writable=True),
        MemRegion("eng", e_b, ENG_SIZE, writable=True),
        MemRegion("engx", x_b, ENGX_SIZE, writable=True),
        MemRegion("rcfg", c_b, RCFG_SIZE, writable=False),
    ])


def _ch_exec_fcu(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_engine_fcu_state":
        clobber_caller_saved(st, "fs")
        st.regs[0] = bv64(0)
    elif target == "mako_engx_send_fcu":
        _ret_sym(st, "sf")
    elif target == "mako_engx_classify_err":
        clobber_caller_saved(st, "cl")
        st.regs[0] = _EF_CLS
    elif target == "mako_etq_pop":
        clobber_caller_saved(st, "pp")
        st.regs[0] = _EF_POP
    elif target == "mako_engine_begin_build":
        _ret_sym(st, "bb")
    elif target == "mako_etq_on_error":
        clobber_caller_saved(st, "oe")
        st.regs[0] = _EF_ERR
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_exec_fcu(_entry: SymState, st: SymState) -> z3.BoolRef:
    pop_ok = z3.Extract(63, 63, _EF_POP) == z3.BitVecVal(0, 1)
    err_ok = z3.Extract(63, 63, _EF_ERR) == z3.BitVecVal(0, 1)
    return z3.And(
        z3.Implies(z3.And(_EF_CLS == bv64(0), pop_ok), st.regs[0] == bv64(MAKO_ETQ_EXEC_DONE)),
        z3.Implies(z3.And(_EF_CLS == bv64(0), z3.Not(pop_ok)), st.regs[0] == _EF_POP),
        z3.Implies(z3.And(_EF_CLS != bv64(0), err_ok),
                   st.regs[0] == _EF_ERR + bv64(MAKO_ETQ_EXEC_RETRY)),
        z3.Implies(z3.And(_EF_CLS != bv64(0), z3.Not(err_ok)), st.regs[0] == _EF_ERR),
    )


register_spec(ProofSpec(
    name="mako_etq_exec_fcu_task",
    stack_limit=256,
    setup=_setup_exec_fcu,
    call_handler=_ch_exec_fcu,
    postcond=_post_exec_fcu,
))


# 10. mako_etq_exec_np_task
def _ch_exec_np(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_engx_send_new_payload":
        _ret_sym(st, "snp")
    elif target == "mako_engx_classify_err":
        clobber_caller_saved(st, "cl")
        st.regs[0] = _EF_CLS
    elif target == "mako_etq_pop":
        clobber_caller_saved(st, "pp")
        st.regs[0] = _EF_POP
    elif target == "mako_engine_promote_unsafe":
        _ret_sym(st, "pu")
    elif target == "mako_etq_on_error":
        clobber_caller_saved(st, "oe")
        st.regs[0] = _EF_ERR
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_exec_np(entry: SymState, st: SymState) -> z3.BoolRef:
    pl_opt = entry.regs[4]
    pop_ok = z3.Extract(63, 63, _EF_POP) == z3.BitVecVal(0, 1)
    err_ok = z3.Extract(63, 63, _EF_ERR) == z3.BitVecVal(0, 1)
    return z3.And(
        z3.Implies(z3.And(pl_opt == bv64(0), err_ok),
                   st.regs[0] == _EF_ERR + bv64(MAKO_ETQ_EXEC_RETRY)),
        z3.Implies(z3.And(pl_opt == bv64(0), z3.Not(err_ok)), st.regs[0] == _EF_ERR),
        z3.Implies(z3.And(pl_opt != bv64(0), _EF_CLS == bv64(0), pop_ok),
                   st.regs[0] == bv64(MAKO_ETQ_EXEC_DONE)),
        z3.Implies(z3.And(pl_opt != bv64(0), _EF_CLS == bv64(0), z3.Not(pop_ok)),
                   st.regs[0] == _EF_POP),
        z3.Implies(z3.And(pl_opt != bv64(0), _EF_CLS != bv64(0), err_ok),
                   st.regs[0] == _EF_ERR + bv64(MAKO_ETQ_EXEC_RETRY)),
        z3.Implies(z3.And(pl_opt != bv64(0), _EF_CLS != bv64(0), z3.Not(err_ok)),
                   st.regs[0] == _EF_ERR),
    )


register_spec(ProofSpec(
    name="mako_etq_exec_np_task",
    setup=_setup_exec_fcu,
    call_handler=_ch_exec_np,
    postcond=_post_exec_np,
))


# 11. mako_etq_exec_step
_ES_PEEK = z3.BitVec("es_peek", 64)
_ES_KIND = z3.BitVec("es_kind", 64)
_ES_ARG0 = z3.BitVec("es_arg0", 64)
_ES_FCU = z3.BitVec("es_fcu", 64)
_ES_NP = z3.BitVec("es_np", 64)
_ES_POP = z3.BitVec("es_pop", 64)


def _ch_exec_step(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_etq_peek":
        out_p = st.regs[0]
        clobber_caller_saved(st, "pk")
        st.mem = st.mem.store(out_p + bv64(ETASK_KIND), _ES_KIND, 8)
        st.mem = st.mem.store(out_p + bv64(ETASK_ARG0), _ES_ARG0, 8)
        st.regs[0] = _ES_PEEK
    elif target == "mako_etq_exec_fcu_task":
        clobber_caller_saved(st, "ef")
        st.regs[0] = _ES_FCU
    elif target == "mako_etq_exec_np_task":
        clobber_caller_saved(st, "en")
        st.regs[0] = _ES_NP
    elif target == "mako_etq_pop":
        clobber_caller_saved(st, "pp")
        st.regs[0] = _ES_POP
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_exec_step(entry: SymState, st: SymState) -> z3.BoolRef:
    q_b, e_b = entry.regs[0], entry.regs[1]
    pk_nf = _ES_PEEK == bv64(MAKO_ERR_NOT_FOUND)
    pk_ok = z3.Extract(63, 63, _ES_PEEK) == z3.BitVecVal(0, 1)
    pop_ok = z3.Extract(63, 63, _ES_POP) == z3.BitVecVal(0, 1)
    rc0 = load_le(entry.mem, q_b + bv64(ETQ_RESET_COUNT), 8)
    is_fcu = z3.Or(_ES_KIND == bv64(MAKO_ETASK_FINALIZE),
                   _ES_KIND == bv64(MAKO_ETASK_CONSOLIDATE),
                   _ES_KIND == bv64(MAKO_ETASK_BUILD))
    is_np = _ES_KIND == bv64(MAKO_ETASK_INSERT_UNSAFE)
    is_rst = _ES_KIND == bv64(MAKO_ETASK_RESET)
    is_bad = z3.Not(z3.Or(is_fcu, is_np, is_rst))
    return z3.And(
        z3.Implies(pk_nf, st.regs[0] == bv64(MAKO_ETQ_EXEC_IDLE)),
        z3.Implies(z3.And(z3.Not(pk_nf), z3.Not(pk_ok)), st.regs[0] == _ES_PEEK),
        z3.Implies(z3.And(pk_ok, is_fcu), st.regs[0] == _ES_FCU),
        z3.Implies(z3.And(pk_ok, is_np), st.regs[0] == _ES_NP),
        z3.Implies(z3.And(pk_ok, is_rst, pop_ok), z3.And(
            st.regs[0] == bv64(MAKO_ETQ_EXEC_RESET),
            load_le(st.mem, e_b + bv64(ENG_NEED_RESET), 8) == bv64(1),
            load_le(st.mem, q_b + bv64(ETQ_RESET_COUNT), 8) == rc0 + bv64(1),
        )),
        z3.Implies(z3.And(pk_ok, is_rst, z3.Not(pop_ok)), st.regs[0] == _ES_POP),
        z3.Implies(z3.And(pk_ok, is_bad), st.regs[0] == bv64(MAKO_ERR_INVALID)),
    )


register_spec(ProofSpec(
    name="mako_etq_exec_step",
    setup=_setup_exec_fcu,
    call_handler=_ch_exec_step,
    postcond=_post_exec_step,
))


# ===========================================================================
# Part 2: Bounded L1OriginSelector Prefetch Cache (10 fns)
# ===========================================================================

# 12. mako_osel_init
def _setup_osel(st: SymState) -> None:
    _pin_stack(st)
    s_b = bv64(0x10000000)
    st.regs[0] = s_b
    st.regions.append(MemRegion("osel", s_b, OSEL_SIZE, writable=True))


def _ch_bytes_zero(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_bytes_zero":
        clobber_caller_saved(st, "bz")
        st.regs[0] = bv64(0)
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_osel_init",
    setup=_setup_osel,
    call_handler=_ch_bytes_zero,
    postcond=lambda _e, st: st.regs[0] == bv64(MAKO_OK),
))


# 13. mako_osel_set_chain_view
def _setup_osel_view(st: SymState) -> None:
    _pin_stack(st)
    s_b, h_b = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = s_b, h_b
    st.regions.extend([
        MemRegion("osel", s_b, OSEL_SIZE, writable=True),
        MemRegion("hash", h_b, 32, writable=False),
    ])


def _post_osel_view(entry: SymState, st: SymState) -> z3.BoolRef:
    s_b, h_b = entry.regs[0], entry.regs[1]
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, s_b + bv64(OSEL_HAS_VIEW), 8) == bv64(1),
        *[load_le(st.mem, s_b + bv64(OSEL_VIEW_HASH + o), 8)
          == load_le(entry.mem, h_b + bv64(o), 8) for o in (0, 8, 16, 24)],
    )


register_spec(ProofSpec(
    name="mako_osel_set_chain_view",
    setup=_setup_osel_view,
    postcond=_post_osel_view,
))


# 14. mako_osel_clear_chain_view
register_spec(ProofSpec(
    name="mako_osel_clear_chain_view",
    setup=_setup_osel,
    postcond=lambda e, st: z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, e.regs[0] + bv64(OSEL_HAS_VIEW), 8) == bv64(0),
        load_le(st.mem, e.regs[0] + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_IDLE),
        load_le(st.mem, e.regs[0] + bv64(OSEL_NEXT_HAS_RCPTS), 8) == bv64(0),
    ),
))


# 15. mako_osel_begin_prefetch
_BP_VEQ = z3.BitVec("bp_veq", 64)
_BP_PEQ = z3.BitVec("bp_peq", 64)


def _ch_begin_prefetch(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_u256_eq":
        a0 = st.regs[0]
        clobber_caller_saved(st, "eq")
        st.regs[0] = z3.If(a0 == bv64(0x10000000 + OSEL_READY_VIEW), _BP_VEQ, _BP_PEQ)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_begin_prefetch(entry: SymState, st: SymState) -> z3.BoolRef:
    s_b = entry.regs[0]
    has_c = load_le(entry.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) != bv64(0)
    has_v = load_le(entry.mem, s_b + bv64(OSEL_HAS_VIEW), 8) != bv64(0)
    nst = load_le(entry.mem, s_b + bv64(OSEL_NEXT_STATE), 8)
    cur_n = load_le(entry.mem, s_b + bv64(OSEL_CURRENT + BINFO_NUMBER), 8)
    already = z3.And(nst != bv64(0), _BP_VEQ != bv64(0), _BP_PEQ != bv64(0))
    can_inc = z3.ULT(cur_n, bv64((1 << 63) - 1))
    return z3.And(
        z3.Implies(z3.Not(z3.And(has_c, has_v)), st.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
        z3.Implies(z3.And(has_c, has_v, already), st.regs[0] == bv64(MAKO_ERR_INVALID)),
        z3.Implies(z3.And(has_c, has_v, z3.Not(already), z3.Not(can_inc)),
                   st.regs[0] == bv64(MAKO_ERR_OVERFLOW)),
        z3.Implies(z3.And(has_c, has_v, z3.Not(already), can_inc), z3.And(
            st.regs[0] == cur_n + bv64(1),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_INFLIGHT),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_HAS_RCPTS), 8) == bv64(0),
        )),
    )


register_spec(ProofSpec(
    name="mako_osel_begin_prefetch",
    setup=_setup_osel,
    call_handler=_ch_begin_prefetch,
    postcond=_post_begin_prefetch,
))


# 16. mako_osel_adopt_next
_AN_VEQ = z3.BitVec("an_veq", 64)
_AN_PEQ = z3.BitVec("an_peq", 64)


def _setup_adopt_next(st: SymState) -> None:
    _pin_stack(st)
    s_b, f_b, v_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = s_b, f_b, v_b
    st.regions.extend([
        MemRegion("osel", s_b, OSEL_SIZE, writable=True),
        MemRegion("fetched", f_b, BINFO_SIZE, writable=False),
        MemRegion("fview", v_b, 32, writable=False),
    ])


def _ch_adopt_next(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_u256_eq":
        a0 = st.regs[0]
        clobber_caller_saved(st, "eq")
        st.regs[0] = z3.If(a0 == bv64(0x30000000), _AN_VEQ, _AN_PEQ)
    elif target == "mako_bytes_copy":
        clobber_caller_saved(st, "cp")
        st.regs[0] = bv64(0)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_adopt_next(entry: SymState, st: SymState) -> z3.BoolRef:
    s_b = entry.regs[0]
    has_c = load_le(entry.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) != bv64(0)
    has_v = load_le(entry.mem, s_b + bv64(OSEL_HAS_VIEW), 8) != bv64(0)
    has_r = entry.regs[3] != bv64(0)
    orph0 = load_le(entry.mem, s_b + bv64(OSEL_ORPHAN_COUNT), 8)
    ok_ctx = z3.And(has_c, has_v)
    stale = z3.And(ok_ctx, _AN_VEQ == bv64(0))
    orphan = z3.And(ok_ctx, _AN_VEQ != bv64(0), _AN_PEQ == bv64(0))
    adopt = z3.And(ok_ctx, _AN_VEQ != bv64(0), _AN_PEQ != bv64(0), has_r)
    no_rcpt = z3.And(ok_ctx, _AN_VEQ != bv64(0), _AN_PEQ != bv64(0), z3.Not(has_r))
    return z3.And(
        z3.Implies(z3.Not(ok_ctx), z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_IDLE),
        )),
        z3.Implies(stale, z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_IDLE),
            load_le(st.mem, s_b + bv64(OSEL_ORPHAN_COUNT), 8) == orph0,
        )),
        z3.Implies(orphan, z3.And(
            st.regs[0] == bv64(MAKO_OSEL_ERR_ORPHANED),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_IDLE),
            load_le(st.mem, s_b + bv64(OSEL_ORPHAN_COUNT), 8) == orph0 + bv64(1),
        )),
        z3.Implies(no_rcpt, z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_IDLE),
        )),
        z3.Implies(adopt, z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_READY),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_HAS_RCPTS), 8) == bv64(1),
        )),
    )


register_spec(ProofSpec(
    name="mako_osel_adopt_next",
    setup=_setup_adopt_next,
    call_handler=_ch_adopt_next,
    postcond=_post_adopt_next,
))


# 17. mako_osel_sync_current
_SC_CEQ = z3.BitVec("sc_ceq", 64)
_SC_NEQ = z3.BitVec("sc_neq", 64)
_SC_L1G = z3.BitVec("sc_l1g", 64)


def _setup_sync_cur(st: SymState) -> None:
    _pin_stack(st)
    s_b, u_b, c_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = s_b, u_b, c_b
    st.regions.extend([
        MemRegion("osel", s_b, OSEL_SIZE, writable=True),
        MemRegion("unsafe", u_b, L2BINFO_SIZE, writable=False),
        MemRegion("l1c", c_b, L1C_SIZE, writable=True),
    ])


def _ch_sync_cur(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_u256_eq":
        a0 = st.regs[0]
        clobber_caller_saved(st, "eq")
        st.regs[0] = z3.If(a0 == bv64(0x10000000 + OSEL_CURRENT + BINFO_HASH), _SC_CEQ, _SC_NEQ)
    elif target == "mako_bytes_copy":
        clobber_caller_saved(st, "cp")
        st.regs[0] = bv64(0)
    elif target == "mako_l1cache_get_by_hash":
        clobber_caller_saved(st, "l1g")
        st.regs[0] = _SC_L1G
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_sync_cur(entry: SymState, st: SymState) -> z3.BoolRef:
    s_b = entry.regs[0]
    has_c = load_le(entry.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) != bv64(0)
    is_rdy = load_le(entry.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_READY)
    adv0 = load_le(entry.mem, s_b + bv64(OSEL_ADVANCE_COUNT), 8)
    hits0 = load_le(entry.mem, s_b + bv64(OSEL_BUF_HITS), 8)
    miss0 = load_le(entry.mem, s_b + bv64(OSEL_BUF_MISSES), 8)
    stay = z3.And(has_c, _SC_CEQ != bv64(0))
    promo = z3.And(z3.Not(stay), is_rdy, _SC_NEQ != bv64(0))
    cold = z3.And(z3.Not(stay), z3.Not(promo))
    return z3.And(
        z3.Implies(stay, st.regs[0] == bv64(MAKO_OK)),
        z3.Implies(promo, z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) == bv64(1),
            load_le(st.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_IDLE),
            load_le(st.mem, s_b + bv64(OSEL_ADVANCE_COUNT), 8) == adv0 + bv64(1),
        )),
        z3.Implies(z3.And(cold, _SC_L1G == bv64(0)), z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) == bv64(1),
            load_le(st.mem, s_b + bv64(OSEL_BUF_HITS), 8) == hits0 + bv64(1),
        )),
        z3.Implies(z3.And(cold, _SC_L1G != bv64(0)), z3.And(
            st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
            load_le(st.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) == bv64(0),
            load_le(st.mem, s_b + bv64(OSEL_BUF_MISSES), 8) == miss0 + bv64(1),
        )),
    )


register_spec(ProofSpec(
    name="mako_osel_sync_current",
    setup=_setup_sync_cur,
    call_handler=_ch_sync_cur,
    postcond=_post_sync_cur,
))


# 18. mako_osel_next_valid
_NV_PEQ = z3.BitVec("nv_peq", 64)
_NV_VEQ = z3.BitVec("nv_veq", 64)


def _ch_next_valid(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_u256_eq":
        a0 = st.regs[0]
        clobber_caller_saved(st, "eq")
        st.regs[0] = z3.If(a0 == bv64(0x10000000 + OSEL_READY_VIEW), _NV_VEQ, _NV_PEQ)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_next_valid(entry: SymState, st: SymState) -> z3.BoolRef:
    s_b = entry.regs[0]
    has_c = load_le(entry.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) != bv64(0)
    is_rdy = load_le(entry.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_READY)
    has_r = load_le(entry.mem, s_b + bv64(OSEL_NEXT_HAS_RCPTS), 8) != bv64(0)
    has_v = load_le(entry.mem, s_b + bv64(OSEL_HAS_VIEW), 8) != bv64(0)
    view_ok = z3.Or(z3.Not(has_v), _NV_VEQ != bv64(0))
    ok = z3.And(has_c, is_rdy, has_r, _NV_PEQ != bv64(0), view_ok)
    return st.regs[0] == z3.If(ok, bv64(1), bv64(0))


register_spec(ProofSpec(
    name="mako_osel_next_valid",
    setup=_setup_osel,
    call_handler=_ch_next_valid,
    postcond=_post_next_valid,
))


# 19. mako_osel_choose_origin
_CO_DENIM = z3.BitVec("co_denim", 64)
_CO_NV = z3.BitVec("co_nv", 64)
_CO_DRIFT = z3.BitVec("co_drift", 64)


def _setup_choose(st: SymState) -> None:
    _pin_stack(st)
    s_b, c_b, u_b, o_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[4] = s_b, c_b, u_b, o_b
    st.regions.extend([
        MemRegion("osel", s_b, OSEL_SIZE, writable=False),
        MemRegion("rcfg", c_b, RCFG_SIZE, writable=False),
        MemRegion("unsafe", u_b, L2BINFO_SIZE, writable=False),
        MemRegion("out", o_b, BINFO_SIZE, writable=True),
    ])


def _ch_choose(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_rollup_fork_active":
        clobber_caller_saved(st, "fa")
        st.regs[0] = _CO_DENIM
    elif target == "mako_osel_next_valid":
        clobber_caller_saved(st, "nv")
        st.regs[0] = _CO_NV
    elif target == "mako_rollup_max_seq_drift":
        clobber_caller_saved(st, "dr")
        st.regs[0] = _CO_DRIFT
    elif target == "mako_bytes_copy":
        clobber_caller_saved(st, "cp")
        st.regs[0] = bv64(0)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_choose(entry: SymState, st: SymState) -> z3.BoolRef:
    s_b, u_b, ts = entry.regs[0], entry.regs[2], entry.regs[3]
    has_c = load_le(entry.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) != bv64(0)
    u_ts = load_le(entry.mem, u_b + bv64(L2BINFO_TIMESTAMP), 8)
    c_ts = load_le(entry.mem, s_b + bv64(OSEL_CURRENT + BINFO_TIMESTAMP), 8)
    n_ts = load_le(entry.mem, s_b + bv64(OSEL_NEXT + BINFO_TIMESTAMP), 8)
    same_sec_denim = z3.And(ts == u_ts, _CO_DENIM != bv64(0))
    pick_next = z3.And(z3.Not(same_sec_denim), _CO_NV != bv64(0), z3.UGE(ts, n_ts))
    in_drift = z3.Or(z3.ULE(ts, c_ts), z3.ULE(ts - c_ts, _CO_DRIFT))
    need_data = z3.And(has_c, z3.Not(same_sec_denim), z3.Not(pick_next),
                       z3.Not(in_drift), _CO_NV == bv64(0))
    return z3.And(
        z3.Implies(z3.Not(has_c), st.regs[0] == bv64(MAKO_ERR_NOT_FOUND)),
        z3.Implies(need_data, st.regs[0] == bv64(MAKO_OSEL_ERR_NOT_ENOUGH_DATA)),
        z3.Implies(z3.And(has_c, z3.Not(need_data)), st.regs[0] == bv64(MAKO_OK)),
    )


register_spec(ProofSpec(
    name="mako_osel_choose_origin",
    setup=_setup_choose,
    call_handler=_ch_choose,
    postcond=_post_choose,
))


# 20. mako_osel_next_l1_origin
_NLO_SYNC = z3.BitVec("nlo_sync", 64)
_NLO_CH = z3.BitVec("nlo_ch", 64)


def _ch_nlo(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_osel_sync_current":
        clobber_caller_saved(st, "sc")
        st.regs[0] = _NLO_SYNC
    elif target == "mako_osel_choose_origin":
        clobber_caller_saved(st, "co")
        st.regs[0] = _NLO_CH
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_osel_next_l1_origin",
    setup=_setup_osel,
    call_handler=_ch_nlo,
    postcond=lambda _e, st: st.regs[0] == z3.If(
        z3.Extract(63, 63, _NLO_SYNC) == z3.BitVecVal(1, 1), _NLO_SYNC, _NLO_CH
    ),
))


# 21. mako_osel_prefetched_header
_PH_CEQ = z3.BitVec("ph_ceq", 64)
_PH_NEQ = z3.BitVec("ph_neq", 64)
_PH_FB = z3.BitVec("ph_fb", 64)


def _setup_ph(st: SymState) -> None:
    _pin_stack(st)
    s_b, h_b, c_b, o_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = s_b, h_b, c_b, o_b
    st.regions.extend([
        MemRegion("osel", s_b, OSEL_SIZE, writable=True),
        MemRegion("hash", h_b, 32, writable=False),
        MemRegion("l1c", c_b, L1C_SIZE, writable=True),
        MemRegion("out", o_b, BINFO_SIZE, writable=True),
    ])


def _ch_ph(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_u256_eq":
        a0 = st.regs[0]
        clobber_caller_saved(st, "eq")
        st.regs[0] = z3.If(a0 == bv64(0x10000000 + OSEL_CURRENT + BINFO_HASH), _PH_CEQ, _PH_NEQ)
    elif target == "mako_bytes_copy":
        clobber_caller_saved(st, "cp")
        st.regs[0] = bv64(0)
    elif target == "mako_l1cache_get_by_hash":
        clobber_caller_saved(st, "fb")
        st.regs[0] = _PH_FB
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_ph(entry: SymState, st: SymState) -> z3.BoolRef:
    s_b = entry.regs[0]
    has_c = load_le(entry.mem, s_b + bv64(OSEL_HAS_CURRENT), 8) != bv64(0)
    is_rdy = load_le(entry.mem, s_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_READY)
    hit_c = z3.And(has_c, _PH_CEQ != bv64(0))
    hit_n = z3.And(z3.Not(hit_c), is_rdy, _PH_NEQ != bv64(0))
    hit = z3.Or(hit_c, hit_n)
    hits0 = load_le(entry.mem, s_b + bv64(OSEL_BUF_HITS), 8)
    miss0 = load_le(entry.mem, s_b + bv64(OSEL_BUF_MISSES), 8)
    return z3.And(
        z3.Implies(hit, z3.And(
            st.regs[0] == bv64(MAKO_OK),
            load_le(st.mem, s_b + bv64(OSEL_BUF_HITS), 8) == hits0 + bv64(1),
        )),
        z3.Implies(z3.Not(hit), z3.And(
            st.regs[0] == _PH_FB,
            load_le(st.mem, s_b + bv64(OSEL_BUF_MISSES), 8) == miss0 + bv64(1),
        )),
    )


register_spec(ProofSpec(
    name="mako_osel_prefetched_header",
    setup=_setup_ph,
    call_handler=_ch_ph,
    postcond=_post_ph,
))


# ===========================================================================
# Part 3: Unified Standalone ConsensusNode Driver (8 fns)
# ===========================================================================

# 22. mako_sdrv_init
def _setup_sdrv(st: SymState) -> None:
    _pin_stack(st)
    d_b = bv64(0x10000000)
    st.regs[0] = d_b
    st.regions.append(MemRegion("sdrv", d_b, SDRV_SIZE, writable=True))


def _post_sdrv_init(entry: SymState, st: SymState) -> z3.BoolRef:
    d_b = entry.regs[0]
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, d_b + bv64(SDRV_NODE), 8) == entry.regs[1],
        load_le(st.mem, d_b + bv64(SDRV_COND), 8) == entry.regs[2],
        load_le(st.mem, d_b + bv64(SDRV_ETQ), 8) == entry.regs[3],
        load_le(st.mem, d_b + bv64(SDRV_ENGX), 8) == entry.regs[4],
        load_le(st.mem, d_b + bv64(SDRV_OSEL), 8) == entry.regs[5],
        load_le(st.mem, d_b + bv64(SDRV_L1W), 8) == entry.regs[6],
        load_le(st.mem, d_b + bv64(SDRV_L1C), 8) == entry.regs[7],
        load_le(st.mem, d_b + bv64(SDRV_FLAGS), 8) == bv64(MAKO_SDRV_F_RUNNING),
    )


register_spec(ProofSpec(
    name="mako_sdrv_init",
    setup=_setup_sdrv,
    call_handler=_ch_bytes_zero,
    postcond=_post_sdrv_init,
))


# 23. mako_sdrv_bind_aux
def _post_sdrv_bind(entry: SymState, st: SymState) -> z3.BoolRef:
    d_b = entry.regs[0]
    f0 = load_le(entry.mem, d_b + bv64(SDRV_FLAGS), 8)
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, d_b + bv64(SDRV_L2C), 8) == entry.regs[1],
        load_le(st.mem, d_b + bv64(SDRV_EXT_RPC), 8) == entry.regs[2],
        load_le(st.mem, d_b + bv64(SDRV_FLAGS), 8) == (f0 | entry.regs[3]),
    )


register_spec(ProofSpec(
    name="mako_sdrv_bind_aux",
    setup=_setup_sdrv,
    postcond=_post_sdrv_bind,
))


# 24. mako_sdrv_set_standalone_origin
def _setup_set_sa(st: SymState) -> None:
    _pin_stack(st)
    d_b, o_b, os_b, c_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    st.regs[0], st.regs[1] = d_b, o_b
    st.regions.extend([
        MemRegion("sdrv", d_b, SDRV_SIZE, writable=True),
        MemRegion("origin", o_b, BINFO_SIZE, writable=False),
        MemRegion("osel", os_b, OSEL_SIZE, writable=True),
        MemRegion("l1c", c_b, L1C_SIZE, writable=True),
    ])
    st.mem = st.mem.store(d_b + bv64(SDRV_OSEL), os_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_L1C), c_b, 8)


def _ch_set_sa(st: SymState, target: str, _obl: list) -> None:
    if target in ("mako_bytes_copy", "mako_l1cache_put"):
        clobber_caller_saved(st, "sa")
        st.regs[0] = bv64(0)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_set_sa(entry: SymState, st: SymState) -> z3.BoolRef:
    d_b, os_b = entry.regs[0], bv64(0x30000000)
    f0 = load_le(entry.mem, d_b + bv64(SDRV_FLAGS), 8)
    return z3.And(
        st.regs[0] == bv64(MAKO_OK),
        load_le(st.mem, d_b + bv64(SDRV_BOUNDARY_SEQ), 8) == entry.regs[2],
        load_le(st.mem, d_b + bv64(SDRV_FLAGS), 8) == (f0 | bv64(MAKO_SDRV_F_STANDALONE)),
        load_le(st.mem, os_b + bv64(OSEL_HAS_CURRENT), 8) == bv64(1),
        load_le(st.mem, os_b + bv64(OSEL_NEXT_STATE), 8) == bv64(MAKO_OSEL_IDLE),
        load_le(st.mem, os_b + bv64(OSEL_NEXT_HAS_RCPTS), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_sdrv_set_standalone_origin",
    setup=_setup_set_sa,
    call_handler=_ch_set_sa,
    postcond=_post_set_sa,
))


# 25. mako_sdrv_on_l1_head
_OL_WRC = z3.BitVec("ol_wrc", 64)
_OL_CRC = z3.BitVec("ol_crc", 64)


def _setup_on_l1(st: SymState) -> None:
    _pin_stack(st)
    d_b, b_b = bv64(0x10000000), bv64(0x20000000)
    n_b, w_b, os_b = bv64(0x30000000), bv64(0x31000000), bv64(0x32000000)
    c1_b, c2_b, q_b = bv64(0x33000000), bv64(0x34000000), bv64(0x35000000)
    st.regs[0], st.regs[1] = d_b, b_b
    st.regions.extend([
        MemRegion("sdrv", d_b, SDRV_SIZE, writable=True),
        MemRegion("blk", b_b, BINFO_SIZE, writable=False),
        MemRegion("node", n_b, CNODE_SIZE, writable=True),
        MemRegion("l1w", w_b, L1W_SIZE, writable=True),
        MemRegion("osel", os_b, OSEL_SIZE, writable=True),
        MemRegion("l1c", c1_b, L1C_SIZE, writable=True),
        MemRegion("l2c", c2_b, L2C_SIZE, writable=True),
        MemRegion("etq", q_b, ETQ_SIZE, writable=True),
    ])
    st.mem = st.mem.store(d_b + bv64(SDRV_NODE), n_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_L1W), w_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_OSEL), os_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_L1C), c1_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_L2C), c2_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_ETQ), q_b, 8)


def _ch_on_l1(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_l1w_on_head":
        clobber_caller_saved(st, "wh")
        st.regs[0] = _OL_WRC
    elif target == "mako_cnode_on_l1_head":
        clobber_caller_saved(st, "ch")
        st.regs[0] = _OL_CRC
    elif target in ("mako_osel_set_chain_view", "mako_l1cache_invalidate_from",
                    "mako_l2cache_invalidate_from", "mako_l1cache_put", "mako_etq_push"):
        clobber_caller_saved(st, "aux")
        st.regs[0] = bv64(0)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_on_l1(entry: SymState, st: SymState) -> z3.BoolRef:
    d_b = entry.regs[0]
    flg = load_le(entry.mem, d_b + bv64(SDRV_FLAGS), 8)
    is_sa = z3.Extract(2, 2, flg) == z3.BitVecVal(1, 1)
    w_err = z3.Extract(63, 63, _OL_WRC) == z3.BitVecVal(1, 1)
    w_dup = _OL_WRC == bv64(MAKO_L1W_DUP)
    is_reorg = z3.Or(_OL_WRC == bv64(MAKO_L1W_REORG),
                     z3.Extract(63, 63, _OL_CRC) == z3.BitVecVal(1, 1))
    r0 = load_le(entry.mem, d_b + bv64(SDRV_L1_REORGS), 8)
    active = z3.And(z3.Not(is_sa), z3.Not(w_err), z3.Not(w_dup))
    return z3.And(
        z3.Implies(z3.Or(is_sa, z3.And(z3.Not(is_sa), w_dup)), st.regs[0] == bv64(MAKO_L1W_DUP)),
        z3.Implies(z3.And(z3.Not(is_sa), w_err), st.regs[0] == _OL_WRC),
        z3.Implies(z3.And(active, is_reorg), z3.And(
            st.regs[0] == bv64(MAKO_L1W_REORG),
            load_le(st.mem, d_b + bv64(SDRV_L1_REORGS), 8) == r0 + bv64(1),
        )),
        z3.Implies(z3.And(active, z3.Not(is_reorg)), st.regs[0] == _OL_WRC),
    )


register_spec(ProofSpec(
    name="mako_sdrv_on_l1_head",
    setup=_setup_on_l1,
    call_handler=_ch_on_l1,
    postcond=_post_on_l1,
))


# 26. mako_sdrv_request_stop
_RS_DEF = z3.BitVec("rs_def", 64)


def _setup_req_stop(st: SymState) -> None:
    _pin_stack(st)
    d_b, n_b, c_b, q_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    st.regs[0] = d_b
    st.regions.extend([
        MemRegion("sdrv", d_b, SDRV_SIZE, writable=True),
        MemRegion("node", n_b, CNODE_SIZE, writable=True),
        MemRegion("cond", c_b, COND_SIZE, writable=True),
        MemRegion("etq", q_b, ETQ_SIZE, writable=True),
    ])
    st.mem = st.mem.store(d_b + bv64(SDRV_NODE), n_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_COND), c_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_ETQ), q_b, 8)


def _ch_req_stop(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_cond_request_stop":
        clobber_caller_saved(st, "crs")
        st.regs[0] = _RS_DEF
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_req_stop(entry: SymState, st: SymState) -> z3.BoolRef:
    d_b, q_b = entry.regs[0], bv64(0x40000000)
    qlen = load_le(entry.mem, q_b + bv64(ETQ_LEN), 8)
    f0 = load_le(entry.mem, d_b + bv64(SDRV_FLAGS), 8) | bv64(MAKO_SDRV_F_STOP_REQ)
    immed = z3.And(_RS_DEF == bv64(0), qlen == bv64(0))
    return z3.And(
        z3.Implies(immed, z3.And(
            st.regs[0] == bv64(0),
            load_le(st.mem, d_b + bv64(SDRV_FLAGS), 8) == (f0 & bv64(~MAKO_SDRV_F_RUNNING)),
        )),
        z3.Implies(z3.Not(immed), z3.And(
            st.regs[0] == bv64(1),
            load_le(st.mem, d_b + bv64(SDRV_FLAGS), 8) == f0,
        )),
    )


register_spec(ProofSpec(
    name="mako_sdrv_request_stop",
    setup=_setup_req_stop,
    call_handler=_ch_req_stop,
    postcond=_post_req_stop,
))


# 27. mako_sdrv_poll_stop
def _post_poll_stop(entry: SymState, st: SymState) -> z3.BoolRef:
    d_b, c_b, q_b = entry.regs[0], bv64(0x30000000), bv64(0x40000000)
    f0 = load_le(entry.mem, d_b + bv64(SDRV_FLAGS), 8)
    running = z3.Extract(0, 0, f0) == z3.BitVecVal(1, 1)
    stop_req = z3.Extract(1, 1, f0) == z3.BitVecVal(1, 1)
    seal_idle = load_le(entry.mem, c_b + bv64(COND_SEAL_STATE), 8) == bv64(0)
    q_empty = load_le(entry.mem, q_b + bv64(ETQ_LEN), 8) == bv64(0)
    should_stop = z3.And(running, stop_req, seal_idle, q_empty)
    return z3.And(
        z3.Implies(z3.Not(running), st.regs[0] == bv64(0)),
        z3.Implies(should_stop, z3.And(
            st.regs[0] == bv64(0),
            load_le(st.mem, d_b + bv64(SDRV_FLAGS), 8) == (f0 & bv64(~MAKO_SDRV_F_RUNNING)),
        )),
        z3.Implies(z3.And(running, z3.Not(should_stop)), z3.And(
            st.regs[0] == bv64(1),
            load_le(st.mem, d_b + bv64(SDRV_FLAGS), 8) == f0,
        )),
    )


register_spec(ProofSpec(
    name="mako_sdrv_poll_stop",
    setup=_setup_req_stop,
    postcond=_post_poll_stop,
))


# 28. mako_sdrv_tick
_TK_NOW = z3.BitVec("tk_now", 64)
_TK_ACT = z3.BitVec("tk_act", 64)
_TK_ERC = z3.BitVec("tk_erc", 64)


def _setup_tick(st: SymState) -> None:
    _pin_stack(st)
    d_b, a_b = bv64(0x10000000), bv64(0x20000000)
    n_b, c_b, q_b = bv64(0x30000000), bv64(0x31000000), bv64(0x32000000)
    x_b, r_b = bv64(0x33000000), bv64(0x34000000)
    st.regs[0], st.regs[1] = d_b, a_b
    st.regions.extend([
        MemRegion("sdrv", d_b, SDRV_SIZE, writable=True),
        MemRegion("attrs", a_b, ENGATTR_SIZE, writable=False),
        MemRegion("node", n_b, CNODE_SIZE, writable=True),
        MemRegion("cond", c_b, COND_SIZE, writable=True),
        MemRegion("etq", q_b, ETQ_SIZE, writable=True),
        MemRegion("engx", x_b, ENGX_SIZE, writable=True),
        MemRegion("ext", r_b, OPRPC_EXT_SIZE, writable=True),
    ])
    st.mem = st.mem.store(d_b + bv64(SDRV_NODE), n_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_COND), c_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_ETQ), q_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_ENGX), x_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_EXT_RPC), r_b, 8)


def _ch_tick(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_io_clock_ns":
        clobber_caller_saved(st, "clk")
        st.regs[0] = _TK_NOW
    elif target == "mako_cnode_step_conducted":
        clobber_caller_saved(st, "sc")
        st.regs[0] = _TK_ACT
    elif target == "mako_etq_exec_step":
        clobber_caller_saved(st, "es")
        st.regs[0] = _TK_ERC
    elif target in ("mako_cond_sync_rpc_ext", "mako_etq_push", "mako_sdrv_poll_stop"):
        clobber_caller_saved(st, "aux")
        st.regs[0] = bv64(0)
    else:
        raise AssertionError(f"unexpected call {target}")


def _post_tick(entry: SymState, st: SymState) -> z3.BoolRef:
    d_b = entry.regs[0]
    f0 = load_le(entry.mem, d_b + bv64(SDRV_FLAGS), 8)
    running = z3.Extract(0, 0, f0) == z3.BitVecVal(1, 1)
    t0 = load_le(entry.mem, d_b + bv64(SDRV_TICKS), 8)
    b0 = load_le(entry.mem, d_b + bv64(SDRV_BLOCKS_BUILT), 8)
    te0 = load_le(entry.mem, d_b + bv64(SDRV_TASKS_EXEC), 8)
    is_build = _TK_ACT == bv64(MAKO_CNODE_ACT_SEQ_BUILD)
    did_exec = z3.And(z3.Extract(63, 63, _TK_ERC) == z3.BitVecVal(0, 1), _TK_ERC != bv64(0))
    return z3.And(
        z3.Implies(z3.Not(running), st.regs[0] == bv64(MAKO_CNODE_ACT_NONE)),
        z3.Implies(running, z3.And(
            st.regs[0] == _TK_ACT,
            load_le(st.mem, d_b + bv64(SDRV_LAST_TICK_NS), 8) == _TK_NOW,
            load_le(st.mem, d_b + bv64(SDRV_TICKS), 8) == t0 + bv64(1),
            load_le(st.mem, d_b + bv64(SDRV_LAST_ACT), 8) == _TK_ACT,
            load_le(st.mem, d_b + bv64(SDRV_LAST_ERR), 8) == _TK_ERC,
            load_le(st.mem, d_b + bv64(SDRV_BLOCKS_BUILT), 8) == z3.If(is_build, b0 + bv64(1), b0),
            load_le(st.mem, d_b + bv64(SDRV_TASKS_EXEC), 8) == z3.If(did_exec, te0 + bv64(1), te0),
        )),
    )


register_spec(ProofSpec(
    name="mako_sdrv_tick",
    setup=_setup_tick,
    call_handler=_ch_tick,
    postcond=_post_tick,
))


# 29. mako_sdrv_snapshot_sync_status
_SS_INV = z3.BitVec("ss_inv", 64)


def _setup_snap(st: SymState) -> None:
    _pin_stack(st)
    d_b, o_b, n_b, w_b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x31000000)
    st.regs[0], st.regs[1] = d_b, o_b
    st.regions.extend([
        MemRegion("sdrv", d_b, SDRV_SIZE, writable=False),
        MemRegion("sync", o_b, SYNC_SIZE, writable=True),
        MemRegion("node", n_b, CNODE_SIZE, writable=False),
        MemRegion("l1w", w_b, L1W_SIZE, writable=False),
    ])
    st.mem = st.mem.store(d_b + bv64(SDRV_NODE), n_b, 8)
    st.mem = st.mem.store(d_b + bv64(SDRV_L1W), w_b, 8)


def _ch_snap(st: SymState, target: str, _obl: list) -> None:
    if target == "mako_sync_status_from_engine":
        clobber_caller_saved(st, "fe")
        st.regs[0] = bv64(0)
    elif target == "mako_sync_status_check_invariants":
        clobber_caller_saved(st, "ci")
        st.regs[0] = _SS_INV
    else:
        raise AssertionError(f"unexpected call {target}")


register_spec(ProofSpec(
    name="mako_sdrv_snapshot_sync_status",
    setup=_setup_snap,
    call_handler=_ch_snap,
    postcond=lambda _e, st: st.regs[0] == _SS_INV,
))
