"""100% formal machine-code proofs for src/execution/rpc/codec.S (27 functions)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_OVERFLOW = bv64(-2)
_ERR_BOUNDS = bv64(-4)

_JW_BUF = 0
_JW_CAP = 8
_JW_LEN = 16
_JW_SIZE = 24

_BTAG_KIND = 0
_BTAG_NUM = 8
_BTAG_SIZE = 16
_BTAG_MAX = 5

_CALL_FLAGS = 0
_CALL_SIZE = 128
_CALL_F_FROM = 1
_CALL_F_TO = 2
_CALL_F_GAS = 4
_CALL_F_GAS_PRICE = 8
_CALL_F_VALUE = 16
_CALL_F_DATA = 32

_BLK_SIZE = 832
_RCPT_SIZE = 480
_MAX_HEX_BYTES = 1048576
_MAX_BLOCK_TXS = 1024

_ETHRPC_STR_LENS = {
    "mako_ethrpc_s_m_chain_id": 11,
    "mako_ethrpc_s_m_block_num": 15,
    "mako_ethrpc_s_m_blk_by_num": 20,
    "mako_ethrpc_s_m_blk_by_hash": 18,
    "mako_ethrpc_s_m_balance": 14,
    "mako_ethrpc_s_m_tx_count": 23,
    "mako_ethrpc_s_m_code": 11,
    "mako_ethrpc_s_m_storage": 16,
    "mako_ethrpc_s_m_call": 8,
    "mako_ethrpc_s_m_est_gas": 15,
    "mako_ethrpc_s_m_send_raw": 22,
    "mako_ethrpc_s_m_receipt": 25,
    "mako_ethrpc_s_m_gas_price": 12,
    "mako_ethrpc_s_m_max_prio": 24,
    "mako_ethrpc_s_m_client_ver": 18,
    "mako_ethrpc_s_m_net_ver": 11,
    "mako_ethrpc_s_latest": 6,
    "mako_ethrpc_s_earliest": 8,
    "mako_ethrpc_s_pending": 7,
    "mako_ethrpc_s_safe": 4,
    "mako_ethrpc_s_finalized": 9,
    "mako_ethrpc_s_from": 4,
    "mako_ethrpc_s_to": 2,
    "mako_ethrpc_s_gas": 3,
    "mako_ethrpc_s_gas_price": 8,
    "mako_ethrpc_s_max_fee": 12,
    "mako_ethrpc_s_value": 5,
    "mako_ethrpc_s_input": 5,
    "mako_ethrpc_s_data": 4,
    "mako_ethrpc_s_number": 6,
    "mako_ethrpc_s_hash": 4,
    "mako_ethrpc_s_parent_hash": 10,
    "mako_ethrpc_s_nonce": 5,
    "mako_ethrpc_s_sha3_uncles": 10,
    "mako_ethrpc_s_logs_bloom": 9,
    "mako_ethrpc_s_txs_root": 16,
    "mako_ethrpc_s_state_root": 9,
    "mako_ethrpc_s_rcpts_root": 12,
    "mako_ethrpc_s_miner": 5,
    "mako_ethrpc_s_difficulty": 10,
    "mako_ethrpc_s_extra_data": 9,
    "mako_ethrpc_s_size": 4,
    "mako_ethrpc_s_gas_limit": 8,
    "mako_ethrpc_s_gas_used": 7,
    "mako_ethrpc_s_timestamp": 9,
    "mako_ethrpc_s_base_fee": 13,
    "mako_ethrpc_s_wd_root": 15,
    "mako_ethrpc_s_blob_gas": 11,
    "mako_ethrpc_s_excess_blob": 13,
    "mako_ethrpc_s_beacon_root": 21,
    "mako_ethrpc_s_mix_hash": 7,
    "mako_ethrpc_s_blk_tail": 46,
    "mako_ethrpc_s_tx_hash": 15,
    "mako_ethrpc_s_tx_index": 16,
    "mako_ethrpc_s_blk_hash": 9,
    "mako_ethrpc_s_blk_num": 11,
    "mako_ethrpc_s_cum_gas": 17,
    "mako_ethrpc_s_eff_gas": 17,
    "mako_ethrpc_s_contract": 15,
    "mako_ethrpc_s_logs_empty": 10,
    "mako_ethrpc_s_type": 4,
    "mako_ethrpc_s_status": 6,
    "mako_ethrpc_s_null": 4,
    "mako_ethrpc_s_client_str": 18,
    "mako_ethrpc_s_err_revert": 18,
    "mako_ethrpc_s_err_tx": 19,
    "mako_ethrpc_s_err_pool": 27,
}


def add_ethrpc_rodata(st: SymState) -> None:
    base = 0x50000000
    off = 0
    for name, length in _ETHRPC_STR_LENS.items():
        st.sym_addrs[name] = bv64(base + off)
        off += (length + 7) & ~7
    st.regions.append(MemRegion("ethrpc_rodata", bv64(base), bv64(off), writable=False))


def _check_slice(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    stack_base = st.stack_top - bv64(st.stack_limit)
    spans = [(stack_base, bv64(st.stack_limit))]
    for reg in st.regions:
        if (not writable) or reg.writable:
            spans.append((reg.base, reg.length))
    allowed = [
        z3.And(z3.UGE(addr, b), z3.ULE(size_bv, ln), z3.ULE(addr - b, ln - size_bv))
        for b, ln in spans
    ]
    cond = z3.Or(size_bv == bv64(0), z3.Or(*allowed))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((f"mem_{'write' if writable else 'read'}_{tag}", z3.Implies(pcond, cond)))


def _ret_in(st: SymState, vals: List[z3.BitVecRef], tag: str) -> z3.BitVecRef:
    rv = z3.BitVec(f"{tag}_{st.steps}", 64)
    st.path_conds.append(z3.Or(*[rv == v for v in vals]))
    return rv


def rpc_codec_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_json_bytes_eq":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"jeq_a_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"jeq_b_0x{st.pc:x}")
        rv = _ret_in(st, [bv64(0), bv64(1)], "jeq")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_slice_eq":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"seq_a_0x{st.pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"seq_b_0x{st.pc:x}")
        rv = _ret_in(st, [bv64(0), bv64(1)], "seq")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_route_read":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"rr_0x{st.pc:x}")
        rv = z3.BitVec(f"rr_{st.steps}", 64)
        st.path_conds.append(z3.ULE(rv, bv64(8)))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_route_exec":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"re_0x{st.pc:x}")
        rv = z3.BitVec(f"re_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rv == bv64(0), z3.And(z3.UGE(rv, bv64(9)), z3.ULE(rv, bv64(16))))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_route_ext":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"rx_0x{st.pc:x}")
        rv = z3.BitVec(f"rx_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rv == bv64(0), z3.And(z3.UGE(rv, bv64(17)), z3.ULE(rv, bv64(24))))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_route_ext2":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"rx2_0x{st.pc:x}")
        rv = z3.BitVec(f"rx2_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(rv == bv64(0), z3.And(z3.UGE(rv, bv64(25)), z3.ULE(rv, bv64(28))))
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_eng_check_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"cq_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "cq")
        st.path_conds.append(z3.Implies(rv == _OK, z3.UGE(st.regs[1], bv64(2))))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_hex_qty_to_u256":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"u256_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"u256_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "u256p")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_parse_u256_q":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"u256q_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"u256q_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "u256q")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_fmt_parse_b256_0x":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"b256_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"b256_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "b256p")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_oprpc_parse_hex_u64", "mako_exec_eng_parse_hex_u64_q"):
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"u64_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"u64_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_OVERFLOW], "u64p")
        st.mem = st.mem.store(st.regs[2], z3.BitVec(f"u64v_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_addr_q":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"aq_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, True, obligations, f"aq_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "aq")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_hex_bytes_q":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"hbq_s_0x{st.pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], True, obligations, f"hbq_d_0x{st.pc:x}")
        rv = z3.BitVec(f"hbq_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.ULE(rv, st.regs[3]), rv == _ERR_INVALID, rv == _ERR_BOUNDS)
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_obj_get":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"jog_b_0x{st.pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], False, obligations, f"jog_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"jog_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"jog_l_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, bv64(-13), _ERR_INVALID, _ERR_BOUNDS], "jog")
        voff = z3.BitVec(f"jog_off_{st.steps}", 64)
        vlen = z3.BitVec(f"jog_len_{st.steps}", 64)
        st.path_conds.append(
            z3.Implies(
                rv == _OK,
                z3.And(z3.ULE(voff, st.regs[2]), z3.ULE(vlen, st.regs[2] - voff)),
            )
        )
        st.mem = st.mem.store(st.regs[5], voff, 8)
        st.mem = st.mem.store(st.regs[6], vlen, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_obj_get":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"og_b_0x{st.pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"og_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"og_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"og_l_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, bv64(-13), _ERR_INVALID, _ERR_BOUNDS], "og")
        voff = z3.BitVec(f"og_off_{st.steps}", 64)
        vlen = z3.BitVec(f"og_len_{st.steps}", 64)
        st.path_conds.append(
            z3.Implies(
                rv == _OK,
                z3.And(z3.ULE(voff, st.regs[1]), z3.ULE(vlen, st.regs[1] - voff)),
            )
        )
        st.mem = st.mem.store(st.regs[4], voff, 8)
        st.mem = st.mem.store(st.regs[5], vlen, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_bytes_zero":
        _check_slice(st, st.regs[0], st.regs[1], True, obligations, f"bz_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_ethrpc_parse_call_addrs", "mako_ethrpc_parse_call_fees"):
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pc_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _CALL_SIZE, True, obligations, f"pc_o_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_OVERFLOW], "pc")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_parse_call_data":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pcd_s_0x{st.pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], True, obligations, f"pcd_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _CALL_SIZE, True, obligations, f"pcd_o_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_BOUNDS], "pcd")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_jw_reserve":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwr_0x{st.pc:x}")
        dst_reg = next(r for r in st.regions if r.name == "dst")
        ok = z3.Bool(f"jwr_ok_{st.steps}")
        clobber_caller_saved(st, tag)
        st.regs[0] = z3.If(ok, dst_reg.base, bv64(0))
        return
    if target == "mako_hex_encode":
        _check_slice(st, st.regs[0], st.regs[2] << 1, True, obligations, f"hx_d_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"hx_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_u256_to_hex_qty":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"uq_u_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], True, obligations, f"uq_d_0x{st.pc:x}")
        rv = z3.BitVec(f"uq_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.And(z3.UGE(rv, bv64(3)), z3.ULE(rv, bv64(66))), rv == _ERR_BOUNDS)
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_u64_to_dec":
        check_mem_access(st, st.regs[1], 24, True, obligations, f"ud_d_0x{st.pc:x}")
        rv = z3.BitVec(f"ud_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, bv64(20))))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_json_w_byte", "mako_json_w_hex_u64"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwb_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "jwb")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_json_w_raw", "mako_ethrpc_write_qraw", "mako_ethrpc_write_hex_bytes"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwrw_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"jwrw_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "jwrw")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_write_hex_u256":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wh256_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"wh256_u_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wh256")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_write_key":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wk_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"wk_k_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wk")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_write_kv_u64":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wku_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"wku_k_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wku")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_write_kv_bytes":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wkb_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"wkb_k_0x{st.pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], False, obligations, f"wkb_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wkb")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_write_opt_addr":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"woa_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"woa_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 20, False, obligations, f"woa_a_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "woa")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in (
        "mako_ethrpc_write_blk_p1",
        "mako_ethrpc_write_blk_p2",
        "mako_ethrpc_write_blk_p3",
    ):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wbp_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _BLK_SIZE, False, obligations, f"wbp_b_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wbp")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_ethrpc_write_blk_txs":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wbt_w_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wbt")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_ethrpc_write_rcpt_p1", "mako_ethrpc_write_rcpt_p2"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wrp_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _RCPT_SIZE, False, obligations, f"wrp_r_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wrp")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    raise KeyError(f"Unhandled call target in rpc_codec_spec: {target}")


# -- 1. mako_ethrpc_jw_reserve -------------------------------------------------

def _setup_jw_reserve(st: SymState) -> None:
    w = bv64(0x20000000)
    need = z3.BitVec("need", 64)
    st.regs[0], st.regs[1] = w, need
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))


def _post_jw_reserve(e: SymState, ret: SymState) -> z3.BoolRef:
    w = e.regs[0]
    buf = load_le(e.mem, w + bv64(_JW_BUF), 8)
    cap = load_le(e.mem, w + bv64(_JW_CAP), 8)
    cur = load_le(e.mem, w + bv64(_JW_LEN), 8)
    need = e.regs[1]
    ok = z3.And(z3.ULE(cur, cap), z3.UGE(cap - cur, need))
    new_len = load_le(ret.mem, w + bv64(_JW_LEN), 8)
    return z3.If(
        ok,
        z3.And(ret.regs[0] == buf + cur, new_len == cur + need),
        z3.And(ret.regs[0] == bv64(0), new_len == cur),
    )


register_spec(ProofSpec(
    name="mako_ethrpc_jw_reserve",
    setup=_setup_jw_reserve,
    postcond=_post_jw_reserve,
))


# -- 1b. mako_ethrpc_slice_eq --------------------------------------------------

def _setup_slice_eq(st: SymState) -> None:
    a, b = bv64(0x20000000), bv64(0x21000000)
    alen, blen = z3.BitVec("alen", 64), z3.BitVec("blen", 64)
    st.path_conds.append(z3.ULE(alen, bv64(4096)))
    st.path_conds.append(z3.ULE(blen, bv64(4096)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = a, alen, b, blen
    st.regions.append(MemRegion("a", a, alen, writable=False))
    st.regions.append(MemRegion("b", b, blen, writable=False))


register_spec(ProofSpec(
    name="mako_ethrpc_slice_eq",
    setup=_setup_slice_eq,
    postcond=lambda e, ret: z3.If(
        e.regs[1] != e.regs[3],
        ret.regs[0] == bv64(0),
        z3.Or(ret.regs[0] == bv64(0), ret.regs[0] == bv64(1)),
    ),
    call_handler=rpc_codec_call_handler,
))


# -- 1c. mako_ethrpc_obj_get ---------------------------------------------------

def _setup_obj_get(st: SymState) -> None:
    buf, key = bv64(0x20000000), bv64(0x21000000)
    voff_p, vlen_p = bv64(0x22000000), bv64(0x22000010)
    blen, klen = z3.BitVec("blen", 64), z3.BitVec("klen", 64)
    st.path_conds.append(z3.ULE(blen, bv64(4096)))
    st.path_conds.append(z3.ULE(klen, bv64(64)))
    st.regs[0], st.regs[1] = buf, blen
    st.regs[2], st.regs[3] = key, klen
    st.regs[4], st.regs[5] = voff_p, vlen_p
    st.regions.append(MemRegion("buf", buf, blen, writable=False))
    st.regions.append(MemRegion("key", key, klen, writable=False))
    st.regions.append(MemRegion("voff", voff_p, bv64(8), writable=True))
    st.regions.append(MemRegion("vlen", vlen_p, bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_ethrpc_obj_get",
    setup=_setup_obj_get,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == bv64(-13),
        ret.regs[0] == _ERR_INVALID,
        ret.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=rpc_codec_call_handler,
))


# -- 2-4. mako_ethrpc_route_read / route_exec / route_method -------------------

def _setup_route(st: SymState) -> None:
    add_ethrpc_rodata(st)
    name = bv64(0x20000000)
    nlen = z3.BitVec("name_len", 64)
    st.path_conds.append(z3.ULE(nlen, bv64(256)))
    st.regs[0], st.regs[1] = name, nlen
    st.regions.append(MemRegion("name", name, nlen, writable=False))


register_spec(ProofSpec(
    name="mako_ethrpc_route_read",
    setup=_setup_route,
    postcond=lambda e, ret: z3.ULE(ret.regs[0], bv64(8)),
    call_handler=rpc_codec_call_handler,
))

register_spec(ProofSpec(
    name="mako_ethrpc_route_exec",
    setup=_setup_route,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == bv64(0),
        z3.And(z3.UGE(ret.regs[0], bv64(9)), z3.ULE(ret.regs[0], bv64(16))),
    ),
    call_handler=rpc_codec_call_handler,
))

register_spec(ProofSpec(
    name="mako_ethrpc_route_method",
    setup=_setup_route,
    postcond=lambda e, ret: z3.ULE(ret.regs[0], bv64(28)),
    call_handler=rpc_codec_call_handler,
))


# -- 5-7. mako_ethrpc_parse_u256_q / parse_b256_q / parse_block_tag ------------

def _setup_parse_32(st: SymState) -> None:
    tok = bv64(0x20000000)
    tlen = z3.BitVec("tok_len", 64)
    out = bv64(0x21000000)
    st.path_conds.append(z3.ULE(tlen, bv64(256)))
    st.regs[0], st.regs[1], st.regs[2] = tok, tlen, out
    st.regions.extend([
        MemRegion("tok", tok, tlen, writable=False),
        MemRegion("out", out, bv64(32), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_u256_q",
    setup=_setup_parse_32,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
    call_handler=rpc_codec_call_handler,
))

register_spec(ProofSpec(
    name="mako_ethrpc_parse_b256_q",
    setup=_setup_parse_32,
    postcond=lambda e, ret: z3.And(
        z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
        z3.Implies(e.regs[1] != bv64(68), ret.regs[0] == _ERR_INVALID),
    ),
    call_handler=rpc_codec_call_handler,
))


def _setup_parse_block_tag(st: SymState) -> None:
    add_ethrpc_rodata(st)
    tok = bv64(0x20000000)
    tlen = z3.BitVec("tok_len", 64)
    out = bv64(0x21000000)
    st.path_conds.append(z3.ULE(tlen, bv64(256)))
    st.regs[0], st.regs[1], st.regs[2] = tok, tlen, out
    st.regions.extend([
        MemRegion("tok", tok, tlen, writable=False),
        MemRegion("out", out, bv64(_BTAG_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_block_tag",
    setup=_setup_parse_block_tag,
    postcond=lambda e, ret: z3.And(
        z3.Or(
            ret.regs[0] == _OK,
            ret.regs[0] == _ERR_INVALID,
            ret.regs[0] == _ERR_OVERFLOW,
        ),
        z3.Implies(
            ret.regs[0] == _OK,
            z3.ULE(load_le(ret.mem, e.regs[2] + bv64(_BTAG_KIND), 8), bv64(_BTAG_MAX)),
        ),
    ),
    call_handler=rpc_codec_call_handler,
))


# -- 8-11. mako_ethrpc_parse_call_{addrs,fees,data,obj} ------------------------

def _setup_parse_call_3(st: SymState) -> None:
    add_ethrpc_rodata(st)
    obj = bv64(0x20000000)
    olen = z3.BitVec("obj_len", 64)
    out = bv64(0x21000000)
    st.path_conds.append(z3.ULE(olen, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2] = obj, olen, out
    st.regions.extend([
        MemRegion("obj", obj, olen, writable=False),
        MemRegion("out", out, bv64(_CALL_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_call_addrs",
    setup=_setup_parse_call_3,
    postcond=lambda e, ret: z3.And(
        z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
        z3.Implies(
            ret.regs[0] == _OK,
            (load_le(ret.mem, e.regs[2], 8) & bv64(~(_CALL_F_FROM | _CALL_F_TO)))
            == (load_le(e.mem, e.regs[2], 8) & bv64(~(_CALL_F_FROM | _CALL_F_TO))),
        ),
    ),
    call_handler=rpc_codec_call_handler,
))

register_spec(ProofSpec(
    name="mako_ethrpc_parse_call_fees",
    setup=_setup_parse_call_3,
    postcond=lambda e, ret: z3.And(
        z3.Or(
            ret.regs[0] == _OK,
            ret.regs[0] == _ERR_INVALID,
            ret.regs[0] == _ERR_OVERFLOW,
        ),
        z3.Implies(
            ret.regs[0] == _OK,
            (
                load_le(ret.mem, e.regs[2], 8)
                & bv64(~(_CALL_F_GAS | _CALL_F_GAS_PRICE | _CALL_F_VALUE))
            )
            == (
                load_le(e.mem, e.regs[2], 8)
                & bv64(~(_CALL_F_GAS | _CALL_F_GAS_PRICE | _CALL_F_VALUE))
            ),
        ),
    ),
    call_handler=rpc_codec_call_handler,
))


def _setup_parse_call_5(st: SymState) -> None:
    add_ethrpc_rodata(st)
    obj = bv64(0x20000000)
    olen = z3.BitVec("obj_len", 64)
    dst = bv64(0x21000000)
    cap = z3.BitVec("cap", 64)
    out = bv64(0x22000000)
    st.path_conds.append(z3.ULE(olen, bv64(65536)))
    st.path_conds.append(z3.ULE(cap, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = obj, olen, dst, cap, out
    st.regions.extend([
        MemRegion("obj", obj, olen, writable=False),
        MemRegion("dst", dst, cap, writable=True),
        MemRegion("out", out, bv64(_CALL_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_parse_call_data",
    setup=_setup_parse_call_5,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == _ERR_INVALID,
        ret.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=rpc_codec_call_handler,
))

register_spec(ProofSpec(
    name="mako_ethrpc_parse_call_obj",
    setup=_setup_parse_call_5,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == _ERR_INVALID,
        ret.regs[0] == _ERR_OVERFLOW,
        ret.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=rpc_codec_call_handler,
))


# -- 12-18. Hex / scalar / key-value JSON writers ------------------------------

def _setup_write_hex_bytes(st: SymState) -> None:
    w = bv64(0x20000000)
    src = bv64(0x21000000)
    slen = z3.BitVec("slen", 64)
    dst = bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = w, src, slen
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("src", src, bv64(_MAX_HEX_BYTES), writable=False),
        MemRegion("dst", dst, bv64(4 + 2 * _MAX_HEX_BYTES), writable=True),
    ])


def _post_write_hex_bytes(e: SymState, ret: SymState) -> z3.BoolRef:
    slen = e.regs[2]
    dst = bv64(0x30000000)
    ok_mem = z3.And(
        load_le(ret.mem, dst, 1) == z3.BitVecVal(34, 8),
        load_le(ret.mem, dst + bv64(1), 1) == z3.BitVecVal(48, 8),
        load_le(ret.mem, dst + bv64(2), 1) == z3.BitVecVal(120, 8),
        load_le(ret.mem, dst + (slen << 1) + bv64(3), 1) == z3.BitVecVal(34, 8),
    )
    return z3.And(
        z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
        z3.Implies(z3.UGT(slen, bv64(_MAX_HEX_BYTES)), ret.regs[0] == _ERR_BOUNDS),
        z3.Implies(ret.regs[0] == _OK, ok_mem),
    )


register_spec(ProofSpec(
    name="mako_ethrpc_write_hex_bytes",
    setup=_setup_write_hex_bytes,
    postcond=_post_write_hex_bytes,
    call_handler=rpc_codec_call_handler,
))


def _setup_write_qraw(st: SymState) -> None:
    w = bv64(0x20000000)
    src = bv64(0x21000000)
    slen = z3.BitVec("slen", 64)
    st.path_conds.append(z3.ULE(slen, bv64(4096)))
    st.regs[0], st.regs[1], st.regs[2] = w, src, slen
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("src", src, slen, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_qraw",
    setup=_setup_write_qraw,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=rpc_codec_call_handler,
))


def _setup_write_u256(st: SymState) -> None:
    w = bv64(0x20000000)
    u = bv64(0x21000000)
    st.regs[0], st.regs[1] = w, u
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("u256", u, bv64(32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_hex_u256",
    setup=_setup_write_u256,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=rpc_codec_call_handler,
))


def _setup_write_dec(st: SymState) -> None:
    w = bv64(0x20000000)
    st.regs[0], st.regs[1] = w, z3.BitVec("val", 64)
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_ethrpc_write_dec_str",
    setup=_setup_write_dec,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=rpc_codec_call_handler,
))


def _setup_write_key(st: SymState) -> None:
    w = bv64(0x20000000)
    k = bv64(0x21000000)
    kl = z3.BitVec("klen", 64)
    st.path_conds.append(z3.ULE(kl, bv64(64)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = w, k, kl, z3.BitVec("comma", 64)
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("key", k, kl, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_key",
    setup=_setup_write_key,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=rpc_codec_call_handler,
))


def _setup_write_kv_u64(st: SymState) -> None:
    w = bv64(0x20000000)
    k = bv64(0x21000000)
    kl = z3.BitVec("klen", 64)
    st.path_conds.append(z3.ULE(kl, bv64(64)))
    st.regs[0] = w
    st.regs[1] = k
    st.regs[2] = kl
    st.regs[3] = z3.BitVec("val", 64)
    st.regs[4] = z3.BitVec("comma", 64)
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("key", k, kl, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_kv_u64",
    setup=_setup_write_kv_u64,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=rpc_codec_call_handler,
))


def _setup_write_kv_bytes(st: SymState) -> None:
    w = bv64(0x20000000)
    k = bv64(0x21000000)
    kl = z3.BitVec("klen", 64)
    src = bv64(0x22000000)
    sl = z3.BitVec("slen", 64)
    st.path_conds.append(z3.ULE(kl, bv64(64)))
    st.path_conds.append(z3.ULE(sl, bv64(4096)))
    st.regs[0] = w
    st.regs[1] = k
    st.regs[2] = kl
    st.regs[3] = src
    st.regs[4] = sl
    st.regs[5] = z3.BitVec("comma", 64)
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("key", k, kl, writable=False),
        MemRegion("src", src, sl, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_kv_bytes",
    setup=_setup_write_kv_bytes,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=rpc_codec_call_handler,
))


# -- 19-23. Block JSON writers -------------------------------------------------

def _setup_write_blk_part(st: SymState) -> None:
    add_ethrpc_rodata(st)
    w = bv64(0x20000000)
    blk = bv64(0x21000000)
    st.regs[0], st.regs[1] = w, blk
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("blk", blk, bv64(_BLK_SIZE), writable=False),
    ])


for _blk_fn in (
    "mako_ethrpc_write_blk_p1",
    "mako_ethrpc_write_blk_p2",
    "mako_ethrpc_write_blk_p3",
):
    register_spec(ProofSpec(
        name=_blk_fn,
        setup=_setup_write_blk_part,
        postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
        call_handler=rpc_codec_call_handler,
    ))


def _setup_write_blk_txs(st: SymState) -> None:
    add_ethrpc_rodata(st)
    w = bv64(0x20000000)
    txh = bv64(0x21000000)
    cnt = z3.BitVec("tx_count", 64)
    st.regs[0], st.regs[1], st.regs[2] = w, txh, cnt
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("tx_hashes", txh, bv64(_MAX_BLOCK_TXS * 32), writable=False),
    ])


def _inv_write_blk_txs(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.sp - bv64(48),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[21], bv64(_MAX_BLOCK_TXS)),
        z3.ULE(st.regs[22], st.regs[21]),
        load_le(st.mem, e.sp - bv64(48), 8) == e.regs[29],
        load_le(st.mem, e.sp - bv64(40), 8) == e.regs[30],
        load_le(st.mem, e.sp - bv64(32), 8) == e.regs[19],
        load_le(st.mem, e.sp - bv64(24), 8) == e.regs[20],
        load_le(st.mem, e.sp - bv64(16), 8) == e.regs[21],
        load_le(st.mem, e.sp - bv64(8), 8) == e.regs[22],
    )


register_spec(ProofSpec(
    name="mako_ethrpc_write_blk_txs",
    setup=_setup_write_blk_txs,
    postcond=lambda e, ret: z3.And(
        z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
        z3.Implies(z3.UGT(e.regs[2], bv64(_MAX_BLOCK_TXS)), ret.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=rpc_codec_call_handler,
    loops=[
        LoopInvariant(
            label=".Lwbt_loop",
            invariant=_inv_write_blk_txs,
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
                10, 11, 12, 13, 14, 15, 16, 17, 18,
                22, 29, 30,
            ),
            havoc_sp=True,
            havoc_mem=True,
        )
    ],
))


def _setup_write_block(st: SymState) -> None:
    add_ethrpc_rodata(st)
    w = bv64(0x20000000)
    blk = bv64(0x21000000)
    txh = bv64(0x22000000)
    st.regs[0], st.regs[1], st.regs[2] = w, blk, txh
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("blk", blk, bv64(_BLK_SIZE), writable=False),
        MemRegion("txh", txh, bv64(_MAX_BLOCK_TXS * 32), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_block",
    setup=_setup_write_block,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=rpc_codec_call_handler,
))


# -- 24-27. Receipt JSON writers -----------------------------------------------

def _setup_write_opt_addr(st: SymState) -> None:
    add_ethrpc_rodata(st)
    w = bv64(0x20000000)
    k = bv64(0x21000000)
    kl = z3.BitVec("klen", 64)
    addr = bv64(0x22000000)
    st.path_conds.append(z3.ULE(kl, bv64(64)))
    st.regs[0] = w
    st.regs[1] = k
    st.regs[2] = kl
    st.regs[3] = addr
    st.regs[4] = z3.BitVec("present", 64)
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("key", k, kl, writable=False),
        MemRegion("addr", addr, bv64(20), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_ethrpc_write_opt_addr",
    setup=_setup_write_opt_addr,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=rpc_codec_call_handler,
))


def _setup_write_rcpt(st: SymState) -> None:
    add_ethrpc_rodata(st)
    w = bv64(0x20000000)
    rcpt = bv64(0x21000000)
    st.regs[0], st.regs[1] = w, rcpt
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("rcpt", rcpt, bv64(_RCPT_SIZE), writable=False),
    ])


for _rcpt_fn in (
    "mako_ethrpc_write_rcpt_p1",
    "mako_ethrpc_write_rcpt_p2",
    "mako_ethrpc_write_receipt",
):
    register_spec(ProofSpec(
        name=_rcpt_fn,
        setup=_setup_write_rcpt,
        postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
        call_handler=rpc_codec_call_handler,
    ))
