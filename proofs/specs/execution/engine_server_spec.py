"""100% formal machine-code proofs for src/execution/engine/server.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)
_ERR_NOT_FOUND = bv64(-13)
_ERR_FULL = bv64(-14)
_RPC_ERR_METHOD_NOT_FOUND = bv64(-32601)
_RPC_ERR_INVALID_PARAMS = bv64(-32602)
_ENG_ERR_UNKNOWN_PAYLOAD = bv64(-38001)
_ENG_ERR_INVALID_FCU = bv64(-38002)
_ENG_ERR_INVALID_ATTRS = bv64(-38003)
_ENG_ERR_TOO_LARGE = bv64(-38004)

_HDR_SIZE = 720
_HDR_EXTRA_DATA = 96
_FCU_SIZE = 96
_PATTR_SIZE = 256
_POUT_SIZE = 160
_PSCR_SIZE = 80
_BCFG_SIZE = 64
_BOUT_SIZE = 528
_BOUT_ERR_CODE = 0
_DB_STATE_SIZE = 160
_RPC_REQ_SIZE = 64
_RPC_REQ_METHOD_OFF = 0
_RPC_REQ_METHOD_LEN = 8
_RPC_REQ_PARAMS_OFF = 16
_RPC_REQ_PARAMS_LEN = 24
_RPC_REQ_ID_OFF = 32
_RPC_REQ_ID_LEN = 40
_RPC_REQ_FLAGS = 48
_HTTP_REQ_SIZE = 80
_HTTP_REQ_METHOD = 0
_HTTP_REQ_AUTH_OFF = 24
_HTTP_REQ_AUTH_LEN = 32
_HTTP_REQ_BODY_OFF = 48
_HTTP_REQ_BODY_LEN = 56
_HTTP_REQ_FLAGS = 72
_JW_SIZE = 24
_JW_LEN = 16

_ENGBLK_SIZE = 800
_ENGJOB_SIZE = 832
_ENGS_SIZE = 400
_ENG_MAX_BLOCKS = 64
_ENG_MAX_JOBS = 16
_ENG_MAX_TXS = 256
_ENG_MAX_EXTRA = 32

_ENGS_DB = 0
_ENGS_WORK_DB = 8
_ENGS_TXPOOL = 16
_ENGS_PSCR = 24
_ENGS_JWT_SECRET = 56
_ENGS_BLOCKS = 64
_ENGS_BLOCK_CAP = 72
_ENGS_BLOCK_LEN = 80
_ENGS_JOBS = 96
_ENGS_JOB_CAP = 104
_ENGS_JOB_TX_SLICES = 120
_ENGS_JOB_TX_CAP = 128
_ENGS_JOB_TX_USED = 136
_ENGS_JOB_TX_ARENA = 144
_ENGS_JOB_TX_ARENA_CAP = 152
_ENGS_JOB_TX_ARENA_USED = 160
_ENGS_WORK_TX_SLICES = 168
_ENGS_WORK_TX_CAP = 176
_ENGS_WORK_TX_ARENA = 184
_ENGS_WORK_TX_ARENA_CAP = 192
_ENGS_FLAGS = 208
_ENGS_EVM_ARENA = 384

_DB_ACC_PTR = 0
_DB_ACC_CAP = 8
_DB_ACC_LEN = 16
_DB_SLOT_PTR = 24
_DB_SLOT_CAP = 32
_DB_SLOT_LEN = 40
_DB_CODE_PTR = 72
_DB_CODE_CAP = 80
_DB_CODE_LEN_F = 88
_DB_CODE_BUF = 96
_DB_CODE_BUF_CAP = 104
_DB_CODE_BUF_LEN = 112

_PSCR_TRIE_BLD = 0
_PSCR_HDR_RLP_BUF = 16
_PSCR_HDR_RLP_CAP = 24
_PSCR_RLP_TMP_BUF = 32
_PSCR_RLP_TMP_CAP = 40

_SRV_STR_LENS = {
    "mako_xeng_s_m_caps": 27,
    "mako_xeng_s_m_fcu3": 26,
    "mako_xeng_s_m_np3": 19,
    "mako_xeng_s_m_np4": 19,
    "mako_xeng_s_m_gp3": 19,
    "mako_xeng_s_m_gp4": 19,
    "mako_xeng_s_caps_res": 118,
    "mako_xeng_s_k_txs": 12,
    "mako_xeng_s_ve_exec": 22,
    "mako_xeng_s_ve_hash": 19,
    "mako_xeng_s_ve_par": 20,
    "mako_xeng_s_http_unauth": 24,
    "mako_xeng_s_http_bad": 23,
    "mako_xeng_s_http_mna": 30,
}


def _add_srv_rodata(st: SymState) -> None:
    base = 0x50000000
    off = 0
    for name, length in _SRV_STR_LENS.items():
        st.sym_addrs[name] = bv64(base + off)
        off += (length + 7) & ~7
    st.regions.append(MemRegion("srv_rodata", bv64(base), bv64(off), writable=False))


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


def _srv_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_http_copy_bytes":
        _check_slice(st, st.regs[0], st.regs[2], True, obligations, f"hcb_d_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"hcb_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_db_copy32":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"c32_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"c32_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_db_copy20":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"c20_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"c20_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_zero":
        _check_slice(st, st.regs[0], st.regs[1], True, obligations, f"bz_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_b256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"be_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"be_b_0x{st.pc:x}")
        rv = _ret_in(st, [bv64(0), bv64(1)], "be")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_b256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"biz_0x{st.pc:x}")
        rv = _ret_in(st, [bv64(0), bv64(1)], "biz")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"kec_d_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"kec_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_empty_requests_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"erh_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_header_encode":
        # (dst, cap, hdr, tmp, tmp_cap) -> encoded len <= cap or negative err
        _check_slice(st, st.regs[0], st.regs[1], True, obligations, f"he_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _HDR_SIZE, False, obligations, f"he_h_0x{st.pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], True, obligations, f"he_t_0x{st.pc:x}")
        cap = st.regs[1]
        rv = z3.BitVec(f"he_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rv, cap), rv == _ERR_BOUNDS, rv == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_payload_write_slice":
        addr = st.regs[0] + (st.regs[1] << bv64(4))
        check_mem_access(st, addr, 16, True, obligations, f"pws_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_payload_ordered_trie_root":
        # (root_out, slices, count, trie_bld)
        check_mem_access(st, st.regs[0], 32, True, obligations, f"otr_r_0x{st.pc:x}")
        _check_slice(
            st, st.regs[1], (st.regs[2] << bv64(4)), False, obligations, f"otr_s_0x{st.pc:x}"
        )
        rv = _ret_in(st, [_OK, _ERR_BOUNDS, _ERR_INVALID], "otr")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_payload_build":
        # (db, parent, attrs, txpool, pout, pscr)
        check_mem_access(st, st.regs[0], _DB_STATE_SIZE, True, obligations, f"pb_db_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _HDR_SIZE, False, obligations, f"pb_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _PATTR_SIZE, False, obligations, f"pb_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _POUT_SIZE, True, obligations, f"pb_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], _PSCR_SIZE, True, obligations, f"pb_s_0x{st.pc:x}")
        # Write bounded tx_count (<= ENG_MAX_TXS) into pout+24.
        txc = z3.BitVec(f"pb_txc_{st.steps}", 64)
        st.path_conds.append(z3.ULE(txc, bv64(_ENG_MAX_TXS)))
        st.mem = st.mem.store(st.regs[4] + bv64(24), txc, 8)
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_BOUNDS], "pb")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_block_execute":
        # (db, parent, hdr, txs, tx_cnt, bcfg, bout, pscr)
        check_mem_access(st, st.regs[0], _DB_STATE_SIZE, True, obligations, f"be_db_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _HDR_SIZE, False, obligations, f"be_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _HDR_SIZE, False, obligations, f"be_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], _BCFG_SIZE, False, obligations, f"be_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], _BOUT_SIZE, True, obligations, f"be_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[7], _PSCR_SIZE, True, obligations, f"be_s_0x{st.pc:x}")
        st.mem = st.mem.store(
            st.regs[6] + bv64(_BOUT_ERR_CODE), z3.BitVec(f"be_ec_{st.steps}", 64), 8
        )
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_BOUNDS], "bex")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_bytes_eq":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"jbe_a_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"jbe_b_0x{st.pc:x}")
        rv = _ret_in(st, [bv64(0), bv64(1)], "jbe")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_eng_is_null":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"ein_0x{st.pc:x}")
        rv = _ret_in(st, [bv64(0), bv64(1)], "ein")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_oprpc_extract_first_param":
        # (buf, poff, plen, buf_len, eoff_out, elen_out)
        _check_slice(st, st.regs[0], st.regs[3], False, obligations, f"efp_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"efp_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"efp_l_0x{st.pc:x}")
        blen = st.regs[3]
        eo = z3.BitVec(f"efp_o_{st.steps}", 64)
        el = z3.BitVec(f"efp_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(eo, blen))
        st.path_conds.append(z3.ULE(el, blen - eo))
        st.mem = st.mem.store(st.regs[4], eo, 8)
        st.mem = st.mem.store(st.regs[5], el, 8)
        rv = _ret_in(st, [_OK, _ERR_INVALID], "efp")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_arr_init":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"jai_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"jai_c_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[3], z3.BitVec(f"jai_cur_{st.steps}", 64), 8)
        rv = _ret_in(st, [_OK, _ERR_INVALID], "jai")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_arr_next":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"jan_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"jan_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"jan_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"jan_l_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[2], z3.BitVec(f"jan_nc_{st.steps}", 64), 8)
        st.mem = st.mem.store(st.regs[3], z3.BitVec(f"jan_o_{st.steps}", 64), 8)
        st.mem = st.mem.store(st.regs[4], z3.BitVec(f"jan_l_{st.steps}", 64), 8)
        rv = _ret_in(st, [bv64(0), bv64(1), _ERR_INVALID], "jan")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_obj_get":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"jog_b_0x{st.pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], False, obligations, f"jog_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"jog_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"jog_l_0x{st.pc:x}")
        blen = st.regs[2]
        vo = z3.BitVec(f"jog_o_{st.steps}", 64)
        vl = z3.BitVec(f"jog_l_{st.steps}", 64)
        st.path_conds.append(z3.ULE(vo, blen))
        st.path_conds.append(z3.ULE(vl, blen - vo))
        st.mem = st.mem.store(st.regs[5], vo, 8)
        st.mem = st.mem.store(st.regs[6], vl, 8)
        rv = _ret_in(st, [_OK, _ERR_NOT_FOUND, _ERR_INVALID], "jog")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_w_init":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwi_w_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[0], st.regs[1], 8)
        st.mem = st.mem.store(st.regs[0] + bv64(8), st.regs[2], 8)
        st.mem = st.mem.store(st.regs[0] + bv64(16), bv64(0), 8)
        clobber_caller_saved(st, tag)
        return
    if target == "mako_json_w_raw":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwr_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"jwr_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "jwr")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_eng_parse_b256_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pb256_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"pb256_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "pb256")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_eng_parse_b64_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pb64_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"pb64_d_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[2], z3.BitVec(f"pb64_v_{st.steps}", 64), 8)
        rv = _ret_in(st, [_OK, _ERR_INVALID], "pb64")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_rpc_parse_req":
        # (body, off, len, req_out)
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"rpr_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _RPC_REQ_SIZE, True, obligations, f"rpr_r_0x{st.pc:x}")
        blen = st.regs[2]
        req = st.regs[3]
        mo = z3.BitVec(f"rpr_mo_{st.steps}", 64)
        ml = z3.BitVec(f"rpr_ml_{st.steps}", 64)
        po = z3.BitVec(f"rpr_po_{st.steps}", 64)
        pl = z3.BitVec(f"rpr_pl_{st.steps}", 64)
        io = z3.BitVec(f"rpr_io_{st.steps}", 64)
        il = z3.BitVec(f"rpr_il_{st.steps}", 64)
        fl = z3.BitVec(f"rpr_fl_{st.steps}", 64)
        for o, ln in ((mo, ml), (po, pl), (io, il)):
            st.path_conds.append(z3.ULE(o, blen))
            st.path_conds.append(z3.ULE(ln, blen - o))
        st.mem = st.mem.store(req + bv64(_RPC_REQ_METHOD_OFF), mo, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_METHOD_LEN), ml, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_PARAMS_OFF), po, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_PARAMS_LEN), pl, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_ID_OFF), io, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_ID_LEN), il, 8)
        st.mem = st.mem.store(req + bv64(_RPC_REQ_FLAGS), fl, 8)
        rv = _ret_in(st, [_OK, bv64(-32700), bv64(-32600)], "rpr")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_rpc_write_result":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"rwr_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"rwr_i_0x{st.pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], False, obligations, f"rwr_r_0x{st.pc:x}")
        wlen = z3.BitVec(f"rwr_len_{st.steps}", 64)
        cap = load_le(st.mem, st.regs[0] + bv64(8), 8)
        st.path_conds.append(z3.ULE(wlen, cap))
        st.mem = st.mem.store(st.regs[0] + bv64(_JW_LEN), wlen, 8)
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "rwr")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_jwt_verify_hs256":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"jwt_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"jwt_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"jwt_i_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "jwt")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_http_parse_request":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"hpr_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _HTTP_REQ_SIZE, True, obligations, f"hpr_r_0x{st.pc:x}")
        rlen = st.regs[1]
        hreq = st.regs[2]
        bo = z3.BitVec(f"hpr_bo_{st.steps}", 64)
        bl = z3.BitVec(f"hpr_bl_{st.steps}", 64)
        st.path_conds.append(z3.ULE(bo, rlen))
        st.path_conds.append(z3.ULE(bl, rlen - bo))
        st.mem = st.mem.store(hreq + bv64(_HTTP_REQ_METHOD), z3.BitVec(f"hpr_m_{st.steps}", 64), 8)
        st.mem = st.mem.store(hreq + bv64(_HTTP_REQ_BODY_OFF), bo, 8)
        st.mem = st.mem.store(hreq + bv64(_HTTP_REQ_BODY_LEN), bl, 8)
        rv = _ret_in(st, [_OK, _ERR_NOT_FOUND, _ERR_INVALID], "hpr")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_http_write_response":
        _check_slice(st, st.regs[0], st.regs[1], True, obligations, f"hwr_d_0x{st.pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], False, obligations, f"hwr_b_0x{st.pc:x}")
        cap = st.regs[1]
        rv = z3.BitVec(f"hwr_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rv, cap), rv == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    # Internal engine codec/server callees
    if target == "mako_exec_eng_clone_db":
        check_mem_access(st, st.regs[0], _DB_STATE_SIZE, True, obligations, f"cdb_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _DB_STATE_SIZE, False, obligations, f"cdb_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "cdb")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_copy_hdr_owned":
        check_mem_access(st, st.regs[0], _HDR_SIZE, True, obligations, f"cho_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _ENG_MAX_EXTRA, True, obligations, f"cho_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _HDR_SIZE, False, obligations, f"cho_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_exec_eng_find_block":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, False, obligations, f"fb_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fb_h_0x{st.pc:x}")
        rv = z3.BitVec(f"fb_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(rv, bv64(_ENG_MAX_BLOCKS)), rv == _ERR_NOT_FOUND))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_store_block":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"sb_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _HDR_SIZE, False, obligations, f"sb_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sb_k_0x{st.pc:x}")
        rv = z3.BitVec(f"sb_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(rv, bv64(_ENG_MAX_BLOCKS)), rv == _ERR_FULL))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_find_job":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, False, obligations, f"fj_s_0x{st.pc:x}")
        rv = z3.BitVec(f"fj_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(rv, bv64(_ENG_MAX_JOBS)), rv == _ERR_NOT_FOUND))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_derive_pid":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"dp_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _PATTR_SIZE, False, obligations, f"dp_a_0x{st.pc:x}")
        rv = z3.BitVec(f"dp_{st.steps}", 64)
        st.path_conds.append(rv != bv64(0))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_cache_one_tx":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"cot_s_0x{st.pc:x}")
        check_mem_access(
            st, st.regs[1] + (st.regs[2] << bv64(4)), 16, False, obligations, f"cot_sl_0x{st.pc:x}"
        )
        rv = z3.BitVec(f"cot_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rv, bv64(131072)), rv == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_cache_job_txs":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"cjt_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"cjt_o_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[3], z3.BitVec(f"cjt_off_{st.steps}", 64), 8)
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "cjt")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_alloc_job_slot":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"ajs_s_0x{st.pc:x}")
        rv = z3.BitVec(f"ajs_{st.steps}", 64)
        jbase = bv64(0x23000000)
        jlim = bv64(0x23000000 + (_ENG_MAX_JOBS - 1) * _ENGJOB_SIZE)
        st.path_conds.append(z3.Or(rv == bv64(0), z3.And(z3.UGE(rv, jbase), z3.ULE(rv, jlim))))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_cache_job":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"cj_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _HDR_SIZE, False, obligations, f"cj_h_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "cj")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_rehash_v4":
        check_mem_access(st, st.regs[0], _HDR_SIZE, True, obligations, f"rv4_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _PSCR_SIZE, True, obligations, f"rv4_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS, _ERR_INVALID], "rv4")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_extract_params":
        # (buf, poff, plen, buf_len, n, out_params)
        _check_slice(st, st.regs[0], st.regs[3], False, obligations, f"ep_b_0x{st.pc:x}")
        n = st.regs[4]
        out_p = st.regs[5]
        _check_slice(st, out_p, (n << bv64(4)), True, obligations, f"ep_o_0x{st.pc:x}")
        blen = st.regs[3]
        for idx in range(4):
            o = z3.BitVec(f"ep_o{idx}_{st.steps}", 64)
            ln = z3.BitVec(f"ep_l{idx}_{st.steps}", 64)
            st.path_conds.append(z3.ULE(o, blen))
            st.path_conds.append(z3.ULE(ln, blen - o))
            # Only write within n (n is concrete 1, 2, 3, or 4 at call sites).
            if z3.is_true(z3.simplify(z3.ULT(bv64(idx), n))):
                st.mem = st.mem.store(out_p + bv64(idx * 16), o, 8)
                st.mem = st.mem.store(out_p + bv64(idx * 16 + 8), ln, 8)
        rv = _ret_in(st, [_OK, _RPC_ERR_INVALID_PARAMS], "ep")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_fcu_state":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"pfs_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _FCU_SIZE, True, obligations, f"pfs_o_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "pfs")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_validate_fcu_hashes":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"vfh_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _FCU_SIZE, False, obligations, f"vfh_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"vfh_i_0x{st.pc:x}")
        hi = z3.BitVec(f"vfh_hi_{st.steps}", 64)
        st.path_conds.append(z3.ULT(hi, bv64(_ENG_MAX_BLOCKS)))
        st.mem = st.mem.store(st.regs[2], hi, 8)
        rv = _ret_in(st, [bv64(0), bv64(1), _ENG_ERR_INVALID_FCU], "vfh")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_attrs_core":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"pac_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _PATTR_SIZE, True, obligations, f"pac_a_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "pac")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_attrs_op":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"pao_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _PATTR_SIZE, True, obligations, f"pao_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _ENGS_SIZE, True, obligations, f"pao_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_BOUNDS], "pao")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_build_and_cache":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"bac_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _HDR_SIZE, False, obligations, f"bac_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _PATTR_SIZE, True, obligations, f"bac_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"bac_p_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[3], z3.BitVec(f"bac_pid_{st.steps}", 64), 8)
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_BOUNDS], "bac")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_fcu_build_attrs":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"fba_s_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"fba_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 32, False, obligations, f"fba_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], _JW_SIZE, True, obligations, f"fba_w_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ENG_ERR_INVALID_ATTRS, _ERR_BOUNDS], "fba")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_write_fcu_result":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wfr_w_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wfr")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_write_get_payload":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wgp_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _ENGJOB_SIZE, False, obligations, f"wgp_j_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wgp")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_fill_txs_root":
        check_mem_access(st, st.regs[0], _HDR_SIZE, True, obligations, f"ftr_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _PSCR_SIZE, True, obligations, f"ftr_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS, _ERR_INVALID], "ftr")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_check_empty_arr":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"cea_b_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "cea")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_payload_hdr1":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"pph1_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _HDR_SIZE, True, obligations, f"pph1_h_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "pph1")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_payload_hdr2":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"pph2_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _HDR_SIZE, True, obligations, f"pph2_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _ENG_MAX_EXTRA, True, obligations, f"pph2_e_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "pph2")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_payload_ext":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"ppe_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _HDR_SIZE, True, obligations, f"ppe_h_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "ppe")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_tx_array":
        _check_slice(st, st.regs[0], st.regs[2], False, obligations, f"pta_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[7], 8, True, obligations, f"pta_c_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_BOUNDS], "pta")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_new_payload":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"pnp_s_0x{st.pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"pnp_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], _HDR_SIZE, True, obligations, f"pnp_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"pnp_c_0x{st.pc:x}")
        txc = z3.BitVec(f"pnp_txc_{st.steps}", 64)
        st.path_conds.append(z3.ULE(txc, bv64(_ENG_MAX_TXS)))
        st.mem = st.mem.store(st.regs[6], txc, 8)
        rv = _ret_in(st, [_OK, _RPC_ERR_INVALID_PARAMS, _ENG_ERR_TOO_LARGE], "pnp")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_run_new_payload":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"rnp_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _HDR_SIZE, False, obligations, f"rnp_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _HDR_SIZE, True, obligations, f"rnp_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"rnp_o_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[4], z3.BitVec(f"rnp_st_{st.steps}", 64), 8)
        rv = _ret_in(st, [_OK, bv64(1), _ERR_BOUNDS, _ERR_FULL], "rnp")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_write_np_status":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wns_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _HDR_SIZE, False, obligations, f"wns_h_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wns")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_write_payload_status":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wps_w_0x{st.pc:x}")
        if not z3.is_true(z3.simplify(st.regs[2] == bv64(0))):
            saved = list(st.path_conds)
            st.path_conds.append(st.regs[2] != bv64(0))
            check_mem_access(st, st.regs[2], 32, False, obligations, f"wps_l_0x{st.pc:x}")
            st.path_conds = saved
        if not z3.is_true(z3.simplify(st.regs[3] == bv64(0))):
            saved = list(st.path_conds)
            st.path_conds.append(st.regs[3] != bv64(0))
            _check_slice(st, st.regs[3], st.regs[4], False, obligations, f"wps_e_0x{st.pc:x}")
            st.path_conds = saved
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wps")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_route_method":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"rm_0x{st.pc:x}")
        rv = _ret_in(st, [
            bv64(1), bv64(2), bv64(3), bv64(4), bv64(5), bv64(6), _ERR_NOT_FOUND,
        ], "rm")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_exec_caps":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"ec_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _RPC_REQ_SIZE, False, obligations, f"ec_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _JW_SIZE, True, obligations, f"ec_w_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _RPC_ERR_INVALID_PARAMS, _ERR_BOUNDS], "ec")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_exec_fcu_v3":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"ef_s_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"ef_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _RPC_REQ_SIZE, False, obligations, f"ef_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _JW_SIZE, True, obligations, f"ef_w_0x{st.pc:x}")
        rv = _ret_in(st, [
            _OK, _RPC_ERR_INVALID_PARAMS, _ENG_ERR_INVALID_FCU, _ENG_ERR_INVALID_ATTRS,
            _ERR_BOUNDS,
        ], "ef")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_exec_eng_exec_new_payload", "mako_exec_eng_exec_get_payload"):
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"enp_s_0x{st.pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"enp_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _RPC_REQ_SIZE, False, obligations, f"enp_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], _JW_SIZE, True, obligations, f"enp_w_0x{st.pc:x}")
        rv = _ret_in(st, [
            _OK, _RPC_ERR_INVALID_PARAMS, _ENG_ERR_UNKNOWN_PAYLOAD, _ENG_ERR_TOO_LARGE,
            _ERR_BOUNDS,
        ], "enp")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_dispatch":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"dsp_s_0x{st.pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"dsp_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _RPC_REQ_SIZE, False, obligations, f"dsp_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], _JW_SIZE, True, obligations, f"dsp_w_0x{st.pc:x}")
        cap = load_le(st.mem, st.regs[5] + bv64(8), 8)
        wlen = z3.BitVec(f"dsp_len_{st.steps}", 64)
        st.path_conds.append(z3.ULE(wlen, cap))
        st.mem = st.mem.store(st.regs[5] + bv64(_JW_LEN), wlen, 8)
        rv = _ret_in(st, [
            _OK, _RPC_ERR_METHOD_NOT_FOUND, _RPC_ERR_INVALID_PARAMS, _ENG_ERR_UNKNOWN_PAYLOAD,
            _ERR_BOUNDS,
        ], "dsp")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_write_rpc_err":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wre_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"wre_i_0x{st.pc:x}")
        cap = load_le(st.mem, st.regs[0] + bv64(8), 8)
        wlen = z3.BitVec(f"wre_len_{st.steps}", 64)
        st.path_conds.append(z3.ULE(wlen, cap))
        st.mem = st.mem.store(st.regs[0] + bv64(_JW_LEN), wlen, 8)
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wre")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_check_jwt":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, False, obligations, f"cj_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _HTTP_REQ_SIZE, False, obligations, f"cj_r_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "cjwt")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_handle_rpc":
        check_mem_access(st, st.regs[0], _ENGS_SIZE, True, obligations, f"hr_s_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"hr_b_0x{st.pc:x}")
        _check_slice(st, st.regs[3], st.regs[4], True, obligations, f"hr_r_0x{st.pc:x}")
        _check_slice(st, st.regs[5], st.regs[6], True, obligations, f"hr_t_0x{st.pc:x}")
        cap = st.regs[4]
        rv = z3.BitVec(f"hr_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULE(rv, cap), rv == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    raise AssertionError(f"unmodeled call target in engine_server_spec: {target}")


# -- 1. mako_exec_eng_clone_db ------------------------------------------------

def _setup_clone_db(st: SymState) -> None:
    dst, src = bv64(0x20000000), bv64(0x21000000)
    st.regs[0], st.regs[1] = dst, src
    d_ac, s_al = z3.BitVec("d_ac", 64), z3.BitVec("s_al", 64)
    d_sc, s_sl = z3.BitVec("d_sc", 64), z3.BitVec("s_sl", 64)
    d_cc, s_cl = z3.BitVec("d_cc", 64), z3.BitVec("s_cl", 64)
    d_bc, s_bl = z3.BitVec("d_bc", 64), z3.BitVec("s_bl", 64)
    for v in (d_ac, s_al, d_sc, s_sl, d_cc, s_cl):
        st.path_conds.append(z3.ULE(v, bv64(1024)))
    for v in (d_bc, s_bl):
        st.path_conds.append(z3.ULE(v, bv64(65536)))
    st.regions.extend([
        MemRegion("dst", dst, bv64(_DB_STATE_SIZE), writable=True),
        MemRegion("src", src, bv64(_DB_STATE_SIZE), writable=False),
        MemRegion("d_acc", bv64(0x22000000), (d_ac << bv64(7)), writable=True),
        MemRegion("s_acc", bv64(0x23000000), (s_al << bv64(7)), writable=False),
        MemRegion("d_slot", bv64(0x24000000), (d_sc << bv64(7)), writable=True),
        MemRegion("s_slot", bv64(0x25000000), (s_sl << bv64(7)), writable=False),
        MemRegion("d_code", bv64(0x26000000), (d_cc << bv64(6)), writable=True),
        MemRegion("s_code", bv64(0x27000000), (s_cl << bv64(6)), writable=False),
        MemRegion("d_cbuf", bv64(0x28000000), d_bc, writable=True),
        MemRegion("s_cbuf", bv64(0x29000000), s_bl, writable=False),
    ])


def _pre_clone_db(e: SymState) -> z3.BoolRef:
    d, s = e.regs[0], e.regs[1]
    return z3.And(
        load_le(e.mem.base, d + bv64(_DB_ACC_PTR), 8) == bv64(0x22000000),
        load_le(e.mem.base, d + bv64(_DB_ACC_CAP), 8) == z3.BitVec("d_ac", 64),
        load_le(e.mem.base, s + bv64(_DB_ACC_PTR), 8) == bv64(0x23000000),
        load_le(e.mem.base, s + bv64(_DB_ACC_LEN), 8) == z3.BitVec("s_al", 64),
        load_le(e.mem.base, d + bv64(_DB_SLOT_PTR), 8) == bv64(0x24000000),
        load_le(e.mem.base, d + bv64(_DB_SLOT_CAP), 8) == z3.BitVec("d_sc", 64),
        load_le(e.mem.base, s + bv64(_DB_SLOT_PTR), 8) == bv64(0x25000000),
        load_le(e.mem.base, s + bv64(_DB_SLOT_LEN), 8) == z3.BitVec("s_sl", 64),
        load_le(e.mem.base, d + bv64(_DB_CODE_PTR), 8) == bv64(0x26000000),
        load_le(e.mem.base, d + bv64(_DB_CODE_CAP), 8) == z3.BitVec("d_cc", 64),
        load_le(e.mem.base, s + bv64(_DB_CODE_PTR), 8) == bv64(0x27000000),
        load_le(e.mem.base, s + bv64(_DB_CODE_LEN_F), 8) == z3.BitVec("s_cl", 64),
        load_le(e.mem.base, d + bv64(_DB_CODE_BUF), 8) == bv64(0x28000000),
        load_le(e.mem.base, d + bv64(_DB_CODE_BUF_CAP), 8) == z3.BitVec("d_bc", 64),
        load_le(e.mem.base, s + bv64(_DB_CODE_BUF), 8) == bv64(0x29000000),
        load_le(e.mem.base, s + bv64(_DB_CODE_BUF_LEN), 8) == z3.BitVec("s_bl", 64),
    )


register_spec(ProofSpec(
    name="mako_exec_eng_clone_db",
    setup=_setup_clone_db,
    precond=_pre_clone_db,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=_srv_call_handler,
))

# -- 2. mako_exec_eng_copy_hdr_owned ------------------------------------------

def _setup_copy_hdr_owned(st: SymState) -> None:
    dh, de, sh = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000)
    st.regs[0], st.regs[1], st.regs[2] = dh, de, sh
    st.regions.extend([
        MemRegion("dh", dh, bv64(_HDR_SIZE), writable=True),
        MemRegion("de", de, bv64(_ENG_MAX_EXTRA), writable=True),
        MemRegion("sh", sh, bv64(_HDR_SIZE), writable=False),
        MemRegion("se", bv64(0x23000000), bv64(_ENG_MAX_EXTRA), writable=False),
    ])


def _pre_copy_hdr_owned(e: SymState) -> z3.BoolRef:
    ep = load_le(e.mem.base, e.regs[2] + bv64(_HDR_EXTRA_DATA), 8)
    return z3.Or(ep == bv64(0), ep == bv64(0x23000000))


register_spec(ProofSpec(
    name="mako_exec_eng_copy_hdr_owned",
    setup=_setup_copy_hdr_owned,
    precond=_pre_copy_hdr_owned,
    postcond=lambda e, ret: load_le(ret.mem, e.regs[0] + bv64(_HDR_EXTRA_DATA), 8) == e.regs[1],
    call_handler=_srv_call_handler,
))

# -- 3. mako_exec_eng_find_block ----------------------------------------------

def _setup_find_block(st: SymState) -> None:
    srv, h = bv64(0x20000000), bv64(0x21000000)
    st.regs[0], st.regs[1] = srv, h
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=False),
        MemRegion("hash", h, bv64(32), writable=False),
        MemRegion("blocks", bv64(0x22000000), bv64(_ENG_MAX_BLOCKS * _ENGBLK_SIZE), writable=False),
    ])


def _inv_fb(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.sp - bv64(64),
        st.regs[19] == bv64(0x22000000),
        z3.ULE(st.regs[20], bv64(_ENG_MAX_BLOCKS)),
        st.regs[21] == e.regs[1],
        z3.ULE(st.regs[22], st.regs[20]),
        st.regs[23] == bv64(_ENGBLK_SIZE),
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
    )


register_spec(ProofSpec(
    name="mako_exec_eng_find_block",
    setup=_setup_find_block,
    precond=lambda e: load_le(e.mem.base, e.regs[0] + bv64(_ENGS_BLOCKS), 8) == bv64(0x22000000),
    postcond=lambda e, ret: z3.Or(
        z3.ULT(ret.regs[0], bv64(_ENG_MAX_BLOCKS)), ret.regs[0] == _ERR_NOT_FOUND
    ),
    call_handler=_srv_call_handler,
    loops=[
        LoopInvariant(
            label=".Lfb_loop",
            invariant=_inv_fb,
            variant=lambda e, st: st.regs[20] - st.regs[22],
            havoc_regs=list(range(0, 19)) + [22, 29, 30],
            havoc_sp=True,
            havoc_mem=True,
        )
    ],
))

# -- 4. mako_exec_eng_store_block ---------------------------------------------

def _setup_store_block(st: SymState) -> None:
    srv, hdr, h = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000)
    st.regs[0], st.regs[1], st.regs[2] = srv, hdr, h
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False),
        MemRegion("hash", h, bv64(32), writable=False),
        MemRegion("blocks", bv64(0x23000000), bv64(_ENG_MAX_BLOCKS * _ENGBLK_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_store_block",
    setup=_setup_store_block,
    precond=lambda e: load_le(e.mem.base, e.regs[0] + bv64(_ENGS_BLOCKS), 8) == bv64(0x23000000),
    postcond=lambda e, ret: z3.Or(
        z3.ULT(ret.regs[0], bv64(_ENG_MAX_BLOCKS)), ret.regs[0] == _ERR_FULL
    ),
    call_handler=_srv_call_handler,
))

# -- 5. mako_exec_eng_init ----------------------------------------------------

register_spec(ProofSpec(
    name="mako_exec_eng_init",
    setup=_setup_store_block,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_FULL),
    call_handler=_srv_call_handler,
))

# -- 6. mako_exec_eng_find_job ------------------------------------------------

def _setup_find_job(st: SymState) -> None:
    srv = bv64(0x20000000)
    st.regs[0], st.regs[1] = srv, z3.BitVec("pid", 64)
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=False),
        MemRegion("jobs", bv64(0x22000000), bv64(_ENG_MAX_JOBS * _ENGJOB_SIZE), writable=False),
    ])


def _inv_fj(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.regs[1] == e.regs[1],
        st.regs[1] != bv64(0),
        st.regs[2] == bv64(0x22000000),
        z3.ULE(st.regs[3], bv64(_ENG_MAX_JOBS)),
        z3.ULE(st.regs[4], st.regs[3]),
        st.regs[5] == bv64(_ENGJOB_SIZE),
    )


register_spec(ProofSpec(
    name="mako_exec_eng_find_job",
    setup=_setup_find_job,
    precond=lambda e: load_le(e.mem.base, e.regs[0] + bv64(_ENGS_JOBS), 8) == bv64(0x22000000),
    postcond=lambda e, ret: z3.And(
        z3.Or(z3.ULT(ret.regs[0], bv64(_ENG_MAX_JOBS)), ret.regs[0] == _ERR_NOT_FOUND),
        z3.Implies(e.regs[1] == bv64(0), ret.regs[0] == _ERR_NOT_FOUND),
    ),
    loops=[
        LoopInvariant(
            label=".Lfj_loop",
            invariant=_inv_fj,
            variant=lambda e, st: st.regs[3] - st.regs[4],
            havoc_regs=[4, 6, 7, 8],
            havoc_sp=False,
            havoc_mem=False,
        )
    ],
))

# -- 7. mako_exec_eng_derive_pid ----------------------------------------------

def _setup_derive_pid(st: SymState) -> None:
    ph, pa = bv64(0x20000000), bv64(0x21000000)
    st.regs[0], st.regs[1] = ph, pa
    st.regions.extend([
        MemRegion("ph", ph, bv64(32), writable=False),
        MemRegion("pa", pa, bv64(_PATTR_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_derive_pid",
    setup=_setup_derive_pid,
    postcond=lambda e, ret: z3.And(
        z3.Extract(63, 56, ret.regs[0]) == z3.BitVecVal(3, 8),
        ret.regs[0] != bv64(0),
    ),
    call_handler=_srv_call_handler,
))

# -- 8a. mako_exec_eng_cache_one_tx -------------------------------------------

def _setup_cache_one_tx(st: SymState) -> None:
    srv, ssl = bv64(0x20000000), bv64(0x21000000)
    src_i = z3.BitVec("src_i", 64)
    dst_i = z3.BitVec("dst_i", 64)
    aused = z3.BitVec("aused", 64)
    jcap = z3.BitVec("jcap", 64)
    tx_len = z3.BitVec("tx_len", 64)
    st.path_conds.append(z3.ULT(src_i, bv64(_ENG_MAX_TXS)))
    st.path_conds.append(z3.ULT(dst_i, bv64(4096)))
    st.path_conds.append(z3.ULE(jcap, bv64(131072)))
    st.path_conds.append(z3.ULE(aused, jcap))
    st.path_conds.append(z3.ULE(tx_len, bv64(131072)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = srv, ssl, src_i, dst_i, aused
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=False),
        MemRegion("ssl", ssl, bv64(_ENG_MAX_TXS * 16), writable=False),
        MemRegion("src_tx", bv64(0x22000000), tx_len, writable=False),
        MemRegion("jarena", bv64(0x23000000), jcap, writable=True),
        MemRegion("jslices", bv64(0x24000000), bv64(4096 * 16), writable=True),
    ])


def _pre_cache_one_tx(e: SymState) -> z3.BoolRef:
    srv, ssl, src_i = e.regs[0], e.regs[1], e.regs[2]
    sl_addr = ssl + (src_i << bv64(4))
    return z3.And(
        load_le(e.mem.base, sl_addr, 8) == bv64(0x22000000),
        load_le(e.mem.base, sl_addr + bv64(8), 8) == z3.BitVec("tx_len", 64),
        load_le(e.mem.base, srv + bv64(_ENGS_JOB_TX_ARENA), 8) == bv64(0x23000000),
        load_le(e.mem.base, srv + bv64(_ENGS_JOB_TX_ARENA_CAP), 8) == z3.BitVec("jcap", 64),
        load_le(e.mem.base, srv + bv64(_ENGS_JOB_TX_SLICES), 8) == bv64(0x24000000),
    )


register_spec(ProofSpec(
    name="mako_exec_eng_cache_one_tx",
    setup=_setup_cache_one_tx,
    precond=_pre_cache_one_tx,
    postcond=lambda e, ret: z3.Or(
        z3.ULE(ret.regs[0], z3.BitVec("jcap", 64)), ret.regs[0] == _ERR_BOUNDS
    ),
    call_handler=_srv_call_handler,
))

# -- 8b. mako_exec_eng_cache_job_txs ------------------------------------------

def _setup_cache_job_txs(st: SymState) -> None:
    srv, ssl, oout = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000)
    tx_cnt = z3.BitVec("tx_cnt", 64)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = srv, ssl, tx_cnt, oout
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("ssl", ssl, bv64(_ENG_MAX_TXS * 16), writable=False),
        MemRegion("oout", oout, bv64(8), writable=True),
    ])


def _inv_cjt(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.sp - bv64(80),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        st.regs[22] == e.regs[3],
        z3.ULE(st.regs[21], bv64(_ENG_MAX_TXS)),
        z3.ULE(st.regs[25], st.regs[21]),
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
        load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
        load_le(st.mem, st.sp + bv64(64), 8) == e.regs[25],
        load_le(st.mem, st.sp + bv64(72), 8) == e.regs[26],
    )


register_spec(ProofSpec(
    name="mako_exec_eng_cache_job_txs",
    setup=_setup_cache_job_txs,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=_srv_call_handler,
    loops=[
        LoopInvariant(
            label=".Lcjt_loop",
            invariant=_inv_cjt,
            variant=lambda e, st: st.regs[21] - st.regs[25],
            havoc_regs=list(range(0, 19)) + [24, 25, 29, 30],
            havoc_sp=True,
            havoc_mem=True,
        )
    ],
))

# -- 9. mako_exec_eng_cache_job -----------------------------------------------

def _setup_cache_job(st: SymState) -> None:
    srv, hdr, txs = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000)
    st.regs[0], st.regs[1], st.regs[2] = srv, z3.BitVec("pid", 64), hdr
    st.regs[3], st.regs[4], st.regs[5] = z3.BitVec("bval", 64), txs, z3.BitVec("txc", 64)
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False),
        MemRegion("txs", txs, bv64(_ENG_MAX_TXS * 16), writable=False),
        MemRegion("jobs", bv64(0x23000000), bv64(_ENG_MAX_JOBS * _ENGJOB_SIZE), writable=True),
    ])


def _setup_alloc_job_slot(st: SymState) -> None:
    srv = bv64(0x20000000)
    st.regs[0] = srv
    st.regions.append(MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_exec_eng_alloc_job_slot",
    setup=_setup_alloc_job_slot,
    precond=lambda e: load_le(e.mem.base, e.regs[0] + bv64(_ENGS_JOBS), 8) == bv64(0x23000000),
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == bv64(0),
        z3.And(
            z3.UGE(ret.regs[0], bv64(0x23000000)),
            z3.ULE(ret.regs[0], bv64(0x23000000 + (_ENG_MAX_JOBS - 1) * _ENGJOB_SIZE)),
        ),
    ),
))


register_spec(ProofSpec(
    name="mako_exec_eng_cache_job",
    setup=_setup_cache_job,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=_srv_call_handler,
))

# -- 10. mako_exec_eng_route_method -------------------------------------------

def _setup_route_method(st: SymState) -> None:
    _add_srv_rodata(st)
    name = bv64(0x20000000)
    nlen = z3.BitVec("nlen", 64)
    st.path_conds.append(z3.ULE(nlen, bv64(128)))
    st.regs[0], st.regs[1] = name, nlen
    st.regions.append(MemRegion("name", name, nlen, writable=False))


register_spec(ProofSpec(
    name="mako_exec_eng_route_method",
    setup=_setup_route_method,
    postcond=lambda e, ret: z3.Or(
        z3.And(z3.UGE(ret.regs[0], bv64(1)), z3.ULE(ret.regs[0], bv64(6))),
        ret.regs[0] == _ERR_NOT_FOUND,
    ),
    call_handler=_srv_call_handler,
))

# -- 11. mako_exec_eng_exec_caps ----------------------------------------------

def _setup_exec_caps(st: SymState) -> None:
    _add_srv_rodata(st)
    buf, req, w = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000)
    blen = z3.BitVec("blen", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = buf, blen, req, w
    st.regions.extend([
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("req", req, bv64(_RPC_REQ_SIZE), writable=False),
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_exec_caps",
    setup=_setup_exec_caps,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK, ret.regs[0] == _RPC_ERR_INVALID_PARAMS, ret.regs[0] == _ERR_BOUNDS
    ),
    call_handler=_srv_call_handler,
))

# -- 12a. mako_exec_eng_build_and_cache ---------------------------------------

def _setup_build_and_cache(st: SymState) -> None:
    srv, hhdr, pa, pout = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = srv, hhdr, pa, pout
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("hhdr", hhdr, bv64(_HDR_SIZE), writable=False),
        MemRegion("pa", pa, bv64(_PATTR_SIZE), writable=True),
        MemRegion("pid_out", pout, bv64(8), writable=True),
        MemRegion("db", bv64(0x24000000), bv64(_DB_STATE_SIZE), writable=True),
        MemRegion("wdb", bv64(0x25000000), bv64(_DB_STATE_SIZE), writable=True),
        MemRegion("pscr", bv64(0x26000000), bv64(_PSCR_SIZE), writable=True),
    ])


def _pre_srv_ptrs(e: SymState) -> z3.BoolRef:
    s = e.regs[0]
    return z3.And(
        load_le(e.mem.base, s + bv64(_ENGS_DB), 8) == bv64(0x24000000),
        load_le(e.mem.base, s + bv64(_ENGS_WORK_DB), 8) == bv64(0x25000000),
        load_le(e.mem.base, s + bv64(_ENGS_PSCR), 8) == bv64(0x26000000),
    )


register_spec(ProofSpec(
    name="mako_exec_eng_build_and_cache",
    setup=_setup_build_and_cache,
    precond=_pre_srv_ptrs,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID, ret.regs[0] == _ERR_BOUNDS
    ),
    call_handler=_srv_call_handler,
    stack_limit=1280,
))

# -- 12b. mako_exec_eng_rehash_v4 ---------------------------------------------

def _setup_rehash_v4(st: SymState) -> None:
    hdr, scr = bv64(0x20000000), bv64(0x21000000)
    hcap, tcap = z3.BitVec("hcap", 64), z3.BitVec("tcap", 64)
    st.path_conds.append(z3.ULE(hcap, bv64(4096)))
    st.path_conds.append(z3.ULE(tcap, bv64(4096)))
    st.regs[0], st.regs[1], st.regs[2] = hdr, scr, z3.BitVec("flags", 64)
    st.regions.extend([
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True),
        MemRegion("scr", scr, bv64(_PSCR_SIZE), writable=False),
        MemRegion("hrlp", bv64(0x22000000), hcap, writable=True),
        MemRegion("trlp", bv64(0x23000000), tcap, writable=True),
    ])


def _pre_rehash_v4(e: SymState) -> z3.BoolRef:
    scr = e.regs[1]
    return z3.And(
        load_le(e.mem.base, scr + bv64(_PSCR_HDR_RLP_BUF), 8) == bv64(0x22000000),
        load_le(e.mem.base, scr + bv64(_PSCR_HDR_RLP_CAP), 8) == z3.BitVec("hcap", 64),
        load_le(e.mem.base, scr + bv64(_PSCR_RLP_TMP_BUF), 8) == bv64(0x23000000),
        load_le(e.mem.base, scr + bv64(_PSCR_RLP_TMP_CAP), 8) == z3.BitVec("tcap", 64),
    )


register_spec(ProofSpec(
    name="mako_exec_eng_rehash_v4",
    setup=_setup_rehash_v4,
    precond=_pre_rehash_v4,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS, ret.regs[0] == _ERR_INVALID
    ),
    call_handler=_srv_call_handler,
))

# -- 13. mako_exec_eng_validate_fcu_hashes ------------------------------------

def _setup_validate_fcu(st: SymState) -> None:
    srv, fcu, hout = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000)
    st.regs[0], st.regs[1], st.regs[2] = srv, fcu, hout
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("fcu", fcu, bv64(_FCU_SIZE), writable=False),
        MemRegion("hout", hout, bv64(8), writable=True),
        MemRegion("blocks", bv64(0x23000000), bv64(_ENG_MAX_BLOCKS * _ENGBLK_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_validate_fcu_hashes",
    setup=_setup_validate_fcu,
    precond=lambda e: load_le(e.mem.base, e.regs[0] + bv64(_ENGS_BLOCKS), 8) == bv64(0x23000000),
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == bv64(0), ret.regs[0] == bv64(1), ret.regs[0] == _ENG_ERR_INVALID_FCU
    ),
    call_handler=_srv_call_handler,
))

# -- 14. mako_exec_eng_extract_params -----------------------------------------

def _setup_extract_params(st: SymState) -> None:
    buf, out_p = bv64(0x20000000), bv64(0x21000000)
    poff, plen, blen = z3.BitVec("poff", 64), z3.BitVec("plen", 64), z3.BitVec("blen", 64)
    n = z3.BitVec("exp_n", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(n, bv64(4)))
    st.regs[0], st.regs[1], st.regs[2] = buf, poff, plen
    st.regs[3], st.regs[4], st.regs[5] = blen, n, out_p
    st.regions.extend([
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("out_p", out_p, (n << bv64(4)), writable=True),
    ])


def _inv_ep(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.sp - bv64(96),
        st.regs[19] == e.regs[0],
        z3.ULE(st.regs[20], e.regs[3]),
        st.regs[21] == e.regs[4],
        st.regs[22] == e.regs[5],
        z3.ULE(st.regs[23], st.regs[21]),
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
        load_le(st.mem, st.sp + bv64(56), 8) == e.regs[24],
    )


register_spec(ProofSpec(
    name="mako_exec_eng_extract_params",
    setup=_setup_extract_params,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _RPC_ERR_INVALID_PARAMS),
    call_handler=_srv_call_handler,
    loops=[
        LoopInvariant(
            label=".Lep_loop",
            invariant=_inv_ep,
            variant=lambda e, st: st.regs[21] - st.regs[23],
            havoc_regs=list(range(0, 19)) + [23, 24, 29, 30],
            havoc_sp=True,
            havoc_mem=True,
        )
    ],
))

# -- 15a. mako_exec_eng_fcu_build_attrs ---------------------------------------

def _setup_fcu_build_attrs(st: SymState) -> None:
    srv, buf, hh, w = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    blen = z3.BitVec("blen", 64)
    aoff = z3.BitVec("aoff", 64)
    hidx = z3.BitVec("hidx", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(aoff, blen))
    st.path_conds.append(z3.ULT(hidx, bv64(_ENG_MAX_BLOCKS)))
    st.regs[0], st.regs[1], st.regs[2] = srv, buf, blen
    st.regs[3], st.regs[4], st.regs[5], st.regs[6] = aoff, hidx, hh, w
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("hh", hh, bv64(32), writable=False),
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("blocks", bv64(0x24000000), bv64(_ENG_MAX_BLOCKS * _ENGBLK_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_fcu_build_attrs",
    setup=_setup_fcu_build_attrs,
    precond=lambda e: load_le(e.mem.base, e.regs[0] + bv64(_ENGS_BLOCKS), 8) == bv64(0x24000000),
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK, ret.regs[0] == _ENG_ERR_INVALID_ATTRS, ret.regs[0] == _ERR_BOUNDS
    ),
    call_handler=_srv_call_handler,
    stack_limit=512,
))

# -- 15b. mako_exec_eng_exec_fcu_v3 -------------------------------------------

def _setup_exec_fcu_v3(st: SymState) -> None:
    srv, buf, req, w = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    blen = z3.BitVec("blen", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = srv, buf, blen, req, w
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("req", req, bv64(_RPC_REQ_SIZE), writable=False),
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_exec_fcu_v3",
    setup=_setup_exec_fcu_v3,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == _RPC_ERR_INVALID_PARAMS,
        ret.regs[0] == _ENG_ERR_INVALID_FCU,
        ret.regs[0] == _ENG_ERR_INVALID_ATTRS,
        ret.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_srv_call_handler,
    stack_limit=384,
))

# -- 16. mako_exec_eng_exec_get_payload ---------------------------------------

def _setup_exec_gp(st: SymState) -> None:
    srv, buf, req, w = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    ver = z3.BitVec("ver", 64)
    blen = z3.BitVec("blen", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2] = srv, ver, buf
    st.regs[3], st.regs[4], st.regs[5] = blen, req, w
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("req", req, bv64(_RPC_REQ_SIZE), writable=False),
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("jobs", bv64(0x24000000), bv64(_ENG_MAX_JOBS * _ENGJOB_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_exec_get_payload",
    setup=_setup_exec_gp,
    precond=lambda e: load_le(e.mem.base, e.regs[0] + bv64(_ENGS_JOBS), 8) == bv64(0x24000000),
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == _RPC_ERR_INVALID_PARAMS,
        ret.regs[0] == _ENG_ERR_UNKNOWN_PAYLOAD,
        ret.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_srv_call_handler,
))

# -- 17a. mako_exec_eng_run_new_payload ---------------------------------------

def _setup_run_np(st: SymState) -> None:
    srv, ph, hdr, st_out = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    txc = z3.BitVec("txc", 64)
    st.path_conds.append(z3.ULE(txc, bv64(_ENG_MAX_TXS)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = srv, ph, hdr, txc, st_out
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("ph", ph, bv64(_HDR_SIZE), writable=False),
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True),
        MemRegion("st_out", st_out, bv64(8), writable=True),
        MemRegion("db", bv64(0x24000000), bv64(_DB_STATE_SIZE), writable=True),
        MemRegion("wdb", bv64(0x25000000), bv64(_DB_STATE_SIZE), writable=True),
        MemRegion("pscr", bv64(0x26000000), bv64(_PSCR_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_run_new_payload",
    setup=_setup_run_np,
    precond=_pre_srv_ptrs,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == bv64(1),
        ret.regs[0] == _ERR_INVALID,
        ret.regs[0] == _ERR_BOUNDS,
        ret.regs[0] == _ERR_FULL,
    ),
    call_handler=_srv_call_handler,
    stack_limit=1024,
))

# -- 17b. mako_exec_eng_fill_txs_root -----------------------------------------

def _setup_fill_txs_root(st: SymState) -> None:
    hdr, txs, scr = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000)
    txc = z3.BitVec("txc", 64)
    st.path_conds.append(z3.ULE(txc, bv64(_ENG_MAX_TXS)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = hdr, txs, txc, scr
    st.regions.extend([
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True),
        MemRegion("txs", txs, (txc << bv64(4)), writable=False),
        MemRegion("scr", scr, bv64(_PSCR_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_fill_txs_root",
    setup=_setup_fill_txs_root,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS, ret.regs[0] == _ERR_INVALID
    ),
    call_handler=_srv_call_handler,
))

# -- 18a. mako_exec_eng_parse_new_payload -------------------------------------

def _setup_parse_np(st: SymState) -> None:
    _add_srv_rodata(st)
    srv, buf, params, hdr, txc = (
        bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000), bv64(0x24000000)
    )
    ver = z3.BitVec("ver", 64)
    blen = z3.BitVec("blen", 64)
    p2o, p2l = z3.BitVec("p2o", 64), z3.BitVec("p2l", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(p2o, blen))
    st.path_conds.append(z3.ULE(p2l, blen - p2o))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = srv, ver, buf, blen
    st.regs[4], st.regs[5], st.regs[6] = params, hdr, txc
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("params", params, bv64(64), writable=False),
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True),
        MemRegion("txc", txc, bv64(8), writable=True),
    ])


def _pre_parse_np(e: SymState) -> z3.BoolRef:
    p = e.regs[4]
    return z3.And(
        load_le(e.mem.base, p + bv64(32), 8) == z3.BitVec("p2o", 64),
        load_le(e.mem.base, p + bv64(40), 8) == z3.BitVec("p2l", 64),
    )


register_spec(ProofSpec(
    name="mako_exec_eng_parse_new_payload",
    setup=_setup_parse_np,
    precond=_pre_parse_np,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == _RPC_ERR_INVALID_PARAMS,
        ret.regs[0] == _ENG_ERR_TOO_LARGE,
    ),
    call_handler=_srv_call_handler,
))

# -- 18b. mako_exec_eng_write_np_status ---------------------------------------

def _setup_write_np_status(st: SymState) -> None:
    _add_srv_rodata(st)
    w, hdr = bv64(0x20000000), bv64(0x21000000)
    st.regs[0], st.regs[1] = w, z3.BitVec("rc", 64)
    st.regs[2], st.regs[3] = z3.BitVec("bst", 64), hdr
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_write_np_status",
    setup=_setup_write_np_status,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=_srv_call_handler,
))

# -- 18c. mako_exec_eng_exec_new_payload --------------------------------------

def _setup_exec_np(st: SymState) -> None:
    srv, buf, req, w = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    ver = z3.BitVec("ver", 64)
    blen = z3.BitVec("blen", 64)
    st.path_conds.append(z3.Or(ver == bv64(3), ver == bv64(4)))
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2] = srv, ver, buf
    st.regs[3], st.regs[4], st.regs[5] = blen, req, w
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("req", req, bv64(_RPC_REQ_SIZE), writable=False),
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("blocks", bv64(0x24000000), bv64(_ENG_MAX_BLOCKS * _ENGBLK_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_exec_new_payload",
    setup=_setup_exec_np,
    precond=lambda e: load_le(e.mem.base, e.regs[0] + bv64(_ENGS_BLOCKS), 8) == bv64(0x24000000),
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == _RPC_ERR_INVALID_PARAMS,
        ret.regs[0] == _ENG_ERR_TOO_LARGE,
        ret.regs[0] == _ERR_BOUNDS,
        ret.regs[0] == _ERR_FULL,
    ),
    call_handler=_srv_call_handler,
    stack_limit=1280,
))

# -- 19. mako_exec_eng_dispatch -----------------------------------------------

def _setup_dispatch(st: SymState) -> None:
    srv, buf, req, w = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    mid, blen = z3.BitVec("mid", 64), z3.BitVec("blen", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2] = srv, mid, buf
    st.regs[3], st.regs[4], st.regs[5] = blen, req, w
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("req", req, bv64(_RPC_REQ_SIZE), writable=False),
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_dispatch",
    setup=_setup_dispatch,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK,
        ret.regs[0] == _RPC_ERR_METHOD_NOT_FOUND,
        ret.regs[0] == _RPC_ERR_INVALID_PARAMS,
        ret.regs[0] == _ENG_ERR_UNKNOWN_PAYLOAD,
        ret.regs[0] == _ENG_ERR_INVALID_FCU,
        ret.regs[0] == _ENG_ERR_INVALID_ATTRS,
        ret.regs[0] == _ENG_ERR_TOO_LARGE,
        ret.regs[0] == _ERR_BOUNDS,
    ),
    call_handler=_srv_call_handler,
))

# -- 20. mako_exec_eng_handle_rpc ---------------------------------------------

def _setup_handle_rpc(st: SymState) -> None:
    srv, body, resp, tmp = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    blen, rcap, tcap = z3.BitVec("blen", 64), z3.BitVec("rcap", 64), z3.BitVec("tcap", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(rcap, bv64(65536)))
    st.path_conds.append(z3.ULE(tcap, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2] = srv, body, blen
    st.regs[3], st.regs[4], st.regs[5], st.regs[6] = resp, rcap, tmp, tcap
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("body", body, blen, writable=False),
        MemRegion("resp", resp, rcap, writable=True),
        MemRegion("tmp", tmp, tcap, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_handle_rpc",
    setup=_setup_handle_rpc,
    postcond=lambda e, ret: z3.Or(z3.ULE(ret.regs[0], e.regs[4]), ret.regs[0] == _ERR_BOUNDS),
    call_handler=_srv_call_handler,
    stack_limit=384,
))

# -- 21a. mako_exec_eng_check_jwt ---------------------------------------------

def _setup_check_jwt(st: SymState) -> None:
    srv, raw, hreq = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000)
    rlen = z3.BitVec("rlen", 64)
    aoff, alen = z3.BitVec("aoff", 64), z3.BitVec("alen", 64)
    st.path_conds.append(z3.ULE(rlen, bv64(65536)))
    st.path_conds.append(z3.ULE(aoff, rlen))
    st.path_conds.append(z3.ULE(alen, rlen - aoff))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = srv, raw, hreq, z3.BitVec("now", 64)
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=False),
        MemRegion("raw", raw, rlen, writable=False),
        MemRegion("hreq", hreq, bv64(_HTTP_REQ_SIZE), writable=False),
        MemRegion("secret", bv64(0x23000000), bv64(32), writable=False),
    ])


def _pre_check_jwt(e: SymState) -> z3.BoolRef:
    return z3.And(
        load_le(e.mem.base, e.regs[0] + bv64(_ENGS_JWT_SECRET), 8) == bv64(0x23000000),
        load_le(e.mem.base, e.regs[2] + bv64(_HTTP_REQ_AUTH_OFF), 8) == z3.BitVec("aoff", 64),
        load_le(e.mem.base, e.regs[2] + bv64(_HTTP_REQ_AUTH_LEN), 8) == z3.BitVec("alen", 64),
    )


register_spec(ProofSpec(
    name="mako_exec_eng_check_jwt",
    setup=_setup_check_jwt,
    precond=_pre_check_jwt,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
    call_handler=_srv_call_handler,
))

# -- 21b. mako_exec_eng_handle_http -------------------------------------------

def _setup_handle_http(st: SymState) -> None:
    _add_srv_rodata(st)
    srv, raw, hout, tmp = bv64(0x20000000), bv64(0x21000000), bv64(0x22000000), bv64(0x23000000)
    rlen, hcap, tcap = z3.BitVec("rlen", 64), z3.BitVec("hcap", 64), z3.BitVec("tcap", 64)
    st.path_conds.append(z3.ULE(rlen, bv64(65536)))
    st.path_conds.append(z3.ULE(hcap, bv64(65536)))
    st.path_conds.append(z3.ULE(tcap, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = srv, raw, rlen, z3.BitVec("now", 64)
    st.regs[4], st.regs[5], st.regs[6], st.regs[7] = hout, hcap, tmp, tcap
    st.regions.extend([
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
        MemRegion("raw", raw, rlen, writable=False),
        MemRegion("hout", hout, hcap, writable=True),
        MemRegion("tmp", tmp, tcap, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_handle_http",
    setup=_setup_handle_http,
    postcond=lambda e, ret: z3.Or(
        z3.ULE(ret.regs[0], e.regs[5]), ret.regs[0] == _ERR_NOT_FOUND, ret.regs[0] == _ERR_BOUNDS
    ),
    call_handler=_srv_call_handler,
    stack_limit=384,
))


# -- 22. mako_exec_eng_bind_evm_arena -----------------------------------------

def _setup_bind_evm_arena(st: SymState) -> None:
    srv = bv64(0x20000000)
    st.regs[0] = srv
    st.regions.append(MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_exec_eng_bind_evm_arena",
    setup=_setup_bind_evm_arena,
    postcond=lambda e, ret: load_le(ret.mem, e.regs[0] + bv64(_ENGS_EVM_ARENA), 8) == e.regs[1],
))
