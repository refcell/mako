"""100% formal machine-code proofs for src/execution/engine/codec.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_OVERFLOW = bv64(-2)
_ERR_BOUNDS = bv64(-4)
_ERR_NOT_FOUND = bv64(-13)

_HDR_SIZE = 720
_BLOOM_SIZE = 256
_FCU_SIZE = 96
_PATTR_SIZE = 256
_ENGP_SIZE = 624
_ENGJOB_SIZE = 832
_ENGS_SIZE = 384
_JW_SIZE = 24
_ENG_MAX_TXS = 256
_ENG_MAX_EXTRA = 32
_ENGS_WORK_TX_SLICES = 168
_ENGS_WORK_TX_CAP = 176
_ENGS_WORK_TX_ARENA = 184
_ENGS_WORK_TX_ARENA_CAP = 192
_ENGS_WORK_EXTRA = 352

_XENG_STR_LENS = {
    "mako_xeng_s_m_caps": 27,
    "mako_xeng_s_m_fcu3": 26,
    "mako_xeng_s_m_np3": 19,
    "mako_xeng_s_m_np4": 19,
    "mako_xeng_s_m_gp3": 19,
    "mako_xeng_s_m_gp4": 19,
    "mako_xeng_s_caps_res": 118,
    "mako_xeng_s_k_head": 13,
    "mako_xeng_s_k_safe": 13,
    "mako_xeng_s_k_fin": 18,
    "mako_xeng_s_k_ts": 9,
    "mako_xeng_s_k_rand": 10,
    "mako_xeng_s_k_sfr": 21,
    "mako_xeng_s_k_wd": 11,
    "mako_xeng_s_k_pbr": 21,
    "mako_xeng_s_k_txs": 12,
    "mako_xeng_s_k_ntp": 8,
    "mako_xeng_s_k_glim": 8,
    "mako_xeng_s_k_1559": 13,
    "mako_xeng_s_k_mbf": 10,
    "mako_xeng_s_k_ph": 10,
    "mako_xeng_s_k_fr": 12,
    "mako_xeng_s_k_sr": 9,
    "mako_xeng_s_k_rr": 12,
    "mako_xeng_s_k_lb": 9,
    "mako_xeng_s_k_bn": 11,
    "mako_xeng_s_k_gu": 7,
    "mako_xeng_s_k_ed": 9,
    "mako_xeng_s_k_bf": 13,
    "mako_xeng_s_k_bh": 9,
    "mako_xeng_s_k_bgu": 11,
    "mako_xeng_s_k_ebg": 13,
    "mako_xeng_s_k_wr": 15,
    "mako_xeng_s_ps_open": 10,
    "mako_xeng_s_ps_lvh": 19,
    "mako_xeng_s_ps_ve": 19,
    "mako_xeng_s_fcu_open": 17,
    "mako_xeng_s_fcu_pid": 13,
    "mako_xeng_s_gp_open": 20,
    "mako_xeng_s_gp_bv": 14,
    "mako_xeng_s_gp_tail3": 87,
    "mako_xeng_s_gp_tail4": 110,
    "mako_xeng_s_err_mid": 17,
    "mako_xeng_s_err_msg": 11,
    "mako_xeng_s_err_end": 2,
    "mako_xeng_s_em_unk": 15,
    "mako_xeng_s_em_fcu": 24,
    "mako_xeng_s_em_att": 26,
    "mako_xeng_s_em_big": 17,
    "mako_xeng_s_em_frk": 16,
    "mako_xeng_s_ve_exec": 22,
    "mako_xeng_s_ve_hash": 19,
    "mako_xeng_s_ve_par": 20,
    "mako_xeng_s_http_unauth": 24,
    "mako_xeng_s_http_bad": 23,
    "mako_xeng_s_http_mna": 30,
    # Cross-module literals from src/consensus/engine/wire_strings.S
    "mako_eng_s_true": 4,
    "mako_eng_s_false": 5,
    "mako_eng_s_null": 4,
    "mako_eng_s_st_val": 7,
    "mako_eng_s_st_inv": 9,
    "mako_eng_s_st_sync": 9,
    "mako_eng_s_st_acc": 10,
}


def add_xeng_rodata(st: SymState) -> None:
    base = 0x50000000
    off = 0
    for name, length in _XENG_STR_LENS.items():
        st.sym_addrs[name] = bv64(base + off)
        off += (length + 7) & ~7
    st.regions.append(MemRegion("xeng_rodata", bv64(base), bv64(off), writable=False))


def check_slice(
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


def codec_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_eng_check_quoted":
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"cq_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "cq")
        st.path_conds.append(z3.Implies(rv == _OK, z3.UGE(st.regs[1], bv64(2))))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_oprpc_parse_hex_u64":
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"phu_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"phu_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_OVERFLOW], "phu")
        st.mem = st.mem.store(st.regs[2], z3.BitVec(f"phu_val_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in (
        "mako_dec_to_u64",
        "mako_exec_eng_parse_hex_u64_q",
        "mako_exec_eng_parse_u64_flex",
    ):
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"u64_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"u64_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_OVERFLOW], "u64")
        st.mem = st.mem.store(st.regs[2], z3.BitVec(f"u64_val_{st.steps}", 64), 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_fmt_parse_addr_0x":
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"addr_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, True, obligations, f"addr_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "addr")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_addr_q":
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"paq_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, True, obligations, f"paq_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "paq")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_hex_decode":
        # mako_hex_decode(dst, src, hex_len) -> decoded byte count (hex_len/2) or -1
        half = z3.LShR(st.regs[2], bv64(1))
        check_slice(st, st.regs[0], half, True, obligations, f"hd_d_0x{st.pc:x}")
        check_slice(st, st.regs[1], st.regs[2], False, obligations, f"hd_s_0x{st.pc:x}")
        rv = _ret_in(st, [half, _ERR_INVALID], "hd")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_hex_bytes_q":
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"phb_s_0x{st.pc:x}")
        check_slice(st, st.regs[2], st.regs[3], True, obligations, f"phb_d_0x{st.pc:x}")
        cap = st.regs[3]
        rv = z3.BitVec(f"phb_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(z3.ULE(rv, cap), rv == _ERR_INVALID, rv == _ERR_BOUNDS)
        )
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_arr_init":
        # (buf, arr_off, buf_len, cur_out)
        check_slice(st, st.regs[0], st.regs[2], False, obligations, f"jai_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"jai_c_0x{st.pc:x}")
        cur_v = z3.BitVec(f"jai_cur_{st.steps}", 64)
        st.path_conds.append(z3.ULE(cur_v, st.regs[2]))
        st.mem = st.mem.store(st.regs[3], cur_v, 8)
        rv = _ret_in(st, [_OK, _ERR_INVALID], "jai")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_arr_next":
        # (buf, buf_len, cur_io, elem_off_out, elem_len_out) -> 1 (elem), 0 (done), -1 (err)
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"jan_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"jan_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"jan_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"jan_l_0x{st.pc:x}")
        blen = st.regs[1]
        eoff = z3.BitVec(f"jan_off_{st.steps}", 64)
        elen = z3.BitVec(f"jan_len_{st.steps}", 64)
        ncur = z3.BitVec(f"jan_ncur_{st.steps}", 64)
        st.path_conds.append(z3.ULE(eoff, blen))
        st.path_conds.append(z3.ULE(elen, blen - eoff))
        st.path_conds.append(z3.ULE(ncur, blen))
        st.mem = st.mem.store(st.regs[2], ncur, 8)
        st.mem = st.mem.store(st.regs[3], eoff, 8)
        st.mem = st.mem.store(st.regs[4], elen, 8)
        rv = _ret_in(st, [bv64(0), bv64(1), _ERR_INVALID], "jan")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_payload_write_slice":
        # (slices, idx, ptr, len) -> writes 16B at slices + idx*16
        addr = st.regs[0] + (st.regs[1] << bv64(4))
        check_mem_access(st, addr, 16, True, obligations, f"pws_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_json_obj_get":
        # (buf, obj_off, buf_len, key, key_len, voff_out, vlen_out)
        check_slice(st, st.regs[0], st.regs[2], False, obligations, f"jog_b_0x{st.pc:x}")
        check_slice(st, st.regs[3], st.regs[4], False, obligations, f"jog_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"jog_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"jog_l_0x{st.pc:x}")
        blen = st.regs[2]
        voff = z3.BitVec(f"jog_off_{st.steps}", 64)
        vlen = z3.BitVec(f"jog_len_{st.steps}", 64)
        st.path_conds.append(z3.ULE(voff, blen))
        st.path_conds.append(z3.ULE(vlen, blen - voff))
        st.mem = st.mem.store(st.regs[5], voff, 8)
        st.mem = st.mem.store(st.regs[6], vlen, 8)
        rv = _ret_in(st, [_OK, _ERR_NOT_FOUND, _ERR_INVALID], "jog")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_eng_parse_b256_quoted":
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pbq_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"pbq_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "pbq")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_get_b256_field":
        check_slice(st, st.regs[0], st.regs[2], False, obligations, f"gbf_b_0x{st.pc:x}")
        check_slice(st, st.regs[3], st.regs[4], False, obligations, f"gbf_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 32, True, obligations, f"gbf_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_NOT_FOUND, _ERR_INVALID], "gbf")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_get_u64_field":
        check_slice(st, st.regs[0], st.regs[2], False, obligations, f"guf_b_0x{st.pc:x}")
        check_slice(st, st.regs[3], st.regs[4], False, obligations, f"guf_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 8, True, obligations, f"guf_d_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[5], z3.BitVec(f"guf_v_{st.steps}", 64), 8)
        rv = _ret_in(st, [_OK, _ERR_NOT_FOUND, _ERR_INVALID], "guf")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_check_empty_arr":
        check_slice(st, st.regs[0], st.regs[2], False, obligations, f"cea_b_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "cea")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_bytes_zero":
        check_slice(st, st.regs[0], st.regs[1], True, obligations, f"bz_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_json_bytes_eq", "mako_eng_is_null"):
        if target == "mako_json_bytes_eq":
            check_slice(st, st.regs[0], st.regs[2], False, obligations, f"jbe_a_0x{st.pc:x}")
            check_slice(st, st.regs[1], st.regs[2], False, obligations, f"jbe_b_0x{st.pc:x}")
        else:
            check_slice(st, st.regs[0], st.regs[1], False, obligations, f"ein_0x{st.pc:x}")
        rv = _ret_in(st, [bv64(0), bv64(1)], "bool")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_bool_tok":
        check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pbt_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"pbt_d_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID], "pbt")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_attrs_txs":
        check_slice(st, st.regs[0], st.regs[2], False, obligations, f"pat_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], _PATTR_SIZE, True, obligations, f"pat_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], _ENGS_SIZE, True, obligations, f"pat_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_BOUNDS], "pat")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_parse_tx_array":
        check_slice(st, st.regs[0], st.regs[2], False, obligations, f"pta_b_0x{st.pc:x}")
        check_slice(
            st, st.regs[3], (st.regs[4] << bv64(4)), True, obligations, f"pta_sl_0x{st.pc:x}"
        )
        check_slice(st, st.regs[5], st.regs[6], True, obligations, f"pta_ar_0x{st.pc:x}")
        check_mem_access(st, st.regs[7], 8, True, obligations, f"pta_c_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_INVALID, _ERR_BOUNDS], "pta")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_empty_ommers_hash", "mako_empty_root_hash", "mako_empty_requests_hash"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"eh_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_exec_eng_init_pos_hdr":
        check_mem_access(st, st.regs[0], _HDR_SIZE, True, obligations, f"iph_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_exec_eng_status_str":
        check_mem_access(st, st.regs[1], 8, True, obligations, f"ss_0x{st.pc:x}")
        # Always writes a valid rodata pointer of length 7, 9, or 10.
        st.mem = st.mem.store(st.regs[1], st.sym_addrs["mako_eng_s_st_acc"], 8)
        rv = _ret_in(st, [bv64(7), bv64(9), bv64(10)], "ss")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_json_w_raw", "mako_json_w_str"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jw_w_0x{st.pc:x}")
        check_slice(st, st.regs[1], st.regs[2], False, obligations, f"jw_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "jw")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_json_w_byte":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwb_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "jwb")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_oprpc_write_b256", "mako_eng_w_u256_qty"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wb_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"wb_s_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wb")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_eng_w_b64":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wb64_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wb64")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_write_payload_status":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wps_w_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        # Check optional pointers when non-zero.
        if not z3.is_true(z3.simplify(st.regs[2] == bv64(0))):
            st_lvh = st.regs[2]
            saved = list(st.path_conds)
            st.path_conds.append(st_lvh != bv64(0))
            check_mem_access(st, st_lvh, 32, False, obligations, f"wps_lvh_0x{st.pc:x}")
            st.path_conds = saved
        if not z3.is_true(z3.simplify(st.regs[3] == bv64(0))):
            saved = list(st.path_conds)
            st.path_conds.append(st.regs[3] != bv64(0))
            check_slice(st, st.regs[3], st.regs[4], False, obligations, f"wps_ve_0x{st.pc:x}")
            st.path_conds = saved
        _ = pcond
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wps")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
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
    if target == "mako_http_copy_bytes":
        check_slice(st, st.regs[0], st.regs[2], True, obligations, f"hcb_d_0x{st.pc:x}")
        check_slice(st, st.regs[1], st.regs[2], False, obligations, f"hcb_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_exec_eng_job_to_ep":
        check_mem_access(st, st.regs[0], _ENGP_SIZE, True, obligations, f"jte_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _ENGJOB_SIZE, False, obligations, f"jte_j_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_eng_w_exec_payload":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wep_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _ENGP_SIZE, False, obligations, f"wep_e_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "wep")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_exec_eng_err_msg":
        check_mem_access(st, st.regs[1], 8, True, obligations, f"eem_0x{st.pc:x}")
        st.mem = st.mem.store(st.regs[1], st.sym_addrs["mako_xeng_s_em_att"], 8)
        rv = _ret_in(st, [bv64(0), bv64(15), bv64(16), bv64(17), bv64(24), bv64(26)], "eem")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target in ("mako_rpc_write_error", "mako_rpc_write_id_pfx"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"rwe_w_0x{st.pc:x}")
        check_slice(st, st.regs[1], st.regs[2], False, obligations, f"rwe_id_0x{st.pc:x}")
        rv = _ret_in(st, [_OK, _ERR_BOUNDS], "rwe")
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    if target == "mako_i64_to_dec":
        # (val, dst, cap) -> len in [1, 21] (<= cap) or _ERR_BOUNDS
        check_slice(st, st.regs[1], st.regs[2], True, obligations, f"i64d_0x{st.pc:x}")
        cap = st.regs[2]
        rv = z3.BitVec(f"i64d_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.And(z3.UGE(rv, bv64(1)), z3.ULE(rv, cap)), rv == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = rv
        return
    raise AssertionError(f"unmodeled call target in engine_codec_spec: {target}")


# -- 1. mako_exec_eng_parse_hex_u64_q -----------------------------------------

def _setup_parse_u64(st: SymState) -> None:
    tok = bv64(0x20000000)
    tlen = z3.BitVec("tok_len", 64)
    out = bv64(0x21000000)
    st.path_conds.append(z3.ULE(tlen, bv64(64)))
    st.regs[0], st.regs[1], st.regs[2] = tok, tlen, out
    st.regions.extend([
        MemRegion("tok", tok, tlen, writable=False),
        MemRegion("out", out, bv64(8), writable=True),
    ])


def _post_ok_inv_ovf(e: SymState, ret: SymState) -> z3.BoolRef:
    return z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID, ret.regs[0] == _ERR_OVERFLOW)


register_spec(ProofSpec(
    name="mako_exec_eng_parse_hex_u64_q",
    setup=_setup_parse_u64,
    postcond=_post_ok_inv_ovf,
    call_handler=codec_call_handler,
))

# -- 2. mako_exec_eng_parse_u64_flex ------------------------------------------

register_spec(ProofSpec(
    name="mako_exec_eng_parse_u64_flex",
    setup=_setup_parse_u64,
    postcond=lambda e, ret: z3.And(
        _post_ok_inv_ovf(e, ret),
        z3.Implies(e.regs[1] == bv64(0), ret.regs[0] == _ERR_INVALID),
    ),
    call_handler=codec_call_handler,
))

# -- 3. mako_exec_eng_parse_addr_q --------------------------------------------

def _setup_parse_addr_q(st: SymState) -> None:
    tok = bv64(0x20000000)
    tlen = z3.BitVec("tok_len", 64)
    out = bv64(0x21000000)
    st.path_conds.append(z3.ULE(tlen, bv64(128)))
    st.regs[0], st.regs[1], st.regs[2] = tok, tlen, out
    st.regions.extend([
        MemRegion("tok", tok, tlen, writable=False),
        MemRegion("out", out, bv64(20), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_parse_addr_q",
    setup=_setup_parse_addr_q,
    postcond=lambda e, ret: z3.And(
        z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
        z3.Implies(e.regs[1] != bv64(44), ret.regs[0] == _ERR_INVALID),
    ),
    call_handler=codec_call_handler,
))

# -- 4. mako_exec_eng_parse_hex_bytes_q ---------------------------------------

def _setup_parse_hex_bytes_q(st: SymState) -> None:
    tok = bv64(0x20000000)
    tlen = z3.BitVec("tok_len", 64)
    dst = bv64(0x21000000)
    cap = z3.BitVec("cap", 64)
    st.path_conds.append(z3.ULE(tlen, bv64(65536)))
    st.path_conds.append(z3.ULE(cap, bv64(65536)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = tok, tlen, dst, cap
    st.regions.extend([
        MemRegion("tok", tok, tlen, writable=False),
        MemRegion("dst", dst, cap, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_parse_hex_bytes_q",
    setup=_setup_parse_hex_bytes_q,
    postcond=lambda e, ret: z3.And(
        z3.Or(
            z3.ULE(ret.regs[0], e.regs[3]),
            ret.regs[0] == _ERR_INVALID,
            ret.regs[0] == _ERR_BOUNDS,
        ),
        z3.Implies(z3.ULT(e.regs[1], bv64(4)), ret.regs[0] == _ERR_INVALID),
    ),
    call_handler=codec_call_handler,
))

# -- 5. mako_exec_eng_check_empty_arr -----------------------------------------

def _setup_buf_off_len(st: SymState) -> None:
    buf = bv64(0x20000000)
    off = z3.BitVec("off", 64)
    blen = z3.BitVec("blen", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(off, blen))
    st.regs[0], st.regs[1], st.regs[2] = buf, off, blen
    st.regions.append(MemRegion("buf", buf, blen, writable=False))


register_spec(ProofSpec(
    name="mako_exec_eng_check_empty_arr",
    setup=_setup_buf_off_len,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
    call_handler=codec_call_handler,
))

# -- 6. mako_exec_eng_parse_tx_array ------------------------------------------

def _setup_parse_tx_array(st: SymState) -> None:
    buf = bv64(0x20000000)
    off = z3.BitVec("arr_off", 64)
    blen = z3.BitVec("buf_len", 64)
    slices = bv64(0x21000000)
    scap = z3.BitVec("slice_cap", 64)
    arena = bv64(0x22000000)
    acap = z3.BitVec("arena_cap", 64)
    cnt_out = bv64(0x23000000)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(off, blen))
    st.path_conds.append(z3.ULE(scap, bv64(1024)))
    st.path_conds.append(z3.ULE(acap, bv64(131072)))
    st.regs[0], st.regs[1], st.regs[2] = buf, off, blen
    st.regs[3], st.regs[4] = slices, scap
    st.regs[5], st.regs[6], st.regs[7] = arena, acap, cnt_out
    st.regions.extend([
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("slices", slices, (scap << bv64(4)), writable=True),
        MemRegion("arena", arena, acap, writable=True),
        MemRegion("cnt_out", cnt_out, bv64(8), writable=True),
    ])


def _inv_pta(e: SymState, st: SymState) -> z3.BoolRef:
    eff = z3.If(z3.ULT(e.regs[4], bv64(_ENG_MAX_TXS)), e.regs[4], bv64(_ENG_MAX_TXS))
    return z3.And(
        st.sp == e.sp - bv64(128),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[2],
        st.regs[21] == e.regs[3],
        st.regs[22] == eff,
        st.regs[23] == e.regs[5],
        st.regs[24] == e.regs[6],
        st.regs[25] == e.regs[7],
        z3.ULE(st.regs[26], st.regs[22]),
        z3.ULE(st.regs[27], st.regs[24]),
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
        load_le(st.mem, st.sp + bv64(80), 8) == e.regs[27],
        load_le(st.mem, st.sp + bv64(88), 8) == e.regs[28],
    )


register_spec(ProofSpec(
    name="mako_exec_eng_parse_tx_array",
    setup=_setup_parse_tx_array,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID, ret.regs[0] == _ERR_BOUNDS
    ),
    call_handler=codec_call_handler,
    loops=[
        LoopInvariant(
            label=".Lpta_loop",
            invariant=_inv_pta,
            variant=lambda e, st: st.regs[22] - st.regs[26],
            havoc_regs=list(range(0, 19)) + [26, 27, 28, 29, 30],
            havoc_sp=True,
            havoc_mem=True,
        )
    ],
))

# -- 7 & 8. mako_exec_eng_get_b256_field / mako_exec_eng_get_u64_field --------

def _mk_setup_get_field(out_size: int):
    def _setup(st: SymState) -> None:
        buf = bv64(0x20000000)
        off = z3.BitVec("off", 64)
        blen = z3.BitVec("blen", 64)
        key = bv64(0x21000000)
        klen = z3.BitVec("klen", 64)
        out = bv64(0x22000000)
        st.path_conds.append(z3.ULE(blen, bv64(65536)))
        st.path_conds.append(z3.ULE(off, blen))
        st.path_conds.append(z3.ULE(klen, bv64(64)))
        st.regs[0], st.regs[1], st.regs[2] = buf, off, blen
        st.regs[3], st.regs[4], st.regs[5] = key, klen, out
        st.regions.extend([
            MemRegion("buf", buf, blen, writable=False),
            MemRegion("key", key, klen, writable=False),
            MemRegion("out", out, bv64(out_size), writable=True),
        ])
    return _setup


def _post_ok_nf_inv(e: SymState, ret: SymState) -> z3.BoolRef:
    return z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_NOT_FOUND, ret.regs[0] == _ERR_INVALID)


register_spec(ProofSpec(
    name="mako_exec_eng_get_b256_field",
    setup=_mk_setup_get_field(32),
    postcond=_post_ok_nf_inv,
    call_handler=codec_call_handler,
))

register_spec(ProofSpec(
    name="mako_exec_eng_get_u64_field",
    setup=_mk_setup_get_field(8),
    postcond=_post_ok_nf_inv,
    call_handler=codec_call_handler,
))

# -- 9 & 10. mako_exec_eng_parse_fcu_state / parse_attrs_core -----------------

def _mk_setup_parse_obj(out_size: int):
    def _setup(st: SymState) -> None:
        add_xeng_rodata(st)
        buf = bv64(0x20000000)
        off = z3.BitVec("off", 64)
        blen = z3.BitVec("blen", 64)
        out = bv64(0x21000000)
        st.path_conds.append(z3.ULE(blen, bv64(65536)))
        st.path_conds.append(z3.ULE(off, blen))
        st.regs[0], st.regs[1], st.regs[2], st.regs[3] = buf, off, blen, out
        st.regions.extend([
            MemRegion("buf", buf, blen, writable=False),
            MemRegion("out", out, bv64(out_size), writable=True),
        ])
    return _setup


register_spec(ProofSpec(
    name="mako_exec_eng_parse_fcu_state",
    setup=_mk_setup_parse_obj(_FCU_SIZE),
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
    call_handler=codec_call_handler,
))

register_spec(ProofSpec(
    name="mako_exec_eng_parse_attrs_core",
    setup=_mk_setup_parse_obj(_PATTR_SIZE),
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
    call_handler=codec_call_handler,
))

# -- 11. mako_exec_eng_parse_bool_tok -----------------------------------------

def _setup_parse_bool(st: SymState) -> None:
    add_xeng_rodata(st)
    _setup_parse_u64(st)


register_spec(ProofSpec(
    name="mako_exec_eng_parse_bool_tok",
    setup=_setup_parse_bool,
    postcond=lambda e, ret: z3.And(
        z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
        z3.Implies(
            ret.regs[0] == _OK,
            z3.Or(
                load_le(ret.mem, e.regs[2], 8) == bv64(0),
                load_le(ret.mem, e.regs[2], 8) == bv64(1),
            ),
        ),
    ),
    call_handler=codec_call_handler,
))

# -- 12. mako_exec_eng_parse_attrs_op -----------------------------------------

def _setup_parse_attrs_op(st: SymState) -> None:
    add_xeng_rodata(st)
    buf = bv64(0x20000000)
    off = z3.BitVec("off", 64)
    blen = z3.BitVec("blen", 64)
    pa = bv64(0x21000000)
    srv = bv64(0x22000000)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(off, blen))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = buf, off, blen, pa, srv
    st.regions.extend([
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("pa", pa, bv64(_PATTR_SIZE), writable=True),
        MemRegion("srv", srv, bv64(_ENGS_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_parse_attrs_op",
    setup=_setup_parse_attrs_op,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID, ret.regs[0] == _ERR_BOUNDS
    ),
    call_handler=codec_call_handler,
))

# -- 13. mako_exec_eng_parse_attrs_txs ----------------------------------------

def _setup_parse_attrs_txs(st: SymState) -> None:
    _setup_parse_attrs_op(st)
    tx_sl = bv64(0x24000000)
    tx_cap = z3.BitVec("tx_cap", 64)
    tx_ar = bv64(0x25000000)
    tx_acap = z3.BitVec("tx_acap", 64)
    st.path_conds.append(z3.ULE(tx_cap, bv64(_ENG_MAX_TXS)))
    st.path_conds.append(z3.ULE(tx_acap, bv64(131072)))
    st.regions.extend([
        MemRegion("tx_sl", tx_sl, (tx_cap << bv64(4)), writable=True),
        MemRegion("tx_ar", tx_ar, tx_acap, writable=True),
    ])


def _pre_parse_attrs_txs(e: SymState) -> z3.BoolRef:
    srv = e.regs[4]
    return z3.And(
        load_le(e.mem.base, srv + bv64(_ENGS_WORK_TX_SLICES), 8) == bv64(0x24000000),
        load_le(e.mem.base, srv + bv64(_ENGS_WORK_TX_CAP), 8) == z3.BitVec("tx_cap", 64),
        load_le(e.mem.base, srv + bv64(_ENGS_WORK_TX_ARENA), 8) == bv64(0x25000000),
        load_le(e.mem.base, srv + bv64(_ENGS_WORK_TX_ARENA_CAP), 8) == z3.BitVec("tx_acap", 64),
    )


register_spec(ProofSpec(
    name="mako_exec_eng_parse_attrs_txs",
    setup=_setup_parse_attrs_txs,
    precond=_pre_parse_attrs_txs,
    postcond=lambda e, ret: z3.Or(
        ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID, ret.regs[0] == _ERR_BOUNDS
    ),
    call_handler=codec_call_handler,
))

# -- 14a. mako_exec_eng_init_pos_hdr ------------------------------------------

def _setup_init_pos_hdr(st: SymState) -> None:
    hdr = bv64(0x20000000)
    st.regs[0] = hdr
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_exec_eng_init_pos_hdr",
    setup=_setup_init_pos_hdr,
    postcond=lambda e, ret: z3.BoolVal(True),
    call_handler=codec_call_handler,
))

# -- 14b. mako_exec_eng_parse_payload_hdr1 ------------------------------------

register_spec(ProofSpec(
    name="mako_exec_eng_parse_payload_hdr1",
    setup=_mk_setup_parse_obj(_HDR_SIZE),
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
    call_handler=codec_call_handler,
))

# -- 15. mako_exec_eng_parse_payload_hdr2 -------------------------------------

def _setup_parse_payload_hdr2(st: SymState) -> None:
    add_xeng_rodata(st)
    buf = bv64(0x20000000)
    off = z3.BitVec("off", 64)
    blen = z3.BitVec("blen", 64)
    hdr = bv64(0x21000000)
    ebuf = bv64(0x22000000)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(off, blen))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = buf, off, blen, hdr, ebuf
    st.regions.extend([
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True),
        MemRegion("ebuf", ebuf, bv64(_ENG_MAX_EXTRA), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_parse_payload_hdr2",
    setup=_setup_parse_payload_hdr2,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
    call_handler=codec_call_handler,
))

# -- 16. mako_exec_eng_parse_payload_ext --------------------------------------

def _setup_parse_payload_ext(st: SymState) -> None:
    add_xeng_rodata(st)
    buf = bv64(0x20000000)
    off = z3.BitVec("off", 64)
    blen = z3.BitVec("blen", 64)
    hdr = bv64(0x21000000)
    ver = z3.BitVec("ver", 64)
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.path_conds.append(z3.ULE(off, blen))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = buf, off, blen, hdr, ver
    st.regions.extend([
        MemRegion("buf", buf, blen, writable=False),
        MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_parse_payload_ext",
    setup=_setup_parse_payload_ext,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_INVALID),
    call_handler=codec_call_handler,
))

# -- 17a. mako_exec_eng_status_str --------------------------------------------

def _setup_status_str(st: SymState) -> None:
    add_xeng_rodata(st)
    ptr_out = bv64(0x20000000)
    st.regs[0] = z3.BitVec("status", 64)
    st.regs[1] = ptr_out
    st.regions.append(MemRegion("ptr_out", ptr_out, bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_exec_eng_status_str",
    setup=_setup_status_str,
    postcond=lambda e, ret: z3.And(
        z3.Implies(e.regs[0] == bv64(0), ret.regs[0] == bv64(7)),
        z3.Implies(e.regs[0] == bv64(2), ret.regs[0] == bv64(9)),
        z3.Implies(e.regs[0] == bv64(3), ret.regs[0] == bv64(10)),
        z3.Implies(
            z3.And(e.regs[0] != bv64(0), e.regs[0] != bv64(2), e.regs[0] != bv64(3)),
            ret.regs[0] == bv64(9),
        ),
    ),
))

# -- 17b. mako_exec_eng_write_payload_status ----------------------------------

def _setup_write_ps(st: SymState) -> None:
    add_xeng_rodata(st)
    w = bv64(0x20000000)
    status = z3.BitVec("status", 64)
    has_lvh = z3.BitVec("has_lvh", 1)
    lvh = z3.If(has_lvh == z3.BitVecVal(1, 1), bv64(0x21000000), bv64(0))
    has_ve = z3.BitVec("has_ve", 1)
    ve = z3.If(has_ve == z3.BitVecVal(1, 1), bv64(0x22000000), bv64(0))
    ve_len = z3.BitVec("ve_len", 64)
    st.path_conds.append(z3.ULE(ve_len, bv64(256)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = w, status, lvh, ve, ve_len
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("lvh", bv64(0x21000000), bv64(32), writable=False),
        MemRegion("ve", bv64(0x22000000), ve_len, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_write_payload_status",
    setup=_setup_write_ps,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=codec_call_handler,
))

# -- 18. mako_exec_eng_write_fcu_result ---------------------------------------

def _setup_write_fcu_res(st: SymState) -> None:
    _setup_write_ps(st)
    st.regs[5] = z3.BitVec("has_pid", 64)
    st.regs[6] = z3.BitVec("pid", 64)


register_spec(ProofSpec(
    name="mako_exec_eng_write_fcu_result",
    setup=_setup_write_fcu_res,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=codec_call_handler,
))

# -- 19. mako_exec_eng_job_to_ep ----------------------------------------------

def _setup_job_to_ep(st: SymState) -> None:
    ep = bv64(0x20000000)
    job = bv64(0x21000000)
    sl_base = bv64(0x22000000)
    st.regs[0], st.regs[1], st.regs[2] = ep, job, sl_base
    st.regions.extend([
        MemRegion("ep", ep, bv64(_ENGP_SIZE), writable=True),
        MemRegion("job", job, bv64(_ENGJOB_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_job_to_ep",
    setup=_setup_job_to_ep,
    postcond=lambda e, ret: z3.BoolVal(True),
    call_handler=codec_call_handler,
))

# -- 20. mako_exec_eng_write_get_payload --------------------------------------

def _setup_write_gp(st: SymState) -> None:
    add_xeng_rodata(st)
    w = bv64(0x20000000)
    ver = z3.BitVec("ver", 64)
    job = bv64(0x21000000)
    sl_base = bv64(0x22000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = w, ver, job, sl_base
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("job", job, bv64(_ENGJOB_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_write_get_payload",
    setup=_setup_write_gp,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=codec_call_handler,
    stack_limit=1024,
))

# -- 21. mako_exec_eng_err_msg ------------------------------------------------

def _setup_err_msg(st: SymState) -> None:
    add_xeng_rodata(st)
    ptr_out = bv64(0x20000000)
    st.regs[0] = z3.BitVec("code", 64)
    st.regs[1] = ptr_out
    st.regions.append(MemRegion("ptr_out", ptr_out, bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_exec_eng_err_msg",
    setup=_setup_err_msg,
    postcond=lambda e, ret: z3.And(
        z3.Implies(e.regs[0] == bv64(-38001), ret.regs[0] == bv64(15)),
        z3.Implies(e.regs[0] == bv64(-38002), ret.regs[0] == bv64(24)),
        z3.Implies(e.regs[0] == bv64(-38003), ret.regs[0] == bv64(26)),
        z3.Implies(e.regs[0] == bv64(-38004), ret.regs[0] == bv64(17)),
        z3.Implies(e.regs[0] == bv64(-38005), ret.regs[0] == bv64(16)),
        z3.Implies(
            z3.And(
                e.regs[0] != bv64(-38001),
                e.regs[0] != bv64(-38002),
                e.regs[0] != bv64(-38003),
                e.regs[0] != bv64(-38004),
                e.regs[0] != bv64(-38005),
            ),
            ret.regs[0] == bv64(0),
        ),
    ),
))

# -- 22. mako_exec_eng_write_rpc_err ------------------------------------------

def _setup_write_rpc_err(st: SymState) -> None:
    add_xeng_rodata(st)
    w = bv64(0x20000000)
    id_raw = bv64(0x21000000)
    id_len = z3.BitVec("id_len", 64)
    code = z3.BitVec("code", 64)
    st.path_conds.append(z3.ULE(id_len, bv64(64)))
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = w, id_raw, id_len, code
    st.regions.extend([
        MemRegion("w", w, bv64(_JW_SIZE), writable=True),
        MemRegion("id_raw", id_raw, id_len, writable=False),
    ])


register_spec(ProofSpec(
    name="mako_exec_eng_write_rpc_err",
    setup=_setup_write_rpc_err,
    postcond=lambda e, ret: z3.Or(ret.regs[0] == _OK, ret.regs[0] == _ERR_BOUNDS),
    call_handler=codec_call_handler,
))
