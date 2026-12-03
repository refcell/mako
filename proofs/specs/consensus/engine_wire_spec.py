"""100% formal machine-code proofs for src/consensus/engine/wire.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_BOUNDS = bv64(-4)
_ERR_NOT_FOUND = bv64(-13)

_RCFG_SIZE = 320
_JW_SIZE = 24
_FCU_SIZE = 96
_ATTR_SIZE = 144
_ENGP_SIZE = 624
_ENGST_SIZE = 64
_ENGF_SIZE = 80
_MAX_TXS = 4096
_MAX_DATA_LEN = 1048576

_FORK_ECOTONE = 4
_FORK_ISTHMUS = 8

_WIRE_STR_LENS = {
    "mako_eng_s_m_fcu2": 26,
    "mako_eng_s_m_fcu3": 26,
    "mako_eng_s_m_np2": 19,
    "mako_eng_s_m_np3": 19,
    "mako_eng_s_m_np4": 19,
    "mako_eng_s_m_gp2": 19,
    "mako_eng_s_m_gp3": 19,
    "mako_eng_s_m_gp4": 19,
    "mako_eng_s_rpc_pre": 22,
    "mako_eng_s_rpc_mid": 11,
    "mako_eng_s_rpc_par": 12,
    "mako_eng_s_rpc_end": 2,
    "mako_eng_s_q0x": 3,
    "mako_eng_s_null": 4,
    "mako_eng_s_true": 4,
    "mako_eng_s_false": 5,
    "mako_eng_s_c_null": 5,
    "mako_eng_s_np_v3mid": 4,
    "mako_eng_s_np_v4end": 5,
    "mako_eng_s_fcu_head": 17,
    "mako_eng_s_fcu_safe": 17,
    "mako_eng_s_fcu_fin": 22,
    "mako_eng_s_pa_ts": 13,
    "mako_eng_s_pa_rand": 14,
    "mako_eng_s_pa_fee": 25,
    "mako_eng_s_pa_wd": 17,
    "mako_eng_s_pa_beac": 25,
    "mako_eng_s_pa_txs": 16,
    "mako_eng_s_pa_ntp": 12,
    "mako_eng_s_pa_glim": 12,
    "mako_eng_s_pa_e1559": 17,
    "mako_eng_s_pa_mbf": 14,
    "mako_eng_s_ep_ph": 14,
    "mako_eng_s_ep_fr": 16,
    "mako_eng_s_ep_sr": 13,
    "mako_eng_s_ep_rr": 16,
    "mako_eng_s_ep_lb": 13,
    "mako_eng_s_ep_bn": 15,
    "mako_eng_s_ep_gu": 11,
    "mako_eng_s_ep_ts": 13,
    "mako_eng_s_ep_ed": 13,
    "mako_eng_s_ep_bf": 17,
    "mako_eng_s_ep_bh": 13,
    "mako_eng_s_ep_bgu": 15,
    "mako_eng_s_ep_ebg": 17,
    "mako_eng_s_ep_wr": 19,
    "mako_eng_s_k_status": 6,
    "mako_eng_s_k_lvh": 15,
    "mako_eng_s_k_verr": 15,
    "mako_eng_s_k_ps": 13,
    "mako_eng_s_k_pid": 9,
    "mako_eng_s_k_res": 6,
    "mako_eng_s_k_err": 5,
    "mako_eng_s_st_val": 7,
    "mako_eng_s_st_inv": 9,
    "mako_eng_s_st_sync": 9,
    "mako_eng_s_st_acc": 10,
    "mako_eng_s_st_invh": 20,
}

_FORK_UF = z3.Function(
    "ew_fork_active", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)


def _add_wire_str_regions(st: SymState) -> None:
    base = 0x50000000
    off = 0
    for name, length in _WIRE_STR_LENS.items():
        st.sym_addrs[name] = bv64(base + off)
        off += (length + 7) & ~7
    st.regions.append(MemRegion("wire_rodata", bv64(base), bv64(off), writable=False))


def _check_slice(
    st: SymState,
    addr: z3.BitVecRef,
    size_bv: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    """Emit a formal memory-bounds proof obligation for a symbolic-length slice."""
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


def _wire_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rollup_fork_active":
        check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, f"rfa_0x{st.pc:x}")
        res = _FORK_UF(st.regs[0], st.regs[1], st.regs[2])
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, f"rfa_{st.steps}")
        st.regs[0] = res
        return
    if target == "mako_fmt_addr_0x":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"fa_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 42, True, obligations, f"fa_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"fa_{st.steps}")
        st.regs[0] = bv64(42)
        return
    if target == "mako_hex_encode_u64":
        check_mem_access(st, st.regs[1], 16, True, obligations, f"h64_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"h64_{st.steps}")
        st.regs[0] = bv64(16)
        return
    if target == "mako_u256_to_hex_qty":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"u2h_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 66, True, obligations, f"u2h_d_0x{st.pc:x}")
        tag = f"u2h_{st.steps}"
        res = z3.BitVec(f"{tag}_len", 64)
        st.path_conds.append(z3.And(z3.UGE(res, bv64(3)), z3.ULE(res, bv64(66))))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_hex_encode":
        n = st.regs[2]
        _check_slice(st, st.regs[1], n, False, obligations, f"he_s_0x{st.pc:x}")
        _check_slice(st, st.regs[0], n << 1, True, obligations, f"he_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"he_{st.steps}")
        st.regs[0] = n << 1
        return
    if target == "mako_hex_decode":
        n_hex = st.regs[2]
        _check_slice(st, st.regs[1], n_hex, False, obligations, f"hd_s_0x{st.pc:x}")
        _check_slice(st, st.regs[0], z3.LShR(n_hex, 1), True, obligations, f"hd_d_0x{st.pc:x}")
        tag = f"hd_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == z3.LShR(n_hex, 1), res == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_fmt_parse_b256_0x":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pb256_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"pb256_d_0x{st.pc:x}")
        tag = f"pb256_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_json_bytes_eq":
        n = st.regs[2]
        _check_slice(st, st.regs[0], n, False, obligations, f"jeq_a_0x{st.pc:x}")
        _check_slice(st, st.regs[1], n, False, obligations, f"jeq_b_0x{st.pc:x}")
        tag = f"jeq_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_json_skip_ws":
        pos, ln = st.regs[1], st.regs[2]
        tag = f"jws_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.And(z3.UGE(res, pos), z3.ULE(res, ln)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_json_obj_get":
        buf, opos, blen = st.regs[0], st.regs[1], st.regs[2]
        key, klen, off_p, len_p = st.regs[3], st.regs[4], st.regs[5], st.regs[6]
        _check_slice(st, key, klen, False, obligations, f"jog_k_0x{st.pc:x}")
        check_mem_access(st, off_p, 8, True, obligations, f"jog_o_0x{st.pc:x}")
        check_mem_access(st, len_p, 8, True, obligations, f"jog_l_0x{st.pc:x}")
        tag = f"jog_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        vo = z3.BitVec(f"{tag}_vo", 64)
        vl = z3.BitVec(f"{tag}_vl", 64)
        st.path_conds.append(
            z3.Or(res == _OK, res == _ERR_NOT_FOUND, res == _ERR_INVALID, res == _ERR_BOUNDS)
        )
        st.path_conds.append(z3.ULE(vo, blen))
        st.path_conds.append(z3.ULE(vl, blen - vo))
        st.mem = st.mem.store(off_p, vo, 8)
        st.mem = st.mem.store(len_p, vl, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_json_w_raw":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwr_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"jwr_s_0x{st.pc:x}")
        tag = f"jwr_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_json_w_byte", "mako_json_w_u64", "mako_json_w_hex_u64", "mako_eng_w_b64"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jw1_w_0x{st.pc:x}")
        tag = f"jw1_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target in ("mako_oprpc_write_b256", "mako_eng_w_u256_qty"):
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwb_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"jwb_s_0x{st.pc:x}")
        tag = f"jwb_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_addr":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"jwa_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"jwa_s_0x{st.pc:x}")
        tag = f"jwa_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_kv_b256":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"kvb_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"kvb_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"kvb_b_0x{st.pc:x}")
        tag = f"kvb_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_kv_hex_u64":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"kvh_w_0x{st.pc:x}")
        _check_slice(st, st.regs[1], st.regs[2], False, obligations, f"kvh_k_0x{st.pc:x}")
        tag = f"kvh_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_rpc_head":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"rh_w_0x{st.pc:x}")
        _check_slice(st, st.regs[2], st.regs[3], False, obligations, f"rh_m_0x{st.pc:x}")
        tag = f"rh_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_fcu_state":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"fcs_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _FCU_SIZE, False, obligations, f"fcs_s_0x{st.pc:x}")
        tag = f"fcs_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_hex_data":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"whd_w_0x{st.pc:x}")
        tag = f"whd_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_tx_list":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"wtl_w_0x{st.pc:x}")
        tag = f"wtl_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_payload_attrs_opt":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"pao_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _ATTR_SIZE, False, obligations, f"pao_a_0x{st.pc:x}")
        tag = f"pao_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_payload_attrs":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"pa_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _ATTR_SIZE, False, obligations, f"pa_a_0x{st.pc:x}")
        tag = f"pa_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_exec_payload_hdr":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"eph_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], _ENGP_SIZE, False, obligations, f"eph_p_0x{st.pc:x}")
        tag = f"eph_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_exec_payload_ext":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"epe_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _ENGP_SIZE, False, obligations, f"epe_p_0x{st.pc:x}")
        tag = f"epe_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_w_exec_payload":
        check_mem_access(st, st.regs[0], _JW_SIZE, True, obligations, f"ep_w_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], _ENGP_SIZE, False, obligations, f"ep_p_0x{st.pc:x}")
        tag = f"ep_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID, res == _ERR_BOUNDS))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_is_null":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"in_s_0x{st.pc:x}")
        tag = f"in_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_check_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"cq_s_0x{st.pc:x}")
        tag = f"cq_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_parse_status_str":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pss_s_0x{st.pc:x}")
        tag = f"pss_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(z3.ULE(res, bv64(4)), res == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_parse_b256_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pq256_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, True, obligations, f"pq256_d_0x{st.pc:x}")
        tag = f"pq256_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_parse_b64_quoted":
        _check_slice(st, st.regs[0], st.regs[1], False, obligations, f"pq64_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"pq64_d_0x{st.pc:x}")
        tag = f"pq64_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_parse_payload_status":
        check_mem_access(st, st.regs[3], _ENGST_SIZE, True, obligations, f"pps_o_0x{st.pc:x}")
        tag = f"pps_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    if target == "mako_eng_parse_val_err_opt":
        check_mem_access(st, st.regs[3], _ENGST_SIZE, True, obligations, f"pve_o_0x{st.pc:x}")
        tag = f"pve_{st.steps}"
        res = z3.BitVec(f"{tag}_r", 64)
        st.path_conds.append(z3.Or(res == _OK, res == _ERR_INVALID))
        clobber_caller_saved(st, tag)
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


# 1. mako_engine_get_payload_version
def _setup_gpv(st: SymState) -> None:
    cfg = bv64(0x10000000)
    st.regs[0] = cfg
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))


def _post_gpv(e: SymState, st: SymState) -> z3.BoolRef:
    cfg, ts = e.regs[0], e.regs[1]
    is_isth = _FORK_UF(cfg, bv64(_FORK_ISTHMUS), ts) != bv64(0)
    is_eco = _FORK_UF(cfg, bv64(_FORK_ECOTONE), ts) != bv64(0)
    exp = z3.If(is_isth, bv64(4), z3.If(is_eco, bv64(3), bv64(2)))
    return st.regs[0] == exp


register_spec(ProofSpec(
    name="mako_engine_get_payload_version",
    setup=_setup_gpv,
    postcond=_post_gpv,
    call_handler=_wire_call_handler,
))


# 2. mako_eng_w_addr
def _setup_w_addr(st: SymState) -> None:
    w, addr = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = w, addr
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("addr", addr, bv64(20), writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_addr",
    setup=_setup_w_addr,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 3. mako_eng_w_b64
def _setup_w_b64(st: SymState) -> None:
    w = bv64(0x10000000)
    st.regs[0] = w
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_eng_w_b64",
    setup=_setup_w_b64,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 4. mako_eng_w_u256_qty
def _setup_w_u256(st: SymState) -> None:
    w, u = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = w, u
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("u256", u, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_u256_qty",
    setup=_setup_w_u256,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 5. mako_eng_w_hex_data
def _setup_w_hex_data(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, data = bv64(0x10000000), bv64(0x20000000)
    n = st.regs[2]
    st.regs[0], st.regs[1] = w, data
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("data", data, n, writable=False))


def _whd_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.sp - bv64(128),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[21], bv64(_MAX_DATA_LEN)),
        z3.ULE(st.regs[22], st.regs[21]),
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, st.sp + bv64(48), 8) == e.regs[23],
    )


register_spec(ProofSpec(
    name="mako_eng_w_hex_data",
    setup=_setup_w_hex_data,
    postcond=lambda e, st: z3.And(
        z3.Implies(z3.UGT(e.regs[2], bv64(_MAX_DATA_LEN)), st.regs[0] == _ERR_BOUNDS),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=_wire_call_handler,
    loops=(
        LoopInvariant(
            label=".Lewh_loop",
            invariant=_whd_inv,
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22, 23),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# 6. mako_eng_w_tx_list
def _setup_w_tx_list(st: SymState) -> None:
    w, txs = bv64(0x10000000), bv64(0x20000000)
    cnt = st.regs[2]
    st.regs[0], st.regs[1] = w, txs
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("txs", txs, bv64(_MAX_TXS * 16), writable=False))


def _wtl_inv(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.And(
        st.sp == e.sp - bv64(48),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        st.regs[21] == e.regs[2],
        z3.ULE(st.regs[21], bv64(_MAX_TXS)),
        z3.ULE(st.regs[22], st.regs[21]),
        load_le(st.mem, st.sp + bv64(0), 8) == e.regs[29],
        load_le(st.mem, st.sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, st.sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, st.sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, st.sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, st.sp + bv64(40), 8) == e.regs[22],
    )


register_spec(ProofSpec(
    name="mako_eng_w_tx_list",
    setup=_setup_w_tx_list,
    postcond=lambda e, st: z3.And(
        z3.Implies(z3.UGT(e.regs[2], bv64(_MAX_TXS)), st.regs[0] == _ERR_BOUNDS),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=_wire_call_handler,
    loops=(
        LoopInvariant(
            label=".Lewt_loop",
            invariant=_wtl_inv,
            variant=lambda e, st: st.regs[21] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 22),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# 7. mako_eng_w_kv_b256
def _setup_kv_b256(st: SymState) -> None:
    w, pfx, b = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    plen = st.regs[2]
    st.path_conds.append(z3.ULE(plen, bv64(64)))
    st.regs[0], st.regs[1], st.regs[3] = w, pfx, b
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("pfx", pfx, plen, writable=False))
    st.regions.append(MemRegion("b", b, bv64(32), writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_kv_b256",
    setup=_setup_kv_b256,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 8. mako_eng_w_kv_hex_u64
def _setup_kv_hex_u64(st: SymState) -> None:
    w, pfx = bv64(0x10000000), bv64(0x20000000)
    plen = st.regs[2]
    st.path_conds.append(z3.ULE(plen, bv64(64)))
    st.regs[0], st.regs[1] = w, pfx
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("pfx", pfx, plen, writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_kv_hex_u64",
    setup=_setup_kv_hex_u64,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 9. mako_eng_w_rpc_head
def _setup_rpc_head(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, meth = bv64(0x10000000), bv64(0x20000000)
    mlen = st.regs[3]
    st.path_conds.append(z3.ULE(mlen, bv64(64)))
    st.regs[0], st.regs[2] = w, meth
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("meth", meth, mlen, writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_rpc_head",
    setup=_setup_rpc_head,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 10. mako_eng_w_fcu_state
def _setup_w_fcu_state(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, fcu = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = w, fcu
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("fcu", fcu, bv64(_FCU_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_fcu_state",
    setup=_setup_w_fcu_state,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 11. mako_eng_w_payload_attrs_opt
def _setup_w_pa_opt(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, attr = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = w, attr
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("attr", attr, bv64(_ATTR_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_payload_attrs_opt",
    setup=_setup_w_pa_opt,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 12. mako_eng_w_payload_attrs
def _setup_w_pa(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, attr = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[2] = w, attr
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("attr", attr, bv64(_ATTR_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_payload_attrs",
    setup=_setup_w_pa,
    postcond=lambda e, st: z3.And(
        z3.Implies(
            z3.And(e.regs[1] != bv64(2), e.regs[1] != bv64(3)),
            st.regs[0] == _ERR_INVALID,
        ),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=_wire_call_handler,
))


# 13. mako_eng_build_fcu_req
def _setup_build_fcu(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, fcu, attr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    has_attr = z3.BitVec("fcu_has_attr", 64)
    st.regs[0], st.regs[3] = w, fcu
    st.regs[4] = z3.If(has_attr != bv64(0), attr, bv64(0))
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("fcu", fcu, bv64(_FCU_SIZE), writable=False))
    st.regions.append(MemRegion("attr", attr, bv64(_ATTR_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_eng_build_fcu_req",
    setup=_setup_build_fcu,
    postcond=lambda e, st: z3.And(
        z3.Implies(
            z3.And(e.regs[2] != bv64(2), e.regs[2] != bv64(3)),
            st.regs[0] == _ERR_INVALID,
        ),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=_wire_call_handler,
))


# 14. mako_eng_w_exec_payload_hdr
def _setup_w_ep_hdr(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = w, p
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("p", p, bv64(_ENGP_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_exec_payload_hdr",
    setup=_setup_w_ep_hdr,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


# 14b & 15. mako_eng_w_exec_payload_ext / mako_eng_w_exec_payload
def _setup_w_ep(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[2] = w, p
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("p", p, bv64(_ENGP_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_eng_w_exec_payload_ext",
    setup=_setup_w_ep,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS),
    call_handler=_wire_call_handler,
))


register_spec(ProofSpec(
    name="mako_eng_w_exec_payload",
    setup=_setup_w_ep,
    postcond=lambda e, st: z3.And(
        z3.Implies(
            z3.And(e.regs[1] != bv64(2), e.regs[1] != bv64(3), e.regs[1] != bv64(4)),
            st.regs[0] == _ERR_INVALID,
        ),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=_wire_call_handler,
))


# 16. mako_eng_build_new_payload_req
def _setup_build_np(st: SymState) -> None:
    _add_wire_str_regions(st)
    w, p = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[3] = w, p
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))
    st.regions.append(MemRegion("p", p, bv64(_ENGP_SIZE), writable=False))


register_spec(ProofSpec(
    name="mako_eng_build_new_payload_req",
    setup=_setup_build_np,
    postcond=lambda e, st: z3.And(
        z3.Implies(
            z3.And(e.regs[2] != bv64(2), e.regs[2] != bv64(3), e.regs[2] != bv64(4)),
            st.regs[0] == _ERR_INVALID,
        ),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=_wire_call_handler,
))


# 17. mako_eng_build_get_payload_req
def _setup_build_gp(st: SymState) -> None:
    _add_wire_str_regions(st)
    w = bv64(0x10000000)
    st.regs[0] = w
    st.regions.append(MemRegion("w", w, bv64(_JW_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_eng_build_get_payload_req",
    setup=_setup_build_gp,
    postcond=lambda e, st: z3.And(
        z3.Implies(
            z3.And(e.regs[2] != bv64(2), e.regs[2] != bv64(3), e.regs[2] != bv64(4)),
            st.regs[0] == _ERR_INVALID,
        ),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_BOUNDS),
    ),
    call_handler=_wire_call_handler,
))


# 18. mako_eng_is_null
def _setup_tok(st: SymState) -> None:
    _add_wire_str_regions(st)
    tok = bv64(0x10000000)
    ln = st.regs[1]
    st.path_conds.append(z3.ULE(ln, bv64(1024)))
    st.regs[0] = tok
    st.regions.append(MemRegion("tok", tok, ln, writable=False))


register_spec(ProofSpec(
    name="mako_eng_is_null",
    setup=_setup_tok,
    postcond=lambda e, st: z3.And(
        z3.Implies(e.regs[1] != bv64(4), st.regs[0] == bv64(0)),
        z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1)),
    ),
    call_handler=_wire_call_handler,
))


# 19. mako_eng_check_quoted
def _post_check_quoted(e: SymState, st: SymState) -> z3.BoolRef:
    tok, ln = e.regs[0], e.regs[1]
    ok = z3.And(
        z3.UGE(ln, bv64(2)),
        load_le(e.mem, tok, 1) == z3.BitVecVal(34, 8),
        load_le(e.mem, tok + ln - bv64(1), 1) == z3.BitVecVal(34, 8),
    )
    return st.regs[0] == z3.If(ok, _OK, _ERR_INVALID)


register_spec(ProofSpec(
    name="mako_eng_check_quoted",
    setup=_setup_tok,
    postcond=_post_check_quoted,
))


# 20. mako_eng_parse_status_str
register_spec(ProofSpec(
    name="mako_eng_parse_status_str",
    setup=_setup_tok,
    postcond=lambda e, st: z3.And(
        z3.Implies(
            z3.And(
                e.regs[1] != bv64(7),
                e.regs[1] != bv64(9),
                e.regs[1] != bv64(10),
                e.regs[1] != bv64(20),
            ),
            st.regs[0] == _ERR_INVALID,
        ),
        z3.Or(z3.ULE(st.regs[0], bv64(4)), st.regs[0] == _ERR_INVALID),
    ),
    call_handler=_wire_call_handler,
))


# 21. mako_eng_parse_b64_quoted
def _setup_pb64(st: SymState) -> None:
    tok, out = bv64(0x10000000), bv64(0x20000000)
    ln = st.regs[1]
    st.path_conds.append(z3.ULE(ln, bv64(1024)))
    st.regs[0], st.regs[2] = tok, out
    st.regions.append(MemRegion("tok", tok, ln, writable=False))
    st.regions.append(MemRegion("out", out, bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_eng_parse_b64_quoted",
    setup=_setup_pb64,
    postcond=lambda e, st: z3.And(
        z3.Implies(e.regs[1] != bv64(20), st.regs[0] == _ERR_INVALID),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
    ),
    call_handler=_wire_call_handler,
))


# 22. mako_eng_parse_b256_quoted
def _setup_pb256(st: SymState) -> None:
    tok, out = bv64(0x10000000), bv64(0x20000000)
    ln = st.regs[1]
    st.path_conds.append(z3.ULE(ln, bv64(1024)))
    st.regs[0], st.regs[2] = tok, out
    st.regions.append(MemRegion("tok", tok, ln, writable=False))
    st.regions.append(MemRegion("out", out, bv64(32), writable=True))


register_spec(ProofSpec(
    name="mako_eng_parse_b256_quoted",
    setup=_setup_pb256,
    postcond=lambda e, st: z3.And(
        z3.Implies(e.regs[1] != bv64(68), st.regs[0] == _ERR_INVALID),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
    ),
    call_handler=_wire_call_handler,
))


# 23. mako_eng_parse_payload_status
def _setup_pps(st: SymState) -> None:
    _add_wire_str_regions(st)
    buf, out = bv64(0x10000000), bv64(0x20000000)
    blen = st.regs[2]
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.regs[0], st.regs[3] = buf, out
    st.regions.append(MemRegion("buf", buf, blen, writable=False))
    st.regions.append(MemRegion("out", out, bv64(_ENGST_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_eng_parse_val_err_opt",
    setup=_setup_pps,
    postcond=lambda e, st: z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
    call_handler=_wire_call_handler,
))


register_spec(ProofSpec(
    name="mako_eng_parse_payload_status",
    setup=_setup_pps,
    postcond=lambda e, st: z3.And(
        z3.Implies(z3.UGT(e.regs[1], e.regs[2]), st.regs[0] == _ERR_INVALID),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
    ),
    call_handler=_wire_call_handler,
))


# 24. mako_eng_parse_fcu_resp
def _setup_pfr(st: SymState) -> None:
    _add_wire_str_regions(st)
    buf, out = bv64(0x10000000), bv64(0x20000000)
    blen = st.regs[2]
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.regs[0], st.regs[3] = buf, out
    st.regions.append(MemRegion("buf", buf, blen, writable=False))
    st.regions.append(MemRegion("out", out, bv64(_ENGF_SIZE), writable=True))


register_spec(ProofSpec(
    name="mako_eng_parse_fcu_resp",
    setup=_setup_pfr,
    postcond=lambda e, st: z3.And(
        z3.Implies(z3.UGT(e.regs[1], e.regs[2]), st.regs[0] == _ERR_INVALID),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID),
    ),
    call_handler=_wire_call_handler,
))


# 25. mako_eng_unwrap_rpc_result
def _setup_unwrap(st: SymState) -> None:
    _add_wire_str_regions(st)
    buf, roff, rlen = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    blen = st.regs[1]
    st.path_conds.append(z3.ULE(blen, bv64(65536)))
    st.regs[0], st.regs[2], st.regs[3] = buf, roff, rlen
    st.regions.append(MemRegion("buf", buf, blen, writable=False))
    st.regions.append(MemRegion("roff", roff, bv64(8), writable=True))
    st.regions.append(MemRegion("rlen", rlen, bv64(8), writable=True))


register_spec(ProofSpec(
    name="mako_eng_unwrap_rpc_result",
    setup=_setup_unwrap,
    postcond=lambda e, st: z3.And(
        z3.Implies(e.regs[1] == bv64(0), st.regs[0] == _ERR_INVALID),
        z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_NOT_FOUND),
    ),
    call_handler=_wire_call_handler,
))
