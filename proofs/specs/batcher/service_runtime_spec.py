"""Formal Z3 machine-code specifications for src/batcher/service/runtime.S (25 functions)."""
from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState
from spec_api import ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = (1 << 64) - 1
MAKO_ERR_BOUNDS = (1 << 64) - 4
MAKO_ERR_NOT_FOUND = (1 << 64) - 13
MAKO_ERR_UNSUPPORTED = (1 << 64) - 16

BSRV_PHASE_INIT = 0
BSRV_PHASE_WAIT_SYNC = 1
BSRV_PHASE_RUNNING = 2
BSRV_PHASE_DRAINING = 3
BSRV_PHASE_STOPPED = 4
BSRV_PHASE_FAILED = 5

BSW_SIZE = 96
BSRV_SIZE = 256
BTICK_SIZE = 64
HTTP_REQ_SIZE = 80
HTTP_MAX_BODY_BYTES = 16 * 1024 * 1024

BSRV_CFG_PTR = 0
BSRV_DRV_PTR = 8
BSRV_MET_PTR = 16
BSRV_L2SRC_PTR = 24
BSRV_L1SRC_PTR = 32
BSRV_DSRC_PTR = 40
BSRV_BTP_PTR = 48
BSRV_BRN_PTR = 56
BSRV_SEQ_PTR = 64
BSRV_SYSCFG_PTR = 72
BSRV_PARITY_PTR = 80
BSRV_HEALTH_PTR = 88
BSRV_PHASE = 96
BSRV_CANCELLED = 104
BSRV_FATAL_REASON = 216

_FRESH = 0


def _bv(name: str, bits: int = 64) -> z3.BitVecRef:
    global _FRESH
    _FRESH += 1
    return z3.BitVec(f"bsrv_{name}_{_FRESH}", bits)


def _reg_map(st: SymState) -> dict[str, MemRegion]:
    return {r.name: r for r in st.regions}


def _in_stack(st: SymState, ptr: z3.BitVecRef, sz: z3.BitVecRef | int) -> z3.BoolRef:
    sz_bv = z3.BitVecVal(sz, 64) if isinstance(sz, int) else sz
    end = ptr + sz_bv
    lo = st.stack_top - z3.BitVecVal(st.stack_limit, 64)
    return z3.And(z3.UGE(end, ptr), z3.UGE(ptr, lo), z3.ULE(end, st.stack_top))


def _in_region(reg: MemRegion, ptr: z3.BitVecRef, sz: z3.BitVecRef | int) -> z3.BoolRef:
    sz_bv = z3.BitVecVal(sz, 64) if isinstance(sz, int) else sz
    end = ptr + sz_bv
    reg_end = reg.base + z3.BitVecVal(reg.length, 64)
    return z3.And(z3.UGE(end, ptr), z3.UGE(ptr, reg.base), z3.ULE(end, reg_end))


def _chk_any(
    st: SymState,
    ptr: z3.BitVecRef,
    sz: z3.BitVecRef | int,
    writable: bool,
    obs: list,
    tag: str,
    allow_stack: bool = True,
) -> None:
    sz_bv = z3.BitVecVal(sz, 64) if isinstance(sz, int) else sz
    ok_cases: list[z3.BoolRef] = []
    if allow_stack:
        ok_cases.append(_in_stack(st, ptr, sz_bv))
    for r in st.regions:
        if writable and not r.writable:
            continue
        ok_cases.append(_in_region(r, ptr, sz_bv))
    cond = z3.Or(sz_bv == 0, *ok_cases) if ok_cases else (sz_bv == 0)
    obs.append((tag, z3.Implies(z3.And(*st.path_conds), cond)))


def _add_std_regions(st: SymState, extra: list[tuple[str, int, int, bool]] | None = None) -> None:
    # Well-separated canonical non-overlapping memory regions.
    base_specs = [
        ("srv", 0x100000, BSRV_SIZE, True),
        ("wiring", 0x110000, BSW_SIZE, False),
        ("cfg", 0x120000, 256, False),
        ("drv", 0x130000, 256, True),
        ("met", 0x140000, 1024, True),
        ("l2src", 0x150000, 104, True),
        ("l1src", 0x160000, 72, True),
        ("dsrc", 0x170000, 144, True),
        ("btp", 0x180000, 80, True),
        ("brn", 0x190000, 40, True),
        ("seq", 0x1A0000, 192, True),
        ("syscfg", 0x1B0000, 128, False),
        ("parity", 0x1C0000, 128, True),
        ("health", 0x1D0000, 32, True),
        ("actions", 0x1E0000, BTICK_SIZE, True),
        ("snap", 0x1F0000, 96, False),
        ("pb", 0x200000, 80, False),
    ]
    if extra:
        base_specs.extend(extra)
    for name, addr, length, wr in base_specs:
        st.regions.append(MemRegion(name, z3.BitVecVal(addr, 64), length, writable=wr))


_SRV_PTR_OFFSETS = {
    BSRV_CFG_PTR: ("cfg", True),
    BSRV_DRV_PTR: ("drv", False),
    BSRV_MET_PTR: ("met", False),
    BSRV_L2SRC_PTR: ("l2src", False),
    BSRV_L1SRC_PTR: ("l1src", False),
    BSRV_DSRC_PTR: ("dsrc", False),
    BSRV_BTP_PTR: ("btp", True),
    BSRV_BRN_PTR: ("brn", False),
    BSRV_SEQ_PTR: ("seq", False),
    BSRV_SYSCFG_PTR: ("syscfg", False),
    BSRV_PARITY_PTR: ("parity", True),
    BSRV_HEALTH_PTR: ("health", False),
}


def _make_call_handler(
    *,
    allow_null_cfg: bool = False,
    req_buf_len: z3.BitVecRef | None = None,
    scratch_cap: z3.BitVecRef | None = None,
    resp_cap: z3.BitVecRef | None = None,
):
    def handler(st: SymState, callee: str, obs: list) -> bool:
        rmap = _reg_map(st)

        if callee == "mako_channel_load_u64":
            base, off = st.regs[0], st.regs[1]
            _chk_any(st, base + off, 8, False, obs, "load_u64_oob", allow_stack=False)
            obs.append(
                (
                    "load_u64_align",
                    z3.Implies(z3.And(*st.path_conds), (off & 7) == 0),
                )
            )
            clobber_caller_saved(st, "load_u64")
            # Return concrete region base (or nullable choice) when reading srv pointer table.
            ret = _bv("ld64")
            srv_reg = rmap.get("srv")
            if srv_reg is not None and z3.is_bv_value(off):
                off_i = off.as_long()
                if off_i in _SRV_PTR_OFFSETS:
                    rname, nullable = _SRV_PTR_OFFSETS[off_i]
                    if rname in rmap:
                        target_base = rmap[rname].base
                        is_srv = base == srv_reg.base
                        if nullable and (rname != "cfg" or allow_null_cfg):
                            nz = z3.Bool(f"bsrv_nz_{rname}_{_FRESH}")
                            ptr_val = z3.If(nz, target_base, z3.BitVecVal(0, 64))
                        else:
                            ptr_val = target_base
                        ret = z3.If(is_srv, ptr_val, ret)
            st.regs[0] = ret
            return True

        if callee == "mako_channel_store_u64":
            base, off = st.regs[0], st.regs[1]
            _chk_any(st, base + off, 8, True, obs, "store_u64_oob", allow_stack=False)
            obs.append(
                (
                    "store_u64_align",
                    z3.Implies(z3.And(*st.path_conds), (off & 7) == 0),
                )
            )
            clobber_caller_saved(st, "store_u64")
            return True

        if callee == "mako_bsrv_inc_stat":
            base, off = st.regs[0], st.regs[1]
            _chk_any(st, base + off, 8, True, obs, "inc_stat_oob", allow_stack=False)
            clobber_caller_saved(st, "inc_stat")
            st.regs[0] = _bv("stat")
            return True

        if callee == "mako_bsrv_copy_wiring":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "copy_w_dst", allow_stack=False)
            _chk_any(st, st.regs[1], BSW_SIZE, False, obs, "copy_w_src", allow_stack=False)
            clobber_caller_saved(st, "copy_wiring")
            return True

        if callee == "mako_bsrv_zero_actions":
            _chk_any(st, st.regs[0], BTICK_SIZE, True, obs, "zero_act", allow_stack=False)
            clobber_caller_saved(st, "zero_act")
            return True

        if callee == "mako_bsrv_check_wiring":
            _chk_any(st, st.regs[0], BSW_SIZE, False, obs, "chk_w", allow_stack=False)
            clobber_caller_saved(st, "chk_w")
            ok = z3.Bool(f"bsrv_cw_{_FRESH}")
            st.regs[0] = z3.If(ok, z3.BitVecVal(MAKO_OK, 64), z3.BitVecVal(MAKO_ERR_INVALID, 64))
            return True

        if callee == "mako_bsrv_match_root":
            buf, off, ln = st.regs[0], st.regs[1], st.regs[2]
            _chk_any(st, buf + off, z3.If(ln == 1, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64)),
                     False, obs, "match_root_oob", allow_stack=False)
            clobber_caller_saved(st, "match_root")
            m = z3.Bool(f"bsrv_mr_{_FRESH}")
            st.regs[0] = z3.If(m, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))
            return True

        if callee == "mako_bsrv_update_gauges":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "upd_g_srv", allow_stack=False)
            clobber_caller_saved(st, "upd_g")
            return True

        if callee == "mako_bsrv_check_wait_sync":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "cws_srv", allow_stack=False)
            clobber_caller_saved(st, "cws")
            c = _bv("cws_c", 2)
            st.regs[0] = z3.If(
                c == 0, z3.BitVecVal(0, 64),
                z3.If(c == 1, z3.BitVecVal(1, 64), z3.BitVecVal(MAKO_ERR_INVALID, 64)),
            )
            return True

        if callee == "mako_bsrv_sync_throttle":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "sthr_srv", allow_stack=False)
            clobber_caller_saved(st, "sthr")
            c = _bv("sthr_c", 2)
            st.regs[0] = z3.If(
                c == 0, z3.BitVecVal(0, 64),
                z3.If(c == 1, z3.BitVecVal(1, 64), z3.BitVecVal(MAKO_ERR_UNSUPPORTED, 64)),
            )
            return True

        if callee == "mako_bsrv_plan_throttle_parity":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "ptp_srv", allow_stack=False)
            _chk_any(st, st.regs[2], BTICK_SIZE, True, obs, "ptp_act", allow_stack=False)
            clobber_caller_saved(st, "ptp")
            ok = z3.Bool(f"bsrv_ptp_{_FRESH}")
            fl = _bv("ptp_fl") & z3.BitVecVal(0x7F, 64)
            st.regs[0] = z3.If(ok, fl, z3.BitVecVal(MAKO_ERR_UNSUPPORTED, 64))
            return True

        if callee == "mako_bsrv_plan_sources":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "psrc_srv", allow_stack=False)
            _chk_any(st, st.regs[2], BTICK_SIZE, True, obs, "psrc_act", allow_stack=False)
            clobber_caller_saved(st, "psrc")
            ok = z3.Bool(f"bsrv_psrc_{_FRESH}")
            st.regs[0] = z3.If(ok, z3.BitVecVal(0, 64), z3.BitVecVal(MAKO_ERR_UNSUPPORTED, 64))
            return True

        if callee == "mako_bcfg_validate":
            _chk_any(st, st.regs[0], 256, False, obs, "bcfg_val", allow_stack=False)
            clobber_caller_saved(st, "bcfg_val")
            ok = z3.Bool(f"bsrv_bcfg_{_FRESH}")
            st.regs[0] = z3.If(ok, z3.BitVecVal(0, 64), z3.BitVecVal(MAKO_ERR_INVALID, 64))
            return True

        if callee in ("mako_health_init", "mako_health_set_ready"):
            _chk_any(st, st.regs[0], 32, True, obs, f"{callee}_oob", allow_stack=False)
            clobber_caller_saved(st, callee)
            return True

        if callee == "mako_health_classify":
            _chk_any(st, st.regs[1], HTTP_REQ_SIZE, False, obs, "hc_req", allow_stack=True)
            clobber_caller_saved(st, "hc")
            r = _bv("hc_r")
            st.regs[0] = z3.If(z3.ULE(r, 5), r, z3.BitVecVal(0, 64))
            return True

        if callee == "mako_health_handle_http":
            _chk_any(st, st.regs[0], 32, True, obs, "hh_state", allow_stack=False)
            _chk_any(st, st.regs[2], HTTP_REQ_SIZE, False, obs, "hh_req", allow_stack=True)
            _chk_any(st, st.regs[5], st.regs[6], True, obs, "hh_dst", allow_stack=False)
            clobber_caller_saved(st, "hh")
            st.regs[0] = _bv("hh_rc")
            return True

        if callee == "mako_bmet_set_gauges":
            _chk_any(st, st.regs[0], 1024, True, obs, "bmet_g", allow_stack=False)
            clobber_caller_saved(st, "bmet_g")
            return True

        if callee == "mako_bmet_record_reset":
            _chk_any(st, st.regs[0], 1024, True, obs, "bmet_rst", allow_stack=False)
            obs.append(("bmet_rst_idx", z3.Implies(z3.And(*st.path_conds), z3.ULT(st.regs[1], 6))))
            clobber_caller_saved(st, "bmet_rst")
            return True

        if callee == "mako_bmet_record_submission":
            _chk_any(st, st.regs[0], 1024, True, obs, "bmet_sub", allow_stack=False)
            obs.append(("bmet_sub_idx", z3.Implies(z3.And(*st.path_conds), z3.ULT(st.regs[1], 3))))
            clobber_caller_saved(st, "bmet_sub")
            return True

        if callee == "mako_bmet_export_prom":
            met_p, dst_p, cap, out_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            _chk_any(st, met_p, 1024, False, obs, "bmet_exp_met", allow_stack=False)
            _chk_any(st, dst_p, cap, True, obs, "bmet_exp_dst", allow_stack=False)
            _chk_any(st, out_p, 8, True, obs, "bmet_exp_out", allow_stack=True)
            plen = _bv("prom_len")
            st.path_conds.append(z3.ULE(plen, cap))
            st.mem = st.mem.store(out_p, plen, 8)
            clobber_caller_saved(st, "bmet_exp")
            ok = z3.Bool(f"bsrv_bexp_{_FRESH}")
            st.regs[0] = z3.If(ok, z3.BitVecVal(0, 64), z3.BitVecVal(MAKO_ERR_BOUNDS, 64))
            return True

        if callee in ("mako_bsrc_l1_on_head", "mako_bsrc_l1_poll_due"):
            wr = callee == "mako_bsrc_l1_on_head"
            _chk_any(st, st.regs[0], 72, wr, obs, callee, allow_stack=False)
            clobber_caller_saved(st, callee)
            b = z3.Bool(f"bsrv_{callee}_{_FRESH}")
            st.regs[0] = z3.If(b, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))
            return True

        if callee == "mako_bsrc_l2_on_block":
            _chk_any(st, st.regs[0], 104, True, obs, "l2_ob_src", allow_stack=False)
            _chk_any(st, st.regs[1], 80, False, obs, "l2_ob_pb", allow_stack=False)
            clobber_caller_saved(st, "l2_ob")
            c = _bv("l2_ev", 2)
            st.regs[0] = z3.If(
                c == 0, z3.BitVecVal(1, 64),
                z3.If(c == 1, z3.BitVecVal(2, 64), z3.BitVecVal(3, 64)),
            )
            return True

        if callee in ("mako_bsrc_l2_poll_delay", "mako_bsrc_l2_expected_num"):
            _chk_any(st, st.regs[0], 104, False, obs, callee, allow_stack=False)
            clobber_caller_saved(st, callee)
            st.regs[0] = _bv(callee)
            return True

        if callee == "mako_bsrc_l2_reset_catchup":
            _chk_any(st, st.regs[0], 104, True, obs, "l2_rc_src", allow_stack=False)
            _chk_any(st, st.regs[1], 48, False, obs, "l2_rc_blk", allow_stack=False)
            clobber_caller_saved(st, "l2_rc")
            return True

        if callee == "mako_bsrc_ds_on_poll":
            _chk_any(st, st.regs[0], 144, True, obs, "ds_op_src", allow_stack=False)
            _chk_any(st, st.regs[1], 96, False, obs, "ds_op_snap", allow_stack=False)
            clobber_caller_saved(st, "ds_op")
            c = _bv("ds_r", 2)
            st.regs[0] = z3.If(
                c == 0, z3.BitVecVal(0, 64),
                z3.If(c == 1, z3.BitVecVal(1, 64), z3.BitVecVal(2, 64)),
            )
            return True

        if callee in ("mako_drv_on_l1_head", "mako_drv_reset", "mako_drv_apply_throttle"):
            _chk_any(st, st.regs[0], 256, True, obs, callee, allow_stack=False)
            clobber_caller_saved(st, callee)
            st.regs[0] = z3.BitVecVal(0, 64)
            return True

        if callee == "mako_drv_on_derivation_status":
            _chk_any(st, st.regs[0], 256, True, obs, "drv_ods", allow_stack=False)
            clobber_caller_saved(st, "drv_ods")
            c = _bv("ods_c", 2)
            st.regs[0] = z3.If(
                c == 0, z3.BitVecVal(0, 64),
                z3.If(c == 1, z3.BitVecVal(1, 64), z3.BitVecVal(2, 64)),
            )
            return True

        if callee == "mako_drv_on_block":
            _chk_any(st, st.regs[0], 256, True, obs, "drv_ob_drv", allow_stack=False)
            _chk_any(st, st.regs[2], st.regs[3], False, obs, "drv_ob_pay", allow_stack=False)
            clobber_caller_saved(st, "drv_ob")
            c = _bv("dob_c", 2)
            st.regs[0] = z3.If(
                c == 0, z3.BitVecVal(0, 64),
                z3.If(c == 1, z3.BitVecVal(1, 64),
                      z3.If(c == 2, z3.BitVecVal(2, 64), z3.BitVecVal(MAKO_ERR_INVALID, 64))),
            )
            return True

        if callee in ("mako_drv_on_receipt", "mako_drv_work_step"):
            _chk_any(st, st.regs[0], 256, True, obs, callee, allow_stack=False)
            clobber_caller_saved(st, callee)
            ok = z3.Bool(f"bsrv_{callee}_{_FRESH}")
            val = _bv(callee) & z3.BitVecVal(0x7FFFFFFFFFFFFFFF, 64)
            st.regs[0] = z3.If(ok, val, z3.BitVecVal(MAKO_ERR_INVALID, 64))
            return True

        if callee in ("mako_btp_publish", "mako_btp_needs_push"):
            wr = callee == "mako_btp_publish"
            _chk_any(st, st.regs[0], 80, wr, obs, callee, allow_stack=False)
            clobber_caller_saved(st, callee)
            b = z3.Bool(f"bsrv_{callee}_{_FRESH}")
            st.regs[0] = z3.If(b, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))
            return True

        if callee == "mako_brn_select_target":
            _chk_any(st, st.regs[0], 40, False, obs, "brn_st_rn", allow_stack=False)
            _chk_any(st, st.regs[1], 192, False, obs, "brn_st_seq", allow_stack=False)
            clobber_caller_saved(st, "brn_st")
            st.regs[0] = _bv("brn_tgt")
            return True

        if callee == "mako_bpar_backlog":
            _chk_any(st, st.regs[0], 128, False, obs, "bpar_bl", allow_stack=False)
            clobber_caller_saved(st, "bpar_bl")
            st.regs[0] = _bv("bpar_bl")
            return True

        if callee == "mako_badmin_handle_rpc":
            drv_p, body_p, blen = st.regs[0], st.regs[1], st.regs[2]
            dst_p, cap = st.regs[3], st.regs[4]
            _chk_any(st, drv_p, 256, True, obs, "badmin_drv", allow_stack=False)
            _chk_any(st, body_p, blen, False, obs, "badmin_body", allow_stack=False)
            _chk_any(st, dst_p, cap, True, obs, "badmin_dst", allow_stack=False)
            clobber_caller_saved(st, "badmin")
            ok = z3.Bool(f"bsrv_badm_{_FRESH}")
            out_n = _bv("badm_len")
            st.path_conds.append(z3.ULE(out_n, cap))
            st.regs[0] = z3.If(ok, out_n, z3.BitVecVal(MAKO_ERR_BOUNDS, 64))
            return True

        if callee == "mako_u64_to_dec":
            _chk_any(st, st.regs[1], 24, True, obs, "u64dec_dst", allow_stack=True)
            clobber_caller_saved(st, "u64dec")
            d = _bv("u64dec_d")
            st.path_conds.append(z3.And(z3.UGE(d, 1), z3.ULE(d, 20)))
            st.regs[0] = d
            return True

        if callee == "mako_http_copy_bytes":
            dst_p, src_p, n = st.regs[0], st.regs[1], st.regs[2]
            _chk_any(st, dst_p, n, True, obs, "hcp_dst", allow_stack=True)
            _chk_any(st, src_p, n, False, obs, "hcp_src", allow_stack=True)
            clobber_caller_saved(st, "hcp")
            st.regs[0] = dst_p + n
            return True

        if callee == "mako_http_write_response":
            dst_p, cap, body_p, blen = st.regs[0], st.regs[1], st.regs[3], st.regs[4]
            _chk_any(st, dst_p, cap, True, obs, "hwr_dst", allow_stack=False)
            _chk_any(st, body_p, blen, False, obs, "hwr_body", allow_stack=False)
            clobber_caller_saved(st, "hwr")
            st.regs[0] = _bv("hwr_rc")
            return True

        if callee == "mako_bsrv_write_prom_http":
            dst_p, cap, body_p, blen = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
            _chk_any(st, dst_p, cap, True, obs, "wph_dst", allow_stack=False)
            _chk_any(st, body_p, blen, False, obs, "wph_body", allow_stack=False)
            clobber_caller_saved(st, "wph")
            st.regs[0] = _bv("wph_rc")
            return True

        if callee == "mako_bsrv_write_err_http":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "weh_srv", allow_stack=False)
            _chk_any(st, st.regs[2], st.regs[3], True, obs, "weh_dst", allow_stack=False)
            clobber_caller_saved(st, "weh")
            st.regs[0] = _bv("weh_rc")
            return True

        if callee == "mako_bsrv_handle_metrics_http":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "hmh_srv", allow_stack=False)
            _chk_any(st, st.regs[1], st.regs[2], True, obs, "hmh_scr", allow_stack=False)
            _chk_any(st, st.regs[3], st.regs[4], True, obs, "hmh_dst", allow_stack=False)
            clobber_caller_saved(st, "hmh")
            st.regs[0] = _bv("hmh_rc")
            return True

        if callee == "mako_bsrv_handle_admin_http":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "hah_srv", allow_stack=False)
            _chk_any(st, st.regs[1], st.regs[2], False, obs, "hah_body", allow_stack=False)
            _chk_any(st, st.regs[3], st.regs[4], True, obs, "hah_scr", allow_stack=False)
            _chk_any(st, st.regs[5], st.regs[6], True, obs, "hah_dst", allow_stack=False)
            clobber_caller_saved(st, "hah")
            st.regs[0] = _bv("hah_rc")
            return True

        if callee == "mako_bsrv_handle_health_http":
            _chk_any(st, st.regs[0], BSRV_SIZE, True, obs, "hhh_srv", allow_stack=False)
            _chk_any(st, st.regs[2], HTTP_REQ_SIZE, False, obs, "hhh_req", allow_stack=True)
            _chk_any(st, st.regs[3], st.regs[4], True, obs, "hhh_dst", allow_stack=False)
            clobber_caller_saved(st, "hhh")
            st.regs[0] = _bv("hhh_rc")
            return True

        if callee == "mako_http_parse_request":
            buf_p, blen, req_p = st.regs[0], st.regs[1], st.regs[2]
            _chk_any(st, buf_p, blen, False, obs, "hpr_buf", allow_stack=False)
            _chk_any(st, req_p, HTTP_REQ_SIZE, True, obs, "hpr_req", allow_stack=True)
            # Store proven-bounded MakoHttpReq fields onto stack slot.
            meth = _bv("req_meth")
            poff, plen = _bv("req_poff"), _bv("req_plen")
            boff, b_ln = _bv("req_boff"), _bv("req_blen")
            st.path_conds.extend([
                z3.ULE(poff, blen),
                z3.ULE(plen, blen - poff),
                z3.ULE(boff, blen),
                z3.ULE(b_ln, blen - boff),
            ])
            st.mem = st.mem.store(req_p + 0, meth, 8)
            st.mem = st.mem.store(req_p + 8, poff, 8)
            st.mem = st.mem.store(req_p + 16, plen, 8)
            st.mem = st.mem.store(req_p + 48, boff, 8)
            st.mem = st.mem.store(req_p + 56, b_ln, 8)
            clobber_caller_saved(st, "hpr")
            rc = _bv("hpr_rc")
            st.regs[0] = rc
            return True

        return False

    return handler


# =============================================================================
# 1..5: Leaf helpers
# =============================================================================

def _setup_inc_stat(st: SymState) -> None:
    st.regions.append(MemRegion("srv", z3.BitVecVal(0x100000, 64), BSRV_SIZE, writable=True))
    st.regs[0] = z3.BitVecVal(0x100000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_inc_stat",
    setup=_setup_inc_stat,
    precond=lambda st: z3.And(z3.ULE(st.regs[1], BSRV_SIZE - 8), (st.regs[1] & 7) == 0),
    postcond=lambda init, ret: z3.And(
        ret.regs[0] == z3.If(
            init.mem.load(init.regs[0] + init.regs[1], 8) == z3.BitVecVal((1 << 64) - 1, 64),
            z3.BitVecVal((1 << 64) - 1, 64),
            init.mem.load(init.regs[0] + init.regs[1], 8) + 1,
        ),
        ret.mem.load(init.regs[0] + init.regs[1], 8) == ret.regs[0],
    ),
))


def _setup_copy_wiring(st: SymState) -> None:
    st.regions.append(MemRegion("srv", z3.BitVecVal(0x100000, 64), BSRV_SIZE, writable=True))
    st.regions.append(MemRegion("wiring", z3.BitVecVal(0x110000, 64), BSW_SIZE, writable=False))
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[1] = z3.BitVecVal(0x110000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_copy_wiring",
    max_steps=256,
    setup=_setup_copy_wiring,
    postcond=lambda init, ret: z3.And(
        *[ret.mem.load(init.regs[0] + off, 8) == init.mem.load(init.regs[1] + off, 8)
          for off in range(0, BSW_SIZE, 8)],
        *[ret.mem.load(init.regs[0] + off, 8) == 0 for off in range(BSW_SIZE, BSRV_SIZE, 8)],
    ),
))


def _setup_zero_actions(st: SymState) -> None:
    st.regions.append(MemRegion("actions", z3.BitVecVal(0x1E0000, 64), BTICK_SIZE, writable=True))
    st.regs[0] = z3.BitVecVal(0x1E0000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_zero_actions",
    setup=_setup_zero_actions,
    postcond=lambda init, ret: z3.And(
        *[ret.mem.load(init.regs[0] + off, 8) == 0 for off in range(0, BTICK_SIZE, 8)]
    ),
))


def _setup_match_root(st: SymState) -> None:
    st.regions.append(MemRegion("buf", z3.BitVecVal(0x300000, 64), 256, writable=False))
    st.regs[0] = z3.BitVecVal(0x300000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_match_root",
    setup=_setup_match_root,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], 256),
        z3.ULE(st.regs[2], 256 - st.regs[1]),
    ),
    postcond=lambda init, ret: ret.regs[0] == z3.If(
        z3.And(init.regs[2] == 1, init.mem.load(init.regs[0] + init.regs[1], 1) == ord("/")),
        z3.BitVecVal(1, 64),
        z3.BitVecVal(0, 64),
    ),
))


def _setup_check_wiring(st: SymState) -> None:
    st.regions.append(MemRegion("wiring", z3.BitVecVal(0x110000, 64), BSW_SIZE, writable=False))
    st.regs[0] = z3.BitVecVal(0x110000, 64)


def _post_check_wiring(init: SymState, ret: SymState) -> z3.BoolRef:
    w = init.regs[0]
    req = z3.And(*[init.mem.load(w + off, 8) != 0
                   for off in (0, 8, 16, 24, 32, 40, 56, 64, 88)])
    mode_ok = z3.If(
        init.regs[1] == 0,
        init.mem.load(w + 72, 8) != 0,
        z3.And(init.mem.load(w + 80, 8) != 0, init.mem.load(w + 48, 8) == 0),
    )
    return ret.regs[0] == z3.If(
        z3.And(req, mode_ok),
        z3.BitVecVal(MAKO_OK, 64),
        z3.BitVecVal(MAKO_ERR_INVALID, 64),
    )


register_spec(ProofSpec(
    name="mako_bsrv_check_wiring",
    setup=_setup_check_wiring,
    postcond=_post_check_wiring,
))


# =============================================================================
# 6..19: Service lifecycle & tick loop
# =============================================================================

def _setup_srv_std(st: SymState) -> None:
    _add_std_regions(st)
    st.regs[0] = z3.BitVecVal(0x100000, 64)


def _setup_init(st: SymState) -> None:
    _add_std_regions(st)
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[1] = z3.BitVecVal(0x110000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_init",
    stack_limit=128,
    setup=_setup_init,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == MAKO_OK, ret.regs[0] == MAKO_ERR_INVALID),
    call_handler=_make_call_handler(allow_null_cfg=True),
))

register_spec(ProofSpec(
    name="mako_bsrv_verify_startup",
    stack_limit=128,
    setup=_setup_srv_std,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == MAKO_OK, ret.regs[0] == MAKO_ERR_INVALID),
    call_handler=_make_call_handler(),
))


def _setup_is_ready(st: SymState) -> None:
    st.regions.append(MemRegion("srv", z3.BitVecVal(0x100000, 64), BSRV_SIZE, writable=False))
    st.regs[0] = z3.BitVecVal(0x100000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_is_ready",
    setup=_setup_is_ready,
    postcond=lambda init, ret: ret.regs[0] == z3.If(
        z3.And(
            init.mem.load(init.regs[0] + BSRV_PHASE, 8) == BSRV_PHASE_RUNNING,
            init.mem.load(init.regs[0] + BSRV_CANCELLED, 8) == 0,
            init.mem.load(init.regs[0] + BSRV_FATAL_REASON, 8) == 0,
        ),
        z3.BitVecVal(1, 64),
        z3.BitVecVal(0, 64),
    ),
))

register_spec(ProofSpec(
    name="mako_bsrv_cancel",
    stack_limit=128,
    setup=_setup_srv_std,
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_call_handler(),
))

register_spec(ProofSpec(
    name="mako_bsrv_update_gauges",
    stack_limit=128,
    setup=_setup_srv_std,
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_call_handler(),
))

register_spec(ProofSpec(
    name="mako_bsrv_on_l1_head",
    stack_limit=128,
    setup=_setup_srv_std,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == 0, ret.regs[0] == 1),
    call_handler=_make_call_handler(),
))

register_spec(ProofSpec(
    name="mako_bsrv_check_wait_sync",
    stack_limit=128,
    setup=_setup_srv_std,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == 0, ret.regs[0] == 1, ret.regs[0] == MAKO_ERR_INVALID
    ),
    call_handler=_make_call_handler(),
))


def _setup_on_ds(st: SymState) -> None:
    _add_std_regions(st)
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[1] = z3.BitVecVal(0x1F0000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_on_derivation_status",
    stack_limit=128,
    setup=_setup_on_ds,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == 0, ret.regs[0] == 1, ret.regs[0] == 2, ret.regs[0] == MAKO_ERR_INVALID
    ),
    call_handler=_make_call_handler(),
))


def _setup_on_l2(st: SymState) -> None:
    _add_std_regions(st, [("payload", 0x300000, 4096, False)])
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[1] = z3.BitVecVal(0x200000, 64)
    st.regs[3] = z3.BitVecVal(0x300000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_on_l2_block",
    stack_limit=160,
    setup=_setup_on_l2,
    precond=lambda st: z3.ULE(st.regs[4], 4096),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == 0, ret.regs[0] == 1, ret.regs[0] == 2, ret.regs[0] == 3,
        ret.regs[0] == MAKO_ERR_INVALID,
    ),
    call_handler=_make_call_handler(),
))

register_spec(ProofSpec(
    name="mako_bsrv_sync_throttle",
    stack_limit=128,
    setup=_setup_srv_std,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == 0, ret.regs[0] == 1, ret.regs[0] == MAKO_ERR_UNSUPPORTED
    ),
    call_handler=_make_call_handler(),
))

register_spec(ProofSpec(
    name="mako_bsrv_on_receipt",
    stack_limit=160,
    setup=_setup_srv_std,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] >= 0, ret.regs[0] == MAKO_ERR_INVALID
    ),
    call_handler=_make_call_handler(),
))


def _setup_plan_tp(st: SymState) -> None:
    _add_std_regions(st)
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[2] = z3.BitVecVal(0x1E0000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_plan_throttle_parity",
    stack_limit=128,
    setup=_setup_plan_tp,
    precond=lambda st: z3.ULE(st.regs[3], 0x7F),
    postcond=lambda init, ret: z3.Or(
        z3.ULE(ret.regs[0], 0x7F), ret.regs[0] == MAKO_ERR_UNSUPPORTED
    ),
    call_handler=_make_call_handler(),
))


def _setup_plan_sources(st: SymState) -> None:
    _add_std_regions(st)
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[2] = z3.BitVecVal(0x1E0000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_plan_sources",
    stack_limit=128,
    setup=_setup_plan_sources,
    postcond=lambda init, ret: z3.Or(ret.regs[0] == MAKO_OK, ret.regs[0] == MAKO_ERR_UNSUPPORTED),
    call_handler=_make_call_handler(),
))


def _setup_step_tick(st: SymState) -> None:
    _add_std_regions(st)
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[3] = z3.BitVecVal(0x1E0000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_step_tick",
    stack_limit=128,
    setup=_setup_step_tick,
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] >= 0,
        ret.regs[0] == MAKO_ERR_INVALID,
        ret.regs[0] == MAKO_ERR_UNSUPPORTED,
    ),
    call_handler=_make_call_handler(),
))


# =============================================================================
# 20..25: HTTP/1.1 router & Prometheus/Admin/Health handlers
# =============================================================================

def _setup_write_prom_http(st: SymState) -> None:
    st.regions.append(MemRegion("dst", z3.BitVecVal(0x400000, 64), 65536, writable=True))
    st.regions.append(MemRegion("body", z3.BitVecVal(0x500000, 64), 32768, writable=False))
    st.regs[0] = z3.BitVecVal(0x400000, 64)
    st.regs[2] = z3.BitVecVal(0x500000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_write_prom_http",
    stack_limit=160,
    setup=_setup_write_prom_http,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], 65536),
        z3.ULE(st.regs[3], 32768),
    ),
    postcond=lambda init, ret: z3.Or(
        ret.regs[0] == MAKO_ERR_BOUNDS,
        ret.regs[0] == MAKO_ERR_INVALID,
        z3.And(
            z3.UGE(ret.regs[0], init.regs[3] + 118),
            z3.ULE(ret.regs[0], init.regs[3] + 137),
            z3.ULE(ret.regs[0], init.regs[1]),
        ),
    ),
    call_handler=_make_call_handler(),
))


def _setup_write_err_http(st: SymState) -> None:
    _add_std_regions(st, [("resp", 0x400000, 8192, True)])
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[2] = z3.BitVecVal(0x400000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_write_err_http",
    stack_limit=128,
    setup=_setup_write_err_http,
    precond=lambda st: z3.ULE(st.regs[3], 8192),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_call_handler(),
))


def _setup_handle_metrics_http(st: SymState) -> None:
    _add_std_regions(st, [
        ("scratch", 0x300000, 8192, True),
        ("resp", 0x400000, 8192, True),
    ])
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[1] = z3.BitVecVal(0x300000, 64)
    st.regs[3] = z3.BitVecVal(0x400000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_handle_metrics_http",
    stack_limit=160,
    setup=_setup_handle_metrics_http,
    precond=lambda st: z3.And(z3.ULE(st.regs[2], 8192), z3.ULE(st.regs[4], 8192)),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_call_handler(),
))


def _setup_handle_admin_http(st: SymState) -> None:
    _add_std_regions(st, [
        ("body", 0x280000, 4096, False),
        ("scratch", 0x300000, 8192, True),
        ("resp", 0x400000, 8192, True),
    ])
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[1] = z3.BitVecVal(0x280000, 64)
    st.regs[3] = z3.BitVecVal(0x300000, 64)
    st.regs[5] = z3.BitVecVal(0x400000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_handle_admin_http",
    stack_limit=160,
    setup=_setup_handle_admin_http,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[2], 4096),
        z3.ULE(st.regs[4], 8192),
        z3.ULE(st.regs[6], 8192),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_call_handler(),
))


def _setup_handle_health_http(st: SymState) -> None:
    _add_std_regions(st, [
        ("req_buf", 0x280000, 4096, False),
        ("req", 0x290000, HTTP_REQ_SIZE, False),
        ("resp", 0x400000, 8192, True),
    ])
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[1] = z3.BitVecVal(0x280000, 64)
    st.regs[2] = z3.BitVecVal(0x290000, 64)
    st.regs[3] = z3.BitVecVal(0x400000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_handle_health_http",
    stack_limit=128,
    setup=_setup_handle_health_http,
    precond=lambda st: z3.ULE(st.regs[4], 8192),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_call_handler(),
))


def _setup_handle_http(st: SymState) -> None:
    _add_std_regions(st, [
        ("req_buf", 0x280000, 4096, False),
        ("scratch", 0x300000, 8192, True),
        ("resp", 0x400000, 8192, True),
    ])
    st.regs[0] = z3.BitVecVal(0x100000, 64)
    st.regs[1] = z3.BitVecVal(0x280000, 64)
    st.regs[3] = z3.BitVecVal(0x300000, 64)
    st.regs[5] = z3.BitVecVal(0x400000, 64)


register_spec(ProofSpec(
    name="mako_bsrv_handle_http",
    stack_limit=256,
    setup=_setup_handle_http,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[2], 4096),
        z3.ULE(st.regs[4], 8192),
        z3.ULE(st.regs[6], 8192),
    ),
    postcond=lambda init, ret: z3.BoolVal(True),
    call_handler=_make_call_handler(),
))
