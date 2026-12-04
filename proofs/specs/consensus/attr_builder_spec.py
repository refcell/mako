"""100% formal machine-code proofs for src/consensus/derive/attr_builder.S (35 functions)."""

from typing import List, Optional, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved
from spec_api import register_spec as _raw_register_spec

_OK = bv64(0)
_ERR_INVALID = bv64(-1)
_ERR_OVERFLOW = bv64(-2)
_ERR_BOUNDS = bv64(-4)
_ERR_FULL = bv64(-14)

_RCFG_SIZE = 320
_RCFG_BLOCK_TIME = 88
_RCFG_DEPOSIT_CONTRACT = 244
_RCFG_L1_SYS_CONFIG = 264
_SYSCFG_SIZE = 160
_SYSCFG_GAS_LIMIT = 88
_SYSCFG_SCALAR = 32
_SYSCFG_EIP1559_DENOM = 112
_SYSCFG_EIP1559_ELASTIC = 116
_SYSCFG_MIN_BASE_FEE = 136
_SYSCFG_OP_FEE_SCALAR = 120
_SYSCFG_DA_FOOTPRINT = 124
_SYSCFG_FLAGS = 84
_SYSCFG_OP_FEE_CONST = 128
_L2BINFO_SIZE = 128
_L2BINFO_NUMBER = 64
_L2BINFO_TIMESTAMP = 72
_L2BINFO_L1_HASH = 80
_L2BINFO_L1_NUMBER = 112
_L2BINFO_SEQ_NUM = 120
_HDR_SIZE = 720
_HDR_NUMBER = 8
_HDR_TIMESTAMP = 32
_HDR_FLAGS = 0
_LOG_SIZE = 176
_RECEIPT_SIZE = 320
_DLOG_SIZE = 144
_DLOG_DATA_LEN = 120
_DLOG_IS_CREATION = 128
_L1INFO_SIZE = 192
_L1INFO_BLOB_BASE_FEE_HI = 128
_L1INFO_BLOB_BASE_FEE_LO = 136
_L1INFO_OP_FEE_CONST = 144
_L1INFO_BASE_FEE_SCALAR = 172
_L1INFO_BLOB_SCALAR = 176
_L1INFO_OP_FEE_SCALAR = 180
_L1INFO_DA_FOOTPRINT = 184
_L1INFO_VARIANT = 186
_ENGATTR_SIZE = 144
_ENGATTR_TIMESTAMP = 0
_ENGATTR_TXS_PTR = 96
_ENGATTR_TX_COUNT = 104
_ENGATTR_GAS_LIMIT = 112
_ENGATTR_EIP1559 = 120
_ENGATTR_MIN_BASE_FEE = 128
_ENGATTR_FLAGS = 136
_ATTRB_CFG = 0
_ATTRB_SYSCFG = 8
_ATTRB_HAS_CACHE = 168
_ATTRB_PARENT = 176
_ATTRB_PRAGUE = 304
_ATTRB_OSAKA = 312
_ATTRB_SIZE = 320
_ATRA_TXS = 0
_ATRA_TX_COUNT = 8
_ATRA_TX_CAP = 16
_ATRA_BUF = 24
_ATRA_USED = 32
_ATRA_CAP = 40
_ATRA_SIZE = 48
_BASETIME_LEN = 122
_MAX_ITEMS = 4096
_MAX_DATA_LEN = 1048576

# 0-arity BitVec symbols (stays in pure QF_BV, zero Z3 UF distinct bugs).
_BV_ECO_T = z3.BitVec("ab_eco_t", 64)
_BV_ECO_P = z3.BitVec("ab_eco_p", 64)
_BV_IST_T = z3.BitVec("ab_ist_t", 64)
_BV_IST_P = z3.BitVec("ab_ist_p", 64)
_BV_JOV_T = z3.BitVec("ab_jov_t", 64)
_BV_JOV_P = z3.BitVec("ab_jov_p", 64)
_BV_CAN_T = z3.BitVec("ab_can_t", 64)
_BV_HOL_T = z3.BitVec("ab_hol_t", 64)
_BV_HOL_P = z3.BitVec("ab_hol_p", 64)
_BV_DEN_T = z3.BitVec("ab_den_t", 64)
_BV_DEN_P = z3.BitVec("ab_den_p", 64)
_BV_REG_T = z3.BitVec("ab_reg_t", 64)
_BV_BF_RC = z3.BitVec("ab_bf_rc", 64)
_BV_BF_W0 = z3.BitVec("ab_bf_w0", 64)
_BV_BF_W1 = z3.BitVec("ab_bf_w1", 64)
_BV_BF_W2 = z3.BitVec("ab_bf_w2", 64)
_BV_BF_W3 = z3.BitVec("ab_bf_w3", 64)
_BV_VAR = z3.BitVec("ab_var", 64)
_BV_FILL_ECO = z3.BitVec("ab_fill_eco", 64)
_BV_BT_CD = z3.BitVec("ab_bt_cd", 64)
_BV_HLEN = z3.BitVec("ab_hlen", 64)
_BV_MLEN = z3.BitVec("ab_mlen", 64)
_BV_VLEN = z3.BitVec("ab_vlen", 64)
_BV_GLEN = z3.BitVec("ab_glen", 64)
_BV_DLEN = z3.BitVec("ab_dlen", 64)
_BV_UDM_ERR = z3.BitVec("ab_udm_err", 64)
_BV_PARSE_LOG = z3.BitVec("ab_plog", 64)
_BV_AEQ = z3.BitVec("ab_aeq", 64)
_BV_DT0 = z3.BitVec("ab_dt0", 64)
_BV_SC_APP = z3.BitVec("ab_sc_app", 64)
_BV_SC_LOGS = z3.BitVec("ab_sc_logs", 64)
_BV_DEP_ENC = z3.BitVec("ab_dep_enc", 64)
_BV_DEP_EMIT = z3.BitVec("ab_dep_emit", 64)
_BV_DEP_LOGS = z3.BitVec("ab_dep_logs", 64)
_BV_COMMIT = z3.BitVec("ab_commit", 64)
_BV_PUSH = z3.BitVec("ab_push", 64)
_BV_UPG_MASK = z3.BitVec("ab_upg_mask", 64)
_BV_UPG_CNT = z3.BitVec("ab_upg_cnt", 64)
_BV_UPG_TX = z3.BitVec("ab_upg_tx", 64)
_BV_UPG_ONE = z3.BitVec("ab_upg_one", 64)
_BV_UPG_ALL = z3.BitVec("ab_upg_all", 64)
_BV_L1B = z3.BitVec("ab_l1b", 64)
_BV_L1TX = z3.BitVec("ab_l1tx", 64)
_BV_BTX = z3.BitVec("ab_btx", 64)
_BV_U256_EQ = z3.BitVec("ab_u256eq", 64)
_BV_CHK_RC = z3.BitVec("ab_chk_rc", 64)
_BV_CHK_SEQ = z3.BitVec("ab_chk_seq", 64)
_BV_CHK_TS = z3.BitVec("ab_chk_ts", 64)
_BV_CHK_NUM = z3.BitVec("ab_chk_num", 64)
_BV_UPD_SC = z3.BitVec("ab_upd_sc", 64)
_BV_EMIT_L1 = z3.BitVec("ab_emit_l1", 64)
_BV_EMIT_BT = z3.BitVec("ab_emit_bt", 64)
_BV_EMIT_POST = z3.BitVec("ab_emit_post", 64)
_BV_RLP_RC = z3.BitVec("ab_rlp_rc", 64)
_BV_RLP_CONS = z3.BitVec("ab_rlp_cons", 64)
_BV_RLP_ILEN = z3.BitVec("ab_rlp_ilen", 64)
_BV_RLP_IOFF = z3.BitVec("ab_rlp_ioff", 64)
_BV_DEN_G = z3.BitVec("ab_den_g", 64)
_BV_DEN_D = z3.BitVec("ab_den_d", 64)
_BV_BSID = z3.BitVec("ab_bsid", 64)
_BV_RULEN = z3.BitVec("ab_rulen", 64)
_BV_R64LEN = z3.BitVec("ab_r64len", 64)
_BV_RBLEN = z3.BitVec("ab_rblen", 64)

_BPARAMS_ADDR = bv64(0x60000000)


def register_spec(spec: ProofSpec) -> None:
    orig = spec.setup

    def _wrapped(st: SymState) -> None:
        st.path_conds.append(z3.UGE(st.stack_top - bv64(st.stack_limit), bv64(0x80000000)))
        st.path_conds.append(z3.ULE(st.stack_top, bv64(0x7FFFFFFFFFF0)))
        if orig is not None:
            orig(st)

    spec.setup = _wrapped
    _raw_register_spec(spec)


def _check_slice(
    st: SymState,
    addr: z3.BitVecRef,
    size: z3.BitVecRef,
    writable: bool,
    obligations: List[Tuple[str, z3.BoolRef]],
    tag: str,
) -> None:
    lo = st.stack_top - bv64(st.stack_limit)
    in_stk = z3.And(z3.UGE(addr, lo), z3.ULE(addr + size, st.stack_top))
    conds = [in_stk]
    for reg in st.regions:
        if writable and not reg.writable:
            continue
        conds.append(z3.And(z3.UGE(addr, reg.base), z3.ULE(addr + size, reg.base + reg.length)))
    cond = z3.Or(size == bv64(0), z3.Or(*conds))
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((tag, z3.Implies(pcond, cond)))


def _make_call_handler(parent_ts_ref: Optional[z3.BitVecRef] = None):
    def _h(st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]) -> None:
        if target == "mako_attrb_copy_syscfg":
            check_mem_access(st, st.regs[0], _SYSCFG_SIZE, True, obligations, "cs_dst")
            check_mem_access(st, st.regs[1], _SYSCFG_SIZE, False, obligations, "cs_src")
            clobber_caller_saved(st, f"cs_{st.steps}")
            return
        if target == "mako_attrb_copy_l2info":
            check_mem_access(st, st.regs[0], _L2BINFO_SIZE, True, obligations, "cl2_dst")
            check_mem_access(st, st.regs[1], _L2BINFO_SIZE, False, obligations, "cl2_src")
            clobber_caller_saved(st, f"cl2_{st.steps}")
            return
        if target == "mako_attrb_set_state":
            check_mem_access(st, st.regs[0], _ATTRB_SIZE, True, obligations, "ss_b")
            check_mem_access(st, st.regs[1], _SYSCFG_SIZE, False, obligations, "ss_sc")
            check_mem_access(st, st.regs[2], _L2BINFO_SIZE, False, obligations, "ss_par")
            clobber_caller_saved(st, f"ss_{st.steps}")
            return
        if target == "mako_attrb_arena_push_slice":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "ap_a")
            res = _BV_PUSH
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_FULL))
            clobber_caller_saved(st, f"ap_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_attrb_arena_commit":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "ac_a")
            res = _BV_COMMIT
            st.path_conds.append(z3.Or(res == _OK, res == _ERR_BOUNDS, res == _ERR_FULL))
            clobber_caller_saved(st, f"ac_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_attrb_denim_scale":
            clobber_caller_saved(st, f"dsc_{st.steps}")
            st.regs[0] = _BV_DEN_G
            st.regs[1] = _BV_DEN_D
            return
        if target == "mako_attrb_blob_sched_id":
            st.path_conds.append(z3.ULE(_BV_BSID, bv64(2)))
            clobber_caller_saved(st, f"bsid_{st.steps}")
            st.regs[0] = _BV_BSID
            return
        if target == "mako_attrb_select_l1info_variant":
            check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, "sv_cfg")
            st.path_conds.append(z3.ULE(_BV_VAR, bv64(3)))
            clobber_caller_saved(st, f"sv_{st.steps}")
            st.regs[0] = _BV_VAR
            return
        if target == "mako_attrb_fill_l1info_ecotone":
            check_mem_access(st, st.regs[0], _L1INFO_SIZE, True, obligations, "fe_out")
            check_mem_access(st, st.regs[1], _ATTRB_SIZE, False, obligations, "fe_b")
            check_mem_access(st, st.regs[2], _SYSCFG_SIZE, False, obligations, "fe_sc")
            check_mem_access(st, st.regs[3], _HDR_SIZE, False, obligations, "fe_hdr")
            st.path_conds.append(z3.Or(_BV_FILL_ECO == _OK, _BV_FILL_ECO == _ERR_OVERFLOW))
            clobber_caller_saved(st, f"fe_{st.steps}")
            st.regs[0] = _BV_FILL_ECO
            return
        if target == "mako_attrb_build_l1info":
            check_mem_access(st, st.regs[0], _L1INFO_SIZE, True, obligations, "bl1_out")
            check_mem_access(st, st.regs[1], _ATTRB_SIZE, False, obligations, "bl1_b")
            check_mem_access(st, st.regs[2], _SYSCFG_SIZE, False, obligations, "bl1_sc")
            check_mem_access(st, st.regs[3], _HDR_SIZE, False, obligations, "bl1_hdr")
            st.path_conds.append(z3.Or(_BV_L1B == _OK, _BV_L1B == _ERR_OVERFLOW))
            clobber_caller_saved(st, f"bl1_{st.steps}")
            st.regs[0] = _BV_L1B
            return
        if target == "mako_attrb_encode_basetime_tx":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "ebt_dst")
            st.path_conds.append(
                z3.Or(
                    _BV_BTX == bv64(_BASETIME_LEN),
                    _BV_BTX == _ERR_BOUNDS,
                    _BV_BTX == _ERR_INVALID,
                )
            )
            clobber_caller_saved(st, f"ebt_{st.steps}")
            st.regs[0] = _BV_BTX
            return
        if target == "mako_attrb_be32_to_u256":
            check_mem_access(st, st.regs[0], 32, True, obligations, "be_dst")
            check_mem_access(st, st.regs[1], 32, False, obligations, "be_src")
            clobber_caller_saved(st, f"be_{st.steps}")
            return
        if target == "mako_attrb_user_deposit_measure":
            dlog = st.regs[0]
            check_mem_access(st, dlog, _DLOG_SIZE, False, obligations, "udm_dl")
            check_mem_access(st, st.regs[1], 32, True, obligations, "udm_m")
            check_mem_access(st, st.regs[2], 32, True, obligations, "udm_v")
            is_c = load_le(st.mem, dlog + bv64(_DLOG_IS_CREATION), 8)
            dlen = load_le(st.mem, dlog + bv64(_DLOG_DATA_LEN), 8)
            addr_len = z3.If(is_c != bv64(0), bv64(55), bv64(75))
            body = addr_len + _BV_MLEN + _BV_VLEN + _BV_GLEN + bv64(1) + _BV_DLEN
            st.path_conds.append(z3.And(z3.UGE(_BV_MLEN, bv64(1)), z3.ULE(_BV_MLEN, bv64(33))))
            st.path_conds.append(z3.And(z3.UGE(_BV_VLEN, bv64(1)), z3.ULE(_BV_VLEN, bv64(33))))
            st.path_conds.append(z3.And(z3.UGE(_BV_GLEN, bv64(1)), z3.ULE(_BV_GLEN, bv64(9))))
            st.path_conds.append(
                z3.And(z3.UGE(_BV_DLEN, bv64(1)), z3.ULE(_BV_DLEN, dlen + bv64(9)))
            )
            st.path_conds.append(
                z3.Or(
                    z3.And(z3.ULE(dlen, bv64(_MAX_DATA_LEN)), _BV_UDM_ERR == bv64(0)),
                    _BV_UDM_ERR == _ERR_INVALID,
                    _BV_UDM_ERR == _ERR_BOUNDS,
                )
            )
            res = z3.If(_BV_UDM_ERR == bv64(0), body, _BV_UDM_ERR)
            clobber_caller_saved(st, f"udm_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_attrb_write_dep_addrs":
            dlog = st.regs[2]
            is_c = load_le(st.mem, dlog + bv64(_DLOG_IS_CREATION), 8)
            sz = z3.If(is_c != bv64(0), bv64(55), bv64(75))
            _check_slice(st, st.regs[0], sz, True, obligations, "wda_dst")
            check_mem_access(st, st.regs[1], 32, False, obligations, "wda_sh")
            check_mem_access(st, dlog, _DLOG_SIZE, False, obligations, "wda_dl")
            clobber_caller_saved(st, f"wda_{st.steps}")
            st.regs[0] = sz
            return
        if target == "mako_attrb_encode_user_deposit":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "eud_dst")
            check_mem_access(st, st.regs[2], 32, False, obligations, "eud_sh")
            check_mem_access(st, st.regs[3], _DLOG_SIZE, False, obligations, "eud_dl")
            st.path_conds.append(
                z3.Or(
                    z3.ULE(_BV_DEP_ENC, st.regs[1]),
                    _BV_DEP_ENC == _ERR_INVALID,
                    _BV_DEP_ENC == _ERR_BOUNDS,
                )
            )
            clobber_caller_saved(st, f"eud_{st.steps}")
            st.regs[0] = _BV_DEP_ENC
            return
        if target == "mako_attrb_addr20_eq":
            check_mem_access(st, st.regs[0], 20, False, obligations, "aeq_a")
            check_mem_access(st, st.regs[1], 20, False, obligations, "aeq_b")
            st.path_conds.append(z3.Or(_BV_AEQ == bv64(0), _BV_AEQ == bv64(1)))
            clobber_caller_saved(st, f"aeq_{st.steps}")
            st.regs[0] = _BV_AEQ
            return
        if target == "mako_attrb_is_deposit_topic0":
            check_mem_access(st, st.regs[0], 32, False, obligations, "dt0_p")
            st.path_conds.append(z3.Or(_BV_DT0 == bv64(0), _BV_DT0 == bv64(1)))
            clobber_caller_saved(st, f"dt0_{st.steps}")
            st.regs[0] = _BV_DT0
            return
        if target == "mako_attrb_update_syscfg_logs":
            check_mem_access(st, st.regs[0], _SYSCFG_SIZE, True, obligations, "usl_sc")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, "usl_cfg")
            st.path_conds.append(z3.Or(_BV_SC_LOGS == _OK, _BV_SC_LOGS == _ERR_BOUNDS))
            clobber_caller_saved(st, f"usl_{st.steps}")
            st.regs[0] = _BV_SC_LOGS
            return
        if target == "mako_attrb_update_syscfg_receipts":
            check_mem_access(st, st.regs[0], _SYSCFG_SIZE, True, obligations, "usr_sc")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, "usr_cfg")
            st.path_conds.append(z3.Or(_BV_SC_LOGS == _OK, _BV_SC_LOGS == _ERR_BOUNDS))
            clobber_caller_saved(st, f"usr_{st.steps}")
            st.regs[0] = _BV_SC_LOGS
            return
        if target == "mako_attrb_emit_deposit_log":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "edl_a")
            check_mem_access(st, st.regs[1], 32, False, obligations, "edl_h")
            check_mem_access(st, st.regs[3], _LOG_SIZE, False, obligations, "edl_l")
            st.path_conds.append(
                z3.Or(
                    _BV_DEP_EMIT == _OK,
                    _BV_DEP_EMIT == _ERR_INVALID,
                    _BV_DEP_EMIT == _ERR_BOUNDS,
                    _BV_DEP_EMIT == _ERR_FULL,
                )
            )
            clobber_caller_saved(st, f"edl_{st.steps}")
            st.regs[0] = _BV_DEP_EMIT
            return
        if target == "mako_attrb_derive_deposits_logs":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "ddl_a")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, "ddl_cfg")
            check_mem_access(st, st.regs[2], 32, False, obligations, "ddl_h")
            check_mem_access(st, st.regs[5], 8, True, obligations, "ddl_idx")
            st.path_conds.append(
                z3.Or(
                    _BV_DEP_LOGS == _OK,
                    _BV_DEP_LOGS == _ERR_INVALID,
                    _BV_DEP_LOGS == _ERR_BOUNDS,
                    _BV_DEP_LOGS == _ERR_FULL,
                )
            )
            clobber_caller_saved(st, f"ddl_{st.steps}")
            st.regs[0] = _BV_DEP_LOGS
            return
        if target == "mako_attrb_derive_deposits_receipts":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "ddr_a")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, "ddr_cfg")
            check_mem_access(st, st.regs[2], 32, False, obligations, "ddr_h")
            st.path_conds.append(
                z3.Or(
                    _BV_DEP_LOGS == _OK,
                    _BV_DEP_LOGS == _ERR_INVALID,
                    _BV_DEP_LOGS == _ERR_BOUNDS,
                    _BV_DEP_LOGS == _ERR_FULL,
                )
            )
            clobber_caller_saved(st, f"ddr_{st.steps}")
            st.regs[0] = _BV_DEP_LOGS
            return
        if target == "mako_attrb_append_one_upgrade":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "aou_a")
            st.path_conds.append(
                z3.Or(
                    _BV_UPG_ONE == _OK,
                    _BV_UPG_ONE == _ERR_BOUNDS,
                    _BV_UPG_ONE == _ERR_FULL,
                    _BV_UPG_ONE == _ERR_INVALID,
                )
            )
            clobber_caller_saved(st, f"aou_{st.steps}")
            st.regs[0] = _BV_UPG_ONE
            return
        if target == "mako_attrb_append_upgrades":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "au_a")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, "au_cfg")
            st.path_conds.append(
                z3.Or(
                    _BV_UPG_ALL == _OK,
                    _BV_UPG_ALL == _ERR_BOUNDS,
                    _BV_UPG_ALL == _ERR_FULL,
                    _BV_UPG_ALL == _ERR_INVALID,
                )
            )
            clobber_caller_saved(st, f"au_{st.steps}")
            st.regs[0] = _BV_UPG_ALL
            return
        if target == "mako_attrb_populate_attrs":
            check_mem_access(st, st.regs[0], _ENGATTR_SIZE, True, obligations, "pa_out")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, "pa_cfg")
            check_mem_access(st, st.regs[2], _SYSCFG_SIZE, False, obligations, "pa_sc")
            check_mem_access(st, st.regs[3], _HDR_SIZE, False, obligations, "pa_hdr")
            check_mem_access(st, st.regs[6], _ATRA_SIZE, False, obligations, "pa_a")
            clobber_caller_saved(st, f"pa_{st.steps}")
            return
        if target == "mako_attrb_check_epoch":
            check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, "ce_cfg")
            check_mem_access(st, st.regs[1], _L2BINFO_SIZE, False, obligations, "ce_p")
            check_mem_access(st, st.regs[2], _HDR_SIZE, False, obligations, "ce_hdr")
            st.path_conds.append(
                z3.Or(
                    _BV_CHK_RC == bv64(0),
                    _BV_CHK_RC == bv64(1),
                    _BV_CHK_RC == _ERR_INVALID,
                    _BV_CHK_RC == _ERR_OVERFLOW,
                )
            )
            clobber_caller_saved(st, f"ce_{st.steps}")
            st.regs[0] = _BV_CHK_RC
            st.regs[1] = _BV_CHK_SEQ
            st.regs[2] = _BV_CHK_TS
            st.regs[3] = _BV_CHK_NUM
            return
        if target == "mako_attrb_emit_l1info_tx":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "el1_a")
            check_mem_access(st, st.regs[1], _ATTRB_SIZE, False, obligations, "el1_b")
            check_mem_access(st, st.regs[2], _SYSCFG_SIZE, False, obligations, "el1_sc")
            check_mem_access(st, st.regs[3], _HDR_SIZE, False, obligations, "el1_hdr")
            st.path_conds.append(
                z3.Or(
                    _BV_EMIT_L1 == _OK,
                    _BV_EMIT_L1 == _ERR_INVALID,
                    _BV_EMIT_L1 == _ERR_OVERFLOW,
                    _BV_EMIT_L1 == _ERR_BOUNDS,
                    _BV_EMIT_L1 == _ERR_FULL,
                )
            )
            clobber_caller_saved(st, f"el1_{st.steps}")
            st.regs[0] = _BV_EMIT_L1
            return
        if target == "mako_attrb_emit_basetime_tx":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "ebtx_a")
            st.path_conds.append(
                z3.Or(
                    _BV_EMIT_BT == _OK,
                    _BV_EMIT_BT == _ERR_INVALID,
                    _BV_EMIT_BT == _ERR_BOUNDS,
                    _BV_EMIT_BT == _ERR_FULL,
                )
            )
            clobber_caller_saved(st, f"ebtx_{st.steps}")
            st.regs[0] = _BV_EMIT_BT
            return
        if target == "mako_attrb_update_epoch_sc":
            check_mem_access(st, st.regs[0], _SYSCFG_SIZE, True, obligations, "ues_sc")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, "ues_cfg")
            st.path_conds.append(
                z3.Or(_BV_UPD_SC == bv64(0), _BV_UPD_SC == bv64(1), _BV_UPD_SC == _ERR_BOUNDS)
            )
            clobber_caller_saved(st, f"ues_{st.steps}")
            st.regs[0] = _BV_UPD_SC
            return
        if target == "mako_attrb_emit_post_txs":
            check_mem_access(st, st.regs[0], _ATRA_SIZE, True, obligations, "ept_a")
            check_mem_access(st, st.regs[1], _RCFG_SIZE, False, obligations, "ept_cfg")
            check_mem_access(st, st.regs[2], _HDR_SIZE, False, obligations, "ept_hdr")
            st.path_conds.append(
                z3.Or(
                    _BV_EMIT_POST == _OK,
                    _BV_EMIT_POST == _ERR_INVALID,
                    _BV_EMIT_POST == _ERR_BOUNDS,
                    _BV_EMIT_POST == _ERR_FULL,
                )
            )
            clobber_caller_saved(st, f"ept_{st.steps}")
            st.regs[0] = _BV_EMIT_POST
            return
        if target == "mako_attrb_finalize":
            check_mem_access(st, st.regs[0], _ENGATTR_SIZE, True, obligations, "fin_out")
            check_mem_access(st, st.regs[1], _ATTRB_SIZE, True, obligations, "fin_b")
            check_mem_access(st, st.regs[2], _SYSCFG_SIZE, False, obligations, "fin_sc")
            check_mem_access(st, st.regs[3], _L2BINFO_SIZE, False, obligations, "fin_p")
            check_mem_access(st, st.regs[4], _HDR_SIZE, False, obligations, "fin_hdr")
            check_mem_access(st, st.regs[6], _ATRA_SIZE, False, obligations, "fin_a")
            clobber_caller_saved(st, f"fin_{st.steps}")
            return
        # External consensus & common library callees
        if target == "mako_rollup_fork_active":
            check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, "rfa_cfg")
            fk = st.regs[1].as_long() if isinstance(st.regs[1], z3.BitVecNumRef) else -1
            is_p = parent_ts_ref is not None and st.regs[2].eq(parent_ts_ref)
            fk_map = {
                (1, False): _BV_REG_T,
                (2, False): _BV_CAN_T,
                (4, False): _BV_ECO_T,
                (4, True): _BV_ECO_P,
                (7, False): _BV_HOL_T,
                (7, True): _BV_HOL_P,
                (8, False): _BV_IST_T,
                (8, True): _BV_IST_P,
                (9, False): _BV_JOV_T,
                (9, True): _BV_JOV_P,
                (10, False): _BV_DEN_T,
                (10, True): _BV_DEN_P,
            }
            res = fk_map.get((fk, is_p), z3.BitVec(f"rfa_{st.steps}", 64))
            st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
            clobber_caller_saved(st, f"rfa_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_eip4844_blob_params":
            clobber_caller_saved(st, f"bp_{st.steps}")
            st.regs[0] = _BPARAMS_ADDR
            return
        if target == "mako_eip4844_calc_blob_fee":
            out_u = st.regs[0]
            check_mem_access(st, out_u, 32, True, obligations, "cbf_out")
            check_mem_access(st, st.regs[1], 24, False, obligations, "cbf_p")
            st.path_conds.append(z3.Or(_BV_BF_RC == _OK, _BV_BF_RC == _ERR_OVERFLOW))
            st.mem = store_le(st.mem, out_u, _BV_BF_W0, 8)
            st.mem = store_le(st.mem, out_u + bv64(8), _BV_BF_W1, 8)
            st.mem = store_le(st.mem, out_u + bv64(16), _BV_BF_W2, 8)
            st.mem = store_le(st.mem, out_u + bv64(24), _BV_BF_W3, 8)
            clobber_caller_saved(st, f"cbf_{st.steps}")
            st.regs[0] = _BV_BF_RC
            return
        if target == "mako_l1info_copy64":
            dst_p, src_p = st.regs[0], st.regs[1]
            check_mem_access(st, dst_p, 64, True, obligations, "c64_dst")
            check_mem_access(st, src_p, 64, False, obligations, "c64_src")
            words = [load_le(st.mem, src_p + bv64(o), 8) for o in range(0, 64, 8)]
            for idx, w in enumerate(words):
                st.mem = store_le(st.mem, dst_p + bv64(idx * 8), w, 8)
            clobber_caller_saved(st, f"c64_{st.steps}")
            return
        if target == "mako_basetime_encode_calldata":
            check_mem_access(st, st.regs[0], 36, True, obligations, "btcd_out")
            st.path_conds.append(z3.Or(_BV_BT_CD == _OK, _BV_BT_CD == _ERR_INVALID))
            clobber_caller_saved(st, f"btcd_{st.steps}")
            st.regs[0] = _BV_BT_CD
            return
        if target == "mako_source_hash_base_time":
            check_mem_access(st, st.regs[0], 32, True, obligations, "shbt_out")
            clobber_caller_saved(st, f"shbt_{st.steps}")
            return
        if target == "mako_deposit_parse_log":
            check_mem_access(st, st.regs[0], _DLOG_SIZE, True, obligations, "dpl_out")
            check_mem_access(st, st.regs[1], 128, False, obligations, "dpl_top")
            st.path_conds.append(z3.Or(_BV_PARSE_LOG == _OK, _BV_PARSE_LOG == _ERR_INVALID))
            clobber_caller_saved(st, f"dpl_{st.steps}")
            st.regs[0] = _BV_PARSE_LOG
            return
        if target == "mako_deposit_source_hash":
            check_mem_access(st, st.regs[0], 32, True, obligations, "dsh_out")
            check_mem_access(st, st.regs[2], 32, False, obligations, "dsh_h")
            clobber_caller_saved(st, f"dsh_{st.steps}")
            return
        if target == "mako_rlp_u256_len":
            check_mem_access(st, st.regs[0], 32, False, obligations, "rul_v")
            st.path_conds.append(z3.And(z3.UGE(_BV_RULEN, bv64(1)), z3.ULE(_BV_RULEN, bv64(33))))
            clobber_caller_saved(st, f"rul_{st.steps}")
            st.regs[0] = _BV_RULEN
            return
        if target == "mako_rlp_u64_len":
            st.path_conds.append(z3.And(z3.UGE(_BV_R64LEN, bv64(1)), z3.ULE(_BV_R64LEN, bv64(9))))
            clobber_caller_saved(st, f"r64l_{st.steps}")
            st.regs[0] = _BV_R64LEN
            return
        if target == "mako_rlp_bytes_len":
            n = st.regs[1]
            st.path_conds.append(
                z3.And(z3.UGE(_BV_RBLEN, bv64(1)), z3.ULE(_BV_RBLEN, n + bv64(9)))
            )
            clobber_caller_saved(st, f"rbl_{st.steps}")
            st.regs[0] = _BV_RBLEN
            return
        if target == "mako_rlp_header_len":
            st.path_conds.append(z3.And(z3.UGE(_BV_HLEN, bv64(1)), z3.ULE(_BV_HLEN, bv64(9))))
            clobber_caller_saved(st, f"rhl_{st.steps}")
            st.regs[0] = _BV_HLEN
            return
        if target == "mako_rlp_encode_list_header":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "rlh_dst")
            clobber_caller_saved(st, f"rlh_{st.steps}")
            st.regs[0] = _BV_HLEN
            return
        if target == "mako_rlp_encode_u256":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "ru256_dst")
            check_mem_access(st, st.regs[2], 32, False, obligations, "ru256_v")
            res = z3.If(st.regs[2] == st.sp + bv64(80), _BV_MLEN, _BV_VLEN)
            clobber_caller_saved(st, f"ru256_{st.steps}")
            st.regs[0] = res
            return
        if target == "mako_rlp_encode_u64":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "ru64_dst")
            clobber_caller_saved(st, f"ru64_{st.steps}")
            st.regs[0] = _BV_GLEN
            return
        if target == "mako_rlp_encode_bytes":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "rb_dst")
            clobber_caller_saved(st, f"rb_{st.steps}")
            st.regs[0] = _BV_DLEN
            return
        if target == "mako_syscfg_apply_log":
            check_mem_access(st, st.regs[0], _SYSCFG_SIZE, True, obligations, "sal_sc")
            check_mem_access(st, st.regs[1], 96, False, obligations, "sal_top")
            st.path_conds.append(z3.Or(_BV_SC_APP == _OK, _BV_SC_APP == _ERR_INVALID))
            clobber_caller_saved(st, f"sal_{st.steps}")
            st.regs[0] = _BV_SC_APP
            return
        if target == "mako_upgrade_activation_mask":
            check_mem_access(st, st.regs[0], _RCFG_SIZE, False, obligations, "uam_cfg")
            clobber_caller_saved(st, f"uam_{st.steps}")
            st.regs[0] = _BV_UPG_MASK
            return
        if target == "mako_upgrade_fork_tx_count":
            st.path_conds.append(z3.ULE(_BV_UPG_CNT, bv64(10)))
            clobber_caller_saved(st, f"utc_{st.steps}")
            st.regs[0] = _BV_UPG_CNT
            return
        if target == "mako_upgrade_build_fork_tx":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "ubft_dst")
            st.path_conds.append(
                z3.Or(
                    z3.ULE(_BV_UPG_TX, st.regs[1]),
                    _BV_UPG_TX == _ERR_BOUNDS,
                    _BV_UPG_TX == _ERR_INVALID,
                )
            )
            clobber_caller_saved(st, f"ubft_{st.steps}")
            st.regs[0] = _BV_UPG_TX
            return
        if target == "mako_rlp_decode_bytes":
            out_p, cur_p = st.regs[0], st.regs[1]
            check_mem_access(st, out_p, 16, True, obligations, "rdb_out")
            check_mem_access(st, cur_p, 16, True, obligations, "rdb_cur")
            c_ptr = load_le(st.mem, cur_p, 8)
            c_len = load_le(st.mem, cur_p + bv64(8), 8)
            st.path_conds.append(z3.Or(_BV_RLP_RC == _OK, _BV_RLP_RC == _ERR_INVALID))
            st.path_conds.append(z3.UGE(_BV_RLP_CONS, bv64(1)))
            st.path_conds.append(z3.ULE(_BV_RLP_CONS, c_len))
            st.path_conds.append(z3.ULE(_BV_RLP_IOFF, _BV_RLP_CONS))
            st.path_conds.append(z3.ULE(_BV_RLP_ILEN, _BV_RLP_CONS - _BV_RLP_IOFF))
            new_ptr = z3.If(_BV_RLP_RC == _OK, c_ptr + _BV_RLP_CONS, c_ptr)
            new_len = z3.If(_BV_RLP_RC == _OK, c_len - _BV_RLP_CONS, c_len)
            st.mem = store_le(st.mem, cur_p, new_ptr, 8)
            st.mem = store_le(st.mem, cur_p + bv64(8), new_len, 8)
            st.mem = store_le(st.mem, out_p, c_ptr + _BV_RLP_IOFF, 8)
            st.mem = store_le(st.mem, out_p + bv64(8), _BV_RLP_ILEN, 8)
            clobber_caller_saved(st, f"rdb_{st.steps}")
            st.regs[0] = _BV_RLP_RC
            return
        if target == "mako_predeploy_addr":
            check_mem_access(st, st.regs[0], 20, True, obligations, "pda_dst")
            clobber_caller_saved(st, f"pda_{st.steps}")
            return
        if target == "mako_u256_eq":
            check_mem_access(st, st.regs[0], 32, False, obligations, "u2eq_a")
            check_mem_access(st, st.regs[1], 32, False, obligations, "u2eq_b")
            st.path_conds.append(z3.Or(_BV_U256_EQ == bv64(0), _BV_U256_EQ == bv64(1)))
            clobber_caller_saved(st, f"u2eq_{st.steps}")
            st.regs[0] = _BV_U256_EQ
            return
        if target == "mako_l1info_build_deposit_tx":
            _check_slice(st, st.regs[0], st.regs[1], True, obligations, "l1d_dst")
            check_mem_access(st, st.regs[2], _L1INFO_SIZE, False, obligations, "l1d_info")
            st.path_conds.append(
                z3.Or(
                    z3.ULE(_BV_L1TX, st.regs[1]),
                    _BV_L1TX == _ERR_BOUNDS,
                    _BV_L1TX == _ERR_INVALID,
                )
            )
            clobber_caller_saved(st, f"l1d_{st.steps}")
            st.regs[0] = _BV_L1TX
            return
        raise KeyError(f"attr_builder_spec: unmodeled call {target}")

    return _h


# --- 1-2: copy_syscfg & copy_l2info ---
def _spec_copy(name: str, nbytes: int) -> None:
    def setup(st: SymState) -> None:
        dst, src = bv64(0x10000000), bv64(0x20000000)
        st.regs[0], st.regs[1] = dst, src
        st.regions.append(MemRegion("dst", dst, bv64(nbytes), writable=True))
        st.regions.append(MemRegion("src", src, bv64(nbytes), writable=False))

    def post(e: SymState, st: SymState) -> z3.BoolRef:
        dst, src = e.regs[0], e.regs[1]
        return z3.And(
            *[
                load_le(st.mem, dst + bv64(o), 8) == load_le(e.mem, src + bv64(o), 8)
                for o in range(0, nbytes, 8)
            ]
        )

    register_spec(
        ProofSpec(name=name, setup=setup, postcond=post, call_handler=_make_call_handler())
    )


_spec_copy("mako_attrb_copy_syscfg", _SYSCFG_SIZE)
_spec_copy("mako_attrb_copy_l2info", _L2BINFO_SIZE)


# --- 3: mako_attrb_init ---
def _setup_init(st: SymState) -> None:
    b, sc = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[2] = b, sc
    st.regions.append(MemRegion("b", b, bv64(_ATTRB_SIZE), writable=True))
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=False))


def _post_init(e: SymState, st: SymState) -> z3.BoolRef:
    b = e.regs[0]
    return z3.And(
        load_le(st.mem, b + bv64(_ATTRB_CFG), 8) == e.regs[1],
        load_le(st.mem, b + bv64(_ATTRB_HAS_CACHE), 8) == bv64(0),
        load_le(st.mem, b + bv64(_ATTRB_PRAGUE), 8) == e.regs[3],
        load_le(st.mem, b + bv64(_ATTRB_OSAKA), 8) == e.regs[4],
    )


register_spec(
    ProofSpec(
        name="mako_attrb_init",
        setup=_setup_init,
        postcond=_post_init,
        call_handler=_make_call_handler(),
    )
)


# --- 4: mako_attrb_set_state ---
def _setup_set_state(st: SymState) -> None:
    b, sc, par = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = b, sc, par
    st.regions.append(MemRegion("b", b, bv64(_ATTRB_SIZE), writable=True))
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=False))
    st.regions.append(MemRegion("par", par, bv64(_L2BINFO_SIZE), writable=False))


register_spec(
    ProofSpec(
        name="mako_attrb_set_state",
        setup=_setup_set_state,
        postcond=lambda e, st: load_le(st.mem, e.regs[0] + bv64(_ATTRB_HAS_CACHE), 8) == bv64(1),
        call_handler=_make_call_handler(),
    )
)


# --- 5: mako_attrb_arena_init ---
def _setup_arena_init(st: SymState) -> None:
    a = bv64(0x10000000)
    st.regs[0] = a
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))


def _post_arena_init(e: SymState, st: SymState) -> z3.BoolRef:
    a = e.regs[0]
    return z3.And(
        load_le(st.mem, a + bv64(_ATRA_TXS), 8) == e.regs[1],
        load_le(st.mem, a + bv64(_ATRA_TX_COUNT), 8) == bv64(0),
        load_le(st.mem, a + bv64(_ATRA_TX_CAP), 8) == e.regs[2],
        load_le(st.mem, a + bv64(_ATRA_BUF), 8) == e.regs[3],
        load_le(st.mem, a + bv64(_ATRA_USED), 8) == bv64(0),
        load_le(st.mem, a + bv64(_ATRA_CAP), 8) == e.regs[4],
    )


register_spec(
    ProofSpec(name="mako_attrb_arena_init", setup=_setup_arena_init, postcond=_post_arena_init)
)


# --- 6: mako_attrb_arena_push_slice ---
def _setup_arena_push(st: SymState) -> None:
    a, txs = bv64(0x10000000), bv64(0x20000000)
    tx_cap = z3.BitVec("ap_txcap", 64)
    st.regs[0] = a
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("txs", txs, tx_cap << 4, writable=True))
    st.path_conds.append(z3.ULE(tx_cap, bv64(1 << 20)))
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_TXS), 8) == txs)
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_TX_CAP), 8) == tx_cap)


def _post_arena_push(e: SymState, st: SymState) -> z3.BoolRef:
    a = e.regs[0]
    cnt0 = load_le(e.mem, a + bv64(_ATRA_TX_COUNT), 8)
    cap0 = load_le(e.mem, a + bv64(_ATRA_TX_CAP), 8)
    txs0 = load_le(e.mem, a + bv64(_ATRA_TXS), 8)
    slot = txs0 + (cnt0 << 4)
    full = z3.Or(z3.UGE(cnt0, cap0), z3.UGE(cnt0, bv64(4096)))
    return z3.And(
        z3.Implies(full, st.regs[0] == _ERR_FULL),
        z3.Implies(
            z3.Not(full),
            z3.And(
                st.regs[0] == _OK,
                load_le(st.mem, a + bv64(_ATRA_TX_COUNT), 8) == cnt0 + bv64(1),
                load_le(st.mem, slot, 8) == e.regs[1],
                load_le(st.mem, slot + bv64(8), 8) == e.regs[2],
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_arena_push_slice", setup=_setup_arena_push, postcond=_post_arena_push
    )
)


# --- 7: mako_attrb_arena_commit ---
def _setup_arena_commit(st: SymState) -> None:
    a, txs = bv64(0x10000000), bv64(0x20000000)
    tx_cap = z3.BitVec("ac_txcap", 64)
    st.regs[0] = a
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("txs", txs, tx_cap << 4, writable=True))
    st.path_conds.append(z3.ULE(tx_cap, bv64(1 << 20)))
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_TXS), 8) == txs)
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_TX_CAP), 8) == tx_cap)


def _post_arena_commit(e: SymState, st: SymState) -> z3.BoolRef:
    a, w = e.regs[0], e.regs[1]
    used0 = load_le(e.mem, a + bv64(_ATRA_USED), 8)
    cap0 = load_le(e.mem, a + bv64(_ATRA_CAP), 8)
    cnt0 = load_le(e.mem, a + bv64(_ATRA_TX_COUNT), 8)
    tcap0 = load_le(e.mem, a + bv64(_ATRA_TX_CAP), 8)
    bad_f = z3.Or(z3.UGE(cnt0, tcap0), z3.UGE(cnt0, bv64(4096)))
    bad_b = z3.And(z3.Not(bad_f), z3.Or(z3.UGT(used0, cap0), z3.UGT(w, cap0 - used0)))
    ok = z3.And(z3.Not(bad_b), z3.Not(bad_f))
    return z3.And(
        z3.Implies(bad_b, st.regs[0] == _ERR_BOUNDS),
        z3.Implies(bad_f, st.regs[0] == _ERR_FULL),
        z3.Implies(
            ok,
            z3.And(
                st.regs[0] == _OK,
                load_le(st.mem, a + bv64(_ATRA_USED), 8) == used0 + w,
                load_le(st.mem, a + bv64(_ATRA_TX_COUNT), 8) == cnt0 + bv64(1),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_arena_commit", setup=_setup_arena_commit, postcond=_post_arena_commit
    )
)


# --- 8: mako_attrb_denim_scale (pure QF_BV leaf) ---
def _post_denim_scale(e: SymState, st: SymState) -> z3.BoolRef:
    gas, denom = e.regs[0], e.regs[1]
    d32 = denom & bv64(0xFFFFFFFF)
    prod = d32 * bv64(10)
    sat = z3.UGT(prod, bv64(0xFFFFFFFF))
    return z3.And(
        st.regs[0] == z3.UDiv(gas, bv64(10)),
        z3.Implies(sat, st.regs[1] == bv64(0xFFFFFFFF)),
        z3.Implies(z3.Not(sat), st.regs[1] == prod),
    )


register_spec(ProofSpec(name="mako_attrb_denim_scale", postcond=_post_denim_scale))


# --- 9: mako_attrb_blob_sched_id (pure QF_BV leaf) ---
def _post_blob_sched_id(e: SymState, st: SymState) -> z3.BoolRef:
    ts, prague, osaka = e.regs[0], e.regs[1], e.regs[2]
    is_osaka = z3.And(osaka != bv64(-1), z3.UGE(ts, osaka))
    is_prague = z3.And(z3.Not(is_osaka), prague != bv64(-1), z3.UGE(ts, prague))
    is_cancun = z3.And(z3.Not(is_osaka), z3.Not(is_prague))
    return z3.And(
        z3.Implies(is_osaka, st.regs[0] == bv64(2)),
        z3.Implies(is_prague, st.regs[0] == bv64(1)),
        z3.Implies(is_cancun, st.regs[0] == bv64(0)),
    )


register_spec(ProofSpec(name="mako_attrb_blob_sched_id", postcond=_post_blob_sched_id))


# --- 10: mako_attrb_select_l1info_variant ---
_SLV_PAR = z3.BitVec("slv_par", 64)


def _setup_select_variant(st: SymState) -> None:
    cfg = bv64(0x10000000)
    st.regs[0], st.regs[1] = cfg, _SLV_PAR
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))


def _post_select_variant(e: SymState, st: SymState) -> z3.BoolRef:
    eco_post = z3.And(_BV_ECO_T != bv64(0), _BV_ECO_P != bv64(0))
    jov_post = z3.And(eco_post, _BV_JOV_T != bv64(0), _BV_JOV_P != bv64(0))
    ist_post = z3.And(eco_post, z3.Not(jov_post), _BV_IST_T != bv64(0), _BV_IST_P != bv64(0))
    eco_only = z3.And(eco_post, z3.Not(jov_post), z3.Not(ist_post))
    return z3.And(
        z3.Implies(z3.Not(eco_post), st.regs[0] == bv64(0)),
        z3.Implies(jov_post, st.regs[0] == bv64(3)),
        z3.Implies(ist_post, st.regs[0] == bv64(2)),
        z3.Implies(eco_only, st.regs[0] == bv64(1)),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_select_l1info_variant",
        setup=_setup_select_variant,
        postcond=_post_select_variant,
        call_handler=_make_call_handler(parent_ts_ref=_SLV_PAR),
    )
)


# --- 11: mako_attrb_fill_l1info_ecotone ---
def _setup_fill_eco(st: SymState) -> None:
    out, b, sc, hdr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = out, b, sc, hdr
    st.regions.append(MemRegion("out", out, bv64(_L1INFO_SIZE), writable=True))
    st.regions.append(MemRegion("b", b, bv64(_ATTRB_SIZE), writable=False))
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=False))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))
    st.regions.append(MemRegion("bparams", _BPARAMS_ADDR, bv64(32), writable=False))


def _post_fill_eco(e: SymState, st: SymState) -> z3.BoolRef:
    out, sc, hdr, var = e.regs[0], e.regs[2], e.regs[3], e.regs[4]
    has_ex = (load_le(e.mem, hdr + bv64(_HDR_FLAGS), 8) & bv64(8)) != bv64(0)
    ovf = z3.And(has_ex, z3.Or(_BV_BF_RC != _OK, (_BV_BF_W2 | _BV_BF_W3) != bv64(0)))
    ok = z3.Not(ovf)
    flags = load_le(e.mem, sc + bv64(_SYSCFG_FLAGS), 4)
    has_da = (flags & z3.BitVecVal(32, 32)) != z3.BitVecVal(0, 32)
    raw_da = load_le(e.mem, sc + bv64(_SYSCFG_DA_FOOTPRINT), 2)
    eff_da = z3.If(has_da, raw_da, z3.BitVecVal(0, 16))
    da_val = z3.If(eff_da == z3.BitVecVal(0, 16), z3.BitVecVal(400, 16), eff_da)
    exp_da = z3.If(var == bv64(3), da_val, z3.BitVecVal(0, 16))
    return z3.And(
        z3.Implies(ovf, st.regs[0] == _ERR_OVERFLOW),
        z3.Implies(
            ok,
            z3.And(
                st.regs[0] == _OK,
                z3.Implies(
                    z3.Not(has_ex),
                    z3.And(
                        load_le(st.mem, out + bv64(_L1INFO_BLOB_BASE_FEE_HI), 8) == bv64(0),
                        load_le(st.mem, out + bv64(_L1INFO_BLOB_BASE_FEE_LO), 8) == bv64(1),
                    ),
                ),
                z3.Implies(
                    has_ex,
                    z3.And(
                        load_le(st.mem, out + bv64(_L1INFO_BLOB_BASE_FEE_HI), 8) == _BV_BF_W1,
                        load_le(st.mem, out + bv64(_L1INFO_BLOB_BASE_FEE_LO), 8) == _BV_BF_W0,
                    ),
                ),
                load_le(st.mem, out + bv64(_L1INFO_DA_FOOTPRINT), 2) == exp_da,
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_fill_l1info_ecotone",
        setup=_setup_fill_eco,
        postcond=_post_fill_eco,
        call_handler=_make_call_handler(),
    )
)


# --- 12: mako_attrb_build_l1info ---
def _setup_build_l1info(st: SymState) -> None:
    out, b, sc, hdr, cfg = (
        bv64(0x10000000),
        bv64(0x20000000),
        bv64(0x30000000),
        bv64(0x40000000),
        bv64(0x50000000),
    )
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = out, b, sc, hdr
    st.regions.append(MemRegion("out", out, bv64(_L1INFO_SIZE), writable=True))
    st.regions.append(MemRegion("b", b, bv64(_ATTRB_SIZE), writable=False))
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=False))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.path_conds.append(load_le(st.mem, b + bv64(_ATTRB_CFG), 8) == cfg)


def _post_build_l1info(e: SymState, st: SymState) -> z3.BoolRef:
    out = e.regs[0]
    return z3.And(
        load_le(st.mem, out + bv64(_L1INFO_VARIANT), 1) == z3.Extract(7, 0, _BV_VAR),
        z3.Implies(_BV_VAR == bv64(0), st.regs[0] == _OK),
        z3.Implies(_BV_VAR != bv64(0), st.regs[0] == _BV_FILL_ECO),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_build_l1info",
        setup=_setup_build_l1info,
        postcond=_post_build_l1info,
        call_handler=_make_call_handler(),
    )
)


# --- 13: mako_attrb_encode_basetime_tx ---
def _setup_encode_bt(st: SymState) -> None:
    dst = bv64(0x10000000)
    cap = st.regs[1]
    st.regs[0] = dst
    st.regions.append(MemRegion("dst", dst, cap, writable=True))
    st.path_conds.append(z3.ULE(cap, bv64(1 << 20)))


def _post_encode_bt(e: SymState, st: SymState) -> z3.BoolRef:
    dst, cap = e.regs[0], e.regs[1]
    too_small = z3.ULT(cap, bv64(_BASETIME_LEN))
    bad_cd = z3.And(z3.Not(too_small), _BV_BT_CD < bv64(0))
    ok = z3.And(z3.Not(too_small), _BV_BT_CD >= bv64(0))
    return z3.And(
        z3.Implies(too_small, st.regs[0] == _ERR_BOUNDS),
        z3.Implies(bad_cd, st.regs[0] == _BV_BT_CD),
        z3.Implies(
            ok,
            z3.And(
                st.regs[0] == bv64(_BASETIME_LEN),
                load_le(st.mem, dst, 1) == z3.BitVecVal(0x7E, 8),
                load_le(st.mem, dst + bv64(1), 1) == z3.BitVecVal(0xF8, 8),
                load_le(st.mem, dst + bv64(2), 1) == z3.BitVecVal(0x77, 8),
                load_le(st.mem, dst + bv64(3), 1) == z3.BitVecVal(0xA0, 8),
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_encode_basetime_tx",
        setup=_setup_encode_bt,
        postcond=_post_encode_bt,
        call_handler=_make_call_handler(),
    )
)


# --- 14: mako_attrb_be32_to_u256 ---
def _bswap64(x: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[z3.Extract(8 * i + 7, 8 * i, x) for i in range(8)])


def _setup_be32(st: SymState) -> None:
    dst, src = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = dst, src
    st.regions.append(MemRegion("dst", dst, bv64(32), writable=True))
    st.regions.append(MemRegion("src", src, bv64(32), writable=False))


def _post_be32(e: SymState, st: SymState) -> z3.BoolRef:
    dst, src = e.regs[0], e.regs[1]
    return z3.And(
        load_le(st.mem, dst + bv64(24), 8) == _bswap64(load_le(e.mem, src, 8)),
        load_le(st.mem, dst + bv64(16), 8) == _bswap64(load_le(e.mem, src + bv64(8), 8)),
        load_le(st.mem, dst + bv64(8), 8) == _bswap64(load_le(e.mem, src + bv64(16), 8)),
        load_le(st.mem, dst, 8) == _bswap64(load_le(e.mem, src + bv64(24), 8)),
    )


register_spec(ProofSpec(name="mako_attrb_be32_to_u256", setup=_setup_be32, postcond=_post_be32))


# --- 15: mako_attrb_user_deposit_measure ---
def _setup_udm(st: SymState) -> None:
    dl, m, v = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = dl, m, v
    st.regions.append(MemRegion("dlog", dl, bv64(_DLOG_SIZE), writable=False))
    st.regions.append(MemRegion("mint", m, bv64(32), writable=True))
    st.regions.append(MemRegion("val", v, bv64(32), writable=True))


def _post_udm(e: SymState, st: SymState) -> z3.BoolRef:
    dlen = load_le(e.mem, e.regs[0] + bv64(_DLOG_DATA_LEN), 8)
    too_big = z3.UGT(dlen, bv64(_MAX_DATA_LEN))
    return z3.And(
        z3.Implies(too_big, st.regs[0] == _ERR_BOUNDS),
        z3.Implies(
            z3.Not(too_big),
            z3.Or(st.regs[0] == _ERR_INVALID, z3.UGE(st.regs[0], bv64(60))),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_user_deposit_measure",
        setup=_setup_udm,
        postcond=_post_udm,
        call_handler=_make_call_handler(),
    )
)


# --- 16: mako_attrb_write_dep_addrs ---
def _setup_wda(st: SymState) -> None:
    dst, sh, dl = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = dst, sh, dl
    st.regions.append(MemRegion("dst", dst, bv64(75), writable=True))
    st.regions.append(MemRegion("sh", sh, bv64(32), writable=False))
    st.regions.append(MemRegion("dl", dl, bv64(_DLOG_SIZE), writable=False))


def _post_wda(e: SymState, st: SymState) -> z3.BoolRef:
    dst, dl = e.regs[0], e.regs[2]
    is_c = load_le(e.mem, dl + bv64(_DLOG_IS_CREATION), 8)
    return z3.And(
        load_le(st.mem, dst, 1) == z3.BitVecVal(0xA0, 8),
        load_le(st.mem, dst + bv64(33), 1) == z3.BitVecVal(0x94, 8),
        z3.Implies(
            is_c != bv64(0),
            z3.And(
                st.regs[0] == bv64(55),
                load_le(st.mem, dst + bv64(54), 1) == z3.BitVecVal(0x80, 8),
            ),
        ),
        z3.Implies(
            is_c == bv64(0),
            z3.And(
                st.regs[0] == bv64(75),
                load_le(st.mem, dst + bv64(54), 1) == z3.BitVecVal(0x94, 8),
            ),
        ),
    )


register_spec(ProofSpec(name="mako_attrb_write_dep_addrs", setup=_setup_wda, postcond=_post_wda))


# --- 17: mako_attrb_encode_user_deposit ---
def _setup_enc_udep(st: SymState) -> None:
    dst, sh, dl = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    cap = st.regs[1]
    st.regs[0], st.regs[2], st.regs[3] = dst, sh, dl
    st.regions.append(MemRegion("dst", dst, cap, writable=True))
    st.regions.append(MemRegion("sh", sh, bv64(32), writable=False))
    st.regions.append(MemRegion("dl", dl, bv64(_DLOG_SIZE), writable=False))
    st.path_conds.append(z3.ULE(cap, bv64(1 << 24)))


def _post_enc_udep(e: SymState, st: SymState) -> z3.BoolRef:
    cap = e.regs[1]
    return z3.Or(
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_BOUNDS,
        z3.ULE(st.regs[0], cap),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_encode_user_deposit",
        setup=_setup_enc_udep,
        postcond=_post_enc_udep,
        call_handler=_make_call_handler(),
    )
)


# --- 18: mako_attrb_addr20_eq ---
def _setup_addr20_eq(st: SymState) -> None:
    a, b = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = a, b
    st.regions.append(MemRegion("a", a, bv64(20), writable=False))
    st.regions.append(MemRegion("b", b, bv64(20), writable=False))


def _post_addr20_eq(e: SymState, st: SymState) -> z3.BoolRef:
    a, b = e.regs[0], e.regs[1]
    eq = z3.And(
        load_le(e.mem, a, 8) == load_le(e.mem, b, 8),
        load_le(e.mem, a + bv64(8), 8) == load_le(e.mem, b + bv64(8), 8),
        load_le(e.mem, a + bv64(16), 4) == load_le(e.mem, b + bv64(16), 4),
    )
    return st.regs[0] == z3.If(eq, bv64(1), bv64(0))


register_spec(
    ProofSpec(name="mako_attrb_addr20_eq", setup=_setup_addr20_eq, postcond=_post_addr20_eq)
)


# --- 19: mako_attrb_is_deposit_topic0 ---
def _setup_dep_topic0(st: SymState) -> None:
    t = bv64(0x10000000)
    st.regs[0] = t
    st.regions.append(MemRegion("t", t, bv64(32), writable=False))


def _post_dep_topic0(e: SymState, st: SymState) -> z3.BoolRef:
    t = e.regs[0]
    eq = z3.And(
        load_le(e.mem, t, 8) == bv64(0xC91F99D9683581B3),
        load_le(e.mem, t + bv64(8), 8) == bv64(0x9348784CCB1F9651),
        load_le(e.mem, t + bv64(16), 8) == bv64(0x4D602589A2404257),
        load_le(e.mem, t + bv64(24), 8) == bv64(0x327CBB557C57FC09),
    )
    return st.regs[0] == z3.If(eq, bv64(1), bv64(0))


register_spec(
    ProofSpec(
        name="mako_attrb_is_deposit_topic0", setup=_setup_dep_topic0, postcond=_post_dep_topic0
    )
)


# --- 20: mako_attrb_update_syscfg_logs (loop) ---
def _setup_usl(st: SymState) -> None:
    sc, cfg, logs = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = sc, cfg, logs
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("logs", logs, bv64(_MAX_ITEMS * _LOG_SIZE), writable=False))


def _inv_usl(e: SymState, st: SymState) -> z3.BoolRef:
    sc, cfg, logs, cnt, eco = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    sp = e.sp - bv64(64)
    return z3.And(
        st.sp == sp,
        z3.ULE(cnt, bv64(_MAX_ITEMS)),
        z3.ULE(st.regs[22], cnt),
        st.regs[19] == sc,
        st.regs[20] == cfg + bv64(_RCFG_L1_SYS_CONFIG),
        st.regs[21] == logs + (cnt - st.regs[22]) * bv64(_LOG_SIZE),
        st.regs[23] == eco,
        load_le(st.mem, sp, 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp + bv64(48), 8) == e.regs[23],
    )


def _post_usl(e: SymState, st: SymState) -> z3.BoolRef:
    too_many = z3.UGT(e.regs[3], bv64(_MAX_ITEMS))
    return z3.And(
        z3.Implies(too_many, st.regs[0] == _ERR_BOUNDS),
        z3.Implies(z3.Not(too_many), st.regs[0] == _OK),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_update_syscfg_logs",
        setup=_setup_usl,
        postcond=_post_usl,
        call_handler=_make_call_handler(),
        loops=(
            LoopInvariant(
                label=".Lusl_loop",
                invariant=_inv_usl,
                variant=lambda e, st: st.regs[22],
                havoc_regs=tuple(list(range(19)) + [21, 22]),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )
)


# --- 21: mako_attrb_update_syscfg_receipts (loop) ---
def _setup_usr(st: SymState) -> None:
    sc, cfg, recs = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = sc, cfg, recs
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("recs", recs, bv64(_MAX_ITEMS * _RECEIPT_SIZE), writable=False))


def _inv_usr(e: SymState, st: SymState) -> z3.BoolRef:
    sc, cfg, recs, cnt, eco = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    sp = e.sp - bv64(64)
    return z3.And(
        st.sp == sp,
        z3.ULE(cnt, bv64(_MAX_ITEMS)),
        z3.ULE(st.regs[22], cnt),
        st.regs[19] == sc,
        st.regs[20] == cfg,
        st.regs[21] == recs + (cnt - st.regs[22]) * bv64(_RECEIPT_SIZE),
        st.regs[23] == eco,
        load_le(st.mem, sp, 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp + bv64(48), 8) == e.regs[23],
    )


def _post_usr(e: SymState, st: SymState) -> z3.BoolRef:
    too_many = z3.UGT(e.regs[3], bv64(_MAX_ITEMS))
    return z3.And(
        z3.Implies(too_many, st.regs[0] == _ERR_BOUNDS),
        z3.Implies(z3.Not(too_many), z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_BOUNDS)),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_update_syscfg_receipts",
        setup=_setup_usr,
        postcond=_post_usr,
        call_handler=_make_call_handler(),
        loops=(
            LoopInvariant(
                label=".Lusr_loop",
                invariant=_inv_usr,
                variant=lambda e, st: st.regs[22],
                havoc_regs=tuple(list(range(19)) + [21, 22]),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )
)


# --- 22: mako_attrb_emit_deposit_log ---
def _setup_emit_dep_log(st: SymState) -> None:
    a, l1h, log, buf = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    bcap = z3.BitVec("edl_bcap", 64)
    st.regs[0], st.regs[1], st.regs[3] = a, l1h, log
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("l1h", l1h, bv64(32), writable=False))
    st.regions.append(MemRegion("log", log, bv64(_LOG_SIZE), writable=False))
    st.regions.append(MemRegion("buf", buf, bcap, writable=True))
    st.path_conds.append(z3.ULE(bcap, bv64(1 << 24)))
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_BUF), 8) == buf)
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_CAP), 8) == bcap)


def _post_emit_dep_log(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == _OK,
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_BOUNDS,
        st.regs[0] == _ERR_FULL,
    )


register_spec(
    ProofSpec(
        name="mako_attrb_emit_deposit_log",
        setup=_setup_emit_dep_log,
        postcond=_post_emit_dep_log,
        call_handler=_make_call_handler(),
    )
)


# --- 23: mako_attrb_derive_deposits_logs (loop) ---
def _setup_ddl(st: SymState) -> None:
    a, cfg, l1h, logs, io = (
        bv64(0x10000000),
        bv64(0x20000000),
        bv64(0x30000000),
        bv64(0x40000000),
        bv64(0x50000000),
    )
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[5] = a, cfg, l1h, logs, io
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("l1h", l1h, bv64(32), writable=False))
    st.regions.append(MemRegion("logs", logs, bv64(_MAX_ITEMS * _LOG_SIZE), writable=False))
    st.regions.append(MemRegion("io", io, bv64(8), writable=True))


def _inv_ddl(e: SymState, st: SymState) -> z3.BoolRef:
    a, cfg, l1h, logs, cnt, io = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5]
    sp = e.sp - bv64(80)
    return z3.And(
        st.sp == sp,
        z3.ULE(cnt, bv64(_MAX_ITEMS)),
        z3.ULE(st.regs[23], cnt),
        st.regs[19] == a,
        st.regs[20] == cfg + bv64(_RCFG_DEPOSIT_CONTRACT),
        st.regs[21] == l1h,
        st.regs[22] == logs + (cnt - st.regs[23]) * bv64(_LOG_SIZE),
        st.regs[24] == io,
        load_le(st.mem, sp, 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp + bv64(48), 8) == e.regs[23],
        load_le(st.mem, sp + bv64(56), 8) == e.regs[24],
        load_le(st.mem, sp + bv64(64), 8) == e.regs[25],
        load_le(st.mem, sp + bv64(72), 8) == e.regs[26],
    )


def _post_ddl(e: SymState, st: SymState) -> z3.BoolRef:
    too_many = z3.UGT(e.regs[4], bv64(_MAX_ITEMS))
    return z3.And(
        z3.Implies(too_many, st.regs[0] == _ERR_BOUNDS),
        z3.Implies(
            z3.Not(too_many),
            z3.Or(
                st.regs[0] == _OK,
                st.regs[0] == _ERR_INVALID,
                st.regs[0] == _ERR_BOUNDS,
                st.regs[0] == _ERR_FULL,
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_derive_deposits_logs",
        setup=_setup_ddl,
        postcond=_post_ddl,
        call_handler=_make_call_handler(),
        loops=(
            LoopInvariant(
                label=".Lddl_loop",
                invariant=_inv_ddl,
                variant=lambda e, st: st.regs[23],
                havoc_regs=tuple(list(range(19)) + [22, 23, 25, 26]),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )
)


# --- 24: mako_attrb_derive_deposits_receipts (loop) ---
def _setup_ddr(st: SymState) -> None:
    a, cfg, l1h, recs = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000), bv64(0x40000000)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = a, cfg, l1h, recs
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("l1h", l1h, bv64(32), writable=False))
    st.regions.append(MemRegion("recs", recs, bv64(_MAX_ITEMS * _RECEIPT_SIZE), writable=False))


def _inv_ddr(e: SymState, st: SymState) -> z3.BoolRef:
    a, cfg, l1h, recs, cnt = e.regs[0], e.regs[1], e.regs[2], e.regs[3], e.regs[4]
    sp = e.sp - bv64(80)
    return z3.And(
        st.sp == sp,
        z3.ULE(cnt, bv64(_MAX_ITEMS)),
        z3.ULE(st.regs[23], cnt),
        st.regs[19] == a,
        st.regs[20] == cfg,
        st.regs[21] == l1h,
        st.regs[22] == recs + (cnt - st.regs[23]) * bv64(_RECEIPT_SIZE),
        load_le(st.mem, sp, 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
        load_le(st.mem, sp + bv64(48), 8) == e.regs[23],
    )


def _post_ddr(e: SymState, st: SymState) -> z3.BoolRef:
    too_many = z3.UGT(e.regs[4], bv64(_MAX_ITEMS))
    return z3.And(
        z3.Implies(too_many, st.regs[0] == _ERR_BOUNDS),
        z3.Implies(
            z3.Not(too_many),
            z3.Or(
                st.regs[0] == _OK,
                st.regs[0] == _ERR_INVALID,
                st.regs[0] == _ERR_BOUNDS,
                st.regs[0] == _ERR_FULL,
            ),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_derive_deposits_receipts",
        setup=_setup_ddr,
        postcond=_post_ddr,
        call_handler=_make_call_handler(),
        loops=(
            LoopInvariant(
                label=".Lddr_loop",
                invariant=_inv_ddr,
                variant=lambda e, st: st.regs[23],
                havoc_regs=tuple(list(range(19)) + [22, 23]),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )
)


# --- 25: mako_attrb_append_one_upgrade (loop) ---
def _setup_aou(st: SymState) -> None:
    a, buf = bv64(0x10000000), bv64(0x20000000)
    bcap = z3.BitVec("aou_bcap", 64)
    st.regs[0] = a
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("buf", buf, bcap, writable=True))
    st.path_conds.append(z3.ULE(bcap, bv64(1 << 24)))
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_BUF), 8) == buf)
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_CAP), 8) == bcap)


def _inv_aou(e: SymState, st: SymState) -> z3.BoolRef:
    a, upg = e.regs[0], e.regs[1]
    sp = e.sp - bv64(48)
    buf = load_le(e.mem, a + bv64(_ATRA_BUF), 8)
    bcap = load_le(e.mem, a + bv64(_ATRA_CAP), 8)
    return z3.And(
        st.sp == sp,
        st.regs[19] == a,
        st.regs[20] == upg,
        z3.ULE(st.regs[21], bv64(10)),
        z3.ULE(st.regs[22], st.regs[21]),
        load_le(st.mem, a + bv64(_ATRA_BUF), 8) == buf,
        load_le(st.mem, a + bv64(_ATRA_CAP), 8) == bcap,
        load_le(st.mem, sp, 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
        load_le(st.mem, sp + bv64(32), 8) == e.regs[21],
        load_le(st.mem, sp + bv64(40), 8) == e.regs[22],
    )


def _post_aou(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == _OK,
        st.regs[0] == _ERR_BOUNDS,
        st.regs[0] == _ERR_FULL,
        st.regs[0] == _ERR_INVALID,
    )


register_spec(
    ProofSpec(
        name="mako_attrb_append_one_upgrade",
        setup=_setup_aou,
        postcond=_post_aou,
        call_handler=_make_call_handler(),
        loops=(
            LoopInvariant(
                label=".Laou_loop",
                invariant=_inv_aou,
                variant=lambda e, st: st.regs[21] - st.regs[22],
                havoc_regs=tuple(list(range(19)) + [22]),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )
)


# --- 26: mako_attrb_append_upgrades ---
def _setup_append_upgs(st: SymState) -> None:
    a, cfg = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1] = a, cfg
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))


register_spec(
    ProofSpec(
        name="mako_attrb_append_upgrades",
        setup=_setup_append_upgs,
        postcond=_post_aou,
        call_handler=_make_call_handler(),
    )
)


# --- 27: mako_attrb_append_batch_txs (loop) ---
def _setup_abt(st: SymState) -> None:
    out, a, rlp = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    rlen = st.regs[3]
    st.regs[0], st.regs[1], st.regs[2] = out, a, rlp
    st.regions.append(MemRegion("out", out, bv64(_ENGATTR_SIZE), writable=True))
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("rlp", rlp, rlen, writable=False))
    st.path_conds.append(z3.ULE(rlen, bv64(1 << 24)))


def _inv_abt(e: SymState, st: SymState) -> z3.BoolRef:
    out, a, rlp, rlen = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    sp = e.sp - bv64(64)
    cptr = load_le(st.mem, sp + bv64(32), 8)
    clen = load_le(st.mem, sp + bv64(40), 8)
    return z3.And(
        st.sp == sp,
        st.regs[19] == out,
        st.regs[20] == a,
        z3.ULE(clen, rlen),
        cptr == rlp + (rlen - clen),
        load_le(st.mem, sp, 8) == e.regs[29],
        load_le(st.mem, sp + bv64(8), 8) == e.regs[30],
        load_le(st.mem, sp + bv64(16), 8) == e.regs[19],
        load_le(st.mem, sp + bv64(24), 8) == e.regs[20],
    )


def _post_abt(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == _OK, st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_FULL)


register_spec(
    ProofSpec(
        name="mako_attrb_append_batch_txs",
        setup=_setup_abt,
        postcond=_post_abt,
        call_handler=_make_call_handler(),
        loops=(
            LoopInvariant(
                label=".Labt_loop",
                invariant=_inv_abt,
                variant=lambda e, st: load_le(st.mem, st.sp + bv64(40), 8),
                havoc_regs=tuple(range(19)),
                havoc_mem=True,
                havoc_sp=True,
            ),
        ),
    )
)


# --- 28: mako_attrb_populate_attrs ---
_PA_PAR = z3.BitVec("pa_par", 64)


def _setup_pop_attrs(st: SymState) -> None:
    out, cfg, sc, hdr, a = (
        bv64(0x10000000),
        bv64(0x20000000),
        bv64(0x30000000),
        bv64(0x40000000),
        bv64(0x50000000),
    )
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6] = (
        out,
        cfg,
        sc,
        hdr,
        _PA_PAR,
        a,
    )
    st.regions.append(MemRegion("out", out, bv64(_ENGATTR_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=False))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=False))


def _post_pop_attrs(e: SymState, st: SymState) -> z3.BoolRef:
    out, sc, a = e.regs[0], e.regs[2], e.regs[6]
    return z3.And(
        load_le(st.mem, out + bv64(_ENGATTR_TIMESTAMP), 8) == e.regs[5],
        load_le(st.mem, out + bv64(_ENGATTR_GAS_LIMIT), 8)
        == load_le(e.mem, sc + bv64(_SYSCFG_GAS_LIMIT), 8),
        load_le(st.mem, out + bv64(_ENGATTR_TXS_PTR), 8)
        == load_le(e.mem, a + bv64(_ATRA_TXS), 8),
        load_le(st.mem, out + bv64(_ENGATTR_TX_COUNT), 8)
        == load_le(e.mem, a + bv64(_ATRA_TX_COUNT), 8),
        (load_le(st.mem, out + bv64(_ENGATTR_FLAGS), 8) & bv64(15)) == bv64(15),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_populate_attrs",
        setup=_setup_pop_attrs,
        postcond=_post_pop_attrs,
        call_handler=_make_call_handler(parent_ts_ref=_PA_PAR),
    )
)


# --- 29: mako_attrb_check_epoch ---
def _setup_chk_epoch(st: SymState) -> None:
    cfg, par, hdr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = cfg, par, hdr
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("par", par, bv64(_L2BINFO_SIZE), writable=False))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))


def _post_chk_epoch(e: SymState, st: SymState) -> z3.BoolRef:
    cfg, par, hdr = e.regs[0], e.regs[1], e.regs[2]
    p_ts = load_le(e.mem, par + bv64(_L2BINFO_TIMESTAMP), 8)
    bt = load_le(e.mem, cfg + bv64(_RCFG_BLOCK_TIME), 8)
    t_ts = p_ts + bt
    ts_ovf = z3.ULT(t_ts, p_ts)
    p_num = load_le(e.mem, par + bv64(_L2BINFO_NUMBER), 8)
    num_ovf = p_num == bv64(-1)
    h_ts = load_le(e.mem, hdr + bv64(_HDR_TIMESTAMP), 8)
    p_l1 = load_le(e.mem, par + bv64(_L2BINFO_L1_NUMBER), 8)
    h_num = load_le(e.mem, hdr + bv64(_HDR_NUMBER), 8)
    seq = load_le(e.mem, par + bv64(_L2BINFO_SEQ_NUM), 8)
    pre_ok = z3.And(z3.Not(ts_ovf), z3.Not(num_ovf), z3.UGE(t_ts, h_ts))
    same = z3.And(pre_ok, p_l1 == h_num, _BV_U256_EQ == bv64(1), seq != bv64(-1))
    adv = z3.And(pre_ok, p_l1 != bv64(-1), p_l1 + bv64(1) == h_num, _BV_U256_EQ == bv64(1))
    return z3.And(
        z3.Implies(
            same,
            z3.And(
                st.regs[0] == bv64(0),
                st.regs[1] == seq + bv64(1),
                st.regs[2] == t_ts,
                st.regs[3] == p_num + bv64(1),
            ),
        ),
        z3.Implies(
            adv,
            z3.And(
                st.regs[0] == bv64(1),
                st.regs[1] == bv64(0),
                st.regs[2] == t_ts,
                st.regs[3] == p_num + bv64(1),
            ),
        ),
        z3.Implies(
            z3.And(z3.Not(same), z3.Not(adv)),
            z3.Or(st.regs[0] == _ERR_INVALID, st.regs[0] == _ERR_OVERFLOW),
        ),
    )


register_spec(
    ProofSpec(
        name="mako_attrb_check_epoch",
        setup=_setup_chk_epoch,
        postcond=_post_chk_epoch,
        call_handler=_make_call_handler(),
    )
)


# --- 30: mako_attrb_emit_l1info_tx ---
def _setup_emit_l1(st: SymState) -> None:
    a, b, sc, hdr, buf, cfg = (
        bv64(0x10000000),
        bv64(0x20000000),
        bv64(0x30000000),
        bv64(0x40000000),
        bv64(0x50000000),
        bv64(0x60000000),
    )
    bcap = z3.BitVec("el1_bcap", 64)
    st.regs[0], st.regs[1], st.regs[2], st.regs[3] = a, b, sc, hdr
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("b", b, bv64(_ATTRB_SIZE), writable=False))
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=False))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))
    st.regions.append(MemRegion("buf", buf, bcap, writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.path_conds.append(z3.ULE(bcap, bv64(1 << 24)))
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_BUF), 8) == buf)
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_CAP), 8) == bcap)
    st.path_conds.append(load_le(st.mem, b + bv64(_ATTRB_CFG), 8) == cfg)


def _post_emit_l1(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == _OK,
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_OVERFLOW,
        st.regs[0] == _ERR_BOUNDS,
        st.regs[0] == _ERR_FULL,
    )


register_spec(
    ProofSpec(
        name="mako_attrb_emit_l1info_tx",
        setup=_setup_emit_l1,
        postcond=_post_emit_l1,
        call_handler=_make_call_handler(),
    )
)


# --- 31: mako_attrb_emit_basetime_tx ---
def _setup_emit_bt(st: SymState) -> None:
    a, buf = bv64(0x10000000), bv64(0x20000000)
    bcap = z3.BitVec("ebt_bcap", 64)
    st.regs[0] = a
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("buf", buf, bcap, writable=True))
    st.path_conds.append(z3.ULE(bcap, bv64(1 << 24)))
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_BUF), 8) == buf)
    st.path_conds.append(load_le(st.mem, a + bv64(_ATRA_CAP), 8) == bcap)


register_spec(
    ProofSpec(
        name="mako_attrb_emit_basetime_tx",
        setup=_setup_emit_bt,
        postcond=_post_emit_dep_log,
        call_handler=_make_call_handler(),
    )
)


# --- 32: mako_attrb_update_epoch_sc ---
_UES_PAR = z3.BitVec("ues_par", 64)


def _setup_upd_sc(st: SymState) -> None:
    sc, cfg = bv64(0x10000000), bv64(0x20000000)
    st.regs[0], st.regs[1], st.regs[5] = sc, cfg, _UES_PAR
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))


def _post_upd_sc(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(1), st.regs[0] == _ERR_BOUNDS)


register_spec(
    ProofSpec(
        name="mako_attrb_update_epoch_sc",
        setup=_setup_upd_sc,
        postcond=_post_upd_sc,
        call_handler=_make_call_handler(parent_ts_ref=_UES_PAR),
    )
)


# --- 33: mako_attrb_emit_post_txs ---
def _setup_emit_post(st: SymState) -> None:
    a, cfg, hdr = bv64(0x10000000), bv64(0x20000000), bv64(0x30000000)
    st.regs[0], st.regs[1], st.regs[2] = a, cfg, hdr
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))


register_spec(
    ProofSpec(
        name="mako_attrb_emit_post_txs",
        setup=_setup_emit_post,
        postcond=_post_emit_dep_log,
        call_handler=_make_call_handler(),
    )
)


# --- 34: mako_attrb_finalize ---
def _setup_finalize(st: SymState) -> None:
    out, b, sc, par, hdr, a, cfg = (
        bv64(0x10000000),
        bv64(0x20000000),
        bv64(0x30000000),
        bv64(0x40000000),
        bv64(0x50000000),
        bv64(0x60000000),
        bv64(0x70000000),
    )
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4], st.regs[6] = (
        out,
        b,
        sc,
        par,
        hdr,
        a,
    )
    st.regions.append(MemRegion("out", out, bv64(_ENGATTR_SIZE), writable=True))
    st.regions.append(MemRegion("b", b, bv64(_ATTRB_SIZE), writable=True))
    st.regions.append(MemRegion("sc", sc, bv64(_SYSCFG_SIZE), writable=False))
    st.regions.append(MemRegion("par", par, bv64(_L2BINFO_SIZE), writable=False))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=False))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.path_conds.append(load_le(st.mem, b + bv64(_ATTRB_CFG), 8) == cfg)


register_spec(
    ProofSpec(
        name="mako_attrb_finalize",
        setup=_setup_finalize,
        postcond=lambda e, st: z3.BoolVal(True),
        call_handler=_make_call_handler(),
    )
)


# --- 35: mako_attrb_prepare ---
def _setup_prepare(st: SymState) -> None:
    out, b, a, par, hdr, cfg = (
        bv64(0x10000000),
        bv64(0x20000000),
        bv64(0x30000000),
        bv64(0x40000000),
        bv64(0x50000000),
        bv64(0x60000000),
    )
    st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4] = out, b, a, par, hdr
    st.regions.append(MemRegion("out", out, bv64(_ENGATTR_SIZE), writable=True))
    st.regions.append(MemRegion("b", b, bv64(_ATTRB_SIZE), writable=True))
    st.regions.append(MemRegion("a", a, bv64(_ATRA_SIZE), writable=True))
    st.regions.append(MemRegion("par", par, bv64(_L2BINFO_SIZE), writable=False))
    st.regions.append(MemRegion("hdr", hdr, bv64(_HDR_SIZE), writable=False))
    st.regions.append(MemRegion("cfg", cfg, bv64(_RCFG_SIZE), writable=False))
    st.path_conds.append(load_le(st.mem, b + bv64(_ATTRB_CFG), 8) == cfg)


def _post_prepare(e: SymState, st: SymState) -> z3.BoolRef:
    return z3.Or(
        st.regs[0] == _OK,
        st.regs[0] == _ERR_INVALID,
        st.regs[0] == _ERR_OVERFLOW,
        st.regs[0] == _ERR_BOUNDS,
        st.regs[0] == _ERR_FULL,
    )


register_spec(
    ProofSpec(
        name="mako_attrb_prepare",
        setup=_setup_prepare,
        postcond=_post_prepare,
        call_handler=_make_call_handler(),
        stack_limit=384,
    )
)
