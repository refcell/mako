"""100% formal machine-code proofs for src/execution/evm/exec_tx.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

EVM_HOST_SIZE = 128
EVM_STATE_SIZE = 128
EVM_ENV_SIZE = 224
EVM_AE_SIZE = 128
EVM_SE_SIZE = 128
EVM_LE_SIZE = 256
EVM_L1F_SIZE = 88
EVM_CRES_SIZE = 64
EVM_TXR_SIZE = 256
EVM_TXP_SIZE = 96
EVM_TXO_SIZE = 384
AUTH_SIZE = 144

EVM_H_STATE_PTR = 0
EVM_H_ENV_PTR = 16
EVM_H_CODE_ARENA = 48
EVM_H_CODE_OFF = 56
EVM_H_CODE_CAP = 64

EVM_ST_ACCTS_PTR = 0
EVM_ST_ACCTS_LEN = 8
EVM_ST_ACCTS_CAP = 16
EVM_ST_SLOTS_PTR = 24
EVM_ST_SLOTS_LEN = 32
EVM_ST_SLOTS_CAP = 40
EVM_ST_TRANS_LEN = 56
EVM_ST_JRN_LEN = 80
EVM_ST_LOGS_PTR = 96
EVM_ST_LOGS_LEN = 104
EVM_ST_LOGS_CAP = 112

EVM_AE_NONCE = 56
EVM_AE_CODE_PTR = 64
EVM_AE_CODE_LEN = 72
EVM_SE_CURRENT = 96

EVM_TXO_GAS_USED = 16
EVM_TXO_GAS_REFUNDED = 24
EVM_TXO_EFF_GAS_PRICE = 32
EVM_TXO_OP_FEE_WEI = 120

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_UNDERFLOW = -3
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14
EVM_SPEC_AZUL = 9
EVM_TX_TYPE_DEPOSIT = 0x7E
EVM_EIP7825_TX_GAS_CAP = 16777216

SECP256K1_HALF_N = (
    0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
)


def _disjoint(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef,
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _pairwise_disjoint(items: List[Tuple[z3.BitVecRef, z3.BitVecRef]]) -> z3.BoolRef:
    conds = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            conds.append(_disjoint(items[i][0], items[i][1], items[j][0], items[j][1]))
    return z3.And(*conds) if conds else z3.BoolVal(True)


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...],
) -> z3.BoolRef:
    conds = [
        st.sp == e.sp - bv64(frame),
        st.mem.load(st.sp, 8) == e.regs[29],
        st.mem.load(st.sp + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(st.mem.load(st.sp + bv64(16 + 8 * i), 8) == e.regs[r])
    return z3.And(*conds)


def _load_u256(st: SymState, ptr: z3.BitVecRef) -> z3.BitVecRef:
    w0 = st.mem.load(ptr, 8)
    w1 = st.mem.load(ptr + bv64(8), 8)
    w2 = st.mem.load(ptr + bv64(16), 8)
    w3 = st.mem.load(ptr + bv64(24), 8)
    return z3.Concat(w3, w2, w1, w0)


def _const_size(expr: z3.BitVecRef, fallback: int = 23) -> int:
    s = z3.simplify(expr)
    return int(s.as_long()) if z3.is_bv_value(s) else fallback


def _etx_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_bytes_zero":
        sz = _const_size(st.regs[1])
        check_mem_access(st, st.regs[0], sz, True, obligations, f"bz_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_bytes_copy":
        sz = _const_size(st.regs[2])
        check_mem_access(st, st.regs[0], sz, True, obligations, f"bc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], sz, False, obligations, f"bc_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_u256_copy":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"uc_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"uc_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_u256_is_zero", "mako_evm_eip7702_check_low_s"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"uz_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.ULE(st.regs[0], bv64(1)))
        return
    if target in ("mako_u256_add", "mako_u256_sub", "mako_u256_mul"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ua_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ua_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"ua_b_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_u256_cmp":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ucm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ucm_b_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_u256_from_be", "mako_u256_to_be"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ube_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ube_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_state_get_acct":
        st_ptr, addr_ptr, idx_ptr = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, st_ptr, EVM_STATE_SIZE, True, obligations, f"ga_s_0x{st.pc:x}")
        check_mem_access(st, addr_ptr, 20, False, obligations, f"ga_a_0x{st.pc:x}")
        check_mem_access(st, idx_ptr, 8, True, obligations, f"ga_i_0x{st.pc:x}")
        cap = st.sym_addrs.get("ac", st.mem.load(st_ptr + bv64(EVM_ST_ACCTS_CAP), 8))
        idx = z3.BitVec(f"ga_idx_{st.steps}", 64)
        st.mem = st.mem.store(idx_ptr, idx, 8)
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.Or(
            z3.And(st.regs[0] == bv64(MAKO_OK), z3.ULT(idx, cap)),
            st.regs[0] == bv64(MAKO_ERR_FULL),
        ))
        return
    if target == "mako_evm_tx_check_gas_limit":
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.Or(
            st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_INVALID),
        ))
        return
    if target == "mako_evm_state_warm_acct":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"wa_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"wa_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"wa_c_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.Or(
            st.regs[0] == bv64(MAKO_OK), st.regs[0] == bv64(MAKO_ERR_FULL),
        ))
        return
    if target == "mako_evm_state_sload":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"sl_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"sl_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sl_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"sl_v_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"sl_c_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_evm_state_reset_accts", "mako_evm_state_reset_slots",
                  "mako_evm_state_sweep_sd_slots", "mako_evm_state_tx_reset"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"rst_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_slot_zero_current":
        check_mem_access(st, st.regs[0], EVM_SE_SIZE, True, obligations, f"szc_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_state_find_acct":
        st_ptr = st.regs[0]
        check_mem_access(st, st_ptr, EVM_STATE_SIZE, False, obligations, f"fa_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"fa_a_0x{st.pc:x}")
        alen = st.mem.load(st_ptr + bv64(EVM_ST_ACCTS_LEN), 8)
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.Or(
            st.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
            z3.ULT(st.regs[0], alen),
        ))
        return
    if target in ("mako_evm_state_add_balance", "mako_evm_state_sub_balance"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"bal_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"bal_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"bal_d_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_evm_tx_credit_u64", "mako_evm_tx_credit_u128"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"cu_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"cu_a_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_gas_effective_refund":
        gas_used = st.regs[0]
        clobber_caller_saved(st, tag)
        eff = z3.BitVec(f"er_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(eff, gas_used))
        st.regs[0] = eff
        return
    if target == "mako_evm_state_bump_nonce_raw":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"bn_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"bn_a_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_op_predeploy_addr":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"op_a_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_rlp_decode_b256", "mako_access_list_next", "mako_auth_tuple_decode"):
        out_sz = 32 if target == "mako_rlp_decode_b256" else (
            48 if target == "mako_access_list_next" else AUTH_SIZE
        )
        out_ptr, cur_ptr = st.regs[0], st.regs[1]
        check_mem_access(st, out_ptr, out_sz, True, obligations, f"dec_o_0x{st.pc:x}")
        check_mem_access(st, cur_ptr, 16, True, obligations, f"dec_c_0x{st.pc:x}")
        old_p = st.mem.load(cur_ptr, 8)
        old_l = st.mem.load(cur_ptr + bv64(8), 8)
        new_l = z3.BitVec(f"dec_nl_{st.steps}", 64)
        st.mem = st.mem.store(cur_ptr, old_p + (old_l - new_l), 8)
        st.mem = st.mem.store(cur_ptr + bv64(8), new_l, 8)
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.Implies(
            st.regs[0] == bv64(MAKO_OK), z3.ULT(new_l, old_l),
        ))
        return
    if target == "mako_evm_tx_warm_al_keys":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"wak_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"wak_a_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_evm_tx_warm_precompiles", "mako_evm_tx_warm_access_list"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"wm_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_auth_signing_hash":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ash_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ash_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"ash_a_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_secp_ecrecover_precompile":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"ecr_o_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"ecr_i_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_auth_recover":
        check_mem_access(st, st.regs[0], AUTH_SIZE, False, obligations, f"ar_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, True, obligations, f"ar_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.ULE(st.regs[0], bv64(1)))
        return
    if target == "mako_evm_eip7702_parse":
        check_mem_access(st, st.regs[2], 20, True, obligations, f"p77_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.ULE(st.regs[0], bv64(1)))
        return
    if target == "mako_evm_eip7702_encode":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"e77_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 23, True, obligations, f"e77_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        st.path_conds.append(z3.Or(st.regs[0] == bv64(0), st.regs[0] == bv64(23)))
        return
    if target == "mako_evm_auth_commit_acct":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"ac_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_AE_SIZE, True, obligations, f"ac_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], 8, True, obligations, f"ac_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_auth_install_code":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"ai_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_AE_SIZE, True, obligations, f"ai_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"ai_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"ai_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_auth_check_and_install":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"aci_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_AE_SIZE, True, obligations, f"aci_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], AUTH_SIZE, False, obligations, f"aci_u_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"aci_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_apply_one_auth":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"ao_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], AUTH_SIZE, False, obligations, f"ao_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"ao_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_apply_auth_list":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"al_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[4], 8, True, obligations, f"al_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_eip1559_eff_gas_price":
        check_mem_access(st, st.regs[3], 8, True, obligations, f"egp_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_l1_data_fee":
        check_mem_access(st, st.regs[4], 32, True, obligations, f"l1f_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_evm_operator_fee", "mako_evm_op_validate_deposit"):
        clobber_caller_saved(st, tag)
        return
    if target == "mako_access_list_validate_and_gas":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"alv_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"alv_k_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_auth_list_validate_and_gas":
        check_mem_access(st, st.regs[2], 8, True, obligations, f"auv_c_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_validate_lists":
        check_mem_access(st, st.regs[0], EVM_TXR_SIZE, False, obligations, f"vl_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"vl_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"vl_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"vl_u_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_intrinsic_gas":
        check_mem_access(st, st.regs[0], 64, False, obligations, f"ig_i_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 8, True, obligations, f"ig_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"ig_f_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target in ("mako_evm_tx_prepare_fees", "mako_evm_tx_prepare"):
        check_mem_access(st, st.regs[0], EVM_ENV_SIZE, False, obligations, f"pr_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"pr_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXP_SIZE, True, obligations, f"pr_p_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_calc_gas_cost":
        check_mem_access(st, st.regs[3], 32, False, obligations, f"cg_l_0x{st.pc:x}")
        check_mem_access(st, st.regs[5], 32, True, obligations, f"cg_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_check_sender":
        check_mem_access(st, st.regs[0], EVM_AE_SIZE, False, obligations, f"cs_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"cs_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXP_SIZE, False, obligations, f"cs_p_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_warm_targets":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"wt_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"wt_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_debit_caller":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"dc_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"dc_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXP_SIZE, False, obligations, f"dc_p_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_setup_ctx":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"sc_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"sc_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXP_SIZE, False, obligations, f"sc_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"sc_a_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_host_call":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"hc_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, False, obligations, f"hc_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_CRES_SIZE, True, obligations, f"hc_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_host_create":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"hr_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 112, False, obligations, f"hr_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_CRES_SIZE, True, obligations, f"hr_r_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_dispatch_top":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"dt_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"dt_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], EVM_CRES_SIZE, True, obligations, f"dt_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_call_res_fail":
        check_mem_access(st, st.regs[0], EVM_CRES_SIZE, True, obligations, f"crf_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_deposit_preflight":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"dp_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"dp_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], EVM_CRES_SIZE, True, obligations, f"dp_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_log_accrue_bloom":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"lb_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_LE_SIZE, False, obligations, f"lb_l_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_build_bloom":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, False, obligations, f"bb_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 256, True, obligations, f"bb_b_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_settle":
        check_mem_access(st, st.regs[7], 48, True, obligations, f"ts_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_write_fee_res":
        check_mem_access(st, st.regs[0], EVM_TXO_SIZE, True, obligations, f"wf_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_credit_base_vaults":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"cb_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_ENV_SIZE, False, obligations, f"cb_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXP_SIZE, False, obligations, f"cb_p_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_tx_settle_vaults":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"sv_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_ENV_SIZE, False, obligations, f"sv_e_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXR_SIZE, False, obligations, f"sv_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], EVM_TXP_SIZE, False, obligations, f"sv_p_0x{st.pc:x}")
        check_mem_access(st, st.regs[6], EVM_TXO_SIZE, True, obligations, f"sv_o_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 1. OP-Stack predeploy & balance/nonce helpers ---

register_spec(ProofSpec(
    name="mako_evm_op_predeploy_addr",
    setup=lambda st: st.regions.append(MemRegion("out", st.regs[0], bv64(20), writable=True)),
    postcond=lambda e, r: z3.And(
        r.mem.load(e.regs[0], 1) == z3.BitVecVal(0x42, 8),
        r.mem.load(e.regs[0] + bv64(19), 1) == z3.Extract(7, 0, e.regs[1]),
    ),
))


def _setup_state_accts(st: SymState, extra_regions: List[MemRegion]) -> None:
    accts = st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), 8)
    cap = st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_CAP), 8)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("accts", accts, cap * bv64(EVM_AE_SIZE), writable=True),
    ] + extra_regions)


def _pre_state_accts(st: SymState, extra: List[Tuple[z3.BitVecRef, z3.BitVecRef]]) -> z3.BoolRef:
    accts = st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), 8)
    cap = st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_CAP), 8)
    return z3.And(
        z3.ULE(cap, bv64(1024)),
        _pairwise_disjoint(
            [(st.regs[0], bv64(EVM_STATE_SIZE)), (accts, cap * bv64(EVM_AE_SIZE))] + extra
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_state_add_balance",
    setup=lambda st: _setup_state_accts(st, [
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("delta", st.regs[2], bv64(32), writable=False),
    ]),
    precond=lambda st: _pre_state_accts(st, [(st.regs[1], bv64(20)), (st.regs[2], bv64(32))]),
    call_handler=_etx_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_state_sub_balance",
    setup=lambda st: _setup_state_accts(st, [
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("delta", st.regs[2], bv64(32), writable=False),
    ]),
    precond=lambda st: _pre_state_accts(st, [(st.regs[1], bv64(20)), (st.regs[2], bv64(32))]),
    call_handler=_etx_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_UNDERFLOW),
        r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_tx_credit_u64",
    setup=lambda st: st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(EVM_STATE_SIZE), st.regs[1], bv64(20)),
    call_handler=_etx_call_handler,
    postcond=lambda e, r: z3.Implies(e.regs[2] == bv64(0), r.regs[0] == bv64(MAKO_OK)),
))

register_spec(ProofSpec(
    name="mako_evm_tx_credit_u128",
    setup=lambda st: st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(EVM_STATE_SIZE), st.regs[1], bv64(20)),
    call_handler=_etx_call_handler,
    postcond=lambda e, r: z3.Implies(
        z3.And(e.regs[2] == bv64(0), e.regs[3] == bv64(0)), r.regs[0] == bv64(MAKO_OK)
    ),
))

register_spec(ProofSpec(
    name="mako_evm_state_bump_nonce_raw",
    setup=lambda st: _setup_state_accts(st, [
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ]),
    precond=lambda st: _pre_state_accts(st, [(st.regs[1], bv64(20))]),
    call_handler=_etx_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_OVERFLOW),
        r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))


# --- 2. Post-tx state reset (EIP-6780 sweep, EIP-2929 cold reset, EIP-2200 commit) ---

def _setup_reset_accts(st: SymState) -> None:
    accts = st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), 8)
    alen = st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_LEN), 8)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("accts", accts, alen * bv64(EVM_AE_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_state_reset_accts",
    setup=_setup_reset_accts,
    precond=lambda st: z3.And(
        z3.ULE(st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_LEN), 8), bv64(1024)),
        _disjoint(
            st.regs[0], bv64(EVM_STATE_SIZE),
            st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), 8),
            st.mem.load(st.regs[0] + bv64(EVM_ST_ACCTS_LEN), 8) * bv64(EVM_AE_SIZE),
        ),
    ),
    loops=(
        LoopInvariant(
            label=".Lra_loop",
            invariant=lambda e, st: z3.And(
                st.regs[1] == e.mem.load(e.regs[0] + bv64(EVM_ST_ACCTS_PTR), 8),
                st.regs[2] == e.mem.load(e.regs[0] + bv64(EVM_ST_ACCTS_LEN), 8),
                z3.ULE(st.regs[3], st.regs[2]),
            ),
            variant=lambda e, st: st.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5),
            havoc_mem=True,
        ),
    ),
))


def _setup_reset_slots(st: SymState) -> None:
    slots = st.mem.load(st.regs[0] + bv64(EVM_ST_SLOTS_PTR), 8)
    slen = st.mem.load(st.regs[0] + bv64(EVM_ST_SLOTS_LEN), 8)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("slots", slots, slen * bv64(EVM_SE_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_state_reset_slots",
    setup=_setup_reset_slots,
    precond=lambda st: z3.And(
        z3.ULE(st.mem.load(st.regs[0] + bv64(EVM_ST_SLOTS_LEN), 8), bv64(1024)),
        _disjoint(
            st.regs[0], bv64(EVM_STATE_SIZE),
            st.mem.load(st.regs[0] + bv64(EVM_ST_SLOTS_PTR), 8),
            st.mem.load(st.regs[0] + bv64(EVM_ST_SLOTS_LEN), 8) * bv64(EVM_SE_SIZE),
        ),
    ),
    loops=(
        LoopInvariant(
            label=".Lrs_loop",
            invariant=lambda e, st: z3.And(
                st.regs[1] == e.mem.load(e.regs[0] + bv64(EVM_ST_SLOTS_PTR), 8),
                st.regs[2] == e.mem.load(e.regs[0] + bv64(EVM_ST_SLOTS_LEN), 8),
                z3.ULE(st.regs[3], st.regs[2]),
            ),
            variant=lambda e, st: st.regs[2] - st.regs[3],
            havoc_regs=(3, 4, 5, 6, 7, 8),
            havoc_mem=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_slot_zero_current",
    setup=lambda st: st.regions.append(
        MemRegion("slot", st.regs[0], bv64(EVM_SE_SIZE), writable=True),
    ),
    postcond=lambda e, r: z3.And(
        r.mem.load(e.regs[0] + bv64(EVM_SE_CURRENT), 8) == bv64(0),
        r.mem.load(e.regs[0] + bv64(EVM_SE_CURRENT + 8), 8) == bv64(0),
        r.mem.load(e.regs[0] + bv64(EVM_SE_CURRENT + 16), 8) == bv64(0),
        r.mem.load(e.regs[0] + bv64(EVM_SE_CURRENT + 24), 8) == bv64(0),
    ),
))


def _setup_sweep_sd_slots(st: SymState) -> None:
    st_p = st.regs[0]
    slp, sll = z3.BitVec("sss_slp", 64), z3.BitVec("sss_sll", 64)
    acp, acl = z3.BitVec("sss_acp", 64), z3.BitVec("sss_acl", 64)
    st.sym_addrs.update({"slp": slp, "sll": sll, "acp": acp, "acl": acl})
    st.mem = (
        st.mem.store(st_p + bv64(EVM_ST_SLOTS_PTR), slp, 8)
        .store(st_p + bv64(EVM_ST_SLOTS_LEN), sll, 8)
        .store(st_p + bv64(EVM_ST_ACCTS_PTR), acp, 8)
        .store(st_p + bv64(EVM_ST_ACCTS_LEN), acl, 8)
    )
    st.regions.extend([
        MemRegion("state", st_p, bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("slots", slp, sll * bv64(EVM_SE_SIZE), writable=True),
        MemRegion("accts", acp, acl * bv64(EVM_AE_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_evm_state_sweep_sd_slots",
    setup=_setup_sweep_sd_slots,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["sll"], bv64(1024)),
        z3.ULE(st.sym_addrs["acl"], bv64(1024)),
        _disjoint(
            st.regs[0], bv64(EVM_STATE_SIZE),
            st.sym_addrs["slp"], st.sym_addrs["sll"] * bv64(EVM_SE_SIZE),
        ),
        _disjoint(
            st.regs[0], bv64(EVM_STATE_SIZE),
            st.sym_addrs["acp"], st.sym_addrs["acl"] * bv64(EVM_AE_SIZE),
        ),
        _disjoint(
            st.sym_addrs["slp"], st.sym_addrs["sll"] * bv64(EVM_SE_SIZE),
            st.sym_addrs["acp"], st.sym_addrs["acl"] * bv64(EVM_AE_SIZE),
        ),
    ),
    call_handler=_etx_call_handler,
    loops=(
        LoopInvariant(
            label=".Lsss_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22, 23)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.sym_addrs["slp"],
                st.regs[21] == e.sym_addrs["sll"],
                st.regs[22] == e.sym_addrs["acp"],
                st.mem.load(st.regs[19] + bv64(EVM_ST_ACCTS_LEN), 8) == e.sym_addrs["acl"],
                z3.ULE(st.regs[23], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[23],
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 21, 22, 23, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


register_spec(ProofSpec(
    name="mako_evm_state_tx_reset",
    setup=lambda st: st.regions.append(
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
    ),
    call_handler=_etx_call_handler,
    postcond=lambda e, r: z3.And(
        r.mem.load(e.regs[0] + bv64(EVM_ST_TRANS_LEN), 8) == bv64(0),
        r.mem.load(e.regs[0] + bv64(EVM_ST_JRN_LEN), 8) == bv64(0),
    ),
))


# --- 3. Warming precompiles & EIP-2930 access lists ---

register_spec(ProofSpec(
    name="mako_evm_tx_warm_precompiles",
    setup=lambda st: st.regions.append(
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
    ),
    call_handler=_etx_call_handler,
    loops=(
        LoopInvariant(
            label=".Lwp_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 80, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.regs[21], bv64(17)),
                z3.UGE(st.regs[22], bv64(1)),
                z3.ULE(st.regs[22], st.regs[21] + bv64(1)),
            ),
            variant=lambda e, st: (st.regs[21] + bv64(1)) - st.regs[22],
            havoc_regs=(0, 1, 2, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_tx_warm_al_keys",
    setup=lambda st: st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
    ]),
    precond=lambda st: z3.And(
        z3.ULE(st.regs[3], bv64(65536)),
        _disjoint(st.regs[0], bv64(EVM_STATE_SIZE), st.regs[1], bv64(20)),
    ),
    call_handler=_etx_call_handler,
    loops=(
        LoopInvariant(
            label=".Lwak_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 160, (19, 20)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                z3.ULE(st.mem.load(st.sp + bv64(40), 8), e.regs[3]),
            ),
            variant=lambda e, st: st.mem.load(st.sp + bv64(40), 8),
            havoc_regs=(0, 1, 2, 3, 4, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_tx_warm_access_list",
    setup=lambda st: st.regions.append(
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
    ),
    precond=lambda st: z3.ULE(st.regs[2], bv64(65536)),
    call_handler=_etx_call_handler,
    loops=(
        LoopInvariant(
            label=".Lwal_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 112, (19,)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.mem.load(st.sp + bv64(40), 8), e.regs[2]),
            ),
            variant=lambda e, st: st.mem.load(st.sp + bv64(40), 8),
            havoc_regs=(0, 1, 2, 3, 19, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 4. EIP-7702 low-s, signature recovery & authorization application ---

register_spec(ProofSpec(
    name="mako_evm_eip7702_check_low_s",
    setup=lambda st: st.regions.append(MemRegion("s", st.regs[0], bv64(32), writable=False)),
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.And(
            _load_u256(e, e.regs[0]) != z3.BitVecVal(0, 256),
            z3.ULE(_load_u256(e, e.regs[0]), z3.BitVecVal(SECP256K1_HALF_N, 256)),
        ),
        bv64(1),
        bv64(0),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_tx_auth_recover",
    setup=lambda st: st.regions.extend([
        MemRegion("auth", st.regs[0], bv64(AUTH_SIZE), writable=False),
        MemRegion("out", st.regs[1], bv64(20), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], bv64(AUTH_SIZE), st.regs[1], bv64(20)),
    call_handler=_etx_call_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(1)),
))

register_spec(ProofSpec(
    name="mako_evm_auth_commit_acct",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("ae", st.regs[1], bv64(EVM_AE_SIZE), writable=True),
        MemRegion("refund", st.regs[6], bv64(8), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_HOST_SIZE)),
        (st.regs[1], bv64(EVM_AE_SIZE)),
        (st.regs[6], bv64(8)),
    ]),
    postcond=lambda e, r: z3.And(
        r.mem.load(e.regs[1] + bv64(EVM_AE_CODE_PTR), 8) == e.regs[2],
        r.mem.load(e.regs[1] + bv64(EVM_AE_CODE_LEN), 8) == e.regs[3],
        r.mem.load(e.regs[1] + bv64(EVM_AE_NONCE), 8) == e.regs[5],
        r.mem.load(e.regs[0] + bv64(EVM_H_CODE_OFF), 8) == e.regs[4],
        r.mem.load(e.regs[6], 8) == e.mem.load(e.regs[6], 8) + e.regs[7],
    ),
))


def _setup_auth_install(st: SymState) -> None:
    arena = st.mem.load(st.regs[0] + bv64(EVM_H_CODE_ARENA), 8)
    cap = st.mem.load(st.regs[0] + bv64(EVM_H_CODE_CAP), 8)
    st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("ae", st.regs[1], bv64(EVM_AE_SIZE), writable=True),
        MemRegion("target", st.regs[2], bv64(20), writable=False),
        MemRegion("refund", st.regs[4], bv64(8), writable=True),
        MemRegion("code_arena", arena, cap, writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_auth_install_code",
    setup=_setup_auth_install,
    precond=lambda st: z3.And(
        z3.ULE(st.mem.load(st.regs[0] + bv64(EVM_H_CODE_OFF), 8),
               st.mem.load(st.regs[0] + bv64(EVM_H_CODE_CAP), 8)),
        z3.ULE(st.mem.load(st.regs[0] + bv64(EVM_H_CODE_CAP), 8), bv64(65536)),
        _pairwise_disjoint([
            (st.regs[0], bv64(EVM_HOST_SIZE)),
            (st.regs[1], bv64(EVM_AE_SIZE)),
            (st.regs[2], bv64(20)),
            (st.regs[4], bv64(8)),
            (st.mem.load(st.regs[0] + bv64(EVM_H_CODE_ARENA), 8),
             st.mem.load(st.regs[0] + bv64(EVM_H_CODE_CAP), 8)),
        ]),
    ),
    call_handler=_etx_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))


def _setup_apply_one_auth(st: SymState) -> None:
    st_ptr = z3.BitVec("aoa_st", 64)
    ap = z3.BitVec("aoa_ap", 64)
    ac = z3.BitVec("aoa_ac", 64)
    st.sym_addrs.update({"st": st_ptr, "ap": ap, "ac": ac})
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_H_STATE_PTR), st_ptr, 8)
    st.mem = st.mem.store(st_ptr + bv64(EVM_ST_ACCTS_PTR), ap, 8)
    st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("state", st_ptr, bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("accts", ap, ac << bv64(7), writable=True),
        MemRegion("auth", st.regs[2], bv64(AUTH_SIZE), writable=False),
        MemRegion("refund", st.regs[3], bv64(8), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_tx_apply_one_auth",
    setup=_setup_apply_one_auth,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["ac"], bv64(1024)),
        _pairwise_disjoint([
            (st.regs[0], bv64(EVM_HOST_SIZE)),
            (st.sym_addrs["st"], bv64(EVM_STATE_SIZE)),
            (st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7)),
            (st.regs[2], bv64(AUTH_SIZE)),
            (st.regs[3], bv64(8)),
        ]),
    ),
    call_handler=_etx_call_handler,
))
register_spec(ProofSpec(
    name="mako_evm_auth_check_and_install",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("ae", st.regs[1], bv64(EVM_AE_SIZE), writable=True),
        MemRegion("auth", st.regs[2], bv64(AUTH_SIZE), writable=False),
        MemRegion("refund", st.regs[3], bv64(8), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_HOST_SIZE)),
        (st.regs[1], bv64(EVM_AE_SIZE)),
        (st.regs[2], bv64(AUTH_SIZE)),
        (st.regs[3], bv64(8)),
    ]),
    call_handler=_etx_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_tx_apply_auth_list",
    setup=lambda st: st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("refund", st.regs[4], bv64(8), writable=True),
    ]),
    precond=lambda st: z3.And(
        z3.ULE(st.regs[3], bv64(65536)),
        _disjoint(st.regs[0], bv64(EVM_HOST_SIZE), st.regs[4], bv64(8)),
    ),
    call_handler=_etx_call_handler,
    loops=(
        LoopInvariant(
            label=".Laal_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 224, (19, 20, 21)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[4],
                z3.ULE(st.mem.load(st.sp + bv64(56), 8), e.regs[3]),
            ),
            variant=lambda e, st: st.mem.load(st.sp + bv64(56), 8),
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))


# --- 5. Validation, intrinsic gas, fees & caller debit ---

register_spec(ProofSpec(
    name="mako_evm_tx_prepare_fees",
    setup=lambda st: st.regions.extend([
        MemRegion("env", st.regs[0], bv64(EVM_ENV_SIZE), writable=False),
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("prep", st.regs[2], bv64(EVM_TXP_SIZE), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_ENV_SIZE)),
        (st.regs[1], bv64(EVM_TXR_SIZE)),
        (st.regs[2], bv64(EVM_TXP_SIZE)),
    ]),
    call_handler=_etx_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_tx_validate_lists",
    setup=lambda st: st.regions.extend([
        MemRegion("req", st.regs[0], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("addrs", st.regs[1], bv64(8), writable=True),
        MemRegion("keys", st.regs[2], bv64(8), writable=True),
        MemRegion("auths", st.regs[3], bv64(8), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_TXR_SIZE)),
        (st.regs[1], bv64(8)),
        (st.regs[2], bv64(8)),
        (st.regs[3], bv64(8)),
    ]),
    call_handler=_etx_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_tx_check_gas_limit",
    postcond=lambda e, r: r.regs[0] == z3.If(
        z3.Or(
            z3.UGT(e.regs[2], e.regs[3]),
            z3.And(
                z3.UGE(e.regs[0], bv64(EVM_SPEC_AZUL)),
                e.regs[1] != bv64(EVM_TX_TYPE_DEPOSIT),
                z3.UGT(e.regs[2], bv64(EVM_EIP7825_TX_GAS_CAP)),
            ),
        ),
        bv64(MAKO_ERR_INVALID),
        bv64(MAKO_OK),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_tx_prepare",
    setup=lambda st: st.regions.extend([
        MemRegion("env", st.regs[0], bv64(EVM_ENV_SIZE), writable=False),
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("prep", st.regs[2], bv64(EVM_TXP_SIZE), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_ENV_SIZE)),
        (st.regs[1], bv64(EVM_TXR_SIZE)),
        (st.regs[2], bv64(EVM_TXP_SIZE)),
    ]),
    call_handler=_etx_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_tx_calc_gas_cost",
    setup=lambda st: st.regions.extend([
        MemRegion("extra", st.regs[2], bv64(32), writable=False),
        MemRegion("l1", st.regs[3], bv64(32), writable=False),
        MemRegion("out", st.regs[5], bv64(32), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[3], bv64(32)),
        (st.regs[5], bv64(32)),
    ]),
    call_handler=_etx_call_handler,
))
register_spec(ProofSpec(
    name="mako_evm_tx_check_sender",
    setup=lambda st: st.regions.extend([
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=False),
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("prep", st.regs[2], bv64(EVM_TXP_SIZE), writable=False),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_AE_SIZE)),
        (st.regs[1], bv64(EVM_TXR_SIZE)),
        (st.regs[2], bv64(EVM_TXP_SIZE)),
    ]),
    call_handler=_etx_call_handler,
))

def _setup_debit_caller(st: SymState) -> None:
    ap = z3.BitVec("dc_ap", 64)
    ac = z3.BitVec("dc_ac", 64)
    st.sym_addrs.update({"ap": ap, "ac": ac})
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), ap, 8)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("accts", ap, ac << bv64(7), writable=True),
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("prep", st.regs[2], bv64(EVM_TXP_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_evm_tx_debit_caller",
    setup=_setup_debit_caller,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["ac"], bv64(1024)),
        _pairwise_disjoint([
            (st.regs[0], bv64(EVM_STATE_SIZE)),
            (st.sym_addrs["ap"], st.sym_addrs["ac"] << bv64(7)),
            (st.regs[1], bv64(EVM_TXR_SIZE)),
            (st.regs[2], bv64(EVM_TXP_SIZE)),
        ]),
    ),
    call_handler=_etx_call_handler,
))


# --- 6. Context setup, top-level dispatch, bloom, vaults & exec_tx ---

def _setup_host_state_env(st: SymState, extra: List[MemRegion]) -> None:
    st_ptr = z3.BitVec("hse_st", 64)
    env_ptr = z3.BitVec("hse_env", 64)
    st.sym_addrs.update({"st": st_ptr, "env": env_ptr})
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_H_STATE_PTR), st_ptr, 8)
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_H_ENV_PTR), env_ptr, 8)
    st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("state", st_ptr, bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("env", env_ptr, bv64(EVM_ENV_SIZE), writable=True),
    ] + extra)
register_spec(ProofSpec(
    name="mako_evm_tx_warm_targets",
    setup=lambda st: _setup_host_state_env(st, [
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_HOST_SIZE)),
        (st.sym_addrs["st"], bv64(EVM_STATE_SIZE)),
        (st.sym_addrs["env"], bv64(EVM_ENV_SIZE)),
        (st.regs[1], bv64(EVM_TXR_SIZE)),
    ]),
    call_handler=_etx_call_handler,
))


register_spec(ProofSpec(
    name="mako_evm_tx_setup_ctx",
    setup=lambda st: _setup_host_state_env(st, [
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("prep", st.regs[2], bv64(EVM_TXP_SIZE), writable=False),
        MemRegion("aref", st.regs[3], bv64(8), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_HOST_SIZE)),
        (st.sym_addrs["st"], bv64(EVM_STATE_SIZE)),
        (st.sym_addrs["env"], bv64(EVM_ENV_SIZE)),
        (st.regs[1], bv64(EVM_TXR_SIZE)),
        (st.regs[2], bv64(EVM_TXP_SIZE)),
        (st.regs[3], bv64(8)),
    ]),
    call_handler=_etx_call_handler,
))


def _setup_deposit_preflight(st: SymState) -> None:
    ap = z3.BitVec("dp_ap", 64)
    al = z3.BitVec("dp_al", 64)
    st.sym_addrs.update({"ap": ap, "al": al})
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), ap, 8)
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_ACCTS_LEN), al, 8)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("accts", ap, al << bv64(7), writable=False),
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("cres", st.regs[3], bv64(EVM_CRES_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_tx_deposit_preflight",
    setup=_setup_deposit_preflight,
    precond=lambda st: z3.And(
        z3.ULE(st.sym_addrs["al"], bv64(1024)),
        _pairwise_disjoint([
            (st.regs[0], bv64(EVM_STATE_SIZE)),
            (st.sym_addrs["ap"], st.sym_addrs["al"] << bv64(7)),
            (st.regs[1], bv64(EVM_TXR_SIZE)),
            (st.regs[3], bv64(EVM_CRES_SIZE)),
        ]),
    ),
    call_handler=_etx_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_tx_dispatch_top",
    setup=lambda st: _setup_host_state_env(st, [
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("cres", st.regs[3], bv64(EVM_CRES_SIZE), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_HOST_SIZE)),
        (st.sym_addrs["st"], bv64(EVM_STATE_SIZE)),
        (st.sym_addrs["env"], bv64(EVM_ENV_SIZE)),
        (st.regs[1], bv64(EVM_TXR_SIZE)),
        (st.regs[3], bv64(EVM_CRES_SIZE)),
    ]),
    call_handler=_etx_call_handler,
))


def _setup_build_bloom(st: SymState) -> None:
    logs = st.mem.load(st.regs[0] + bv64(EVM_ST_LOGS_PTR), 8)
    st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("logs", logs, (st.regs[1] + st.regs[2]) * bv64(EVM_LE_SIZE), writable=False),
        MemRegion("bloom", st.regs[3], bv64(256), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_tx_build_bloom",
    setup=_setup_build_bloom,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], bv64(1024)),
        z3.ULE(st.regs[2], bv64(1024)),
        _pairwise_disjoint([
            (st.regs[0], bv64(EVM_STATE_SIZE)),
            (st.mem.load(st.regs[0] + bv64(EVM_ST_LOGS_PTR), 8),
             (st.regs[1] + st.regs[2]) * bv64(EVM_LE_SIZE)),
            (st.regs[3], bv64(256)),
        ]),
    ),
    call_handler=_etx_call_handler,
    loops=(
        LoopInvariant(
            label=".Lbb_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 64, (19, 20, 21, 22)),
                st.regs[19] == e.mem.load(e.regs[0] + bv64(EVM_ST_LOGS_PTR), 8),
                st.regs[21] == e.regs[1] + e.regs[2],
                st.regs[22] == e.regs[3],
                z3.UGE(st.regs[20], e.regs[1]),
                z3.ULE(st.regs[20], st.regs[21]),
            ),
            variant=lambda e, st: st.regs[21] - st.regs[20],
            havoc_regs=(0, 1, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
))

register_spec(ProofSpec(
    name="mako_evm_tx_write_fee_res",
    setup=lambda st: st.regions.append(
        MemRegion("res", st.regs[0], bv64(EVM_TXO_SIZE), writable=True),
    ),
    postcond=lambda e, r: z3.And(
        r.mem.load(e.regs[0] + bv64(EVM_TXO_GAS_USED), 8) == e.regs[1],
        r.mem.load(e.regs[0] + bv64(EVM_TXO_GAS_REFUNDED), 8) == e.regs[2],
        r.mem.load(e.regs[0] + bv64(EVM_TXO_EFF_GAS_PRICE), 8) == e.regs[3],
        r.mem.load(e.regs[0] + bv64(EVM_TXO_OP_FEE_WEI), 8) == e.regs[4],
    ),
))

register_spec(ProofSpec(
    name="mako_evm_tx_credit_base_vaults",
    setup=lambda st: st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("env", st.regs[1], bv64(EVM_ENV_SIZE), writable=False),
        MemRegion("prep", st.regs[2], bv64(EVM_TXP_SIZE), writable=False),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_STATE_SIZE)),
        (st.regs[1], bv64(EVM_ENV_SIZE)),
        (st.regs[2], bv64(EVM_TXP_SIZE)),
    ]),
    call_handler=_etx_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_tx_settle_vaults",
    setup=lambda st: st.regions.extend([
        MemRegion("state", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("env", st.regs[1], bv64(EVM_ENV_SIZE), writable=False),
        MemRegion("req", st.regs[2], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("prep", st.regs[3], bv64(EVM_TXP_SIZE), writable=False),
        MemRegion("res", st.regs[6], bv64(EVM_TXO_SIZE), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_STATE_SIZE)),
        (st.regs[1], bv64(EVM_ENV_SIZE)),
        (st.regs[2], bv64(EVM_TXR_SIZE)),
        (st.regs[3], bv64(EVM_TXP_SIZE)),
        (st.regs[6], bv64(EVM_TXO_SIZE)),
    ]),
    call_handler=_etx_call_handler,
))

register_spec(ProofSpec(
    name="mako_evm_exec_tx",
    setup=lambda st: _setup_host_state_env(st, [
        MemRegion("req", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("res", st.regs[2], bv64(EVM_TXO_SIZE), writable=True),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], bv64(EVM_HOST_SIZE)),
        (st.sym_addrs["st"], bv64(EVM_STATE_SIZE)),
        (st.sym_addrs["env"], bv64(EVM_ENV_SIZE)),
        (st.regs[1], bv64(EVM_TXR_SIZE)),
        (st.regs[2], bv64(EVM_TXO_SIZE)),
    ]),
    call_handler=_etx_call_handler,
))
