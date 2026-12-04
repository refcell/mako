"""100% formal machine-code specifications for src/execution/evm/sys_calls.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


def z3_true() -> z3.BoolRef:
    return z3.BoolVal(True)

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_FULL = -14

EVM_AE_SIZE = 128
EVM_SE_SIZE = 128
EVM_STATE_SIZE = 128
EVM_HOST_SIZE = 128
EVM_ENV_SIZE = 224
EVM_L1F_SIZE = 88
EVM_TXR_SIZE = 256
EVM_TXO_SIZE = 384
EVM_BREQ_SIZE = 128
EVM_BRES_SIZE = 320
L1INFO_SIZE = 192

EVM_ST_ACCTS_PTR = 0
EVM_ST_ACCTS_LEN = 8
EVM_ST_SLOTS_PTR = 24
EVM_ST_SLOTS_LEN = 32
EVM_H_STATE_PTR = 0
EVM_H_ENV_PTR = 16
EVM_BREQ_TXS_PTR = 88
EVM_BREQ_TX_COUNT = 96
EVM_BREQ_RECEIPTS_PTR = 104
EVM_BREQ_L1_FEE_OUT = 112
EVM_ENV_NUMBER = 184
EVM_BRES_BEACON_APPLIED = 32
EVM_BRES_EIP2935_APPLIED = 40


def _disjoint(a: z3.BitVecRef, la: int, b: z3.BitVecRef, lb: int) -> z3.BoolRef:
    return z3.And(
        z3.UGE(a, bv64(0x10000)),
        z3.UGE(b, bv64(0x10000)),
        z3.ULT(a, bv64(0xFFFF_FFFF_0000_0000)),
        z3.ULT(b, bv64(0xFFFF_FFFF_0000_0000)),
        z3.Or(z3.ULE(a + bv64(la), b), z3.ULE(b + bv64(lb), a)),
    )


def _valid_ptr(a: z3.BitVecRef, la: int) -> z3.BoolRef:
    return z3.And(z3.UGE(a, bv64(0x10000)), z3.ULT(a, bv64(0xFFFF_FFFF_0000_0000 - la)))


def _pairwise_disjoint(items: list[tuple[z3.BitVecRef, int]]) -> z3.BoolRef:
    conds = [_valid_ptr(a, la) for a, la in items]
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            conds.append(_disjoint(items[i][0], items[i][1], items[j][0], items[j][1]))
    return z3.And(*conds)


def _sys_call_handler(st, target: str, obligations):
    if target == "mako_bytes_zero":
        clobber_caller_saved(st, f"bz_{st.steps}")
        return
    if target == "mako_bytes_copy":
        clobber_caller_saved(st, f"bc_{st.steps}")
        return
    if target == "mako_u256_from_be":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"u2be_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"u2be_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"u2be_{st.steps}")
        return
    if target == "mako_addr_eq":
        check_mem_access(st, st.regs[0], 20, False, obligations, f"aeq_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"aeq_{st.steps}")
        b = z3.BitVec(f"aeq_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_evm_state_get_acct":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"ga_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"ga_io_0x{st.pc:x}")
        idx = z3.BitVec(f"ga_idx_{st.steps}", 64)
        st.path_conds.append(z3.ULT(idx, bv64(16)))
        st.mem = st.mem.store(st.regs[2], idx, 8)
        clobber_caller_saved(st, f"ga_{st.steps}")
        err = z3.BitVec(f"ga_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_state_get_slot":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"gs_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"gs_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 8, True, obligations, f"gs_io_0x{st.pc:x}")
        idx = z3.BitVec(f"gs_idx_{st.steps}", 64)
        st.path_conds.append(z3.ULT(idx, bv64(32)))
        st.mem = st.mem.store(st.regs[3], idx, 8)
        clobber_caller_saved(st, f"gs_{st.steps}")
        err = z3.BitVec(f"gs_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_acct_mark_exists":
        check_mem_access(st, st.regs[0], EVM_AE_SIZE, True, obligations, f"ame_0x{st.pc:x}")
        clobber_caller_saved(st, f"ame_{st.steps}")
        return
    if target == "mako_evm_slot_set_committed":
        check_mem_access(st, st.regs[0], EVM_SE_SIZE, True, obligations, f"ssc_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ssc_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"ssc_{st.steps}")
        return
    if target == "mako_evm_sys_ensure_acct":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"sea_0x{st.pc:x}")
        clobber_caller_saved(st, f"sea_{st.steps}")
        err = z3.BitVec(f"sea_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_sys_set_slot":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"sss_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sss_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"sss_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"sss_{st.steps}")
        err = z3.BitVec(f"sss_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_l1info_decode_calldata":
        check_mem_access(st, st.regs[0], L1INFO_SIZE, True, obligations, f"l1d_0x{st.pc:x}")
        clobber_caller_saved(st, f"l1d_{st.steps}")
        rv = z3.BitVec(f"l1d_rv_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                rv == bv64(0), rv == bv64(1), rv == bv64(2), rv == bv64(3),
                rv == bv64(MAKO_ERR_BOUNDS), rv == bv64(MAKO_ERR_INVALID),
            )
        )
        st.regs[0] = rv
        return
    if target in ("mako_evm_sys_l1block_write_core", "mako_evm_sys_l1block_write_fees"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"l1w_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], L1INFO_SIZE, False, obligations, f"l1w_in_0x{st.pc:x}")
        clobber_caller_saved(st, f"l1w_{st.steps}")
        err = z3.BitVec(f"l1w_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_l1info_to_fee_params":
        check_mem_access(st, st.regs[0], L1INFO_SIZE, False, obligations, f"l1f_in_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_L1F_SIZE, True, obligations, f"l1f_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"l1f_{st.steps}")
        return
    if target in ("mako_evm_state_reset_accts_tx", "mako_evm_state_reset_slots_tx",
                  "mako_evm_state_commit_tx"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"rst_0x{st.pc:x}")
        clobber_caller_saved(st, f"rst_{st.steps}")
        return
    if target == "mako_evm_bloom_or_inplace":
        check_mem_access(st, st.regs[0], 256, True, obligations, f"bo_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 256, False, obligations, f"bo_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"bo_{st.steps}")
        return
    if target in ("mako_evm_sys_eip4788", "mako_evm_sys_eip2935"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"sys_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sys_h_0x{st.pc:x}")
        clobber_caller_saved(st, f"sys_{st.steps}")
        err = z3.BitVec(f"sys_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_apply_upgrade_transitions":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"aut_st_0x{st.pc:x}")
        clobber_caller_saved(st, f"aut_{st.steps}")
        err = z3.BitVec(f"aut_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            err == bv64(MAKO_OK), err == bv64(MAKO_ERR_NOT_FOUND),
            err == bv64(MAKO_ERR_INVALID), err == bv64(MAKO_ERR_FULL),
        ))
        st.regs[0] = err
        return
    if target == "mako_evm_jovian_da_footprint":
        clobber_caller_saved(st, f"jdf_{st.steps}")
        st.regs[0] = z3.BitVec(f"jdf_v_{st.steps}", 64)
        return
    if target == "mako_evm_is_l1_info_tx":
        check_mem_access(st, st.regs[0], EVM_TXR_SIZE, False, obligations, f"il1_0x{st.pc:x}")
        clobber_caller_saved(st, f"il1_{st.steps}")
        b = z3.BitVec(f"il1_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_evm_sys_apply_l1_attrs":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"ala_st_0x{st.pc:x}")
        clobber_caller_saved(st, f"ala_{st.steps}")
        err = z3.BitVec(f"ala_err_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL),
                  err == bv64(MAKO_ERR_BOUNDS), err == bv64(MAKO_ERR_INVALID))
        )
        st.regs[0] = err
        return
    if target == "mako_evm_exec_tx":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"etx_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"etx_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXO_SIZE, True, obligations, f"etx_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"etx_{st.steps}")
        st.regs[0] = z3.BitVec(f"etx_err_{st.steps}", 64)
        return
    if target == "mako_evm_block_acct_tx":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"bat_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"bat_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXO_SIZE, False, obligations, f"bat_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], EVM_BRES_SIZE, True, obligations, f"bat_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bat_{st.steps}")
        err = z3.BitVec(f"bat_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_OUT_OF_GAS)))
        st.regs[0] = err
        return
    if target == "mako_evm_exec_pre_block":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"epb_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_BREQ_SIZE, False, obligations, f"epb_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_BRES_SIZE, True, obligations, f"epb_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"epb_{st.steps}")
        err = z3.BitVec(f"epb_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_exec_block_one_tx":
        check_mem_access(st, st.regs[0], EVM_HOST_SIZE, True, obligations, f"bot_h_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], EVM_TXR_SIZE, False, obligations, f"bot_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], EVM_TXO_SIZE, True, obligations, f"bot_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], EVM_BRES_SIZE, True, obligations, f"bot_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"bot_{st.steps}")
        st.regs[0] = z3.BitVec(f"bot_err_{st.steps}", 64)
        return
    raise AssertionError(f"Unexpected call target in sys_calls.S: {target}")


# 1. mako_evm_slot_set_committed
register_spec(ProofSpec(
    name="mako_evm_slot_set_committed",
    setup=lambda st: st.regions.extend([
        MemRegion("se", st.regs[0], bv64(EVM_SE_SIZE), writable=True),
        MemRegion("val", st.regs[1], bv64(32), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], EVM_SE_SIZE, st.regs[1], 32),
    postcond=lambda e, r: z3.And(
        r.mem.load(e.regs[0] + bv64(24), 8) == bv64(0),
        r.mem.load(e.regs[0] + bv64(64), 8) == e.mem.load(e.regs[1], 8),
        r.mem.load(e.regs[0] + bv64(96), 8) == e.mem.load(e.regs[1], 8),
    ),
))

# 2. mako_evm_acct_mark_exists
register_spec(ProofSpec(
    name="mako_evm_acct_mark_exists",
    setup=lambda st: st.regions.append(
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=True),
    ),
    precond=lambda st: _valid_ptr(st.regs[0], EVM_AE_SIZE),
    postcond=lambda e, r: (r.mem.load(e.regs[0] + bv64(112), 8) & bv64(1)) == bv64(1),
))


# 3. mako_evm_sys_ensure_acct
def _setup_ensure_acct(st):
    aptr = z3.BitVec("sea_aptr", 64)
    st.sym_addrs = {"aptr": aptr}
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), aptr, 8)
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("accts", aptr, bv64(16 * EVM_AE_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_sys_ensure_acct",
    setup=_setup_ensure_acct,
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE), (st.regs[1], 20), (st.sym_addrs["aptr"], 16 * EVM_AE_SIZE),
    ]),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))


# 4. mako_evm_sys_set_slot
def _setup_set_slot(st):
    sptr = z3.BitVec("sss_sptr", 64)
    st.sym_addrs = {"sptr": sptr}
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_SLOTS_PTR), sptr, 8)
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("key", st.regs[2], bv64(32), writable=False),
        MemRegion("val", st.regs[3], bv64(32), writable=False),
        MemRegion("slots", sptr, bv64(32 * EVM_SE_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_sys_set_slot",
    setup=_setup_set_slot,
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE), (st.regs[1], 20), (st.regs[2], 32),
        (st.regs[3], 32), (st.sym_addrs["sptr"], 32 * EVM_SE_SIZE),
    ]),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

# 5. mako_evm_sys_eip4788
register_spec(ProofSpec(
    name="mako_evm_sys_eip4788",
    setup=lambda st: st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("root", st.regs[2], bv64(32), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], EVM_STATE_SIZE, st.regs[2], 32),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

# 6. mako_evm_sys_eip2935
register_spec(ProofSpec(
    name="mako_evm_sys_eip2935",
    setup=lambda st: st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("phash", st.regs[2], bv64(32), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], EVM_STATE_SIZE, st.regs[2], 32),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

# 7. mako_evm_sys_l1block_write_core
register_spec(ProofSpec(
    name="mako_evm_sys_l1block_write_core",
    setup=lambda st: st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("info", st.regs[2], bv64(L1INFO_SIZE), writable=False),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE), (st.regs[1], 20), (st.regs[2], L1INFO_SIZE),
    ]),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

# 8. mako_evm_sys_l1block_write_fees
register_spec(ProofSpec(
    name="mako_evm_sys_l1block_write_fees",
    setup=lambda st: st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("info", st.regs[2], bv64(L1INFO_SIZE), writable=False),
    ]),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE), (st.regs[1], 20), (st.regs[2], L1INFO_SIZE),
    ]),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

# 9. mako_evm_l1info_to_fee_params
register_spec(ProofSpec(
    name="mako_evm_l1info_to_fee_params",
    setup=lambda st: st.regions.extend([
        MemRegion("info", st.regs[0], bv64(L1INFO_SIZE), writable=False),
        MemRegion("out", st.regs[2], bv64(EVM_L1F_SIZE), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], L1INFO_SIZE, st.regs[2], EVM_L1F_SIZE),
    postcond=lambda e, r: r.mem.load(e.regs[2], 8) == e.mem.load(e.regs[0] + bv64(112), 8),
))

# 10. mako_evm_sys_apply_l1_attrs
register_spec(ProofSpec(
    name="mako_evm_sys_apply_l1_attrs",
    setup=lambda st: st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("cd", st.regs[1], bv64(288), writable=False),
        MemRegion("fee_out", st.regs[3], bv64(EVM_L1F_SIZE), writable=True),
    ]),
    precond=lambda st: z3.And(
        _valid_ptr(st.regs[0], EVM_STATE_SIZE),
        _valid_ptr(st.regs[1], 288),
        z3.Or(st.regs[3] == bv64(0), _pairwise_disjoint([
            (st.regs[0], EVM_STATE_SIZE), (st.regs[1], 288), (st.regs[3], EVM_L1F_SIZE),
        ])),
    ),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS), r.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
))


# 11. mako_evm_state_reset_accts_tx
def _setup_reset_accts(st):
    aptr = z3.BitVec("rat_aptr", 64)
    alen = z3.BitVec("rat_alen", 64)
    st.sym_addrs = {"aptr": aptr, "alen": alen}
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), aptr, 8)
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_ACCTS_LEN), alen, 8)
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("accts", aptr, bv64(32 * EVM_AE_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_state_reset_accts_tx",
    setup=_setup_reset_accts,
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], EVM_STATE_SIZE, st.sym_addrs["aptr"], 32 * EVM_AE_SIZE),
        z3.ULE(st.sym_addrs["alen"], bv64(32)),
    ),
    loops=(LoopInvariant(
        label=".Lrat_loop",
        invariant=lambda e, st: z3.And(
            st.regs[1] == e.sym_addrs["aptr"],
            st.regs[2] == e.sym_addrs["alen"],
            z3.ULE(st.regs[3], e.sym_addrs["alen"]),
            z3.ULE(e.sym_addrs["alen"], bv64(32)),
        ),
        variant=lambda e, st: e.sym_addrs["alen"] - st.regs[3],
        havoc_regs=(3, 4, 5),
        havoc_mem=True,
    ),),
    postcond=lambda e, r: z3_true(),
))


# 12. mako_evm_state_reset_slots_tx
def _setup_reset_slots(st):
    sptr = z3.BitVec("rst_sptr", 64)
    slen = z3.BitVec("rst_slen", 64)
    st.sym_addrs = {"sptr": sptr, "slen": slen}
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_SLOTS_PTR), sptr, 8)
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_SLOTS_LEN), slen, 8)
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("slots", sptr, bv64(64 * EVM_SE_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_state_reset_slots_tx",
    setup=_setup_reset_slots,
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], EVM_STATE_SIZE, st.sym_addrs["sptr"], 64 * EVM_SE_SIZE),
        z3.ULE(st.sym_addrs["slen"], bv64(64)),
    ),
    loops=(LoopInvariant(
        label=".Lrst_loop",
        invariant=lambda e, st: z3.And(
            st.regs[1] == e.sym_addrs["sptr"],
            st.regs[2] == e.sym_addrs["slen"],
            z3.ULE(st.regs[3], e.sym_addrs["slen"]),
            z3.ULE(e.sym_addrs["slen"], bv64(64)),
        ),
        variant=lambda e, st: e.sym_addrs["slen"] - st.regs[3],
        havoc_regs=(3, 4, 5, 6, 7, 8),
        havoc_mem=True,
    ),),
    postcond=lambda e, r: z3_true(),
))

# 13. mako_evm_state_commit_tx
register_spec(ProofSpec(
    name="mako_evm_state_commit_tx",
    setup=lambda st: st.regions.append(
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
    ),
    precond=lambda st: _valid_ptr(st.regs[0], EVM_STATE_SIZE),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.And(
        r.mem.load(e.regs[0] + bv64(56), 8) == bv64(0),
        r.mem.load(e.regs[0] + bv64(80), 8) == bv64(0),
    ),
))

# 14. mako_evm_bloom_or_inplace
register_spec(ProofSpec(
    name="mako_evm_bloom_or_inplace",
    setup=lambda st: st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(256), writable=True),
        MemRegion("src", st.regs[1], bv64(256), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 256, st.regs[1], 256),
    loops=(LoopInvariant(
        label=".Lbo_loop",
        invariant=lambda e, st: z3.And(
            st.regs[0] == e.regs[0],
            st.regs[1] == e.regs[1],
            z3.ULE(st.regs[2], bv64(32)),
        ),
        variant=lambda e, st: bv64(32) - st.regs[2],
        havoc_regs=(2, 3, 4),
        havoc_mem=True,
    ),),
    postcond=lambda e, r: z3_true(),
))

# 15. mako_evm_is_l1_info_tx
register_spec(ProofSpec(
    name="mako_evm_is_l1_info_tx",
    setup=lambda st: st.regions.append(
        MemRegion("tx", st.regs[0], bv64(EVM_TXR_SIZE), writable=False),
    ),
    precond=lambda st: _valid_ptr(st.regs[0], EVM_TXR_SIZE),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(0), r.regs[0] == bv64(1)),
))


# 16. mako_evm_exec_pre_block
def _setup_pre_block(st):
    st_ptr = z3.BitVec("epb_st", 64)
    env_ptr = z3.BitVec("epb_env", 64)
    st.sym_addrs = {"st_ptr": st_ptr, "env_ptr": env_ptr}
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_H_STATE_PTR), st_ptr, 8)
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_H_ENV_PTR), env_ptr, 8)
    st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("breq", st.regs[1], bv64(EVM_BREQ_SIZE), writable=False),
        MemRegion("bres", st.regs[2], bv64(EVM_BRES_SIZE), writable=True),
        MemRegion("st", st_ptr, bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("env", env_ptr, bv64(EVM_ENV_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_evm_exec_pre_block",
    setup=_setup_pre_block,
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_HOST_SIZE), (st.regs[1], EVM_BREQ_SIZE),
        (st.regs[2], EVM_BRES_SIZE), (st.sym_addrs["st_ptr"], EVM_STATE_SIZE),
        (st.sym_addrs["env_ptr"], EVM_ENV_SIZE),
    ]),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(
            r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
            r.regs[0] == bv64(MAKO_ERR_INVALID), r.regs[0] == bv64(MAKO_ERR_FULL),
        ),
        z3.Implies(
            z3.And(
                r.regs[0] == bv64(MAKO_OK),
                e.mem.load(e.sym_addrs["env_ptr"] + bv64(EVM_ENV_NUMBER), 8) == bv64(0),
            ),
            z3.And(
                r.mem.load(e.regs[2] + bv64(EVM_BRES_BEACON_APPLIED), 8) == bv64(0),
                r.mem.load(e.regs[2] + bv64(EVM_BRES_EIP2935_APPLIED), 8) == bv64(0),
            ),
        ),
    ),
))


# 17. mako_evm_block_acct_tx
def _setup_block_acct(st):
    env_ptr = z3.BitVec("bat_env", 64)
    st.sym_addrs = {"env_ptr": env_ptr}
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_H_ENV_PTR), env_ptr, 8)
    st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=False),
        MemRegion("tx", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("rec", st.regs[2], bv64(EVM_TXO_SIZE), writable=False),
        MemRegion("bres", st.regs[3], bv64(EVM_BRES_SIZE), writable=True),
        MemRegion("l1", st.regs[4], bv64(EVM_L1F_SIZE), writable=False),
        MemRegion("env", env_ptr, bv64(EVM_ENV_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_evm_block_acct_tx",
    setup=_setup_block_acct,
    precond=lambda st: z3.And(
        _pairwise_disjoint([
            (st.regs[0], EVM_HOST_SIZE), (st.regs[1], EVM_TXR_SIZE),
            (st.regs[2], EVM_TXO_SIZE), (st.regs[3], EVM_BRES_SIZE),
            (st.sym_addrs["env_ptr"], EVM_ENV_SIZE),
        ]),
        z3.Or(st.regs[4] == bv64(0), _pairwise_disjoint([
            (st.regs[3], EVM_BRES_SIZE), (st.regs[4], EVM_L1F_SIZE),
        ])),
    ),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS)),
        z3.Implies(
            r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
            z3.And(
                r.mem.load(e.regs[3], 8, extra_conds=[r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS)])
                == e.mem.load(e.regs[3], 8),
                r.mem.load(
                    e.regs[3] + bv64(16), 8, extra_conds=[r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS)]
                ) == e.mem.load(e.regs[3] + bv64(16), 8),
                r.mem.load(
                    e.regs[3] + bv64(64), 8, extra_conds=[r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS)]
                ) == e.mem.load(e.regs[3] + bv64(64), 8),
            ),
        ),
    ),
))


# 18. mako_evm_exec_block_one_tx
def _setup_block_one_tx(st):
    st_ptr = z3.BitVec("bot_st", 64)
    env_ptr = z3.BitVec("bot_env", 64)
    st.sym_addrs = {"st_ptr": st_ptr, "env_ptr": env_ptr}
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_H_STATE_PTR), st_ptr, 8)
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_H_ENV_PTR), env_ptr, 8)
    st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("tx", st.regs[1], bv64(EVM_TXR_SIZE), writable=False),
        MemRegion("rec", st.regs[2], bv64(EVM_TXO_SIZE), writable=True),
        MemRegion("bres", st.regs[3], bv64(EVM_BRES_SIZE), writable=True),
        MemRegion("l1", st.regs[4], bv64(EVM_L1F_SIZE), writable=True),
        MemRegion("st", st_ptr, bv64(EVM_STATE_SIZE), writable=True),
        MemRegion("env", env_ptr, bv64(EVM_ENV_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_evm_exec_block_one_tx",
    setup=_setup_block_one_tx,
    precond=lambda st: z3.And(
        _pairwise_disjoint([
            (st.regs[0], EVM_HOST_SIZE), (st.regs[1], EVM_TXR_SIZE),
            (st.regs[2], EVM_TXO_SIZE), (st.regs[3], EVM_BRES_SIZE),
            (st.sym_addrs["st_ptr"], EVM_STATE_SIZE),
            (st.sym_addrs["env_ptr"], EVM_ENV_SIZE),
        ]),
        z3.Or(st.regs[4] == bv64(0), _pairwise_disjoint([
            (st.regs[0], EVM_HOST_SIZE), (st.regs[3], EVM_BRES_SIZE),
            (st.regs[4], EVM_L1F_SIZE),
        ])),
    ),
    call_handler=_sys_call_handler,
    postcond=lambda e, r: z3_true(),
))


# 19. mako_evm_exec_block
def _setup_exec_block(st):
    txs_ptr = z3.BitVec("eb_txs", 64)
    tx_cnt = z3.BitVec("eb_cnt", 64)
    recs_ptr = z3.BitVec("eb_recs", 64)
    l1_ptr = z3.BitVec("eb_l1", 64)
    st.sym_addrs = {"txs": txs_ptr, "cnt": tx_cnt, "recs": recs_ptr, "l1": l1_ptr}
    st.mem = st.mem.store(st.regs[1] + bv64(EVM_BREQ_TXS_PTR), txs_ptr, 8)
    st.mem = st.mem.store(st.regs[1] + bv64(EVM_BREQ_TX_COUNT), tx_cnt, 8)
    st.mem = st.mem.store(st.regs[1] + bv64(EVM_BREQ_RECEIPTS_PTR), recs_ptr, 8)
    st.mem = st.mem.store(st.regs[1] + bv64(EVM_BREQ_L1_FEE_OUT), l1_ptr, 8)
    st.regions.extend([
        MemRegion("host", st.regs[0], bv64(EVM_HOST_SIZE), writable=True),
        MemRegion("breq", st.regs[1], bv64(EVM_BREQ_SIZE), writable=False),
        MemRegion("bres", st.regs[2], bv64(EVM_BRES_SIZE), writable=True),
        MemRegion("txs", txs_ptr, bv64(16 * EVM_TXR_SIZE), writable=False),
        MemRegion("recs", recs_ptr, bv64(16 * EVM_TXO_SIZE), writable=True),
        MemRegion("l1", l1_ptr, bv64(EVM_L1F_SIZE), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_exec_block",
    setup=_setup_exec_block,
    precond=lambda st: z3.And(
        _pairwise_disjoint([
            (st.regs[0], EVM_HOST_SIZE), (st.regs[1], EVM_BREQ_SIZE),
            (st.regs[2], EVM_BRES_SIZE), (st.sym_addrs["txs"], 16 * EVM_TXR_SIZE),
            (st.sym_addrs["recs"], 16 * EVM_TXO_SIZE),
        ]),
        z3.ULE(st.sym_addrs["cnt"], bv64(16)),
        z3.Or(st.sym_addrs["l1"] == bv64(0), _pairwise_disjoint([
            (st.regs[2], EVM_BRES_SIZE), (st.sym_addrs["l1"], EVM_L1F_SIZE),
        ])),
    ),
    call_handler=_sys_call_handler,
    loops=(LoopInvariant(
        label=".Leb_loop",
        invariant=lambda e, st: z3.And(
            st.sp == e.sp - bv64(80),
            st.mem.load(st.sp, 8) == e.regs[29],
            st.mem.load(st.sp + bv64(8), 8) == e.regs[30],
            st.mem.load(st.sp + bv64(16), 8) == e.regs[19],
            st.mem.load(st.sp + bv64(24), 8) == e.regs[20],
            st.mem.load(st.sp + bv64(32), 8) == e.regs[21],
            st.mem.load(st.sp + bv64(40), 8) == e.regs[22],
            st.mem.load(st.sp + bv64(48), 8) == e.regs[23],
            st.mem.load(st.sp + bv64(56), 8) == e.regs[24],
            st.mem.load(st.sp + bv64(64), 8) == e.regs[25],
            st.mem.load(st.sp + bv64(72), 8) == e.regs[26],
            st.regs[19] == e.regs[0],
            st.regs[20] == e.regs[1],
            st.regs[21] == e.regs[2],
            st.regs[22] == e.sym_addrs["cnt"],
            st.regs[25] == e.sym_addrs["l1"],
            z3.ULE(st.regs[26], e.sym_addrs["cnt"]),
            z3.ULE(e.sym_addrs["cnt"], bv64(16)),
            st.regs[23] == e.sym_addrs["txs"] + st.regs[26] * bv64(EVM_TXR_SIZE),
            st.regs[24] == e.sym_addrs["recs"] + st.regs[26] * bv64(EVM_TXO_SIZE),
        ),
        variant=lambda e, st: e.sym_addrs["cnt"] - st.regs[26],
        havoc_regs=tuple(range(0, 27)) + (29, 30),
        havoc_mem=True,
        havoc_sp=True,
    ),),
    postcond=lambda e, r: z3_true(),
))
