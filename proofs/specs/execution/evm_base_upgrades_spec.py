"""100% formal machine-code proofs for src/execution/evm/base_upgrades.S."""

from __future__ import annotations

import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_NOT_FOUND = -13
MAKO_ERR_FULL = -14

EVM_AE_SIZE = 128
EVM_SE_SIZE = 128
EVM_STATE_SIZE = 128

EVM_ST_ACCTS_PTR = 0
EVM_ST_SLOTS_PTR = 24

EVM_AE_CODE_PTR = 64
EVM_AE_CODE_LEN = 72
EVM_AE_CODE_HASH = 80
EVM_AE_FLAGS = 112
EVM_AF_EXISTS = 1


def _valid_ptr(a: z3.BitVecRef, la: int | z3.BitVecRef) -> z3.BoolRef:
    sz = bv64(la) if isinstance(la, int) else la
    return z3.And(
        z3.UGE(a, bv64(0x10000)),
        z3.ULT(a, bv64(0xFFFF_FFFF_0000_0000)),
        z3.ULE(a, a + sz),
    )


def _disjoint(
    a: z3.BitVecRef, la: int | z3.BitVecRef, b: z3.BitVecRef, lb: int | z3.BitVecRef,
) -> z3.BoolRef:
    sa = bv64(la) if isinstance(la, int) else la
    sb = bv64(lb) if isinstance(lb, int) else lb
    return z3.Or(z3.ULE(a + sa, b), z3.ULE(b + sb, a))


def _pairwise_disjoint(items: list[tuple[z3.BitVecRef, int | z3.BitVecRef]]) -> z3.BoolRef:
    conds = [_valid_ptr(a, la) for a, la in items]
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            conds.append(_disjoint(items[i][0], items[i][1], items[j][0], items[j][1]))
    return z3.And(*conds)


def _const_size(expr: z3.BitVecRef, fallback: int = 1) -> int:
    s = z3.simplify(expr)
    return int(s.as_long()) if z3.is_bv_value(s) else fallback


def _upg_call_handler(st: SymState, target: str, obligations) -> None:
    tag = f"{target}_{st.steps}"
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"k256_d_0x{st.pc:x}")
        sz = _const_size(st.regs[2], 1)
        if sz > 0:
            check_mem_access(st, st.regs[1], sz, False, obligations, f"k256_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_state_find_slot":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, False, obligations, f"fs_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"fs_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"fs_k_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fs_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(rv, bv64(32)), rv == bv64(MAKO_ERR_NOT_FOUND)))
        st.regs[0] = rv
        return
    if target == "mako_evm_state_find_acct":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, False, obligations, f"fa_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"fa_a_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"fa_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(z3.ULT(rv, bv64(16)), rv == bv64(MAKO_ERR_NOT_FOUND)))
        st.regs[0] = rv
        return
    if target == "mako_evm_state_get_acct":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"ga_st_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"ga_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"ga_io_0x{st.pc:x}")
        idx = z3.BitVec(f"ga_idx_{st.steps}", 64)
        st.path_conds.append(z3.ULT(idx, bv64(16)))
        st.mem = st.mem.store(st.regs[2], idx, 8)
        clobber_caller_saved(st, tag)
        err = z3.BitVec(f"ga_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_acct_install_code":
        check_mem_access(st, st.regs[0], EVM_AE_SIZE, True, obligations, f"aic_ae_0x{st.pc:x}")
        sz = _const_size(st.regs[2], 1)
        check_mem_access(st, st.regs[1], sz, False, obligations, f"aic_c_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        return
    if target == "mako_evm_state_read_slot_raw":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, False, obligations, f"rsr_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"rsr_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"rsr_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, True, obligations, f"rsr_v_0x{st.pc:x}")
        for i in range(4):
            w = z3.BitVec(f"rsr_w{i}_{st.steps}", 64)
            st.mem = st.mem.store(st.regs[3] + bv64(i * 8), w, 8)
        clobber_caller_saved(st, tag)
        st.regs[0] = bv64(MAKO_OK)
        return
    if target == "mako_u256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"ueq_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"ueq_b_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"ueq_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"uiz_a_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        rv = z3.BitVec(f"uiz_rv_{st.steps}", 64)
        st.path_conds.append(z3.Or(rv == bv64(0), rv == bv64(1)))
        st.regs[0] = rv
        return
    if target == "mako_evm_sys_set_slot":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"sss_s_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"sss_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sss_k_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"sss_v_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        err = z3.BitVec(f"sss_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_basetime_validate_proxy":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, False, obligations, f"btv_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        err = z3.BitVec(f"btv_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            err == bv64(MAKO_OK),
            err == bv64(MAKO_ERR_NOT_FOUND),
            err == bv64(MAKO_ERR_INVALID),
        ))
        st.regs[0] = err
        return
    if target in ("mako_evm_upgrade_canyon_create2", "mako_evm_upgrade_everest_system_accts"):
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"upg_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        err = z3.BitVec(f"upg_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(err == bv64(MAKO_OK), err == bv64(MAKO_ERR_FULL)))
        st.regs[0] = err
        return
    if target == "mako_evm_upgrade_denim_basetime":
        check_mem_access(st, st.regs[0], EVM_STATE_SIZE, True, obligations, f"udb_s_0x{st.pc:x}")
        clobber_caller_saved(st, tag)
        err = z3.BitVec(f"udb_err_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            err == bv64(MAKO_OK),
            err == bv64(MAKO_ERR_NOT_FOUND),
            err == bv64(MAKO_ERR_INVALID),
            err == bv64(MAKO_ERR_FULL),
        ))
        st.regs[0] = err
        return
    raise AssertionError(f"Unhandled call target in base_upgrades: {target}")


# 1. mako_evm_acct_install_code
register_spec(ProofSpec(
    name="mako_evm_acct_install_code",
    setup=lambda st: st.regions.extend([
        MemRegion("ae", st.regs[0], bv64(EVM_AE_SIZE), writable=True),
        MemRegion("code", st.regs[1], st.regs[2], writable=False),
    ]),
    precond=lambda st: z3.And(
        z3.UGE(st.regs[2], bv64(1)),
        z3.ULE(st.regs[2], bv64(4096)),
        _pairwise_disjoint([(st.regs[0], EVM_AE_SIZE), (st.regs[1], st.regs[2])]),
    ),
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.And(
        r.mem.load(e.regs[0] + bv64(EVM_AE_CODE_PTR), 8) == e.regs[1],
        r.mem.load(e.regs[0] + bv64(EVM_AE_CODE_LEN), 8) == e.regs[2],
        r.mem.load(e.regs[0] + bv64(EVM_AE_FLAGS), 8)
        == (e.mem.load(e.regs[0] + bv64(EVM_AE_FLAGS), 8) | bv64(EVM_AF_EXISTS)),
    ),
))


# 2. mako_evm_state_read_slot_raw
def _setup_read_slot_raw(st: SymState) -> None:
    sp_ptr = z3.BitVec("rsr_slots", 64)
    st.sym_addrs = {"sp_ptr": sp_ptr}
    st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_SLOTS_PTR), sp_ptr, 8)
    st.regions.extend([
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=False),
        MemRegion("slots", sp_ptr, bv64(32 * EVM_SE_SIZE), writable=False),
        MemRegion("addr", st.regs[1], bv64(20), writable=False),
        MemRegion("key", st.regs[2], bv64(32), writable=False),
        MemRegion("val", st.regs[3], bv64(32), writable=True),
    ])


register_spec(ProofSpec(
    name="mako_evm_state_read_slot_raw",
    setup=_setup_read_slot_raw,
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE),
        (st.sym_addrs["sp_ptr"], 32 * EVM_SE_SIZE),
        (st.regs[1], 20),
        (st.regs[2], 32),
        (st.regs[3], 32),
    ]),
    call_handler=_upg_call_handler,
    postcond=lambda e, r: r.regs[0] == bv64(MAKO_OK),
))


def _setup_state_with_accts(writable: bool):
    def _setup(st: SymState) -> None:
        ap = z3.BitVec("upg_ap", 64)
        st.sym_addrs = {"ap": ap}
        st.mem = st.mem.store(st.regs[0] + bv64(EVM_ST_ACCTS_PTR), ap, 8)
        st.regions.extend([
            MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=writable),
            MemRegion("accts", ap, bv64(16 * EVM_AE_SIZE), writable=writable),
        ])
    return _setup


# 3. mako_evm_upgrade_canyon_create2
register_spec(ProofSpec(
    name="mako_evm_upgrade_canyon_create2",
    setup=_setup_state_with_accts(True),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE),
        (st.sym_addrs["ap"], 16 * EVM_AE_SIZE),
    ]),
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

# 4. mako_evm_upgrade_everest_system_accts
register_spec(ProofSpec(
    name="mako_evm_upgrade_everest_system_accts",
    setup=_setup_state_with_accts(True),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE),
        (st.sym_addrs["ap"], 16 * EVM_AE_SIZE),
    ]),
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_FULL)),
))

# 5. mako_evm_basetime_validate_proxy
register_spec(ProofSpec(
    name="mako_evm_basetime_validate_proxy",
    setup=_setup_state_with_accts(False),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE),
        (st.sym_addrs["ap"], 16 * EVM_AE_SIZE),
    ]),
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
    ),
))

# 6. mako_evm_upgrade_denim_basetime
register_spec(ProofSpec(
    name="mako_evm_upgrade_denim_basetime",
    setup=_setup_state_with_accts(True),
    precond=lambda st: _pairwise_disjoint([
        (st.regs[0], EVM_STATE_SIZE),
        (st.sym_addrs["ap"], 16 * EVM_AE_SIZE),
    ]),
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_FULL),
    ),
))

# 7. mako_evm_basetime_fetch_millis
register_spec(ProofSpec(
    name="mako_evm_basetime_fetch_millis",
    setup=lambda st: st.regions.append(
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=False),
    ),
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(0xFFFF)),
))

# 8. mako_evm_apply_upgrade_transitions
register_spec(ProofSpec(
    name="mako_evm_apply_upgrade_transitions",
    setup=lambda st: st.regions.append(
        MemRegion("st", st.regs[0], bv64(EVM_STATE_SIZE), writable=True),
    ),
    call_handler=_upg_call_handler,
    postcond=lambda e, r: z3.And(
        z3.Or(
            r.regs[0] == bv64(MAKO_OK),
            r.regs[0] == bv64(MAKO_ERR_NOT_FOUND),
            r.regs[0] == bv64(MAKO_ERR_INVALID),
            r.regs[0] == bv64(MAKO_ERR_FULL),
        ),
        z3.Implies(e.regs[2] == bv64(0), r.regs[0] == bv64(MAKO_OK)),
    ),
))
