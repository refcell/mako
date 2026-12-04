"""100% formal machine-code proofs for src/execution/evm/call_ops.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
EVM_HVT_SIZE = 128
EVM_CALL_RESULT_SIZE = 64
EVM_F_GAS_REM = 48
EVM_F_RD_LEN = 128
EVM_F_HOST_VT = 152

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_STACK_OVF = -8
MAKO_ERR_STACK_UDF = -9
MAKO_ERR_INVALID_OP = -10


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


def _setup_frame_only(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True))


# --- 1..2. mako_evm_frame_add_gas, mako_evm_frame_set_rd_len ---

register_spec(ProofSpec(
    name="mako_evm_frame_add_gas",
    setup=_setup_frame_only,
    postcond=lambda e, r: load_le(r.mem, e.regs[0] + bv64(EVM_F_GAS_REM), 8)
    == load_le(e.mem, e.regs[0] + bv64(EVM_F_GAS_REM), 8) + e.regs[1],
))

register_spec(ProofSpec(
    name="mako_evm_frame_set_rd_len",
    setup=_setup_frame_only,
    postcond=lambda e, r: load_le(r.mem, e.regs[0] + bv64(EVM_F_RD_LEN), 8) == e.regs[1],
))


# --- 3. mako_evm_validate_deployed_code (EIP-170 + EIP-3541) ---

def _setup_vdc(st: SymState) -> None:
    st.regions.append(MemRegion("code", st.regs[0], st.regs[1], writable=False))


def _post_vdc(e: SymState, r: SymState) -> z3.BoolRef:
    code, length = e.regs[0], e.regs[1]
    too_big = z3.UGT(length, bv64(24576))
    is_ef = z3.And(
        length != bv64(0),
        load_le(e.mem, code, 1) == z3.BitVecVal(0xEF, 8),
    )
    expected = z3.If(
        too_big,
        bv64(MAKO_ERR_BOUNDS),
        z3.If(is_ef, bv64(MAKO_ERR_INVALID), bv64(MAKO_OK)),
    )
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_validate_deployed_code",
    setup=_setup_vdc,
    postcond=_post_vdc,
))


# --- 4. mako_evm_call_gas_extra (exact EIP-2929 + EIP-161 formula) ---

def _post_call_gas_extra(e: SymState, r: SymState) -> z3.BoolRef:
    kind, cold, has_val, empty = e.regs[0], e.regs[1], e.regs[2], e.regs[3]
    access = z3.If(cold != bv64(0), bv64(2600), bv64(100))
    can_val = z3.And(z3.ULE(kind, bv64(1)), has_val != bv64(0))
    val_cost = z3.If(can_val, bv64(9000), bv64(0))
    new_cost = z3.If(
        z3.And(kind == bv64(0), has_val != bv64(0), empty != bv64(0)),
        bv64(25000),
        bv64(0),
    )
    return z3.And(r.regs[0] == access + val_cost + new_cost, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_call_gas_extra",
    postcond=_post_call_gas_extra,
))


# --- Shared call handler for call_ops.S ---

def _call_ops_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_rlp_encode_addr":
        check_mem_access(st, st.regs[0], 21, True, obligations, f"rlpa_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"rlpa_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"rlpa_{st.steps}")
        st.regs[0] = bv64(21)
        return
    if target == "mako_rlp_encode_u64":
        check_mem_access(st, st.regs[0], 9, True, obligations, f"rlpu_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"rlpu_{st.steps}")
        n = z3.BitVec(f"rlpu_n_{st.steps}", 64)
        st.path_conds.append(z3.And(z3.UGE(n, bv64(1)), z3.ULE(n, bv64(9))))
        st.regs[0] = n
        return
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"k256_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"k256_{st.steps}")
        return
    if target == "mako_addr_from_b256":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"a2b_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"a2b_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"a2b_{st.steps}")
        return
    if target == "mako_bytes_copy":
        clobber_caller_saved(st, f"bcpy_{st.steps}")
        return
    if target == "mako_evm_frame_fail":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"ff_0x{st.pc:x}")
        err = st.regs[2]
        clobber_caller_saved(st, f"ff_{st.steps}")
        st.regs[0] = err
        return
    if target in ("mako_evm_frame_add_gas", "mako_evm_frame_set_rd_len", "mako_evm_frame_set_halt"):
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fmut_0x{st.pc:x}")
        clobber_caller_saved(st, f"fmut_{st.steps}")
        return
    if target == "mako_evm_gas_charge":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"gc_0x{st.pc:x}")
        clobber_caller_saved(st, f"gc_{st.steps}")
        ret = z3.BitVec(f"gc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OUT_OF_GAS)))
        st.regs[0] = ret
        return
    if target == "mako_evm_gas_refund":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"gr_0x{st.pc:x}")
        clobber_caller_saved(st, f"gr_{st.steps}")
        ret = z3.BitVec(f"gr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OVERFLOW)))
        st.regs[0] = ret
        return
    if target in ("mako_evm_gas_call_cap", "mako_evm_call_gas_extra"):
        clobber_caller_saved(st, f"gcalc_{st.steps}")
        return
    if target == "mako_evm_stack_pop":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"pop_f_0x{st.pc:x}")
        out = st.regs[1]
        check_mem_access(st, out, 32, True, obligations, f"pop_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"pop_{st.steps}")
        ret = z3.BitVec(f"pop_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_UDF)))
        for off in (0, 8, 16, 24):
            st.mem = st.mem.store(out + bv64(off), z3.BitVec(f"pop_w{off}_{st.steps}", 64), 8)
        st.regs[0] = ret
        return
    if target == "mako_evm_stack_push_u64":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"p64_0x{st.pc:x}")
        clobber_caller_saved(st, f"p64_{st.steps}")
        ret = z3.BitVec(f"p64_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_OVF)))
        st.regs[0] = ret
        return
    if target == "mako_evm_push_addr20":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"pa_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"pa_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"pa_{st.steps}")
        ret = z3.BitVec(f"pa_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_OVF)))
        st.regs[0] = ret
        return
    if target == "mako_evm_pop_addr20":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"poa_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, True, obligations, f"poa_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"poa_{st.steps}")
        ret = z3.BitVec(f"poa_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_UDF)))
        st.regs[0] = ret
        return
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"isz_0x{st.pc:x}")
        clobber_caller_saved(st, f"isz_{st.steps}")
        b = z3.BitVec(f"isz_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_evm_mem_expand":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"mexp_0x{st.pc:x}")
        clobber_caller_saved(st, f"mexp_{st.steps}")
        ret = z3.BitVec(f"mexp_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_BOUNDS),
            )
        )
        st.regs[0] = ret
        return
    if target == "mako_evm_pop_mem_slice":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"pms_f_0x{st.pc:x}")
        off_p, sz_p = st.regs[1], st.regs[2]
        check_mem_access(st, off_p, 8, True, obligations, f"pms_o_0x{st.pc:x}")
        check_mem_access(st, sz_p, 8, True, obligations, f"pms_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"pms_{st.steps}")
        ret = z3.BitVec(f"pms_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(MAKO_ERR_STACK_UDF),
            )
        )
        st.mem = (
            st.mem.store(off_p, z3.BitVec(f"pms_off_{st.steps}", 64), 8)
            .store(sz_p, z3.BitVec(f"pms_sz_{st.steps}", 64), 8)
        )
        st.regs[0] = ret
        return
    if target == "mako_evm_call_prepare":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"cpr_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"cpr_p_0x{st.pc:x}")
        meta = st.regs[3]
        check_mem_access(st, meta, 40, True, obligations, f"cpr_m_0x{st.pc:x}")
        clobber_caller_saved(st, f"cpr_{st.steps}")
        ret = z3.BitVec(f"cpr_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(MAKO_ERR_STACK_UDF),
                ret == bv64(MAKO_ERR_INVALID_OP),
            )
        )
        for off in (0, 8, 16, 24, 32):
            st.mem = st.mem.store(meta + bv64(off), z3.BitVec(f"cpr_m{off}_{st.steps}", 64), 8)
        st.regs[0] = ret
        return
    if target == "mako_evm_create_charge_init":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"cci_f_0x{st.pc:x}")
        clobber_caller_saved(st, f"cci_{st.steps}")
        ret = z3.BitVec(f"cci_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OUT_OF_GAS)))
        st.regs[0] = ret
        return
    if target == "mako_evm_create_pop_args":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"cpa_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 96, True, obligations, f"cpa_p_0x{st.pc:x}")
        sl = st.regs[3]
        check_mem_access(st, sl, 16, True, obligations, f"cpa_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"cpa_{st.steps}")
        ret = z3.BitVec(f"cpa_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(MAKO_ERR_STACK_UDF),
            )
        )
        st.mem = (
            st.mem.store(sl, z3.BitVec(f"cpa_off_{st.steps}", 64), 8)
            .store(sl + bv64(8), z3.BitVec(f"cpa_sz_{st.steps}", 64), 8)
        )
        st.regs[0] = ret
        return
    if target == "mako_evm_call_fill_params":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, False, obligations, f"cfp_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 128, True, obligations, f"cfp_p_0x{st.pc:x}")
        clobber_caller_saved(st, f"cfp_{st.steps}")
        return
    if target == "mako_evm_eip7702_parse":
        check_mem_access(st, st.regs[2], 20, True, obligations, f"e7702_0x{st.pc:x}")
        clobber_caller_saved(st, f"e7702_{st.steps}")
        b = z3.BitVec(f"e7702_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_evm_call_charge_target":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"cct_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"cct_t_0x{st.pc:x}")
        clobber_caller_saved(st, f"cct_{st.steps}")
        ret = z3.BitVec(f"cct_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_BOUNDS),
            )
        )
        st.regs[0] = ret
        return
    if target in ("mako_evm_call_finish", "mako_evm_create_finish"):
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fin_f_0x{st.pc:x}")
        check_mem_access(
            st, st.regs[1], EVM_CALL_RESULT_SIZE, False, obligations, f"fin_r_0x{st.pc:x}"
        )
        clobber_caller_saved(st, f"fin_{st.steps}")
        ret = z3.BitVec(f"fin_ret_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_OVERFLOW),
                ret == bv64(MAKO_ERR_STACK_OVF),
            )
        )
        st.regs[0] = ret
        return
    if target.startswith("__indirect_"):
        clobber_caller_saved(st, f"hvt_{st.steps}")
        ret = z3.BitVec(f"hvt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_BOUNDS)))
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 5..6. mako_evm_create_addr, mako_evm_create2_addr ---

register_spec(ProofSpec(
    name="mako_evm_create_addr",
    setup=lambda st: st.regions.extend([
        MemRegion("sender", st.regs[0], bv64(20), writable=False),
        MemRegion("out", st.regs[2], bv64(20), writable=True),
    ]),
    call_handler=_call_ops_handler,
))

register_spec(ProofSpec(
    name="mako_evm_create2_addr",
    setup=lambda st: st.regions.extend([
        MemRegion("sender", st.regs[0], bv64(20), writable=False),
        MemRegion("salt", st.regs[1], bv64(32), writable=False),
        MemRegion("init_hash", st.regs[2], bv64(32), writable=False),
        MemRegion("out", st.regs[3], bv64(20), writable=True),
    ]),
    call_handler=_call_ops_handler,
))


# --- 7..11. call_finish, create_finish, pop_mem_slice, op_call, op_create, op_selfdestruct ---

def _setup_frame_hvt(st: SymState) -> None:
    frame = st.regs[0]
    hvt = z3.BitVec("cl_hvt_0", 64)
    st.sym_addrs["hvt"] = hvt
    st.mem = st.mem.store(frame + bv64(EVM_F_HOST_VT), hvt, 8)
    st.regions.append(MemRegion("frame", frame, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("hvt", hvt, bv64(EVM_HVT_SIZE), writable=False))


def _pre_frame_hvt(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], EVM_FRAME_SIZE, st.sym_addrs["hvt"], EVM_HVT_SIZE)


def _post_call_ret(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_OVERFLOW),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
        r.regs[0] == bv64(MAKO_ERR_STACK_OVF),
        r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
        r.regs[0] == bv64(MAKO_ERR_INVALID_OP),
    )


register_spec(ProofSpec(
    name="mako_evm_call_finish",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("res", st.regs[1], bv64(EVM_CALL_RESULT_SIZE), writable=False),
    ]),
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

register_spec(ProofSpec(
    name="mako_evm_create_finish",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("res", st.regs[1], bv64(EVM_CALL_RESULT_SIZE), writable=False),
    ]),
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

register_spec(ProofSpec(
    name="mako_evm_pop_mem_slice",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("off_out", st.regs[1], bv64(8), writable=True),
        MemRegion("sz_out", st.regs[2], bv64(8), writable=True),
    ]),
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

def _setup_cct(st: SymState) -> None:
    _setup_frame_hvt(st)
    st.regions.append(MemRegion("target", st.regs[2], bv64(20), writable=False))


register_spec(ProofSpec(
    name="mako_evm_call_charge_target",
    setup=_setup_cct,
    precond=lambda st: z3.And(
        _pre_frame_hvt(st),
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[2], 20),
        _disjoint(st.sym_addrs["hvt"], EVM_HVT_SIZE, st.regs[2], 20),
    ),
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

register_spec(ProofSpec(
    name="mako_evm_op_call",
    stack_limit=416,
    setup=_setup_frame_hvt,
    precond=_pre_frame_hvt,
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

register_spec(ProofSpec(
    name="mako_evm_call_prepare",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("params", st.regs[2], bv64(128), writable=True),
        MemRegion("meta", st.regs[3], bv64(40), writable=True),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[2], 128),
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[3], 40),
        _disjoint(st.regs[2], 128, st.regs[3], 40),
    ),
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

register_spec(ProofSpec(
    name="mako_evm_create_charge_init",
    setup=_setup_frame_only,
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

register_spec(ProofSpec(
    name="mako_evm_create_pop_args",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("params", st.regs[2], bv64(112), writable=True),
        MemRegion("slice", st.regs[3], bv64(16), writable=True),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[2], 112),
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[3], 16),
        _disjoint(st.regs[2], 112, st.regs[3], 16),
    ),
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

register_spec(ProofSpec(
    name="mako_evm_call_fill_params",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=False),
        MemRegion("params", st.regs[1], bv64(128), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[1], 128),
))

register_spec(ProofSpec(
    name="mako_evm_op_create",
    stack_limit=256,
    setup=_setup_frame_hvt,
    precond=_pre_frame_hvt,
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))

register_spec(ProofSpec(
    name="mako_evm_op_selfdestruct",
    setup=_setup_frame_hvt,
    precond=_pre_frame_hvt,
    call_handler=_call_ops_handler,
    postcond=_post_call_ret,
))
