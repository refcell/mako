"""100% formal machine-code proofs for src/execution/evm/env_ops.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
EVM_ENV_SIZE = 224
EVM_HVT_SIZE = 128

EVM_F_HOST_VT = 152
EVM_F_ENV_PTR = 280

MAKO_OK = 0
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_STACK_OVF = -8
MAKO_ERR_STACK_UDF = -9
MAKO_ERR_INVALID_OP = -10


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


def _setup_frame_addr(st: SymState, w_addr: bool) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("addr", st.regs[1], bv64(20), writable=w_addr))


def _setup_frame_env_hvt(st: SymState) -> None:
    frame = st.regs[0]
    env_ptr = z3.BitVec("env_ptr_0", 64)
    hvt_ptr = z3.BitVec("hvt_ptr_0", 64)
    st.sym_addrs["env_ptr"] = env_ptr
    st.sym_addrs["hvt_ptr"] = hvt_ptr
    st.mem = (
        st.mem.store(frame + bv64(EVM_F_ENV_PTR), env_ptr, 8)
        .store(frame + bv64(EVM_F_HOST_VT), hvt_ptr, 8)
    )
    st.regions.append(MemRegion("frame", frame, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("env", env_ptr, bv64(EVM_ENV_SIZE), writable=False))
    st.regions.append(MemRegion("hvt", hvt_ptr, bv64(EVM_HVT_SIZE), writable=False))


def _pre_frame_env_hvt(st: SymState) -> z3.BoolRef:
    frame = st.regs[0]
    env_ptr = st.sym_addrs["env_ptr"]
    hvt_ptr = st.sym_addrs["hvt_ptr"]
    return z3.And(
        _disjoint(frame, EVM_FRAME_SIZE, env_ptr, EVM_ENV_SIZE),
        _disjoint(frame, EVM_FRAME_SIZE, hvt_ptr, EVM_HVT_SIZE),
    )


def _env_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_evm_frame_fail":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"ff_0x{st.pc:x}")
        err = st.regs[2]
        clobber_caller_saved(st, f"ff_{st.steps}")
        st.regs[0] = err
        return
    if target == "mako_evm_gas_charge":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"gc_0x{st.pc:x}")
        clobber_caller_saved(st, f"gc_{st.steps}")
        ret = z3.BitVec(f"gc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OUT_OF_GAS)))
        st.regs[0] = ret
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
    if target == "mako_evm_stack_push":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"psh_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"psh_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"psh_{st.steps}")
        ret = z3.BitVec(f"psh_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_OVF)))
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
    if target == "mako_addr_to_b256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"a2b_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"a2b_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"a2b_{st.steps}")
        return
    if target == "mako_addr_from_b256":
        check_mem_access(st, st.regs[0], 20, True, obligations, f"b2a_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"b2a_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"b2a_{st.steps}")
        return
    if target in ("mako_u256_from_be", "mako_u256_to_be"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"be_d_0x{st.pc:x}")
        clobber_caller_saved(st, f"be_{st.steps}")
        return
    if target in ("mako_evm_copy_padded", "mako_bytes_copy"):
        clobber_caller_saved(st, f"cp_{st.steps}")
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
    if target.startswith("__indirect_"):
        clobber_caller_saved(st, f"hvt_{st.steps}")
        ret = z3.BitVec(f"hvt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_BOUNDS)))
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_env_ret(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
        r.regs[0] == bv64(MAKO_ERR_STACK_OVF),
        r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
        r.regs[0] == bv64(MAKO_ERR_INVALID_OP),
    )


register_spec(ProofSpec(
    name="mako_evm_push_addr20",
    setup=lambda st: _setup_frame_addr(st, w_addr=False),
    call_handler=_env_call_handler,
    postcond=_post_env_ret,
))

register_spec(ProofSpec(
    name="mako_evm_pop_addr20",
    setup=lambda st: _setup_frame_addr(st, w_addr=True),
    call_handler=_env_call_handler,
    postcond=_post_env_ret,
))

for _fn_name in (
    "mako_evm_exec_env_meta",
    "mako_evm_op_calldataload",
    "mako_evm_op_data_copy",
    "mako_evm_op_returndatacopy",
    "mako_evm_exec_ext_acct",
    "mako_evm_op_extcodecopy",
    "mako_evm_op_blockhash",
    "mako_evm_exec_block_41_48",
    "mako_evm_exec_blob_49_4a",
):
    register_spec(ProofSpec(
        name=_fn_name,
        setup=_setup_frame_env_hvt,
        precond=_pre_frame_env_hvt,
        call_handler=_env_call_handler,
        postcond=_post_env_ret,
    ))
