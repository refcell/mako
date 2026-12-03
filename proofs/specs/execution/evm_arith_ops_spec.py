"""100% formal machine-code proofs for src/execution/evm/arith_ops.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access
from spec_api import ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
MAKO_OK = 0
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_STACK_OVF = -8
MAKO_ERR_STACK_UDF = -9
MAKO_ERR_INVALID_OP = -10


def _setup_frame(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True))


def _arith_ops_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_evm_gas_charge":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"gchg_0x{st.pc:x}")
        clobber_caller_saved(st, f"gchg_{st.steps}")
        ret = z3.BitVec(f"gchg_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OUT_OF_GAS)))
        st.regs[0] = ret
        return
    if target == "mako_evm_stack_pop":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"pop_f_0x{st.pc:x}")
        out = st.regs[1]
        check_mem_access(st, out, 32, True, obligations, f"pop_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"pop_{st.steps}")
        ret = z3.BitVec(f"pop_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_UDF)))
        for off in (0, 8, 16, 24):
            st.mem = st.mem.store(out + bv64(off), z3.BitVec(f"pop_w{off}_{st.steps}", 64), 8)
        st.regs[0] = ret
        return
    if target == "mako_evm_stack_push":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"psh_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"psh_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"psh_{st.steps}")
        ret = z3.BitVec(f"psh_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_OVF)))
        st.regs[0] = ret
        return
    if target == "mako_evm_stack_push_u64":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"psh64_0x{st.pc:x}")
        clobber_caller_saved(st, f"psh64_{st.steps}")
        ret = z3.BitVec(f"psh64_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_OVF)))
        st.regs[0] = ret
        return
    if target in (
        "mako_u256_add", "mako_u256_sub", "mako_u256_mul",
        "mako_u256_and", "mako_u256_or", "mako_u256_xor",
        "mako_evm_u256_exp",
    ):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"tri_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"tri_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"tri_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"tri_{st.steps}")
        return
    if target in ("mako_evm_u256_divmod", "mako_evm_u256_sdivmod"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"dm_q_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, True, obligations, f"dm_r_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"dm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"dm_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"dm_{st.steps}")
        return
    if target in ("mako_evm_u256_addmod", "mako_evm_u256_mulmod"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"qm_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"qm_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"qm_b_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"qm_m_0x{st.pc:x}")
        clobber_caller_saved(st, f"qm_{st.steps}")
        return
    if target in (
        "mako_evm_u256_signextend",
        "mako_u256_shl", "mako_u256_shr", "mako_u256_sar",
    ):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"sh_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sh_x_0x{st.pc:x}")
        clobber_caller_saved(st, f"sh_{st.steps}")
        return
    if target == "mako_u256_not":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"not_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"not_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"not_{st.steps}")
        return
    if target in ("mako_u256_cmp", "mako_u256_slt", "mako_u256_sgt", "mako_u256_eq"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"cmp_a_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"cmp_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"cmp_{st.steps}")
        return
    if target in ("mako_u256_is_zero", "mako_evm_u256_byte"):
        check_mem_access(st, st.regs[0], 32, False, obligations, f"un_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"un_{st.steps}")
        return
    if target == "mako_evm_u256_clz":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"clz_a_0x{st.pc:x}")
        clobber_caller_saved(st, f"clz_{st.steps}")
        res = z3.BitVec(f"clz_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(res, bv64(256)))
        st.regs[0] = res
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_op_ret(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
        r.regs[0] == bv64(MAKO_ERR_STACK_OVF),
        r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
        r.regs[0] == bv64(MAKO_ERR_INVALID_OP),
    )


for _fn_name in (
    "mako_evm_exec_arith_01_07",
    "mako_evm_exec_mod3_08_09",
    "mako_evm_exec_exp_sext_0a_0b",
    "mako_evm_exec_cmp_10_15",
    "mako_evm_exec_bit_16_1a",
    "mako_evm_exec_shift_1b_1e",
):
    register_spec(ProofSpec(
        name=_fn_name,
        setup=_setup_frame,
        call_handler=_arith_ops_call_handler,
        postcond=_post_op_ret,
    ))
