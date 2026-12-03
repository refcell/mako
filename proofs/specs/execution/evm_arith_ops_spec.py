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
EVM_STACK_BYTES = 32768
EVM_STACK_MAX = 1024
EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_GAS_REM = 48
EVM_F_STATUS = 192
EVM_GAS_VERYLOW = 3
EVM_STATUS_OUT_OF_GAS = 5
EVM_STATUS_STACK_UDF = 7


def _disjoint(a: z3.BitVecRef, al: int, b: z3.BitVecRef, bl: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + bv64(al), b), z3.ULE(b + bv64(bl), a))


def _u256_load(mem, base: z3.BitVecRef, conds: list) -> z3.BitVecRef:
    w0 = mem.load(base + bv64(0), 8, extra_conds=conds)
    w1 = mem.load(base + bv64(8), 8, extra_conds=conds)
    w2 = mem.load(base + bv64(16), 8, extra_conds=conds)
    w3 = mem.load(base + bv64(24), 8, extra_conds=conds)
    return z3.Concat(w3, w2, w1, w0)


def _setup_frame_stack(st: SymState) -> None:
    f = st.regs[0]
    sp_ptr = z3.BitVec("evm_stack_ptr", 64)
    s_len = z3.BitVec("evm_stack_len", 64)
    gas = z3.BitVec("evm_gas_rem", 64)
    st.sym_addrs["stack_ptr"] = sp_ptr
    st.sym_addrs["stack_len"] = s_len
    st.sym_addrs["gas_rem"] = gas
    st.regions.append(MemRegion("frame", f, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", sp_ptr, bv64(EVM_STACK_BYTES), writable=True))
    st.mem = (
        st.mem.store(f + bv64(EVM_F_STACK_PTR), sp_ptr, 8)
        .store(f + bv64(EVM_F_STACK_LEN), s_len, 8)
        .store(f + bv64(EVM_F_GAS_REM), gas, 8)
    )


def _pre_frame_stack(st: SymState) -> z3.BoolRef:
    f = st.regs[0]
    sp_ptr = st.sym_addrs["stack_ptr"]
    s_len = st.sym_addrs["stack_len"]
    return z3.And(
        z3.ULE(s_len, bv64(EVM_STACK_MAX)),
        _disjoint(f, EVM_FRAME_SIZE, sp_ptr, EVM_STACK_BYTES),
    )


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
    if target in (
        "mako_evm_exec_add_sub_inplace",
        "mako_evm_exec_bit_eq_inplace",
        "mako_evm_exec_un_inplace",
    ):
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"alu_0x{st.pc:x}")
        clobber_caller_saved(st, f"alu_{st.steps}")
        ret = z3.BitVec(f"alu_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(
            ret == bv64(MAKO_OK),
            ret == bv64(MAKO_ERR_OUT_OF_GAS),
            ret == bv64(MAKO_ERR_STACK_UDF),
            ret == bv64(MAKO_ERR_INVALID_OP),
        ))
        st.regs[0] = ret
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


def _post_add_sub(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    gas = e.sym_addrs["gas_rem"]
    slen = e.sym_addrs["stack_len"]
    sp_ptr = e.sym_addrs["stack_ptr"]
    valid_op = z3.Or(op == bv64(0x01), op == bv64(0x03))
    ok_gas = z3.UGE(gas, bv64(EVM_GAS_VERYLOW))
    ok_len = z3.And(z3.UGE(slen, bv64(2)), z3.ULE(slen, bv64(EVM_STACK_MAX)))
    ok_conds = [valid_op, ok_gas, ok_len]
    top_addr = sp_ptr + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    a = _u256_load(e.mem, top_addr, ok_conds)
    b = _u256_load(e.mem, sec_addr, ok_conds)
    exp = z3.If(op == bv64(0x01), a + b, a - b)
    got = _u256_load(r.mem, sec_addr, ok_conds)
    return z3.If(
        z3.Not(valid_op),
        r.regs[0] == bv64(MAKO_ERR_INVALID_OP),
        z3.If(
            z3.Not(ok_gas),
            z3.And(
                r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
                r.mem.load(f + bv64(EVM_F_STATUS), 8, extra_conds=r.path_conds)
                == bv64(EVM_STATUS_OUT_OF_GAS),
            ),
            z3.If(
                z3.Not(ok_len),
                z3.And(
                    r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
                    r.mem.load(f + bv64(EVM_F_STATUS), 8, extra_conds=r.path_conds)
                    == bv64(EVM_STATUS_STACK_UDF),
                ),
                z3.And(
                    r.regs[0] == bv64(MAKO_OK),
                    r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=r.path_conds)
                    == gas - bv64(EVM_GAS_VERYLOW),
                    r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=r.path_conds)
                    == slen - bv64(1),
                    got == exp,
                ),
            ),
        ),
    )


def _post_bit_eq(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    gas = e.sym_addrs["gas_rem"]
    slen = e.sym_addrs["stack_len"]
    sp_ptr = e.sym_addrs["stack_ptr"]
    valid_op = z3.Or(op == bv64(0x14), op == bv64(0x16), op == bv64(0x17), op == bv64(0x18))
    ok_gas = z3.UGE(gas, bv64(EVM_GAS_VERYLOW))
    ok_len = z3.And(z3.UGE(slen, bv64(2)), z3.ULE(slen, bv64(EVM_STACK_MAX)))
    ok_conds = [valid_op, ok_gas, ok_len]
    top_addr = sp_ptr + ((slen - bv64(1)) << 5)
    sec_addr = top_addr - bv64(32)
    a = _u256_load(e.mem, top_addr, ok_conds)
    b = _u256_load(e.mem, sec_addr, ok_conds)
    exp = z3.If(
        op == bv64(0x14),
        z3.If(a == b, z3.BitVecVal(1, 256), z3.BitVecVal(0, 256)),
        z3.If(op == bv64(0x16), a & b, z3.If(op == bv64(0x17), a | b, a ^ b)),
    )
    got = _u256_load(r.mem, sec_addr, ok_conds)
    return z3.If(
        z3.Not(valid_op),
        r.regs[0] == bv64(MAKO_ERR_INVALID_OP),
        z3.If(
            z3.Not(ok_gas),
            r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
            z3.If(
                z3.Not(ok_len),
                r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
                z3.And(
                    r.regs[0] == bv64(MAKO_OK),
                    r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=r.path_conds)
                    == gas - bv64(EVM_GAS_VERYLOW),
                    r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=r.path_conds)
                    == slen - bv64(1),
                    got == exp,
                ),
            ),
        ),
    )


def _post_un(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    op = e.regs[1]
    gas = e.sym_addrs["gas_rem"]
    slen = e.sym_addrs["stack_len"]
    sp_ptr = e.sym_addrs["stack_ptr"]
    valid_op = z3.Or(op == bv64(0x15), op == bv64(0x19))
    ok_gas = z3.UGE(gas, bv64(EVM_GAS_VERYLOW))
    ok_len = z3.And(z3.UGE(slen, bv64(1)), z3.ULE(slen, bv64(EVM_STACK_MAX)))
    ok_conds = [valid_op, ok_gas, ok_len]
    top_addr = sp_ptr + ((slen - bv64(1)) << 5)
    a = _u256_load(e.mem, top_addr, ok_conds)
    exp = z3.If(
        op == bv64(0x15),
        z3.If(a == z3.BitVecVal(0, 256), z3.BitVecVal(1, 256), z3.BitVecVal(0, 256)),
        ~a,
    )
    got = _u256_load(r.mem, top_addr, ok_conds)
    return z3.If(
        z3.Not(valid_op),
        r.regs[0] == bv64(MAKO_ERR_INVALID_OP),
        z3.If(
            z3.Not(ok_gas),
            r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
            z3.If(
                z3.Not(ok_len),
                r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
                z3.And(
                    r.regs[0] == bv64(MAKO_OK),
                    r.mem.load(f + bv64(EVM_F_GAS_REM), 8, extra_conds=r.path_conds)
                    == gas - bv64(EVM_GAS_VERYLOW),
                    r.mem.load(f + bv64(EVM_F_STACK_LEN), 8, extra_conds=r.path_conds) == slen,
                    got == exp,
                ),
            ),
        ),
    )

register_spec(ProofSpec(
    name="mako_evm_exec_add_sub_inplace",
    setup=_setup_frame_stack,
    precond=_pre_frame_stack,
    postcond=_post_add_sub,
))
register_spec(ProofSpec(
    name="mako_evm_exec_bit_eq_inplace",
    setup=_setup_frame_stack,
    precond=_pre_frame_stack,
    postcond=_post_bit_eq,
))
register_spec(ProofSpec(
    name="mako_evm_exec_un_inplace",
    setup=_setup_frame_stack,
    precond=_pre_frame_stack,
    postcond=_post_un,
))
