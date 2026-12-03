"""100% formal machine-code proofs for src/execution/evm/control_ops.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
EVM_F_GAS_REM = 48
EVM_F_PC = 96
EVM_F_OUT_OFF = 136
EVM_F_OUT_LEN = 144
EVM_F_STATUS = 192

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_STACK_OVF = -8
MAKO_ERR_STACK_UDF = -9
MAKO_ERR_INVALID_OP = -10


def _disjoint(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef,
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


def _setup_frame(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True))


# --- 1..3. Frame leaf helpers ---

register_spec(ProofSpec(
    name="mako_evm_frame_fail",
    setup=_setup_frame,
    postcond=lambda e, r: z3.And(
        r.regs[0] == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(EVM_F_GAS_REM), 8) == bv64(0),
        load_le(r.mem, e.regs[0] + bv64(EVM_F_STATUS), 8) == e.regs[1],
    ),
))

register_spec(ProofSpec(
    name="mako_evm_frame_set_pc",
    setup=_setup_frame,
    postcond=lambda e, r: load_le(r.mem, e.regs[0] + bv64(EVM_F_PC), 8) == e.regs[1],
))

register_spec(ProofSpec(
    name="mako_evm_frame_set_halt",
    setup=_setup_frame,
    postcond=lambda e, r: z3.And(
        load_le(r.mem, e.regs[0] + bv64(EVM_F_OUT_OFF), 8) == e.regs[1],
        load_le(r.mem, e.regs[0] + bv64(EVM_F_OUT_LEN), 8) == e.regs[2],
        load_le(r.mem, e.regs[0] + bv64(EVM_F_STATUS), 8) == e.regs[3],
    ),
))


# --- 4. mako_evm_copy_padded ---

def _setup_copy_padded(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[4], writable=True))
    st.regions.append(MemRegion("src", st.regs[1], st.regs[2], writable=False))
    st.sym_addrs["dst0"] = st.regs[0]
    st.sym_addrs["src0"] = st.regs[1]
    st.sym_addrs["srclen0"] = st.regs[2]
    st.sym_addrs["srcoff0"] = st.regs[3]
    st.sym_addrs["copylen0"] = st.regs[4]


def _pre_copy_padded(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], st.regs[4], st.regs[1], st.regs[2])


def _cpad_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    dst0, src0 = st.sym_addrs["dst0"], st.sym_addrs["src0"]
    srclen0, srcoff0, copylen0 = (
        st.sym_addrs["srclen0"], st.sym_addrs["srcoff0"], st.sym_addrs["copylen0"],
    )
    avail = z3.If(z3.ULT(srcoff0, srclen0), srclen0 - srcoff0, bv64(0))
    n_copy = z3.If(z3.ULT(avail, copylen0), avail, copylen0)
    if target == "mako_bytes_copy":
        obligations.append((
            f"cpad_copy_exact_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    st.regs[0] == dst0,
                    st.regs[1] == src0 + srcoff0,
                    st.regs[2] == n_copy,
                    z3.ULT(srcoff0, srclen0),
                    z3.ULE(n_copy, srclen0 - srcoff0),
                    z3.ULE(n_copy, copylen0),
                ),
            ),
        ))
        clobber_caller_saved(st, f"bcpy_{st.steps}")
        return
    if target == "mako_bytes_zero":
        obligations.append((
            f"cpad_zero_exact_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    st.regs[0] == dst0 + n_copy,
                    st.regs[1] == copylen0 - n_copy,
                    z3.ULE(n_copy, copylen0),
                ),
            ),
        ))
        clobber_caller_saved(st, f"bzero_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_evm_copy_padded",
    setup=_setup_copy_padded,
    precond=_pre_copy_padded,
    call_handler=_cpad_call_handler,
))


# --- 5..9. Control-flow opcode handlers ---

def _ctrl_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_evm_frame_fail":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"ffail_0x{st.pc:x}")
        err = st.regs[2]
        clobber_caller_saved(st, f"ffail_{st.steps}")
        st.regs[0] = err
        return
    if target in ("mako_evm_frame_set_pc", "mako_evm_frame_set_halt"):
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fset_0x{st.pc:x}")
        clobber_caller_saved(st, f"fset_{st.steps}")
        return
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
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"p64_0x{st.pc:x}")
        clobber_caller_saved(st, f"p64_{st.steps}")
        ret = z3.BitVec(f"p64_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_OVF)))
        st.regs[0] = ret
        return
    if target == "mako_evm_stack_discard":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"dsc_0x{st.pc:x}")
        clobber_caller_saved(st, f"dsc_{st.steps}")
        ret = z3.BitVec(f"dsc_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_UDF)))
        st.regs[0] = ret
        return
    if target in ("mako_evm_stack_dup", "mako_evm_stack_swap", "mako_evm_op_push_n"):
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"stk_0x{st.pc:x}")
        clobber_caller_saved(st, f"stk_{st.steps}")
        ret = z3.BitVec(f"stk_ret_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_STACK_OVF),
                ret == bv64(MAKO_ERR_STACK_UDF),
            )
        )
        st.regs[0] = ret
        return
    if target == "mako_evm_copy_padded":
        dst, copy_len = st.regs[0], st.regs[4]
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        be_lo = st.sp + bv64(48)
        obligations.append((
            f"cpad_dst_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    z3.UGE(dst, be_lo),
                    z3.ULE(copy_len, bv64(32)),
                    z3.ULE(dst - be_lo, bv64(32) - copy_len),
                ),
            ),
        ))
        clobber_caller_saved(st, f"cpad_{st.steps}")
        return
    if target == "mako_u256_from_be":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fbe_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fbe_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"fbe_{st.steps}")
        return
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"isz_0x{st.pc:x}")
        clobber_caller_saved(st, f"isz_{st.steps}")
        res = z3.BitVec(f"isz_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
        return
    if target == "mako_evm_is_valid_jumpdest":
        clobber_caller_saved(st, f"jd_v_{st.steps}")
        res = z3.BitVec(f"jd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(res == bv64(0), res == bv64(1)))
        st.regs[0] = res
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
    raise AssertionError(f"unexpected call target {target}")


def _post_ctrl_ret(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
        r.regs[0] == bv64(MAKO_ERR_STACK_OVF),
        r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
        r.regs[0] == bv64(MAKO_ERR_INVALID_OP),
    )


for _fn_name in (
    "mako_evm_op_push_n",
    "mako_evm_op_jump",
    "mako_evm_exec_ctrl_50_5f",
    "mako_evm_exec_stack_60_9f",
    "mako_evm_op_halt",
):
    register_spec(ProofSpec(
        name=_fn_name,
        setup=_setup_frame,
        call_handler=_ctrl_call_handler,
        postcond=_post_ctrl_ret,
    ))
