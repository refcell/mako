"""100% formal machine-code proofs for src/execution/evm/interpreter.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
EVM_F_GAS_REM = 48
EVM_F_CODE_PTR = 72
EVM_F_CODE_LEN = 80
EVM_F_PC = 96
EVM_F_STATUS = 192

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_STACK_OVF = -8
MAKO_ERR_STACK_UDF = -9
MAKO_ERR_INVALID_OP = -10


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs_saved: Tuple[int, ...]
) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(frame)
    eqs = [
        st.sp == sp_f,
        st.regs[29] == sp_f,
        load_le(st.mem, sp_f + bv64(0), 8) == e.regs[29],
        load_le(st.mem, sp_f + bv64(8), 8) == e.regs[30],
    ]
    for idx, reg in enumerate(regs_saved):
        eqs.append(load_le(st.mem, sp_f + bv64(16 + idx * 8), 8) == e.regs[reg])
    return z3.And(*eqs)


def _setup_frame(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True))


# --- 1. mako_evm_frame_halt_on_err ---

def _post_halt_on_err(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    old_st = load_le(e.mem, frame + bv64(EVM_F_STATUS), 8)
    new_st = load_le(r.mem, frame + bv64(EVM_F_STATUS), 8)
    return z3.And(
        load_le(r.mem, frame + bv64(EVM_F_GAS_REM), 8) == bv64(0),
        new_st == z3.If(old_st == bv64(0), bv64(9), old_st),
    )


register_spec(ProofSpec(
    name="mako_evm_frame_halt_on_err",
    setup=_setup_frame,
    postcond=_post_halt_on_err,
))

register_spec(ProofSpec(
    name="mako_evm_fetch_op",
    setup=lambda st: st.regions.append(
        MemRegion("code", st.regs[0], st.regs[1] + bv64(1), writable=False)
    ),
    precond=lambda st: z3.ULT(st.regs[1], bv64(-1)),
    postcond=lambda e, r: z3.And(
        r.regs[0] == z3.ZeroExt(56, load_le(e.mem, e.regs[0] + e.regs[1], 1)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- Shared call handler for interpreter dispatchers & loop ---

_DISPATCH_TARGETS = {
    "mako_evm_exec_arith_01_07",
    "mako_evm_exec_mod3_08_09",
    "mako_evm_exec_exp_sext_0a_0b",
    "mako_evm_exec_cmp_10_15",
    "mako_evm_exec_bit_16_1a",
    "mako_evm_exec_shift_1b_1e",
    "mako_evm_op_keccak256",
    "mako_evm_exec_env_meta",
    "mako_evm_exec_ext_acct",
    "mako_evm_op_calldataload",
    "mako_evm_op_data_copy",
    "mako_evm_op_extcodecopy",
    "mako_evm_op_returndatacopy",
    "mako_evm_op_blockhash",
    "mako_evm_exec_block_41_48",
    "mako_evm_exec_blob_49_4a",
    "mako_evm_op_mload",
    "mako_evm_op_mstore",
    "mako_evm_op_mstore8",
    "mako_evm_op_mcopy",
    "mako_evm_op_sload",
    "mako_evm_op_sstore",
    "mako_evm_op_jump",
    "mako_evm_exec_transient",
    "mako_evm_exec_ctrl_50_5f",
    "mako_evm_exec_stack_60_9f",
    "mako_evm_op_log",
    "mako_evm_op_call",
    "mako_evm_op_create",
    "mako_evm_op_halt",
    "mako_evm_op_selfdestruct",
    "mako_evm_step_op_env",
    "mako_evm_step_op_lo",
    "mako_evm_step_op_50_5f",
    "mako_evm_step_op_hi",
    "mako_evm_step",
}


def _interp_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target in _DISPATCH_TARGETS:
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"op_f_0x{st.pc:x}")
        clobber_caller_saved(st, f"op_{st.steps}")
        ret = z3.BitVec(f"op_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_OVERFLOW),
                ret == bv64(MAKO_ERR_BOUNDS),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_STACK_OVF),
                ret == bv64(MAKO_ERR_STACK_UDF),
                ret == bv64(MAKO_ERR_INVALID_OP),
            )
        )
        st.regs[0] = ret
        return
    if target in (
        "mako_evm_frame_set_pc",
        "mako_evm_frame_set_halt",
        "mako_evm_frame_halt_on_err",
    ):
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fm_0x{st.pc:x}")
        clobber_caller_saved(st, f"fm_{st.steps}")
        return
    if target == "mako_evm_frame_fail":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"ff_0x{st.pc:x}")
        err = st.regs[2]
        clobber_caller_saved(st, f"ff_{st.steps}")
        st.regs[0] = err
        return
    if target == "mako_evm_fetch_op":
        check_mem_access(st, st.regs[0] + st.regs[1], 1, False, obligations, f"fop_0x{st.pc:x}")
        clobber_caller_saved(st, f"fop_{st.steps}")
        op = z3.BitVec(f"fop_b_{st.steps}", 64)
        st.path_conds.append(z3.ULE(op, bv64(255)))
        st.regs[0] = op
        return
    if target in (
        "mako_evm_fast_push_op",
        "mako_evm_fast_stack_op",
        "mako_evm_fast_alu_op",
        "mako_evm_fast_unary_op",
        "mako_evm_fast_jump_op",
        "mako_evm_fast_lo",
        "mako_evm_fast_hi",
        "mako_evm_fast_stop_op",
        "mako_evm_fast_halt_mem_op",
    ):
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"fop_f_0x{st.pc:x}")
        clobber_caller_saved(st, f"fast_{st.steps}")
        hit = z3.BitVec(f"fast_h_{st.steps}", 64)
        st.path_conds.append(z3.Or(hit == bv64(0), hit == bv64(1)))
        st.regs[0] = hit
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_step_ret(e: SymState, r: SymState) -> z3.BoolRef:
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


# --- 2..5. mako_evm_step_op_{env, lo, 50_5f, hi} ---

for _fn_name in (
    "mako_evm_step_op_env",
    "mako_evm_step_op_lo",
    "mako_evm_step_op_50_5f",
    "mako_evm_step_op_hi",
):
    register_spec(ProofSpec(
        name=_fn_name,
        setup=_setup_frame,
        call_handler=_interp_call_handler,
        postcond=_post_step_ret,
    ))


# --- 6. mako_evm_step ---

def _setup_step(st: SymState) -> None:
    frame = st.regs[0]
    code_ptr = z3.BitVec("step_code_ptr", 64)
    code_len = z3.BitVec("step_code_len", 64)
    st.sym_addrs["code_ptr"] = code_ptr
    st.sym_addrs["code_len"] = code_len
    st.mem = (
        st.mem.store(frame + bv64(EVM_F_CODE_PTR), code_ptr, 8)
        .store(frame + bv64(EVM_F_CODE_LEN), code_len, 8)
    )
    st.regions.append(MemRegion("frame", frame, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("code", code_ptr, code_len, writable=False))


def _pre_step(st: SymState) -> z3.BoolRef:
    frame = st.regs[0]
    code_ptr = st.sym_addrs["code_ptr"]
    code_len = st.sym_addrs["code_len"]
    return z3.Or(
        z3.ULE(frame + bv64(EVM_FRAME_SIZE), code_ptr),
        z3.ULE(code_ptr + code_len, frame),
    )


register_spec(ProofSpec(
    name="mako_evm_step",
    setup=_setup_step,
    precond=_pre_step,
    call_handler=_interp_call_handler,
    postcond=_post_step_ret,
))


# --- 7. mako_evm_run (total termination proven via strictly decreasing max_steps!) ---

register_spec(ProofSpec(
    name="mako_evm_run",
    setup=_setup_step,
    precond=_pre_step,
    call_handler=_interp_call_handler,
    loops=(
        LoopInvariant(
            label=".Lrun_loop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 48, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                z3.ULE(st.regs[20], e.regs[1]),
                st.regs[21] == e.sym_addrs["code_ptr"],
                st.regs[22] == e.sym_addrs["code_len"],
            ),
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_step_ret,
))
