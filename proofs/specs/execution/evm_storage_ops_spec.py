"""100% formal machine-code proofs for src/execution/evm/storage_ops.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
EVM_HVT_SIZE = 128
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


# --- 1. mako_evm_sstore_calc (exact EIP-2200 + EIP-2929 + EIP-3529 proof!) ---

def _setup_sstore_calc(st: SymState) -> None:
    st.regions.append(MemRegion("gas_out", st.regs[1], bv64(8), writable=True))
    st.regions.append(MemRegion("ref_out", st.regs[2], bv64(8), writable=True))


def _post_sstore_calc(e: SymState, r: SymState) -> z3.BoolRef:
    f = e.regs[0]
    orig_z = (f & bv64(1)) != bv64(0)
    curr_z = (f & bv64(2)) != bv64(0)
    new_z = (f & bv64(4)) != bv64(0)
    curr_eq_new = (f & bv64(8)) != bv64(0)
    orig_eq_curr = (f & bv64(16)) != bv64(0)
    orig_eq_new = (f & bv64(32)) != bv64(0)
    is_cold = (f & bv64(64)) != bv64(0)

    cold = z3.If(is_cold, bv64(2100), bv64(0))
    dirty_clr = z3.If(
        orig_z,
        bv64(0),
        z3.If(curr_z, bv64(-4800), z3.If(new_z, bv64(4800), bv64(0))),
    )
    dirty_rst = z3.If(orig_eq_new, z3.If(orig_z, bv64(19900), bv64(2800)), bv64(0))

    exp_gas = cold + z3.If(
        curr_eq_new,
        bv64(100),
        z3.If(
            orig_eq_curr,
            z3.If(orig_z, bv64(20000), bv64(2900)),
            bv64(100),
        ),
    )
    exp_ref = z3.If(
        curr_eq_new,
        bv64(0),
        z3.If(
            orig_eq_curr,
            z3.If(orig_z, bv64(0), z3.If(new_z, bv64(4800), bv64(0))),
            dirty_clr + dirty_rst,
        ),
    )
    return z3.And(
        load_le(r.mem, e.regs[1], 8) == exp_gas,
        load_le(r.mem, e.regs[2], 8) == exp_ref,
    )


register_spec(ProofSpec(
    name="mako_evm_sstore_calc",
    setup=_setup_sstore_calc,
    precond=lambda st: _disjoint(st.regs[1], 8, st.regs[2], 8),
    postcond=_post_sstore_calc,
))


# --- 2. mako_evm_sstore_flags ---

def _setup_sstore_flags(st: SymState) -> None:
    st.regions.extend([
        MemRegion("orig", st.regs[0], bv64(32), writable=False),
        MemRegion("curr", st.regs[1], bv64(32), writable=False),
        MemRegion("new_v", st.regs[2], bv64(32), writable=False),
    ])


def _storage_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_u256_is_zero":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"isz_0x{st.pc:x}")
        clobber_caller_saved(st, f"isz_{st.steps}")
        b = z3.BitVec(f"isz_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_u256_eq":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"eqa_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"eqb_0x{st.pc:x}")
        clobber_caller_saved(st, f"eq_{st.steps}")
        b = z3.BitVec(f"eq_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_evm_sstore_flags":
        check_mem_access(st, st.regs[0], 32, False, obligations, f"sf0_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"sf1_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 32, False, obligations, f"sf2_0x{st.pc:x}")
        clobber_caller_saved(st, f"sf_{st.steps}")
        return
    if target == "mako_evm_sstore_calc":
        check_mem_access(st, st.regs[1], 8, True, obligations, f"sc_g_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 8, True, obligations, f"sc_r_0x{st.pc:x}")
        clobber_caller_saved(st, f"sc_{st.steps}")
        return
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
    if target == "mako_evm_gas_refund":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"gr_0x{st.pc:x}")
        clobber_caller_saved(st, f"gr_{st.steps}")
        ret = z3.BitVec(f"gr_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OVERFLOW)))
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
    if target == "mako_keccak256":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"k256_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"k256_{st.steps}")
        return
    if target in ("mako_u256_from_be", "mako_u256_to_be"):
        check_mem_access(st, st.regs[0], 32, True, obligations, f"be_d_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"be_s_0x{st.pc:x}")
        clobber_caller_saved(st, f"be_{st.steps}")
        return
    if target == "mako_evm_log_pop_topics":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"lpt_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 128, True, obligations, f"lpt_b_0x{st.pc:x}")
        clobber_caller_saved(st, f"lpt_{st.steps}")
        ret = z3.BitVec(f"lpt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_STACK_UDF)))
        st.regs[0] = ret
        return
    if target.startswith("__indirect_"):
        clobber_caller_saved(st, f"hvt_{st.steps}")
        ret = z3.BitVec(f"hvt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_BOUNDS)))
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


register_spec(ProofSpec(
    name="mako_evm_sstore_flags",
    setup=_setup_sstore_flags,
    call_handler=_storage_call_handler,
    postcond=lambda e, r: z3.ULE(r.regs[0], bv64(127)),
))


# --- 3..7. KECCAK256, SLOAD, SSTORE, TLOAD/TSTORE, LOG0..LOG4 ---

def _setup_frame_hvt(st: SymState) -> None:
    frame = st.regs[0]
    hvt = z3.BitVec("st_hvt_0", 64)
    st.sym_addrs["hvt"] = hvt
    st.mem = st.mem.store(frame + bv64(EVM_F_HOST_VT), hvt, 8)
    st.regions.append(MemRegion("frame", frame, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("hvt", hvt, bv64(EVM_HVT_SIZE), writable=False))


def _pre_frame_hvt(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], EVM_FRAME_SIZE, st.sym_addrs["hvt"], EVM_HVT_SIZE)


def _post_storage_ret(e: SymState, r: SymState) -> z3.BoolRef:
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


for _fn_name in (
    "mako_evm_op_keccak256",
    "mako_evm_op_sload",
    "mako_evm_op_sstore",
    "mako_evm_exec_transient",
):
    register_spec(ProofSpec(
        name=_fn_name,
        setup=_setup_frame_hvt,
        precond=_pre_frame_hvt,
        call_handler=_storage_call_handler,
        postcond=_post_storage_ret,
    ))


def _setup_log_pop_topics(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("topics", st.regs[2], bv64(128), writable=True))

register_spec(ProofSpec(
    name="mako_evm_log_pop_topics",
    setup=_setup_log_pop_topics,
    precond=lambda st: z3.And(
        z3.ULE(st.regs[1], bv64(4)),
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[2], 128),
    ),
    call_handler=_storage_call_handler,
    loops=(
        LoopInvariant(
            label=".Llog_tloop",
            invariant=lambda e, st: z3.And(
                _saved_frame(e, st, 80, (19, 20, 21, 22)),
                st.regs[19] == e.regs[0],
                st.regs[20] == e.regs[1],
                st.regs[21] == e.regs[2],
                z3.ULE(st.regs[20], bv64(4)),
                z3.ULE(st.regs[22], st.regs[20]),
            ),
            variant=lambda e, st: st.regs[20] - st.regs[22],
            havoc_regs=(0, 1, 2, 3, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=lambda e, r: z3.Or(r.regs[0] == bv64(MAKO_OK), r.regs[0] == bv64(MAKO_ERR_STACK_UDF)),
))

register_spec(ProofSpec(
    name="mako_evm_op_log",
    stack_limit=256,
    setup=_setup_frame_hvt,
    precond=_pre_frame_hvt,
    call_handler=_storage_call_handler,
    postcond=_post_storage_ret,
))
