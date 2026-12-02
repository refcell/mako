"""100% formal machine-code proofs for src/execution/evm/memory.S."""

from typing import List, Tuple
import z3

from aarch64_sem import (
    BV64,
    BV8,
    MemRegion,
    SymMem,
    SymState,
    bv64,
    check_mem_access,
    load_le,
)
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
EVM_STACK_MAX = 1024
EVM_STACK_BYTES = 32768

EVM_STATUS_OUT_OF_GAS = 5
EVM_STATUS_MEM_OOB = 12

EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_MEM_PTR = 16
EVM_F_MEM_LEN = 24
EVM_F_MEM_CAP = 32
EVM_F_MEM_GAS = 40
EVM_F_GAS_REM = 48
EVM_F_STATUS = 192

MAKO_OK = 0
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7


def _disjoint(
    p1: z3.BitVecRef, sz1: z3.BitVecRef, p2: z3.BitVecRef, sz2: z3.BitVecRef,
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + sz1, p2), z3.ULE(p2 + sz2, p1))


# --- 1. mako_evm_mem_cost ---

def _setup_mem_cost(st: SymState) -> None:
    st.regions.append(MemRegion("cost_out", st.regs[1], bv64(8), writable=True))


def _post_mem_cost(e: SymState, r: SymState) -> z3.BoolRef:
    w = e.regs[0]
    ovf = z3.UGE(w, bv64(1 << 32))
    # When w < 2^32, w*w < 2^64 and (w*w >> 9) + 3*w < 2^56 (exact, zero overflow).
    expected = z3.LShR(w * w, bv64(9)) + (w * bv64(3))
    return z3.If(
        ovf,
        z3.And(r.regs[0] == bv64(MAKO_ERR_OVERFLOW), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, e.regs[1], 8) == expected,
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_mem_cost",
    setup=_setup_mem_cost,
    postcond=_post_mem_cost,
))


def _setup_store8(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(1), writable=True))


register_spec(ProofSpec(
    name="mako_evm_mem_store8",
    setup=_setup_store8,
    postcond=lambda e, r: load_le(r.mem, e.regs[0], 1) == z3.Extract(7, 0, e.regs[1]),
))


# --- 2. mako_evm_mem_zero32 ---

def _setup_zero32(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[1], writable=True))
    st.sym_addrs["k_idx"] = z3.BitVec("zero32_k", 64)


def _pre_zero32(st: SymState) -> z3.BoolRef:
    return (st.regs[1] & bv64(31)) == bv64(0)


def _inv_zero32(e: SymState, st: SymState) -> z3.BoolRef:
    k = e.sym_addrs["k_idx"]
    return z3.And(
        st.regs[0] == e.regs[0],
        st.regs[1] == e.regs[1],
        (st.regs[2] & bv64(31)) == bv64(0),
        z3.ULE(st.regs[2], e.regs[1]),
        z3.Implies(
            z3.ULT(k, st.regs[2]),
            load_le(st.mem, e.regs[0] + k, 1) == z3.BitVecVal(0, 8),
        ),
    )


def _post_zero32(e: SymState, r: SymState) -> z3.BoolRef:
    k = e.sym_addrs["k_idx"]
    return z3.Implies(
        z3.ULT(k, e.regs[1]),
        load_le(r.mem, e.regs[0] + k, 1) == z3.BitVecVal(0, 8),
    )


register_spec(ProofSpec(
    name="mako_evm_mem_zero32",
    setup=_setup_zero32,
    precond=_pre_zero32,
    loops=(
        LoopInvariant(
            label=".Lzero32_loop",
            invariant=_inv_zero32,
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3),
            havoc_mem=True,
        ),
    ),
    postcond=_post_zero32,
))


# --- 3. mako_evm_mem_copy_bytes (overlap-safe memmove) ---

def _setup_copy_bytes(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], st.regs[2], writable=True))
    st.regions.append(MemRegion("src", st.regs[1], st.regs[2], writable=False))
    st.sym_addrs["k_idx"] = z3.BitVec("mcpy_k", 64)


def _inv_copy_fwd(e: SymState, st: SymState) -> z3.BoolRef:
    dst, src, n = e.regs[0], e.regs[1], e.regs[2]
    k = e.sym_addrs["k_idx"]
    return z3.And(
        st.regs[0] == dst,
        st.regs[1] == src,
        st.regs[2] == n,
        z3.ULT(dst, src),
        z3.ULE(st.regs[3], n),
        z3.Implies(
            z3.ULT(k, st.regs[3]),
            load_le(st.mem, dst + k, 1) == load_le(e.mem, src + k, 1),
        ),
        z3.Implies(
            z3.And(z3.UGE(k, st.regs[3]), z3.ULT(k, n)),
            load_le(st.mem, src + k, 1) == load_le(e.mem, src + k, 1),
        ),
    )


def _inv_copy_bwd(e: SymState, st: SymState) -> z3.BoolRef:
    dst, src, n = e.regs[0], e.regs[1], e.regs[2]
    k = e.sym_addrs["k_idx"]
    return z3.And(
        st.regs[0] == dst,
        st.regs[1] == src,
        st.regs[2] == n,
        z3.UGT(dst, src),
        z3.ULE(st.regs[3], n),
        z3.Implies(
            z3.And(z3.UGE(k, st.regs[3]), z3.ULT(k, n)),
            load_le(st.mem, dst + k, 1) == load_le(e.mem, src + k, 1),
        ),
        z3.Implies(
            z3.ULT(k, st.regs[3]),
            load_le(st.mem, src + k, 1) == load_le(e.mem, src + k, 1),
        ),
    )


def _post_copy_bytes(e: SymState, r: SymState) -> z3.BoolRef:
    dst, src, n = e.regs[0], e.regs[1], e.regs[2]
    k = e.sym_addrs["k_idx"]
    return z3.Implies(
        z3.ULT(k, n),
        load_le(r.mem, dst + k, 1) == load_le(e.mem, src + k, 1),
    )


register_spec(ProofSpec(
    name="mako_evm_mem_copy_bytes",
    setup=_setup_copy_bytes,
    loops=(
        LoopInvariant(
            label=".Lmcpy_fwd_loop",
            invariant=_inv_copy_fwd,
            variant=lambda e, st: e.regs[2] - st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
        LoopInvariant(
            label=".Lmcpy_bwd_loop",
            invariant=_inv_copy_bwd,
            variant=lambda e, st: st.regs[3],
            havoc_regs=(3, 4),
            havoc_mem=True,
        ),
    ),
    postcond=_post_copy_bytes,
))


# --- 4. mako_evm_mem_expand ---

def _setup_mem_expand(st: SymState) -> None:
    frame = st.regs[0]
    m_ptr = z3.BitVec("mem_ptr_0", 64)
    m_len = z3.BitVec("mem_len_0", 64)
    m_cap = z3.BitVec("mem_cap_0", 64)
    m_gas = z3.BitVec("mem_gas_0", 64)
    g_rem = z3.BitVec("gas_rem_0", 64)
    st.sym_addrs.update({
        "mem_ptr": m_ptr, "mem_len": m_len, "mem_cap": m_cap,
        "mem_gas": m_gas, "gas_rem": g_rem,
    })
    st.mem = (
        st.mem.store(frame + bv64(EVM_F_MEM_PTR), m_ptr, 8)
        .store(frame + bv64(EVM_F_MEM_LEN), m_len, 8)
        .store(frame + bv64(EVM_F_MEM_CAP), m_cap, 8)
        .store(frame + bv64(EVM_F_MEM_GAS), m_gas, 8)
        .store(frame + bv64(EVM_F_GAS_REM), g_rem, 8)
    )
    st.regions.append(MemRegion("frame", frame, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("arena", m_ptr, m_cap, writable=True))


def _pre_mem_expand(st: SymState) -> z3.BoolRef:
    frame = st.regs[0]
    m_ptr = st.sym_addrs["mem_ptr"]
    m_len = st.sym_addrs["mem_len"]
    m_cap = st.sym_addrs["mem_cap"]
    return z3.And(
        (m_len & bv64(31)) == bv64(0),
        (m_cap & bv64(31)) == bv64(0),
        z3.ULE(m_len, m_cap),
        _disjoint(frame, bv64(EVM_FRAME_SIZE), m_ptr, m_cap),
    )


def _mem_expand_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_evm_mem_cost":
        w = st.regs[0]
        out_ptr = st.regs[1]
        check_mem_access(st, out_ptr, 8, True, obligations, f"mcost_out_0x{st.pc:x}")
        clobber_caller_saved(st, f"mcost_{st.steps}")
        # Abstract verified postcondition of mako_evm_mem_cost.
        ret = z3.BitVec(f"mcost_ret_{st.steps}", 64)
        cost_val = z3.BitVec(f"mcost_val_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OVERFLOW)))
        st.regs[0] = ret
        st.mem = st.mem.store(out_ptr, cost_val, 8)
        return
    if target == "mako_evm_mem_zero32":
        dst = st.regs[0]
        nbytes = st.regs[1]
        # Verify alignment and arena bounds of zeroed slice [old_len, new_len).
        m_ptr = st.sym_addrs["mem_ptr"]
        m_cap = st.sym_addrs["mem_cap"]
        obligations.append((
            f"zero32_bounds_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    (nbytes & bv64(31)) == bv64(0),
                    z3.UGE(dst, m_ptr),
                    z3.ULE(nbytes, m_cap),
                    z3.ULE(dst - m_ptr, m_cap - nbytes),
                ),
            ),
        ))
        clobber_caller_saved(st, f"zero32_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_mem_expand(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    off, sz = e.regs[1], e.regs[2]
    m_len = e.sym_addrs["mem_len"]
    m_cap = e.sym_addrs["mem_cap"]
    g_rem = e.sym_addrs["gas_rem"]
    end = off + sz
    add_ovf = z3.ULT(end, off)
    round_ovf = z3.ULT(end + bv64(31), end)
    new_len = (end + bv64(31)) & bv64(~31)
    noop = z3.Or(sz == bv64(0), z3.And(z3.Not(add_ovf), z3.ULE(end, m_len)))
    new_gas_rem = load_le(r.mem, frame + bv64(EVM_F_GAS_REM), 8)
    new_mem_len = load_le(r.mem, frame + bv64(EVM_F_MEM_LEN), 8)
    status = load_le(r.mem, frame + bv64(EVM_F_STATUS), 8)
    return z3.If(
        noop,
        z3.And(r.regs[0] == bv64(MAKO_OK), r.mem.eq_mem(e.mem)),
        z3.If(
            z3.Or(add_ovf, round_ovf),
            z3.And(
                r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
                new_gas_rem == bv64(0),
                status == bv64(EVM_STATUS_OUT_OF_GAS),
            ),
            z3.Or(
                z3.And(
                    r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
                    new_gas_rem == bv64(0),
                    status == bv64(EVM_STATUS_OUT_OF_GAS),
                ),
                z3.And(
                    r.regs[0] == bv64(MAKO_ERR_BOUNDS),
                    z3.UGT(new_len, m_cap),
                    status == bv64(EVM_STATUS_MEM_OOB),
                ),
                z3.And(
                    r.regs[0] == bv64(MAKO_OK),
                    z3.ULE(new_len, m_cap),
                    new_mem_len == new_len,
                    z3.ULE(new_gas_rem, g_rem),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_mem_expand",
    setup=_setup_mem_expand,
    precond=_pre_mem_expand,
    call_handler=_mem_expand_call_handler,
    postcond=_post_mem_expand,
))


# --- 5..8. mako_evm_op_{mload, mstore, mstore8, mcopy} ---

def _setup_mem_op(st: SymState) -> None:
    frame = st.regs[0]
    m_ptr = z3.BitVec("op_mem_ptr", 64)
    m_len = z3.BitVec("op_mem_len", 64)
    m_cap = z3.BitVec("op_mem_cap", 64)
    st.sym_addrs.update({"mem_ptr": m_ptr, "mem_len": m_len, "mem_cap": m_cap})
    st.mem = (
        st.mem.store(frame + bv64(EVM_F_MEM_PTR), m_ptr, 8)
        .store(frame + bv64(EVM_F_MEM_LEN), m_len, 8)
        .store(frame + bv64(EVM_F_MEM_CAP), m_cap, 8)
    )
    st.regions.append(MemRegion("frame", frame, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("arena", m_ptr, m_cap, writable=True))


def _pre_mem_op(st: SymState) -> z3.BoolRef:
    frame = st.regs[0]
    m_ptr = st.sym_addrs["mem_ptr"]
    m_len = st.sym_addrs["mem_len"]
    m_cap = st.sym_addrs["mem_cap"]
    return z3.And(
        (m_len & bv64(31)) == bv64(0),
        (m_cap & bv64(31)) == bv64(0),
        z3.ULE(m_len, m_cap),
        _disjoint(frame, bv64(EVM_FRAME_SIZE), m_ptr, m_cap),
    )


def _mem_op_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    m_ptr = st.sym_addrs["mem_ptr"]
    m_cap = st.sym_addrs["mem_cap"]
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
        check_mem_access(st, out, 32, True, obligations, f"pop_out_0x{st.pc:x}")
        clobber_caller_saved(st, f"pop_{st.steps}")
        ret = z3.BitVec(f"pop_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(-9)))
        for off in (0, 8, 16, 24):
            st.mem = st.mem.store(out + bv64(off), z3.BitVec(f"pop_w{off}_{st.steps}", 64), 8)
        st.regs[0] = ret
        return
    if target == "mako_evm_stack_push":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"push_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"push_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"push_{st.steps}")
        ret = z3.BitVec(f"push_ret_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(-8)))
        st.regs[0] = ret
        return
    if target == "mako_evm_mem_expand":
        frame, off, sz = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, frame, EVM_FRAME_SIZE, True, obligations, f"mexp_f_0x{st.pc:x}")
        clobber_caller_saved(st, f"mexp_{st.steps}")
        ret = z3.BitVec(f"mexp_ret_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
                ret == bv64(MAKO_ERR_BOUNDS),
            )
        )
        # Verified postcondition of mako_evm_mem_expand when returning MAKO_OK:
        # offset + size does not wrap and lies within [0, mem_cap].
        st.path_conds.append(
            z3.Implies(
                z3.And(ret == bv64(MAKO_OK), sz != bv64(0)),
                z3.And(
                    z3.ULE(off, off + sz),
                    z3.ULE(off + sz, m_cap),
                ),
            )
        )
        st.regs[0] = ret
        return
    if target == "mako_u256_from_be":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"fbe_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"fbe_src_0x{st.pc:x}")
        dst = st.regs[0]
        clobber_caller_saved(st, f"fbe_{st.steps}")
        for off in (0, 8, 16, 24):
            st.mem = st.mem.store(dst + bv64(off), z3.BitVec(f"fbe_w{off}_{st.steps}", 64), 8)
        return
    if target == "mako_u256_to_be":
        check_mem_access(st, st.regs[0], 32, True, obligations, f"tbe_dst_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 32, False, obligations, f"tbe_src_0x{st.pc:x}")
        clobber_caller_saved(st, f"tbe_{st.steps}")
        return
    if target == "mako_evm_mem_store8":
        check_mem_access(st, st.regs[0], 1, True, obligations, f"s8_dst_0x{st.pc:x}")
        clobber_caller_saved(st, f"s8_{st.steps}")
        return
    if target == "mako_evm_mem_copy_bytes":
        dst, src, n = st.regs[0], st.regs[1], st.regs[2]
        obligations.append((
            f"mcpy_bounds_0x{st.pc:x}",
            z3.Implies(
                pcond,
                z3.And(
                    z3.UGE(dst, m_ptr),
                    z3.UGE(src, m_ptr),
                    z3.ULE(n, m_cap),
                    z3.ULE(dst - m_ptr, m_cap - n),
                    z3.ULE(src - m_ptr, m_cap - n),
                ),
            ),
        ))
        clobber_caller_saved(st, f"mcpy_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


def _post_mem_op_status(e: SymState, r: SymState) -> z3.BoolRef:
    return z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(-8),
        r.regs[0] == bv64(-9),
    )


for _op_name in (
    "mako_evm_op_mload",
    "mako_evm_op_mstore",
    "mako_evm_op_mstore8",
    "mako_evm_op_mcopy",
):
    register_spec(ProofSpec(
        name=_op_name,
        setup=_setup_mem_op,
        precond=_pre_mem_op,
        call_handler=_mem_op_call_handler,
        postcond=_post_mem_op_status,
    ))
