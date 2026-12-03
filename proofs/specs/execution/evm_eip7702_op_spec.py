"""100% formal machine-code proofs for src/execution/evm/eip7702_op.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec

EVM_FRAME_SIZE = 304
EVM_HVT_SIZE = 128
EVM_ACCT_INFO_SIZE = 80
EVM_TXG_SIZE = 64
EVM_DEP_SIZE = 112
EVM_F_HOST_VT = 152

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_BOUNDS = -4
MAKO_ERR_OUT_OF_GAS = -7


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


# --- 1. mako_evm_eip7702_parse ---

def _setup_7702_parse(st: SymState) -> None:
    st.regions.append(MemRegion("code", st.regs[0], st.regs[1], writable=False))
    st.regions.append(MemRegion("out", st.regs[2], bv64(20), writable=True))


def _post_7702_parse(e: SymState, r: SymState) -> z3.BoolRef:
    code, clen, out = e.regs[0], e.regs[1], e.regs[2]
    is_desig = z3.And(
        clen == bv64(23),
        load_le(e.mem, code + bv64(0), 1) == z3.BitVecVal(0xEF, 8),
        load_le(e.mem, code + bv64(1), 1) == z3.BitVecVal(0x01, 8),
        load_le(e.mem, code + bv64(2), 1) == z3.BitVecVal(0x00, 8),
    )
    return z3.If(
        is_desig,
        z3.And(
            r.regs[0] == bv64(1),
            load_le(r.mem, out + bv64(0), 8) == load_le(e.mem, code + bv64(3), 8),
            load_le(r.mem, out + bv64(8), 8) == load_le(e.mem, code + bv64(11), 8),
            load_le(r.mem, out + bv64(16), 4) == load_le(e.mem, code + bv64(19), 4),
        ),
        z3.And(r.regs[0] == bv64(0), r.mem.eq_mem(e.mem)),
    )


register_spec(ProofSpec(
    name="mako_evm_eip7702_parse",
    setup=_setup_7702_parse,
    precond=lambda st: z3.Or(
        z3.ULE(st.regs[0] + st.regs[1], st.regs[2]),
        z3.ULE(st.regs[2] + bv64(20), st.regs[0]),
    ),
    postcond=_post_7702_parse,
))


# --- 2. mako_evm_eip7702_encode ---

def _post_7702_encode(e: SymState, r: SymState) -> z3.BoolRef:
    tgt, out = e.regs[0], e.regs[1]
    w0 = load_le(e.mem, tgt + bv64(0), 8)
    w1 = load_le(e.mem, tgt + bv64(8), 8)
    w2 = z3.ZeroExt(32, load_le(e.mem, tgt + bv64(16), 4))
    is_zero = (w0 | w1 | w2) == bv64(0)
    return z3.If(
        is_zero,
        z3.And(r.regs[0] == bv64(0), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == bv64(23),
            load_le(r.mem, out + bv64(0), 1) == z3.BitVecVal(0xEF, 8),
            load_le(r.mem, out + bv64(1), 1) == z3.BitVecVal(0x01, 8),
            load_le(r.mem, out + bv64(2), 1) == z3.BitVecVal(0x00, 8),
            load_le(r.mem, out + bv64(3), 8) == w0,
            load_le(r.mem, out + bv64(11), 8) == w1,
            load_le(r.mem, out + bv64(19), 4) == load_le(e.mem, tgt + bv64(16), 4),
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_eip7702_encode",
    setup=lambda st: st.regions.extend([
        MemRegion("target", st.regs[0], bv64(20), writable=False),
        MemRegion("out23", st.regs[1], bv64(23), writable=True),
    ]),
    precond=lambda st: _disjoint(st.regs[0], 20, st.regs[1], 23),
    postcond=_post_7702_encode,
))


# --- 3. mako_evm_op_validate_deposit ---

def _post_validate_deposit(e: SymState, r: SymState) -> z3.BoolRef:
    spec, tx_type, is_sys = e.regs[0], e.regs[1], e.regs[2]
    bad = z3.And(
        tx_type == bv64(0x7E),
        is_sys != bv64(0),
        z3.UGE(spec, bv64(1)),
    )
    return z3.And(
        r.regs[0] == z3.If(bad, bv64(MAKO_ERR_INVALID), bv64(MAKO_OK)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(
    name="mako_evm_op_validate_deposit",
    postcond=_post_validate_deposit,
))


# --- 4. mako_evm_calldata_tokens ---

register_spec(ProofSpec(
    name="mako_evm_calldata_tokens",
    setup=lambda st: st.regions.append(MemRegion("data", st.regs[0], st.regs[1], writable=False)),
    precond=lambda st: z3.ULT(st.regs[1], bv64(1 << 60)),
    loops=(
        LoopInvariant(
            label=".Lctok_loop",
            invariant=lambda e, st: z3.And(
                st.regs[0] == e.regs[0],
                st.regs[1] == e.regs[1],
                z3.ULE(st.regs[2], e.regs[1]),
                z3.ULE(st.regs[3], st.regs[2] << bv64(2)),
                st.mem.eq_mem(e.mem),
            ),
            variant=lambda e, st: e.regs[1] - st.regs[2],
            havoc_regs=(2, 3, 4, 5, 6),
        ),
    ),
    postcond=lambda e, r: z3.And(
        z3.ULE(r.regs[0], e.regs[1] << bv64(2)),
        r.mem.eq_mem(e.mem),
    ),
))


# --- 5. mako_evm_frame_set_call_ctx ---

register_spec(ProofSpec(
    name="mako_evm_frame_set_call_ctx",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("caller", st.regs[1], bv64(20), writable=False),
        MemRegion("target", st.regs[2], bv64(20), writable=False),
        MemRegion("val", st.regs[3], bv64(32), writable=False),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[1], 20),
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[2], 20),
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[3], 32),
    ),
))


# --- Shared call handler for eip7702_resolve, tx_intrinsic_gas, op_deposit_prepare ---

def _e77_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_evm_eip7702_parse":
        check_mem_access(st, st.regs[2], 20, True, obligations, f"p77_o_0x{st.pc:x}")
        clobber_caller_saved(st, f"p77_{st.steps}")
        b = z3.BitVec(f"p77_b_{st.steps}", 64)
        st.path_conds.append(z3.Or(b == bv64(0), b == bv64(1)))
        st.regs[0] = b
        return
    if target == "mako_evm_gas_charge":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"gc_0x{st.pc:x}")
        clobber_caller_saved(st, f"gc_{st.steps}")
        ret = z3.BitVec(f"gc_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_OUT_OF_GAS)))
        st.regs[0] = ret
        return
    if target == "mako_evm_op_validate_deposit":
        clobber_caller_saved(st, f"vd_{st.steps}")
        ret = z3.BitVec(f"vd_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_INVALID)))
        st.regs[0] = ret
        return
    if target == "mako_evm_calldata_tokens":
        dlen = st.regs[1]
        clobber_caller_saved(st, f"tok_{st.steps}")
        toks = z3.BitVec(f"tok_r_{st.steps}", 64)
        st.path_conds.append(z3.ULE(toks, dlen << bv64(2)))
        st.regs[0] = toks
        return
    if target == "mako_evm_tx_intrinsic_gas":
        check_mem_access(st, st.regs[0], EVM_TXG_SIZE, False, obligations, f"tig_i_0x{st.pc:x}")
        g1, g2 = st.regs[1], st.regs[2]
        check_mem_access(st, g1, 8, True, obligations, f"tig_g1_0x{st.pc:x}")
        check_mem_access(st, g2, 8, True, obligations, f"tig_g2_0x{st.pc:x}")
        clobber_caller_saved(st, f"tig_{st.steps}")
        ret = z3.BitVec(f"tig_r_{st.steps}", 64)
        st.path_conds.append(
            z3.Or(
                ret == bv64(MAKO_OK),
                ret == bv64(MAKO_ERR_INVALID),
                ret == bv64(MAKO_ERR_OUT_OF_GAS),
            )
        )
        st.mem = (
            st.mem.store(g1, z3.BitVec(f"tig_v1_{st.steps}", 64), 8)
            .store(g2, z3.BitVec(f"tig_v2_{st.steps}", 64), 8)
        )
        st.regs[0] = ret
        return
    if target == "mako_evm_frame_set_call_ctx":
        check_mem_access(st, st.regs[0], EVM_FRAME_SIZE, True, obligations, f"scc_f_0x{st.pc:x}")
        check_mem_access(st, st.regs[1], 20, False, obligations, f"scc_c_0x{st.pc:x}")
        check_mem_access(st, st.regs[2], 20, False, obligations, f"scc_t_0x{st.pc:x}")
        check_mem_access(st, st.regs[3], 32, False, obligations, f"scc_v_0x{st.pc:x}")
        clobber_caller_saved(st, f"scc_{st.steps}")
        return
    if target.startswith("__indirect_"):
        clobber_caller_saved(st, f"hvt_{st.steps}")
        ret = z3.BitVec(f"hvt_r_{st.steps}", 64)
        st.path_conds.append(z3.Or(ret == bv64(MAKO_OK), ret == bv64(MAKO_ERR_BOUNDS)))
        st.regs[0] = ret
        return
    raise AssertionError(f"unexpected call target {target}")


# --- 6. mako_evm_eip7702_resolve ---

def _setup_7702_resolve(st: SymState) -> None:
    frame = st.regs[0]
    hvt = z3.BitVec("r77_hvt_0", 64)
    st.sym_addrs["hvt"] = hvt
    st.mem = st.mem.store(frame + bv64(EVM_F_HOST_VT), hvt, 8)
    st.regions.extend([
        MemRegion("frame", frame, bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("target", st.regs[1], bv64(20), writable=False),
        MemRegion("acct", st.regs[2], bv64(EVM_ACCT_INFO_SIZE), writable=True),
        MemRegion("hvt", hvt, bv64(EVM_HVT_SIZE), writable=False),
    ])


register_spec(ProofSpec(
    name="mako_evm_eip7702_resolve",
    setup=_setup_7702_resolve,
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.sym_addrs["hvt"], EVM_HVT_SIZE),
        _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[2], EVM_ACCT_INFO_SIZE),
        _disjoint(st.regs[2], EVM_ACCT_INFO_SIZE, st.sym_addrs["hvt"], EVM_HVT_SIZE),
    ),
    call_handler=_e77_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_BOUNDS),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    ),
))


# --- 7. mako_evm_tx_intrinsic_gas ---

register_spec(ProofSpec(
    name="mako_evm_tx_intrinsic_gas",
    setup=lambda st: st.regions.extend([
        MemRegion("in", st.regs[0], bv64(EVM_TXG_SIZE), writable=False),
        MemRegion("init_out", st.regs[1], bv64(8), writable=True),
        MemRegion("floor_out", st.regs[2], bv64(8), writable=True),
    ]),
    precond=lambda st: z3.And(
        _disjoint(st.regs[0], EVM_TXG_SIZE, st.regs[1], 8),
        _disjoint(st.regs[0], EVM_TXG_SIZE, st.regs[2], 8),
        _disjoint(st.regs[1], 8, st.regs[2], 8),
    ),
    call_handler=_e77_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    ),
))


# --- 8. mako_evm_op_deposit_prepare ---

register_spec(ProofSpec(
    name="mako_evm_op_deposit_prepare",
    setup=lambda st: st.regions.extend([
        MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True),
        MemRegion("dep", st.regs[1], bv64(EVM_DEP_SIZE), writable=False),
    ]),
    precond=lambda st: _disjoint(st.regs[0], EVM_FRAME_SIZE, st.regs[1], EVM_DEP_SIZE),
    call_handler=_e77_call_handler,
    postcond=lambda e, r: z3.Or(
        r.regs[0] == bv64(MAKO_OK),
        r.regs[0] == bv64(MAKO_ERR_INVALID),
        r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
    ),
))
