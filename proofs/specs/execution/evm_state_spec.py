"""100% formal machine-code proofs for src/execution/evm/state.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, load_u256_le, register_spec

# Mirrors src/execution/evm/evm_layout.inc and include/mako/errno.inc.
EVM_FRAME_SIZE = 304
EVM_STACK_MAX = 1024
EVM_STACK_BYTES = 32768
EVM_SPEC_AZUL = 9
EVM_SPEC_EVEREST = 13

EVM_STATUS_CONTINUE = 0
EVM_STATUS_OUT_OF_GAS = 5
EVM_STATUS_STACK_OVF = 6
EVM_STATUS_STACK_UDF = 7

EVM_F_STACK_PTR = 0
EVM_F_STACK_LEN = 8
EVM_F_MEM_PTR = 16
EVM_F_MEM_LEN = 24
EVM_F_MEM_CAP = 32
EVM_F_MEM_GAS = 40
EVM_F_GAS_REM = 48
EVM_F_GAS_REFUND = 56
EVM_F_GAS_LIMIT = 64
EVM_F_SPEC_ID = 184
EVM_F_STATUS = 192

MAKO_OK = 0
MAKO_ERR_INVALID = -1
MAKO_ERR_OVERFLOW = -2
MAKO_ERR_OUT_OF_GAS = -7
MAKO_ERR_STACK_OVF = -8
MAKO_ERR_STACK_UDF = -9


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))

def _load_u256_under(mem, base: z3.BitVecRef, conds: list) -> z3.BitVecRef:
    """Exact U256 load using branch conditions for sound QF_BV read-over-write reduction."""
    w0 = mem.load(base + bv64(0), 8, extra_conds=conds)
    w1 = mem.load(base + bv64(8), 8, extra_conds=conds)
    w2 = mem.load(base + bv64(16), 8, extra_conds=conds)
    w3 = mem.load(base + bv64(24), 8, extra_conds=conds)
    return z3.Concat(w3, w2, w1, w0)


# --- mako_evm_frame_init ---

def _setup_frame_init(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True))


def _post_frame_init(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    stack_buf, mem_buf, mem_cap, gas_limit, spec_id = (
        e.regs[1], e.regs[2], e.regs[3], e.regs[4], e.regs[5],
    )
    bad = z3.Or(
        (mem_cap & bv64(31)) != bv64(0),
        z3.UGT(spec_id, bv64(EVM_SPEC_EVEREST)),
    )
    ok_checks = [
        r.regs[0] == bv64(MAKO_OK),
        load_le(r.mem, frame + bv64(EVM_F_STACK_PTR), 8) == stack_buf,
        load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == bv64(0),
        load_le(r.mem, frame + bv64(EVM_F_MEM_PTR), 8) == mem_buf,
        load_le(r.mem, frame + bv64(EVM_F_MEM_LEN), 8) == bv64(0),
        load_le(r.mem, frame + bv64(EVM_F_MEM_CAP), 8) == mem_cap,
        load_le(r.mem, frame + bv64(EVM_F_MEM_GAS), 8) == bv64(0),
        load_le(r.mem, frame + bv64(EVM_F_GAS_REM), 8) == gas_limit,
        load_le(r.mem, frame + bv64(EVM_F_GAS_REFUND), 8) == bv64(0),
        load_le(r.mem, frame + bv64(EVM_F_GAS_LIMIT), 8) == gas_limit,
        load_le(r.mem, frame + bv64(EVM_F_SPEC_ID), 8) == spec_id,
        load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_CONTINUE),
    ]
    # Every other 8-byte slot in the 304-byte frame is zero-initialized.
    nonzero_offs = {
        EVM_F_STACK_PTR, EVM_F_MEM_PTR, EVM_F_MEM_CAP,
        EVM_F_GAS_REM, EVM_F_GAS_LIMIT, EVM_F_SPEC_ID,
    }
    for off in range(0, EVM_FRAME_SIZE, 8):
        if off not in nonzero_offs:
            ok_checks.append(load_le(r.mem, frame + bv64(off), 8) == bv64(0))
    return z3.If(
        bad,
        z3.And(r.regs[0] == bv64(MAKO_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.And(*ok_checks),
    )


register_spec(ProofSpec(
    name="mako_evm_frame_init",
    setup=_setup_frame_init,
    postcond=_post_frame_init,
))


# --- Shared frame + stack setup helper ---

def _setup_frame_and_stack(st: SymState, extra_buf_reg: int = -1, extra_w: bool = False) -> None:
    frame = st.regs[0]
    s_ptr = z3.BitVec("stack_ptr_0", 64)
    s_len = z3.BitVec("stack_len_0", 64)
    st.sym_addrs["stack_ptr"] = s_ptr
    st.sym_addrs["stack_len"] = s_len
    st.mem = (
        st.mem.store(frame + bv64(EVM_F_STACK_PTR), s_ptr, 8)
        .store(frame + bv64(EVM_F_STACK_LEN), s_len, 8)
    )
    st.regions.append(MemRegion("frame", frame, bv64(EVM_FRAME_SIZE), writable=True))
    st.regions.append(MemRegion("stack", s_ptr, bv64(EVM_STACK_BYTES), writable=True))
    if extra_buf_reg >= 0:
        st.regions.append(MemRegion("buf", st.regs[extra_buf_reg], bv64(32), writable=extra_w))


def _pre_frame_and_stack(st: SymState, extra_buf_reg: int = -1) -> z3.BoolRef:
    frame = st.regs[0]
    s_ptr = st.sym_addrs["stack_ptr"]
    s_len = st.sym_addrs["stack_len"]
    conds = [
        z3.ULE(s_len, bv64(EVM_STACK_MAX)),
        _disjoint(frame, EVM_FRAME_SIZE, s_ptr, EVM_STACK_BYTES),
    ]
    if extra_buf_reg >= 0:
        buf = st.regs[extra_buf_reg]
        conds.append(_disjoint(frame, EVM_FRAME_SIZE, buf, 32))
        conds.append(_disjoint(s_ptr, EVM_STACK_BYTES, buf, 32))
    return z3.And(*conds)


# --- mako_evm_stack_push ---

def _post_stack_push(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    s_ptr = e.sym_addrs["stack_ptr"]
    s_len = e.sym_addrs["stack_len"]
    ovf = z3.UGE(s_len, bv64(EVM_STACK_MAX))
    ok_conds = [z3.Not(ovf)]
    val = _load_u256_under(e.mem, e.regs[1], ok_conds)
    slot = s_ptr + (s_len << bv64(5))
    return z3.If(
        ovf,
        z3.And(
            r.regs[0] == bv64(MAKO_ERR_STACK_OVF),
            load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == s_len,
            load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_STACK_OVF),
        ),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == s_len + bv64(1),
            _load_u256_under(r.mem, slot, ok_conds) == val,
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_stack_push",
    setup=lambda st: _setup_frame_and_stack(st, extra_buf_reg=1, extra_w=False),
    precond=lambda st: _pre_frame_and_stack(st, extra_buf_reg=1),
    postcond=_post_stack_push,
))


# --- mako_evm_stack_push_u64 ---

def _post_stack_push_u64(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    s_ptr = e.sym_addrs["stack_ptr"]
    s_len = e.sym_addrs["stack_len"]
    ovf = z3.UGE(s_len, bv64(EVM_STACK_MAX))
    ok_conds = [z3.Not(ovf)]
    slot = s_ptr + (s_len << bv64(5))
    return z3.If(
        ovf,
        z3.And(
            r.regs[0] == bv64(MAKO_ERR_STACK_OVF),
            load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == s_len,
            load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_STACK_OVF),
        ),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == s_len + bv64(1),
            _load_u256_under(r.mem, slot, ok_conds) == z3.ZeroExt(192, e.regs[1]),
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_stack_push_u64",
    setup=lambda st: _setup_frame_and_stack(st),
    precond=lambda st: _pre_frame_and_stack(st),
    postcond=_post_stack_push_u64,
))


# --- mako_evm_stack_pop ---

def _post_stack_pop(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    s_ptr = e.sym_addrs["stack_ptr"]
    s_len = e.sym_addrs["stack_len"]
    udf = s_len == bv64(0)
    ok_conds = [z3.Not(udf)]
    top_slot = s_ptr + ((s_len - bv64(1)) << bv64(5))
    return z3.If(
        udf,
        z3.And(
            r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
            load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == bv64(0),
            load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_STACK_UDF),
        ),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == s_len - bv64(1),
            _load_u256_under(r.mem, e.regs[1], ok_conds)
            == _load_u256_under(e.mem, top_slot, ok_conds),
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_stack_pop",
    setup=lambda st: _setup_frame_and_stack(st, extra_buf_reg=1, extra_w=True),
    precond=lambda st: _pre_frame_and_stack(st, extra_buf_reg=1),
    postcond=_post_stack_pop,
))


# --- mako_evm_stack_discard ---

def _setup_frame_only(st: SymState) -> None:
    st.regions.append(MemRegion("frame", st.regs[0], bv64(EVM_FRAME_SIZE), writable=True))


def _post_stack_discard(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    s_len = load_le(e.mem, frame + bv64(EVM_F_STACK_LEN), 8)
    return z3.If(
        s_len == bv64(0),
        z3.And(
            r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
            load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == bv64(0),
            load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_STACK_UDF),
        ),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == s_len - bv64(1),
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_stack_discard",
    setup=_setup_frame_only,
    postcond=_post_stack_discard,
))


# --- mako_evm_stack_dup ---

def _post_stack_dup(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    n = e.regs[1]
    s_ptr = e.sym_addrs["stack_ptr"]
    s_len = e.sym_addrs["stack_len"]
    bad_n = z3.Or(n == bv64(0), z3.UGT(n, bv64(16)))
    udf = z3.ULT(s_len, n)
    ovf = z3.UGE(s_len, bv64(EVM_STACK_MAX))
    ok_conds = [z3.Not(bad_n), z3.Not(udf), z3.Not(ovf)]
    src = s_ptr + ((s_len - n) << bv64(5))
    dst = s_ptr + (s_len << bv64(5))
    return z3.If(
        bad_n,
        z3.And(r.regs[0] == bv64(MAKO_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.If(
            udf,
            z3.And(
                r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
                load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_STACK_UDF),
            ),
            z3.If(
                ovf,
                z3.And(
                    r.regs[0] == bv64(MAKO_ERR_STACK_OVF),
                    load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_STACK_OVF),
                ),
                z3.And(
                    r.regs[0] == bv64(MAKO_OK),
                    load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == s_len + bv64(1),
                    _load_u256_under(r.mem, dst, ok_conds)
                    == _load_u256_under(e.mem, src, ok_conds),
                ),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_stack_dup",
    setup=lambda st: _setup_frame_and_stack(st),
    precond=lambda st: _pre_frame_and_stack(st),
    postcond=_post_stack_dup,
))


# --- mako_evm_stack_swap ---

def _post_stack_swap(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    n = e.regs[1]
    s_ptr = e.sym_addrs["stack_ptr"]
    s_len = e.sym_addrs["stack_len"]
    bad_n = z3.Or(n == bv64(0), z3.UGT(n, bv64(16)))
    udf = z3.ULE(s_len, n)
    ok_conds = [z3.Not(bad_n), z3.Not(udf)]
    top = s_ptr + ((s_len - bv64(1)) << bv64(5))
    oth = s_ptr + ((s_len - bv64(1) - n) << bv64(5))
    return z3.If(
        bad_n,
        z3.And(r.regs[0] == bv64(MAKO_ERR_INVALID), r.mem.eq_mem(e.mem)),
        z3.If(
            udf,
            z3.And(
                r.regs[0] == bv64(MAKO_ERR_STACK_UDF),
                load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_STACK_UDF),
            ),
            z3.And(
                r.regs[0] == bv64(MAKO_OK),
                load_le(r.mem, frame + bv64(EVM_F_STACK_LEN), 8) == s_len,
                _load_u256_under(r.mem, top, ok_conds)
                == _load_u256_under(e.mem, oth, ok_conds),
                _load_u256_under(r.mem, oth, ok_conds)
                == _load_u256_under(e.mem, top, ok_conds),
            ),
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_stack_swap",
    setup=lambda st: _setup_frame_and_stack(st),
    precond=lambda st: _pre_frame_and_stack(st),
    postcond=_post_stack_swap,
))


# --- mako_evm_gas_charge ---

def _post_gas_charge(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    cost = e.regs[1]
    rem = load_le(e.mem, frame + bv64(EVM_F_GAS_REM), 8)
    return z3.If(
        z3.ULT(rem, cost),
        z3.And(
            r.regs[0] == bv64(MAKO_ERR_OUT_OF_GAS),
            load_le(r.mem, frame + bv64(EVM_F_GAS_REM), 8) == bv64(0),
            load_le(r.mem, frame + bv64(EVM_F_STATUS), 8) == bv64(EVM_STATUS_OUT_OF_GAS),
        ),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, frame + bv64(EVM_F_GAS_REM), 8) == rem - cost,
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_gas_charge",
    setup=_setup_frame_only,
    postcond=_post_gas_charge,
))


# --- mako_evm_gas_refund ---

def _post_gas_refund(e: SymState, r: SymState) -> z3.BoolRef:
    frame = e.regs[0]
    delta = e.regs[1]
    cur = load_le(e.mem, frame + bv64(EVM_F_GAS_REFUND), 8)
    s_sum = z3.SignExt(1, cur) + z3.SignExt(1, delta)
    res = cur + delta
    ovf = s_sum != z3.SignExt(1, res)
    return z3.If(
        ovf,
        z3.And(r.regs[0] == bv64(MAKO_ERR_OVERFLOW), r.mem.eq_mem(e.mem)),
        z3.And(
            r.regs[0] == bv64(MAKO_OK),
            load_le(r.mem, frame + bv64(EVM_F_GAS_REFUND), 8) == res,
        ),
    )


register_spec(ProofSpec(
    name="mako_evm_gas_refund",
    setup=_setup_frame_only,
    postcond=_post_gas_refund,
))


# --- mako_evm_gas_effective_refund ---

def _post_gas_effective_refund(e: SymState, r: SymState) -> z3.BoolRef:
    gas_used = e.regs[0]
    refund = e.regs[1]
    cap = z3.UDiv(gas_used, bv64(5))
    expected = z3.If(
        refund <= bv64(0),
        bv64(0),
        z3.If(z3.ULT(refund, cap), refund, cap),
    )
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_gas_effective_refund",
    postcond=_post_gas_effective_refund,
))


# --- mako_evm_gas_call_cap ---

def _post_gas_call_cap(e: SymState, r: SymState) -> z3.BoolRef:
    g = e.regs[0]
    expected = g - z3.LShR(g, bv64(6))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_evm_gas_call_cap",
    postcond=_post_gas_call_cap,
))
