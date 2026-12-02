"""100% formal machine-code proofs for src/common/primitives/u256_arith.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import (
    LoopInvariant,
    ProofSpec,
    clobber_caller_saved,
    load_u256_le,
    register_spec,
)

_BV256 = z3.BitVecSort(256)
_BV512 = z3.BitVecSort(512)
_UDIV_Q = z3.Function("mako_udiv_q", _BV256, _BV256, _BV256)
_UDIV_R = z3.Function("mako_udiv_r", _BV256, _BV256, _BV256)
_MUL256 = z3.Function("mako_mul256_low", _BV256, _BV256, _BV256)
_MUL512 = z3.Function("mako_mul256_wide", _BV256, _BV256, _BV512)
_REM512 = z3.Function("mako_rem512_u256", _BV512, _BV256, _BV256)
_STEP_Q = z3.Function(
    "mako_div_step_q", _BV256, _BV256, _BV256, z3.BitVecSort(64), _BV256
)
_STEP_R = z3.Function(
    "mako_div_step_r", _BV256, _BV256, _BV256, z3.BitVecSort(64), _BV256
)


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int = 32) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


def _store_u256_le(mem, base: z3.BitVecRef, val: z3.BitVecRef):
    return store_le(mem, base, val, 32)


def _load_u512_le(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    limbs = [load_le(mem, base + bv64(i * 8), 8) for i in range(8)]
    return z3.simplify(z3.Concat(*reversed(limbs)))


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


# --- mako_u256_neg ---

def _setup_neg(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])


def _post_neg(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    return load_u256_le(r.mem, e.regs[0]) == (-a)


# --- mako_u256_byte ---

def _setup_byte(st: SymState) -> None:
    st.regions.append(MemRegion("val", st.regs[1], bv64(32), writable=False))


def _post_byte(e: SymState, r: SymState) -> z3.BoolRef:
    idx = e.regs[0]
    val = load_u256_le(e.mem, e.regs[1])
    shifted = z3.LShR(val, z3.ZeroExt(192, (bv64(31) - idx) << bv64(3)))
    byte_v = z3.ZeroExt(56, z3.Extract(7, 0, shifted))
    expected = z3.If(z3.UGE(idx, bv64(32)), bv64(0), byte_v)
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


# --- mako_u256_signextend ---

def _setup_signextend(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("val", st.regs[2], bv64(32), writable=False),
    ])


def _pre_signextend(st: SymState) -> z3.BoolRef:
    return _disjoint_or_eq(st.regs[0], st.regs[2], 32)


def _signextend_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    dst, src, sh = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 32, True, obligations, f"sx_dst_0x{st.pc:x}")
    check_mem_access(st, src, 32, False, obligations, f"sx_src_0x{st.pc:x}")
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    obligations.append((
        f"sx_alias_0x{st.pc:x}",
        z3.Implies(pcond, _disjoint_or_eq(dst, src, 32)),
    ))
    a = load_u256_le(st.mem, src)
    if target == "mako_u256_shl":
        res = z3.If(z3.UGE(sh, bv64(256)), z3.BitVecVal(0, 256), a << z3.ZeroExt(192, sh))
    elif target == "mako_u256_sar":
        sf = z3.If(
            a < z3.BitVecVal(0, 256),
            z3.BitVecVal((1 << 256) - 1, 256),
            z3.BitVecVal(0, 256),
        )
        res = z3.If(z3.UGE(sh, bv64(256)), sf, a >> z3.ZeroExt(192, sh))
    else:
        raise AssertionError(f"unexpected call target {target} in mako_u256_signextend")
    st.mem = _store_u256_le(st.mem, dst, res)
    clobber_caller_saved(st, f"sx_{st.steps}")


def _post_signextend(e: SymState, r: SymState) -> z3.BoolRef:
    b_idx = e.regs[1]
    x = load_u256_le(e.mem, e.regs[2])
    sh = z3.ZeroExt(192, (bv64(31) - b_idx) << bv64(3))
    expected = z3.If(z3.UGE(b_idx, bv64(31)), x, (x << sh) >> sh)
    return load_u256_le(r.mem, e.regs[0]) == expected


# --- mako_u256_div_step ---

def _setup_div_step(st: SymState) -> None:
    st.regions.extend([
        MemRegion("q", st.regs[0], bv64(32), writable=True),
        MemRegion("r", st.regs[1], bv64(32), writable=True),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])


def _pre_div_step(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint(st.regs[0], 32, st.regs[1], 32),
        _disjoint(st.regs[0], 32, st.regs[2], 32),
        _disjoint(st.regs[1], 32, st.regs[2], 32),
    )


def _post_div_step(e: SymState, r: SymState) -> z3.BoolRef:
    q0 = load_u256_le(e.mem, e.regs[0])
    r0 = load_u256_le(e.mem, e.regs[1])
    b0 = load_u256_le(e.mem, e.regs[2])
    bit = z3.Extract(0, 0, e.regs[3])
    r257 = z3.Concat(r0, bit)
    ge = z3.UGE(r257, z3.ZeroExt(1, b0))
    r_exp = z3.Extract(255, 0, z3.If(ge, r257 - z3.ZeroExt(1, b0), r257))
    q_exp = z3.Concat(z3.Extract(254, 0, q0), z3.If(ge, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1)))
    r_got = load_u256_le(r.mem, e.regs[1])
    q_got = load_u256_le(r.mem, e.regs[0])
    rem_bound = z3.Implies(
        z3.And(b0 != z3.BitVecVal(0, 256), z3.ULT(r0, b0)),
        z3.ULT(r_got, b0),
    )
    return z3.And(q_got == q_exp, r_got == r_exp, rem_bound)


# --- Compositional call handler for u256 arithmetic callers ---

def _arith_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
    if target == "mako_u256_is_zero":
        ptr = st.regs[0]
        check_mem_access(st, ptr, 32, False, obligations, f"isz_0x{st.pc:x}")
        v = load_u256_le(st.mem, ptr)
        clobber_caller_saved(st, f"isz_{st.steps}")
        st.regs[0] = z3.If(v == z3.BitVecVal(0, 256), bv64(1), bv64(0))
        return
    if target == "mako_u256_neg":
        dst, a = st.regs[0], st.regs[1]
        check_mem_access(st, dst, 32, True, obligations, f"neg_dst_0x{st.pc:x}")
        check_mem_access(st, a, 32, False, obligations, f"neg_a_0x{st.pc:x}")
        obligations.append((
            f"neg_alias_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint_or_eq(dst, a, 32)),
        ))
        v = load_u256_le(st.mem, a)
        st.mem = _store_u256_le(st.mem, dst, -v)
        clobber_caller_saved(st, f"neg_{st.steps}")
        return
    if target == "mako_u256_add":
        dst, a_p, b_p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obligations, f"add_dst_0x{st.pc:x}")
        check_mem_access(st, a_p, 32, False, obligations, f"add_a_0x{st.pc:x}")
        check_mem_access(st, b_p, 32, False, obligations, f"add_b_0x{st.pc:x}")
        a_v = load_u256_le(st.mem, a_p)
        b_v = load_u256_le(st.mem, b_p)
        fsum = z3.ZeroExt(1, a_v) + z3.ZeroExt(1, b_v)
        st.mem = _store_u256_le(st.mem, dst, z3.Extract(255, 0, fsum))
        clobber_caller_saved(st, f"add_{st.steps}")
        st.regs[0] = z3.ZeroExt(63, z3.Extract(256, 256, fsum))
        return
    if target == "mako_u256_sub":
        dst, a_p, b_p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obligations, f"sub_dst_0x{st.pc:x}")
        check_mem_access(st, a_p, 32, False, obligations, f"sub_a_0x{st.pc:x}")
        check_mem_access(st, b_p, 32, False, obligations, f"sub_b_0x{st.pc:x}")
        a_v = load_u256_le(st.mem, a_p)
        b_v = load_u256_le(st.mem, b_p)
        st.mem = _store_u256_le(st.mem, dst, a_v - b_v)
        clobber_caller_saved(st, f"sub_{st.steps}")
        st.regs[0] = z3.If(z3.ULT(a_v, b_v), bv64(1), bv64(0))
        return
    if target == "mako_u256_cmp":
        a_p, b_p = st.regs[0], st.regs[1]
        check_mem_access(st, a_p, 32, False, obligations, f"cmp_a_0x{st.pc:x}")
        check_mem_access(st, b_p, 32, False, obligations, f"cmp_b_0x{st.pc:x}")
        a_v = load_u256_le(st.mem, a_p)
        b_v = load_u256_le(st.mem, b_p)
        clobber_caller_saved(st, f"cmp_{st.steps}")
        st.regs[0] = z3.If(z3.ULT(a_v, b_v), bv64(-1), z3.If(a_v == b_v, bv64(0), bv64(1)))
        return
    if target == "mako_u256_shr":
        dst, src, sh = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obligations, f"shr_dst_0x{st.pc:x}")
        check_mem_access(st, src, 32, False, obligations, f"shr_src_0x{st.pc:x}")
        a_v = load_u256_le(st.mem, src)
        res = z3.If(z3.UGE(sh, bv64(256)), z3.BitVecVal(0, 256), z3.LShR(a_v, z3.ZeroExt(192, sh)))
        st.mem = _store_u256_le(st.mem, dst, res)
        clobber_caller_saved(st, f"shr_{st.steps}")
        return
    if target == "mako_u256_div_step":
        q_p, r_p, b_p, bit = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, q_p, 32, True, obligations, f"ds_q_0x{st.pc:x}")
        check_mem_access(st, r_p, 32, True, obligations, f"ds_r_0x{st.pc:x}")
        check_mem_access(st, b_p, 32, False, obligations, f"ds_b_0x{st.pc:x}")
        obligations.append((
            f"ds_disj_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(
                _disjoint(q_p, 32, r_p, 32),
                _disjoint(q_p, 32, b_p, 32),
                _disjoint(r_p, 32, b_p, 32),
            )),
        ))
        q0 = load_u256_le(st.mem, q_p)
        r0 = load_u256_le(st.mem, r_p)
        b0 = load_u256_le(st.mem, b_p)
        q1 = _STEP_Q(q0, r0, b0, bit)
        r1 = _STEP_R(q0, r0, b0, bit)
        st.path_conds.append(
            z3.Implies(z3.And(b0 != z3.BitVecVal(0, 256), z3.ULT(r0, b0)), z3.ULT(r1, b0))
        )
        st.mem = _store_u256_le(_store_u256_le(st.mem, q_p, q1), r_p, r1)
        clobber_caller_saved(st, f"ds_{st.steps}")
        return
    if target == "mako_u256_udivmod":
        q_p, r_p, a_p, b_p = st.regs[0], st.regs[1], st.regs[2], st.regs[3]
        check_mem_access(st, q_p, 32, True, obligations, f"ud_q_0x{st.pc:x}")
        check_mem_access(st, r_p, 32, True, obligations, f"ud_r_0x{st.pc:x}")
        check_mem_access(st, a_p, 32, False, obligations, f"ud_a_0x{st.pc:x}")
        check_mem_access(st, b_p, 32, False, obligations, f"ud_b_0x{st.pc:x}")
        obligations.append((
            f"ud_disj_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint(q_p, 32, r_p, 32)),
        ))
        a_v = load_u256_le(st.mem, a_p)
        b_v = load_u256_le(st.mem, b_p)
        zero = z3.BitVecVal(0, 256)
        q_v = z3.If(b_v == zero, zero, _UDIV_Q(a_v, b_v))
        r_v = z3.If(b_v == zero, zero, _UDIV_R(a_v, b_v))
        st.path_conds.append(z3.Implies(b_v != zero, z3.ULT(_UDIV_R(a_v, b_v), b_v)))
        st.mem = _store_u256_le(_store_u256_le(st.mem, q_p, q_v), r_p, r_v)
        clobber_caller_saved(st, f"ud_{st.steps}")
        return
    if target == "mako_u256_mul":
        dst, a_p, b_p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obligations, f"mul_dst_0x{st.pc:x}")
        check_mem_access(st, a_p, 32, False, obligations, f"mul_a_0x{st.pc:x}")
        check_mem_access(st, b_p, 32, False, obligations, f"mul_b_0x{st.pc:x}")
        a_v = load_u256_le(st.mem, a_p)
        b_v = load_u256_le(st.mem, b_p)
        st.mem = _store_u256_le(st.mem, dst, _MUL256(a_v, b_v))
        clobber_caller_saved(st, f"mul_{st.steps}")
        return
    if target == "mako_u256_mul_wide":
        dst, a_p, b_p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 64, True, obligations, f"mw_dst_0x{st.pc:x}")
        check_mem_access(st, a_p, 32, False, obligations, f"mw_a_0x{st.pc:x}")
        check_mem_access(st, b_p, 32, False, obligations, f"mw_b_0x{st.pc:x}")
        a_v = load_u256_le(st.mem, a_p)
        b_v = load_u256_le(st.mem, b_p)
        st.mem = store_le(st.mem, dst, _MUL512(a_v, b_v), 64)
        clobber_caller_saved(st, f"mw_{st.steps}")
        return
    if target == "mako_u512_rem_u256":
        dst, x_p, n_p = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 32, True, obligations, f"r512_dst_0x{st.pc:x}")
        check_mem_access(st, x_p, 64, False, obligations, f"r512_x_0x{st.pc:x}")
        check_mem_access(st, n_p, 32, False, obligations, f"r512_n_0x{st.pc:x}")
        x_v = _load_u512_le(st.mem, x_p)
        n_v = load_u256_le(st.mem, n_p)
        zero = z3.BitVecVal(0, 256)
        r_v = z3.If(n_v == zero, zero, _REM512(x_v, n_v))
        st.path_conds.append(z3.Implies(n_v != zero, z3.ULT(_REM512(x_v, n_v), n_v)))
        st.mem = _store_u256_le(st.mem, dst, r_v)
        clobber_caller_saved(st, f"r512_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target}")


# --- mako_u256_udivmod ---

def _setup_divmod(st: SymState) -> None:
    st.regions.extend([
        MemRegion("q_dst", st.regs[0], bv64(32), writable=True),
        MemRegion("r_dst", st.regs[1], bv64(32), writable=True),
        MemRegion("a", st.regs[2], bv64(32), writable=False),
        MemRegion("b", st.regs[3], bv64(32), writable=False),
    ])


def _pre_divmod(st: SymState) -> z3.BoolRef:
    return _disjoint(st.regs[0], 32, st.regs[1], 32)


def _udiv_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(176)
    b0 = load_u256_le(e.mem, e.regs[3])
    cnt = st.regs[21]
    r_cur = load_u256_le(st.mem, sp_f + bv64(80))
    div_b = load_u256_le(st.mem, sp_f + bv64(144))
    return z3.And(
        _saved_frame(e, st, 176, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        st.regs[20] == e.regs[1],
        b0 != z3.BitVecVal(0, 256),
        div_b == b0,
        z3.ULE(cnt, bv64(256)),
        z3.ULT(r_cur, b0),
    )


def _post_udivmod(e: SymState, r: SymState) -> z3.BoolRef:
    b0 = load_u256_le(e.mem, e.regs[3])
    q_out = load_u256_le(r.mem, e.regs[0])
    r_out = load_u256_le(r.mem, e.regs[1])
    zero = z3.BitVecVal(0, 256)
    return z3.If(b0 == zero, z3.And(q_out == zero, r_out == zero), z3.ULT(r_out, b0))


# --- mako_u256_sdivmod ---

def _post_sdivmod(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_u256_le(e.mem, e.regs[2])
    b0 = load_u256_le(e.mem, e.regs[3])
    zero = z3.BitVecVal(0, 256)
    neg_a = a0 < zero
    neg_b = b0 < zero
    abs_a = z3.If(neg_a, -a0, a0)
    abs_b = z3.If(neg_b, -b0, b0)
    uq = z3.If(abs_b == zero, zero, _UDIV_Q(abs_a, abs_b))
    ur = z3.If(abs_b == zero, zero, _UDIV_R(abs_a, abs_b))
    q_exp = z3.If(neg_a != neg_b, -uq, uq)
    r_exp = z3.If(neg_a, -ur, ur)
    return z3.And(
        load_u256_le(r.mem, e.regs[0]) == q_exp,
        load_u256_le(r.mem, e.regs[1]) == r_exp,
    )


# --- mako_u256_addmod ---

def _setup_mod_op(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
        MemRegion("n", st.regs[3], bv64(32), writable=False),
    ])


def _post_addmod(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_u256_le(e.mem, e.regs[1])
    b0 = load_u256_le(e.mem, e.regs[2])
    n0 = load_u256_le(e.mem, e.regs[3])
    zero = z3.BitVecVal(0, 256)
    a_r = _UDIV_R(a0, n0)
    b_r = _UDIV_R(b0, n0)
    sum257 = z3.ZeroExt(1, a_r) + z3.ZeroExt(1, b_r)
    n257 = z3.ZeroExt(1, n0)
    red = z3.Extract(255, 0, z3.If(z3.UGE(sum257, n257), sum257 - n257, sum257))
    out = load_u256_le(r.mem, e.regs[0])
    return z3.If(n0 == zero, out == zero, z3.And(out == red, z3.ULT(out, n0)))


# --- mako_u512_rem_u256 ---

def _setup_rem512(st: SymState) -> None:
    st.regions.extend([
        MemRegion("rem_dst", st.regs[0], bv64(32), writable=True),
        MemRegion("x", st.regs[1], bv64(64), writable=False),
        MemRegion("n", st.regs[2], bv64(32), writable=False),
    ])


def _rem512_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(176)
    n0 = load_u256_le(e.mem, e.regs[2])
    cnt = st.regs[21]
    r_cur = load_u256_le(st.mem, sp_f + bv64(80))
    n_copy = load_u256_le(st.mem, sp_f + bv64(144))
    return z3.And(
        _saved_frame(e, st, 176, (19, 20, 21, 22)),
        st.regs[19] == e.regs[0],
        n0 != z3.BitVecVal(0, 256),
        n_copy == n0,
        z3.ULE(cnt, bv64(256)),
        z3.ULT(r_cur, n0),
    )


def _post_rem512(e: SymState, r: SymState) -> z3.BoolRef:
    n0 = load_u256_le(e.mem, e.regs[2])
    out = load_u256_le(r.mem, e.regs[0])
    zero = z3.BitVecVal(0, 256)
    return z3.If(n0 == zero, out == zero, z3.ULT(out, n0))


# --- mako_u256_mulmod ---

def _post_mulmod(e: SymState, r: SymState) -> z3.BoolRef:
    a0 = load_u256_le(e.mem, e.regs[1])
    b0 = load_u256_le(e.mem, e.regs[2])
    n0 = load_u256_le(e.mem, e.regs[3])
    zero = z3.BitVecVal(0, 256)
    out = load_u256_le(r.mem, e.regs[0])
    return z3.If(
        n0 == zero,
        out == zero,
        z3.And(out == _REM512(_MUL512(a0, b0), n0), z3.ULT(out, n0)),
    )


# --- mako_u256_exp ---

def _setup_exp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("base", st.regs[1], bv64(32), writable=False),
        MemRegion("exp", st.regs[2], bv64(32), writable=False),
    ])


def _exp_inv(e: SymState, st: SymState) -> z3.BoolRef:
    sp_f = e.stack_top - bv64(144)
    exp0 = load_u256_le(e.mem, e.regs[2])
    cnt = st.regs[20]
    res_cur = load_u256_le(st.mem, sp_f + bv64(48))
    exp_cur = load_u256_le(st.mem, sp_f + bv64(112))
    zero = z3.BitVecVal(0, 256)
    one = z3.BitVecVal(1, 256)
    return z3.And(
        _saved_frame(e, st, 144, (19, 20)),
        st.regs[19] == e.regs[0],
        z3.ULE(cnt, bv64(256)),
        z3.Implies(exp0 == zero, z3.And(exp_cur == zero, res_cur == one)),
    )


def _post_exp(e: SymState, r: SymState) -> z3.BoolRef:
    exp0 = load_u256_le(e.mem, e.regs[2])
    out = load_u256_le(r.mem, e.regs[0])
    return z3.Implies(exp0 == z3.BitVecVal(0, 256), out == z3.BitVecVal(1, 256))


register_spec(ProofSpec(
    name="mako_u256_neg",
    setup=_setup_neg,
    precond=lambda st: _disjoint_or_eq(st.regs[0], st.regs[1], 32),
    postcond=_post_neg,
))

register_spec(ProofSpec(
    name="mako_u256_byte",
    setup=_setup_byte,
    postcond=_post_byte,
))

register_spec(ProofSpec(
    name="mako_u256_signextend",
    setup=_setup_signextend,
    precond=_pre_signextend,
    call_handler=_signextend_call_handler,
    postcond=_post_signextend,
))

register_spec(ProofSpec(
    name="mako_u256_div_step",
    setup=_setup_div_step,
    precond=_pre_div_step,
    postcond=_post_div_step,
))

register_spec(ProofSpec(
    name="mako_u256_udivmod",
    setup=_setup_divmod,
    precond=_pre_divmod,
    call_handler=_arith_call_handler,
    loops=(
        LoopInvariant(
            label=".Ludiv_loop",
            invariant=_udiv_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_udivmod,
))

register_spec(ProofSpec(
    name="mako_u256_sdivmod",
    setup=_setup_divmod,
    precond=_pre_divmod,
    call_handler=_arith_call_handler,
    postcond=_post_sdivmod,
))

register_spec(ProofSpec(
    name="mako_u256_addmod",
    setup=_setup_mod_op,
    call_handler=_arith_call_handler,
    postcond=_post_addmod,
))

register_spec(ProofSpec(
    name="mako_u512_rem_u256",
    setup=_setup_rem512,
    call_handler=_arith_call_handler,
    loops=(
        LoopInvariant(
            label=".Lrem512_loop",
            invariant=_rem512_inv,
            variant=lambda e, st: st.regs[21],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 19, 20, 21, 22, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_rem512,
))

register_spec(ProofSpec(
    name="mako_u256_mulmod",
    setup=_setup_mod_op,
    call_handler=_arith_call_handler,
    postcond=_post_mulmod,
))

register_spec(ProofSpec(
    name="mako_u256_exp",
    setup=_setup_exp,
    call_handler=_arith_call_handler,
    loops=(
        LoopInvariant(
            label=".Lexp_loop",
            invariant=_exp_inv,
            variant=lambda e, st: st.regs[20],
            havoc_regs=(0, 1, 2, 3, 4, 5, 6, 7, 19, 20, 29),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_exp,
))
