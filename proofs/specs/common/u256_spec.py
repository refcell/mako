"""100% formal machine-code proofs for src/common/primitives/u256.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64
from spec_api import ProofSpec, load_u256_le, register_spec


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _setup_u256_ternary(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])


def _pre_u256_ternary(st: SymState) -> z3.BoolRef:
    return z3.And(
        _disjoint_or_eq(st.regs[0], st.regs[1], 32),
        _disjoint_or_eq(st.regs[0], st.regs[2], 32),
    )


def _post_u256_add(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    b = load_u256_le(e.mem, e.regs[2])
    dst = load_u256_le(r.mem, e.regs[0])
    carry = r.regs[0]
    full_sum = z3.ZeroExt(1, a) + z3.ZeroExt(1, b)
    expected_dst = z3.Extract(255, 0, full_sum)
    expected_carry = z3.ZeroExt(63, z3.Extract(256, 256, full_sum))
    return z3.And(dst == expected_dst, carry == expected_carry)


def _post_u256_sub(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    b = load_u256_le(e.mem, e.regs[2])
    dst = load_u256_le(r.mem, e.regs[0])
    borrow = r.regs[0]
    expected_dst = a - b
    expected_borrow = z3.If(z3.ULT(a, b), bv64(1), bv64(0))
    return z3.And(dst == expected_dst, borrow == expected_borrow)


def _setup_u256_binary(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=False),
        MemRegion("b", st.regs[1], bv64(32), writable=False),
    ])


def _post_u256_cmp(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    b = load_u256_le(e.mem, e.regs[1])
    expected = z3.If(
        z3.ULT(a, b), bv64(-1), z3.If(a == b, bv64(0), bv64(1))
    )
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


def _setup_u256_unary(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(32), writable=False))


def _post_u256_is_zero(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    expected = z3.If(a == z3.BitVecVal(0, 256), bv64(1), bv64(0))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


def _post_u256_eq(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    b = load_u256_le(e.mem, e.regs[1])
    expected = z3.If(a == b, bv64(1), bv64(0))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


def _post_bswap64(e: SymState, r: SymState) -> z3.BoolRef:
    v = e.regs[0]
    rev = z3.Concat(*[z3.Extract(i * 8 + 7, i * 8, v) for i in range(8)])
    return z3.And(r.regs[0] == rev, r.mem.eq_mem(e.mem))


def _post_clz64(e: SymState, r: SymState) -> z3.BoolRef:
    v = e.regs[0]
    res = r.regs[0]
    # Exact mathematical definition of CLZ over all 64-bit unsigned values.
    checks = [z3.ULE(res, bv64(64))]
    checks.append(z3.Implies(v == bv64(0), res == bv64(64)))
    for k in range(64):
        msb_at_k = z3.And(
            z3.Extract(63 - k, 63 - k, v) == z3.BitVecVal(1, 1),
            z3.Extract(63, 64 - k, v) == z3.BitVecVal(0, k) if k > 0 else z3.BoolVal(True),
        )
        checks.append(z3.Implies(msb_at_k, res == bv64(k)))
    return z3.And(*checks, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_u256_add",
    setup=_setup_u256_ternary,
    precond=_pre_u256_ternary,
    postcond=_post_u256_add,
))

register_spec(ProofSpec(
    name="mako_u256_sub",
    setup=_setup_u256_ternary,
    precond=_pre_u256_ternary,
    postcond=_post_u256_sub,
))

register_spec(ProofSpec(
    name="mako_u256_cmp",
    setup=_setup_u256_binary,
    postcond=_post_u256_cmp,
))

register_spec(ProofSpec(
    name="mako_u256_is_zero",
    setup=_setup_u256_unary,
    postcond=_post_u256_is_zero,
))

register_spec(ProofSpec(
    name="mako_u256_eq",
    setup=_setup_u256_binary,
    postcond=_post_u256_eq,
))

register_spec(ProofSpec(
    name="mako_bswap64",
    postcond=_post_bswap64,
))

register_spec(ProofSpec(
    name="mako_clz64",
    postcond=_post_clz64,
))
