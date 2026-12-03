"""100% formal machine-code proofs for src/common/primitives/u512.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, register_spec

_U512_SZ = 64


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef) -> z3.BoolRef:
    s = bv64(_U512_SZ)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _load_u512_le(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    limbs = [load_le(mem, base + bv64(8 * i), 8) for i in range(7, -1, -1)]
    return z3.Concat(*limbs)


def _load_u512_be(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, base + bv64(i), 1) for i in range(64)])


def _setup_ternary(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(_U512_SZ), writable=True),
        MemRegion("a", st.regs[1], bv64(_U512_SZ), writable=False),
        MemRegion("b", st.regs[2], bv64(_U512_SZ), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1]))
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[2]))


def _setup_unary_dst(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(_U512_SZ), writable=True),
        MemRegion("src", st.regs[1], bv64(_U512_SZ), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1]))


def _setup_binary_ro(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(_U512_SZ), writable=False),
        MemRegion("b", st.regs[1], bv64(_U512_SZ), writable=False),
    ])


def _setup_unary_ro(st: SymState) -> None:
    st.regions.append(MemRegion("a", st.regs[0], bv64(_U512_SZ), writable=False))


# 1. mako_u512_add
def _post_add(e: SymState, r: SymState) -> z3.BoolRef:
    a = z3.ZeroExt(1, _load_u512_le(e.mem, e.regs[1]))
    b = z3.ZeroExt(1, _load_u512_le(e.mem, e.regs[2]))
    total = a + b
    dst = _load_u512_le(r.mem, e.regs[0])
    carry = z3.ZeroExt(63, z3.Extract(512, 512, total))
    return z3.And(dst == z3.Extract(511, 0, total), r.regs[0] == carry)


register_spec(ProofSpec(name="mako_u512_add", setup=_setup_ternary, postcond=_post_add))


# 2. mako_u512_sub
def _post_sub(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u512_le(e.mem, e.regs[1])
    b = _load_u512_le(e.mem, e.regs[2])
    dst = _load_u512_le(r.mem, e.regs[0])
    borrow = z3.If(z3.ULT(a, b), bv64(1), bv64(0))
    return z3.And(dst == (a - b), r.regs[0] == borrow)


register_spec(ProofSpec(name="mako_u512_sub", setup=_setup_ternary, postcond=_post_sub))


# 3. mako_u512_cmp
def _post_cmp(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u512_le(e.mem, e.regs[0])
    b = _load_u512_le(e.mem, e.regs[1])
    exp = z3.If(z3.ULT(a, b), bv64(-1), z3.If(a == b, bv64(0), bv64(1)))
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_u512_cmp", setup=_setup_binary_ro, postcond=_post_cmp))


# 4. mako_u512_is_zero
def _post_is_zero(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u512_le(e.mem, e.regs[0])
    return z3.And(
        r.regs[0] == z3.If(a == z3.BitVecVal(0, 512), bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(name="mako_u512_is_zero", setup=_setup_unary_ro, postcond=_post_is_zero))


# 5. mako_u512_eq
def _post_eq(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u512_le(e.mem, e.regs[0])
    b = _load_u512_le(e.mem, e.regs[1])
    return z3.And(
        r.regs[0] == z3.If(a == b, bv64(1), bv64(0)),
        r.mem.eq_mem(e.mem),
    )


register_spec(ProofSpec(name="mako_u512_eq", setup=_setup_binary_ro, postcond=_post_eq))


# 6. mako_u512_from_be
register_spec(ProofSpec(
    name="mako_u512_from_be",
    setup=_setup_unary_dst,
    postcond=lambda e, r: _load_u512_le(r.mem, e.regs[0]) == _load_u512_be(e.mem, e.regs[1]),
))


# 7. mako_u512_to_be
register_spec(ProofSpec(
    name="mako_u512_to_be",
    setup=_setup_unary_dst,
    postcond=lambda e, r: _load_u512_be(r.mem, e.regs[0]) == _load_u512_le(e.mem, e.regs[1]),
))


# 8. mako_u512_shl1
def _post_shl1(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u512_le(e.mem, e.regs[1])
    dst = _load_u512_le(r.mem, e.regs[0])
    carry = z3.ZeroExt(63, z3.Extract(511, 511, a))
    return z3.And(dst == (a << z3.BitVecVal(1, 512)), r.regs[0] == carry)


register_spec(ProofSpec(name="mako_u512_shl1", setup=_setup_unary_dst, postcond=_post_shl1))


# 9. mako_u512_shr1
def _post_shr1(e: SymState, r: SymState) -> z3.BoolRef:
    a = _load_u512_le(e.mem, e.regs[1])
    dst = _load_u512_le(r.mem, e.regs[0])
    bit0 = z3.ZeroExt(63, z3.Extract(0, 0, a))
    return z3.And(dst == z3.LShR(a, z3.BitVecVal(1, 512)), r.regs[0] == bit0)


register_spec(ProofSpec(name="mako_u512_shr1", setup=_setup_unary_dst, postcond=_post_shr1))


# 10. mako_u512_bitlen
def _clz64_expr(w: z3.BitVecRef) -> z3.BitVecRef:
    expr = bv64(64)
    for b in range(64):
        expr = z3.If(z3.Extract(b, b, w) == z3.BitVecVal(1, 1), bv64(63 - b), expr)
    return expr


def _post_bitlen(e: SymState, r: SymState) -> z3.BoolRef:
    base = e.regs[0]
    limbs = [load_le(e.mem, base + bv64(8 * i), 8) for i in range(8)]
    exp = bv64(0)
    for i in range(8):
        exp = z3.If(limbs[i] != bv64(0), bv64(64 * (i + 1)) - _clz64_expr(limbs[i]), exp)
    return z3.And(r.regs[0] == exp, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(name="mako_u512_bitlen", setup=_setup_unary_ro, postcond=_post_bitlen))
