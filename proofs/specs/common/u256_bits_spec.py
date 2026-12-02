"""100% formal machine-code proofs for src/common/primitives/u256_bits.S."""

import z3

from aarch64_sem import MemRegion, SymState, bv64, load_le
from spec_api import ProofSpec, load_u256_le, register_spec


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _load_u256_be(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Concat(*[load_le(mem, base + bv64(i), 1) for i in range(32)])


def _setup_u256_unary_dst(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("src", st.regs[1], bv64(32), writable=False),
    ])


def _pre_u256_unary_dst(st: SymState) -> z3.BoolRef:
    return _disjoint_or_eq(st.regs[0], st.regs[1], 32)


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


def _setup_u256_cmp(st: SymState) -> None:
    st.regions.extend([
        MemRegion("a", st.regs[0], bv64(32), writable=False),
        MemRegion("b", st.regs[1], bv64(32), writable=False),
    ])


def _post_from_be(e: SymState, r: SymState) -> z3.BoolRef:
    return load_u256_le(r.mem, e.regs[0]) == _load_u256_be(e.mem, e.regs[1])


def _post_to_be(e: SymState, r: SymState) -> z3.BoolRef:
    return _load_u256_be(r.mem, e.regs[0]) == load_u256_le(e.mem, e.regs[1])


def _post_and(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    b = load_u256_le(e.mem, e.regs[2])
    return load_u256_le(r.mem, e.regs[0]) == (a & b)


def _post_or(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    b = load_u256_le(e.mem, e.regs[2])
    return load_u256_le(r.mem, e.regs[0]) == (a | b)


def _post_xor(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    b = load_u256_le(e.mem, e.regs[2])
    return load_u256_le(r.mem, e.regs[0]) == (a ^ b)


def _post_not(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    return load_u256_le(r.mem, e.regs[0]) == (~a)


def _post_shl(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    s = e.regs[2]
    expected = z3.If(
        z3.UGE(s, bv64(256)),
        z3.BitVecVal(0, 256),
        a << z3.ZeroExt(192, s),
    )
    return load_u256_le(r.mem, e.regs[0]) == expected


def _post_shr(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    s = e.regs[2]
    expected = z3.If(
        z3.UGE(s, bv64(256)),
        z3.BitVecVal(0, 256),
        z3.LShR(a, z3.ZeroExt(192, s)),
    )
    return load_u256_le(r.mem, e.regs[0]) == expected


def _post_sar(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[1])
    s = e.regs[2]
    sign_fill = z3.If(
        a < z3.BitVecVal(0, 256),
        z3.BitVecVal((1 << 256) - 1, 256),
        z3.BitVecVal(0, 256),
    )
    expected = z3.If(
        z3.UGE(s, bv64(256)),
        sign_fill,
        a >> z3.ZeroExt(192, s),
    )
    return load_u256_le(r.mem, e.regs[0]) == expected


def _post_slt(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    b = load_u256_le(e.mem, e.regs[1])
    expected = z3.If(a < b, bv64(1), bv64(0))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


def _post_sgt(e: SymState, r: SymState) -> z3.BoolRef:
    a = load_u256_le(e.mem, e.regs[0])
    b = load_u256_le(e.mem, e.regs[1])
    expected = z3.If(a > b, bv64(1), bv64(0))
    return z3.And(r.regs[0] == expected, r.mem.eq_mem(e.mem))


register_spec(ProofSpec(
    name="mako_u256_from_be",
    setup=_setup_u256_unary_dst,
    precond=_pre_u256_unary_dst,
    postcond=_post_from_be,
))

register_spec(ProofSpec(
    name="mako_u256_to_be",
    setup=_setup_u256_unary_dst,
    precond=_pre_u256_unary_dst,
    postcond=_post_to_be,
))

register_spec(ProofSpec(
    name="mako_u256_and",
    setup=_setup_u256_ternary,
    precond=_pre_u256_ternary,
    postcond=_post_and,
))

register_spec(ProofSpec(
    name="mako_u256_or",
    setup=_setup_u256_ternary,
    precond=_pre_u256_ternary,
    postcond=_post_or,
))

register_spec(ProofSpec(
    name="mako_u256_xor",
    setup=_setup_u256_ternary,
    precond=_pre_u256_ternary,
    postcond=_post_xor,
))

register_spec(ProofSpec(
    name="mako_u256_not",
    setup=_setup_u256_unary_dst,
    precond=_pre_u256_unary_dst,
    postcond=_post_not,
))

register_spec(ProofSpec(
    name="mako_u256_shl",
    setup=_setup_u256_unary_dst,
    precond=_pre_u256_unary_dst,
    postcond=_post_shl,
))

register_spec(ProofSpec(
    name="mako_u256_shr",
    setup=_setup_u256_unary_dst,
    precond=_pre_u256_unary_dst,
    postcond=_post_shr,
))

register_spec(ProofSpec(
    name="mako_u256_sar",
    setup=_setup_u256_unary_dst,
    precond=_pre_u256_unary_dst,
    postcond=_post_sar,
))

register_spec(ProofSpec(
    name="mako_u256_slt",
    setup=_setup_u256_cmp,
    postcond=_post_slt,
))

register_spec(ProofSpec(
    name="mako_u256_sgt",
    setup=_setup_u256_cmp,
    postcond=_post_sgt,
))
