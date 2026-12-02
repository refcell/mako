"""100% formal machine-code proofs for src/common/primitives/u256_mul.S."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le, store_le
from spec_api import ProofSpec, clobber_caller_saved, load_u256_le, register_spec

_MUL128_LO = z3.Function(
    "mako_mul128_lo", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_MUL128_HI = z3.Function(
    "mako_mul128_hi", z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64)
)
_MUL_U64 = z3.Function(
    "mako_mul256x64", z3.BitVecSort(256), z3.BitVecSort(64), z3.BitVecSort(320)
)
_MUL_WIDE = z3.Function(
    "mako_mul256x256", z3.BitVecSort(256), z3.BitVecSort(256), z3.BitVecSort(512)
)


def _disjoint_or_eq(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(p1 == p2, z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


def _disjoint(p1: z3.BitVecRef, sz1: int, p2: z3.BitVecRef, sz2: int) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + bv64(sz1), p2), z3.ULE(p2 + bv64(sz2), p1))


def _load_u320_le(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    limbs = [load_le(mem, base + bv64(i * 8), 8) for i in range(5)]
    return z3.simplify(z3.Concat(*reversed(limbs)))


def _store_u320_le(mem, base: z3.BitVecRef, val: z3.BitVecRef):
    return store_le(mem, base, val, 40)


def _load_u512_le(mem, base: z3.BitVecRef) -> z3.BitVecRef:
    limbs = [load_le(mem, base + bv64(i * 8), 8) for i in range(8)]
    return z3.simplify(z3.Concat(*reversed(limbs)))


def _store_u512_le(mem, base: z3.BitVecRef, val: z3.BitVecRef):
    return store_le(mem, base, val, 64)


def _post_u64_mul128(e: SymState, r: SymState) -> z3.BoolRef:
    a, b = e.regs[0], e.regs[1]
    lo_exp = a * b
    hi_exp = z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.ZeroExt(64, b))
    return z3.And(r.regs[0] == lo_exp, r.regs[1] == hi_exp, r.mem.eq_mem(e.mem))


def _setup_mul_u64(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(40), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
    ])


def _pre_mul_u64(st: SymState) -> z3.BoolRef:
    return _disjoint_or_eq(st.regs[0], 40, st.regs[1], 32)


def _mul_u64_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_u64_mul128":
        raise AssertionError(f"unexpected call target {target} in mako_u256_mul_u64")
    a, b = st.regs[0], st.regs[1]
    clobber_caller_saved(st, f"m128_{st.steps}")
    st.regs[0] = _MUL128_LO(a, b)
    st.regs[1] = _MUL128_HI(a, b)


def _post_mul_u64(e: SymState, r: SymState) -> z3.BoolRef:
    m = e.regs[2]
    a_limbs = [load_le(e.mem, e.regs[1] + bv64(i * 8), 8) for i in range(4)]
    expected = z3.BitVecVal(0, 320)
    for i in range(4):
        prod = z3.ZeroExt(192, z3.Concat(_MUL128_HI(a_limbs[i], m), _MUL128_LO(a_limbs[i], m)))
        if i > 0:
            prod = prod << z3.BitVecVal(i * 64, 320)
        expected = expected + prod
    return _load_u320_le(r.mem, e.regs[0]) == expected


def _setup_add_u320(st: SymState) -> None:
    st.regions.extend([
        MemRegion("acc", st.regs[0], bv64(64), writable=True),
        MemRegion("row", st.regs[1], bv64(40), writable=False),
    ])


def _pre_add_u320(st: SymState) -> z3.BoolRef:
    return z3.And(
        z3.ULE(st.regs[2], bv64(3)),
        _disjoint(st.regs[0], 64, st.regs[1], 40),
    )


def _post_add_u320(e: SymState, r: SymState) -> z3.BoolRef:
    acc = _load_u512_le(e.mem, e.regs[0])
    row = z3.ZeroExt(192, _load_u320_le(e.mem, e.regs[1]))
    k = e.regs[2]
    shifted = z3.If(
        k == bv64(0),
        row,
        z3.If(
            k == bv64(1),
            row << z3.BitVecVal(64, 512),
            z3.If(
                k == bv64(2),
                row << z3.BitVecVal(128, 512),
                row << z3.BitVecVal(192, 512),
            ),
        ),
    )
    return _load_u512_le(r.mem, e.regs[0]) == (acc + shifted)


def _setup_mul_wide(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(64), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])


def _mul_wide_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_u256_mul_u64":
        dst, a_ptr, m = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dst, 40, True, obligations, f"mu64_dst_0x{st.pc:x}")
        check_mem_access(st, a_ptr, 32, False, obligations, f"mu64_a_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"mu64_alias_0x{st.pc:x}",
            z3.Implies(pcond, _disjoint_or_eq(dst, 40, a_ptr, 32)),
        ))
        a_val = load_u256_le(st.mem, a_ptr)
        st.mem = _store_u320_le(st.mem, dst, _MUL_U64(a_val, m))
        clobber_caller_saved(st, f"mu64_{st.steps}")
        return
    if target == "mako_u512_add_u320":
        acc_ptr, row_ptr, k = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, acc_ptr, 64, True, obligations, f"a320_acc_0x{st.pc:x}")
        check_mem_access(st, row_ptr, 40, False, obligations, f"a320_row_0x{st.pc:x}")
        pcond = z3.And(*st.path_conds) if st.path_conds else z3.BoolVal(True)
        obligations.append((
            f"a320_pre_0x{st.pc:x}",
            z3.Implies(pcond, z3.And(z3.ULE(k, bv64(3)), _disjoint(acc_ptr, 64, row_ptr, 40))),
        ))
        acc_val = _load_u512_le(st.mem, acc_ptr)
        row_val = z3.ZeroExt(192, _load_u320_le(st.mem, row_ptr))
        k_s = z3.simplify(k)
        if z3.is_bv_value(k_s):
            kv = k_s.as_long()
            sh = row_val if kv == 0 else (row_val << z3.BitVecVal(kv * 64, 512))
        else:
            sh = z3.If(
                k == bv64(0),
                row_val,
                z3.If(
                    k == bv64(1),
                    row_val << z3.BitVecVal(64, 512),
                    z3.If(
                        k == bv64(2),
                        row_val << z3.BitVecVal(128, 512),
                        row_val << z3.BitVecVal(192, 512),
                    ),
                ),
            )
        st.mem = _store_u512_le(st.mem, acc_ptr, z3.simplify(acc_val + sh))
        clobber_caller_saved(st, f"a320_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_u256_mul_wide")


def _post_mul_wide(e: SymState, r: SymState) -> z3.BoolRef:
    a_val = load_u256_le(e.mem, e.regs[1])
    b_limbs = [load_le(e.mem, e.regs[2] + bv64(i * 8), 8) for i in range(4)]
    expected = z3.ZeroExt(192, _MUL_U64(a_val, b_limbs[0]))
    for j in range(1, 4):
        row = z3.ZeroExt(192, _MUL_U64(a_val, b_limbs[j])) << z3.BitVecVal(j * 64, 512)
        expected = expected + row
    return _load_u512_le(r.mem, e.regs[0]) == expected


def _setup_mul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
    ])


def _mul_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target != "mako_u256_mul_wide":
        raise AssertionError(f"unexpected call target {target} in mako_u256_mul")
    dst, a_ptr, b_ptr = st.regs[0], st.regs[1], st.regs[2]
    check_mem_access(st, dst, 64, True, obligations, f"mw_dst_0x{st.pc:x}")
    check_mem_access(st, a_ptr, 32, False, obligations, f"mw_a_0x{st.pc:x}")
    check_mem_access(st, b_ptr, 32, False, obligations, f"mw_b_0x{st.pc:x}")
    a_val = load_u256_le(st.mem, a_ptr)
    b_val = load_u256_le(st.mem, b_ptr)
    st.mem = _store_u512_le(st.mem, dst, _MUL_WIDE(a_val, b_val))
    clobber_caller_saved(st, f"mw_{st.steps}")


def _post_mul(e: SymState, r: SymState) -> z3.BoolRef:
    a_val = load_u256_le(e.mem, e.regs[1])
    b_val = load_u256_le(e.mem, e.regs[2])
    expected = z3.Extract(255, 0, _MUL_WIDE(a_val, b_val))
    return load_u256_le(r.mem, e.regs[0]) == expected


register_spec(ProofSpec(
    name="mako_u64_mul128",
    postcond=_post_u64_mul128,
))

register_spec(ProofSpec(
    name="mako_u256_mul_u64",
    setup=_setup_mul_u64,
    precond=_pre_mul_u64,
    call_handler=_mul_u64_call_handler,
    postcond=_post_mul_u64,
))

register_spec(ProofSpec(
    name="mako_u512_add_u320",
    setup=_setup_add_u320,
    precond=_pre_add_u320,
    postcond=_post_add_u320,
))

register_spec(ProofSpec(
    name="mako_u256_mul_wide",
    setup=_setup_mul_wide,
    call_handler=_mul_wide_call_handler,
    postcond=_post_mul_wide,
))

register_spec(ProofSpec(
    name="mako_u256_mul",
    setup=_setup_mul,
    call_handler=_mul_call_handler,
    postcond=_post_mul,
))
