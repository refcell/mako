"""100% formal machine-code proofs for src/common/crypto/mont4.S and mont4_redc.S
(0-frame register-resident 4-limb SOS Montgomery multiplier & symmetric squarer)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, load_u256_le, register_spec

BV512 = z3.BitVecSort(512)
BV384 = z3.BitVecSort(384)
BV256 = z3.BitVecSort(256)
BV64 = z3.BitVecSort(64)

_UF_REDC4 = z3.Function("mont4_redc", BV512, BV256, BV64, BV256)
_UF_REDC4_HI = z3.Function("mont4_redc_hi", BV384, BV64, BV256, BV64, BV256)


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _adds64(a: z3.BitVecRef, b: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    res = a + b
    return res, z3.ULT(res, a)


def _adcs64(
    a: z3.BitVecRef, b: z3.BitVecRef, cin: z3.BoolRef
) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    c_ext = z3.If(cin, z3.BitVecVal(1, 65), z3.BitVecVal(0, 65))
    u = z3.ZeroExt(1, a) + z3.ZeroExt(1, b) + c_ext
    return z3.Extract(63, 0, u), z3.Extract(64, 64, u) == z3.BitVecVal(1, 1)


def _mul_hi64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.ZeroExt(64, b))

def _subs64(a: z3.BitVecRef, b: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    return a - b, z3.UGE(a, b)


def _sbcs64(
    a: z3.BitVecRef, b: z3.BitVecRef, cin: z3.BoolRef
) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    c_ext = z3.If(cin, z3.BitVecVal(1, 65), z3.BitVecVal(0, 65))
    u = z3.ZeroExt(1, a) + z3.ZeroExt(1, ~b) + c_ext
    return z3.Extract(63, 0, u), z3.Extract(64, 64, u) == z3.BitVecVal(1, 1)


def _redc4_round(
    t0: z3.BitVecRef,
    t1: z3.BitVecRef,
    t2: z3.BitVecRef,
    t3: z3.BitVecRef,
    t4: z3.BitVecRef,
    k_in: z3.BitVecRef,
    ms: List[z3.BitVecRef],
    n0inv: z3.BitVecRef,
) -> Tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]:
    mu = t0 * n0inv
    _, c = _adds64(t0, ms[0] * mu)
    t1, c = _adcs64(t1, ms[1] * mu, c)
    t2, c = _adcs64(t2, ms[2] * mu, c)
    t3, c = _adcs64(t3, ms[3] * mu, c)
    t4, c = _adcs64(t4, k_in, c)
    k, _ = _adcs64(bv64(0), bv64(0), c)

    t1, c = _adds64(t1, _mul_hi64(ms[0], mu))
    t2, c = _adcs64(t2, _mul_hi64(ms[1], mu), c)
    t3, c = _adcs64(t3, _mul_hi64(ms[2], mu), c)
    t4, c = _adcs64(t4, _mul_hi64(ms[3], mu), c)
    k, _ = _adcs64(k, bv64(0), c)
    return t1, t2, t3, t4, k


# --- 1. mako_mont4_mul: 0-frame 16-mul 512-bit product -> mako_mont4_redc_lo -


def _mont4_redc_lo_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mont4_redc_lo":
        dp, mp, n0 = st.regs[0], st.regs[1], st.regs[2]
        check_mem_access(st, dp, 32, True, obligations, f"m4r_d_0x{st.pc:x}")
        check_mem_access(st, mp, 32, False, obligations, f"m4r_m_0x{st.pc:x}")
        t512 = z3.Concat(*reversed([st.regs[4 + i] for i in range(8)]))
        mv = load_u256_le(st.mem, mp)
        res = _UF_REDC4(t512, mv, n0)
        for i in range(4):
            st.mem = _store_ov(
                st.mem, dp + bv64(8 * i), z3.Extract(64 * i + 63, 64 * i, res), 8
            )
        clobber_caller_saved(st, f"m4r_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mont4_redc_lo handler")


def _setup_mont4_mul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
        MemRegion("m", st.regs[3], bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(st.regs[0], st.regs[1], 32),
        _disjoint_or_eq(st.regs[0], st.regs[2], 32),
        _disjoint_or_eq(st.regs[0], st.regs[3], 32),
    ])


def _post_mont4_mul(e: SymState, st: SymState) -> z3.BoolRef:
    a = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    b = [load_le(e.mem, e.regs[2] + bv64(8 * i), 8) for i in range(4)]
    mv = load_u256_le(e.mem, e.regs[3])
    n0 = e.regs[4]

    # Row b0
    t = [a[0] * b[0], a[1] * b[0], a[2] * b[0], a[3] * b[0], bv64(0), bv64(0), bv64(0), bv64(0)]
    t[1], c = _adds64(t[1], _mul_hi64(a[0], b[0]))
    t[2], c = _adcs64(t[2], _mul_hi64(a[1], b[0]), c)
    t[3], c = _adcs64(t[3], _mul_hi64(a[2], b[0]), c)
    t[4], _ = _adcs64(_mul_hi64(a[3], b[0]), bv64(0), c)

    # Rows b1..b3
    for i in range(1, 4):
        bi = b[i]
        t[i], c = _adds64(t[i], a[0] * bi)
        t[i + 1], c = _adcs64(t[i + 1], a[1] * bi, c)
        t[i + 2], c = _adcs64(t[i + 2], a[2] * bi, c)
        t[i + 3], c = _adcs64(t[i + 3], a[3] * bi, c)
        t[i + 4], _ = _adcs64(bv64(0), bv64(0), c)
        t[i + 1], c = _adds64(t[i + 1], _mul_hi64(a[0], bi))
        t[i + 2], c = _adcs64(t[i + 2], _mul_hi64(a[1], bi), c)
        t[i + 3], c = _adcs64(t[i + 3], _mul_hi64(a[2], bi), c)
        t[i + 4], _ = _adcs64(t[i + 4], _mul_hi64(a[3], bi), c)

    t512 = z3.Concat(*reversed(t))
    return load_u256_le(st.mem, e.regs[0]) == _UF_REDC4(t512, mv, n0)


register_spec(ProofSpec(
    name="mako_mont4_mul",
    stack_limit=64,
    setup=_setup_mont4_mul,
    call_handler=_mont4_redc_lo_handler,
    postcond=_post_mont4_mul,
))


# --- 2. mako_mont4_sqr: 0-frame symmetric 10-mul square -> mako_mont4_redc_lo


def _setup_mont4_sqr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("a", st.regs[1], bv64(32), writable=False),
        MemRegion("m", st.regs[2], bv64(32), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(st.regs[0], st.regs[1], 32),
        _disjoint_or_eq(st.regs[0], st.regs[2], 32),
    ])


def _post_mont4_sqr(e: SymState, st: SymState) -> z3.BoolRef:
    a0, a1, a2, a3 = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    mv = load_u256_le(e.mem, e.regs[2])
    n0 = e.regs[3]

    # Off-diagonal row 0: a0 * (a1, a2, a3)
    r1, r2, r3 = a0 * a1, a0 * a2, a0 * a3
    r2, c = _adds64(r2, _mul_hi64(a0, a1))
    r3, c = _adcs64(r3, _mul_hi64(a0, a2), c)
    r4, _ = _adcs64(_mul_hi64(a0, a3), bv64(0), c)

    # Off-diagonal row 1: a1 * (a2, a3)
    r3, c = _adds64(r3, a1 * a2)
    r4, c = _adcs64(r4, a1 * a3, c)
    r5, _ = _adcs64(_mul_hi64(a1, a3), bv64(0), c)
    r4, c = _adds64(r4, _mul_hi64(a1, a2))
    r5, _ = _adcs64(r5, bv64(0), c)

    # Off-diagonal row 2: a2 * a3
    r5, c = _adds64(r5, a2 * a3)
    r6, _ = _adcs64(_mul_hi64(a2, a3), bv64(0), c)

    # Double r1..r6 -> r1..r7
    r1, c = _adds64(r1, r1)
    r2, c = _adcs64(r2, r2, c)
    r3, c = _adcs64(r3, r3, c)
    r4, c = _adcs64(r4, r4, c)
    r5, c = _adcs64(r5, r5, c)
    r6, c = _adcs64(r6, r6, c)
    r7, _ = _adcs64(bv64(0), bv64(0), c)

    # Add 4 diagonal squares a0^2..a3^2
    r0 = a0 * a0
    r1, c = _adds64(r1, _mul_hi64(a0, a0))
    r2, c = _adcs64(r2, a1 * a1, c)
    r3, c = _adcs64(r3, _mul_hi64(a1, a1), c)
    r4, c = _adcs64(r4, a2 * a2, c)
    r5, c = _adcs64(r5, _mul_hi64(a2, a2), c)
    r6, c = _adcs64(r6, a3 * a3, c)
    r7, _ = _adcs64(r7, _mul_hi64(a3, a3), c)

    t512 = z3.Concat(r7, r6, r5, r4, r3, r2, r1, r0)
    return load_u256_le(st.mem, e.regs[0]) == _UF_REDC4(t512, mv, n0)


register_spec(ProofSpec(
    name="mako_mont4_sqr",
    stack_limit=64,
    setup=_setup_mont4_sqr,
    call_handler=_mont4_redc_lo_handler,
    postcond=_post_mont4_sqr,
))


# --- 3. mako_mont4_redc_lo: REDC rounds 0 & 1 -> mako_mont4_redc_hi ----------


def _mont4_redc_hi_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mont4_redc_hi":
        dp, n0, k1 = st.regs[0], st.regs[2], st.regs[3]
        check_mem_access(st, dp, 32, True, obligations, f"m4h_d_0x{st.pc:x}")
        t384 = z3.Concat(*reversed([st.regs[6 + i] for i in range(6)]))
        mv = z3.Concat(*reversed([st.regs[12 + i] for i in range(4)]))
        res = _UF_REDC4_HI(t384, k1, mv, n0)
        for i in range(4):
            st.mem = _store_ov(
                st.mem, dp + bv64(8 * i), z3.Extract(64 * i + 63, 64 * i, res), 8
            )
        clobber_caller_saved(st, f"m4h_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mont4_redc_hi handler")


def _setup_mont4_redc_lo(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(32), writable=True),
        MemRegion("m", st.regs[1], bv64(32), writable=False),
    ])
    st.path_conds.append(_disjoint_or_eq(st.regs[0], st.regs[1], 32))


def _post_mont4_redc_lo(e: SymState, st: SymState) -> z3.BoolRef:
    ms = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(4)]
    mv = z3.Concat(*reversed(ms))
    n0 = e.regs[2]
    t = [e.regs[4 + i] for i in range(8)]

    t[1], t[2], t[3], t[4], k0 = _redc4_round(t[0], t[1], t[2], t[3], t[4], bv64(0), ms, n0)
    t[2], t[3], t[4], t[5], k1 = _redc4_round(t[1], t[2], t[3], t[4], t[5], k0, ms, n0)

    t384 = z3.Concat(t[7], t[6], t[5], t[4], t[3], t[2])
    return load_u256_le(st.mem, e.regs[0]) == _UF_REDC4_HI(t384, k1, mv, n0)


register_spec(ProofSpec(
    name="mako_mont4_redc_lo",
    stack_limit=64,
    setup=_setup_mont4_redc_lo,
    call_handler=_mont4_redc_hi_handler,
    postcond=_post_mont4_redc_lo,
))


# --- 4. mako_mont4_redc_hi: REDC rounds 2 & 3 + branchless 5-limb sub --------


def _setup_mont4_redc_hi(st: SymState) -> None:
    st.regions.append(MemRegion("dst", st.regs[0], bv64(32), writable=True))


def _post_mont4_redc_hi(e: SymState, st: SymState) -> z3.BoolRef:
    ms = [e.regs[12 + i] for i in range(4)]
    mv = z3.Concat(*reversed(ms))
    n0, k1 = e.regs[2], e.regs[3]
    t2, t3, t4, t5, t6, t7 = [e.regs[6 + i] for i in range(6)]

    t3, t4, t5, t6, k2 = _redc4_round(t2, t3, t4, t5, t6, k1, ms, n0)
    t4, t5, t6, t7, k3 = _redc4_round(t3, t4, t5, t6, t7, k2, ms, n0)

    d0, c = _subs64(t4, ms[0])
    d1, c = _sbcs64(t5, ms[1], c)
    d2, c = _sbcs64(t6, ms[2], c)
    d3, c = _sbcs64(t7, ms[3], c)
    _, c = _sbcs64(k3, bv64(0), c)
    r0 = z3.If(c, d0, t4)
    r1 = z3.If(c, d1, t5)
    r2 = z3.If(c, d2, t6)
    r3 = z3.If(c, d3, t7)
    return load_u256_le(st.mem, e.regs[0]) == z3.Concat(r3, r2, r1, r0)


register_spec(ProofSpec(
    name="mako_mont4_redc_hi",
    stack_limit=64,
    setup=_setup_mont4_redc_hi,
    postcond=_post_mont4_redc_hi,
))
