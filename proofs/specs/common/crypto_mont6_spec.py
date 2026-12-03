"""100% formal machine-code proofs for src/common/crypto/mont6.S (6-limb CIOS Montgomery)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

BV448 = z3.BitVecSort(448)
BV384 = z3.BitVecSort(384)
BV64 = z3.BitVecSort(64)

_UF_STEP6 = z3.Function("mont6_step", BV448, BV64, BV384, BV384, BV64, BV448)


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _disjoint(
    p1: z3.BitVecRef, s1: z3.BitVecRef, p2: z3.BitVecRef, s2: z3.BitVecRef
) -> z3.BoolRef:
    return z3.Or(z3.ULE(p1 + s1, p2), z3.ULE(p2 + s2, p1))


def _store_ov(mem: SymMem, addr: z3.BitVecRef, val: z3.BitVecRef, nbytes: int) -> SymMem:
    addr_s = z3.simplify(addr)
    kept = tuple(w for w in mem.writes if not (w[0].eq(addr_s) and w[2] == nbytes))
    return SymMem(mem.base, kept + ((addr_s, val, nbytes),), mem.bv_conds, mem.rodata)


def _load_u384_le(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    limbs = [load_le(mem, addr + bv64(8 * i), 8) for i in range(6)]
    return z3.Concat(*reversed(limbs))


def _load_u448_le(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    limbs = [load_le(mem, addr + bv64(8 * i), 8) for i in range(7)]
    return z3.Concat(*reversed(limbs))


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


# --- 1. mako_mont6_step: exact bit-for-bit 6-limb CIOS step ------------------

def _setup_mont6_step(st: SymState) -> None:
    st.regions.extend([
        MemRegion("t", st.regs[0], bv64(56), writable=True),
        MemRegion("b", st.regs[2], bv64(48), writable=False),
        MemRegion("m", st.regs[3], bv64(48), writable=False),
    ])


def _pre_mont6_step(st: SymState) -> z3.BoolRef:
    t6 = load_le(st.mem, st.regs[0] + bv64(48), 8)
    return z3.And(
        _disjoint(st.regs[0], bv64(56), st.regs[2], bv64(48)),
        _disjoint(st.regs[0], bv64(56), st.regs[3], bv64(48)),
        z3.ULE(t6, bv64(1)),
    )


def _post_mont6_step(e: SymState, st: SymState) -> z3.BoolRef:
    ts = [load_le(e.mem, e.regs[0] + bv64(8 * j), 8) for j in range(7)]
    bs = [load_le(e.mem, e.regs[2] + bv64(8 * j), 8) for j in range(6)]
    ms = [load_le(e.mem, e.regs[3] + bv64(8 * j), 8) for j in range(6)]
    ai, n0inv = e.regs[1], e.regs[4]

    # Phase 1: (t0..t6, t7) += ai * b[0..5] via two linear carry chains (lo + hi<<64).
    t0, c = _adds64(ts[0], bs[0] * ai)
    t1, c = _adcs64(ts[1], bs[1] * ai, c)
    t2, c = _adcs64(ts[2], bs[2] * ai, c)
    t3, c = _adcs64(ts[3], bs[3] * ai, c)
    t4, c = _adcs64(ts[4], bs[4] * ai, c)
    t5, c = _adcs64(ts[5], bs[5] * ai, c)
    t6, c = _adcs64(ts[6], bv64(0), c)
    t7, _ = _adcs64(bv64(0), bv64(0), c)

    t1, c = _adds64(t1, _mul_hi64(bs[0], ai))
    t2, c = _adcs64(t2, _mul_hi64(bs[1], ai), c)
    t3, c = _adcs64(t3, _mul_hi64(bs[2], ai), c)
    t4, c = _adcs64(t4, _mul_hi64(bs[3], ai), c)
    t5, c = _adcs64(t5, _mul_hi64(bs[4], ai), c)
    t6, c = _adcs64(t6, _mul_hi64(bs[5], ai), c)
    t7, _ = _adcs64(t7, bv64(0), c)

    # Phase 2: mu = t0 * n0inv; (t0..t6, t7) += mu * m[0..5]; shift right 64 bits -> (t1..t7).
    mu = t0 * n0inv
    _, c = _adds64(t0, ms[0] * mu)
    t1, c = _adcs64(t1, ms[1] * mu, c)
    t2, c = _adcs64(t2, ms[2] * mu, c)
    t3, c = _adcs64(t3, ms[3] * mu, c)
    t4, c = _adcs64(t4, ms[4] * mu, c)
    t5, c = _adcs64(t5, ms[5] * mu, c)
    t6, c = _adcs64(t6, bv64(0), c)
    t7, _ = _adcs64(t7, bv64(0), c)

    t1, c = _adds64(t1, _mul_hi64(ms[0], mu))
    t2, c = _adcs64(t2, _mul_hi64(ms[1], mu), c)
    t3, c = _adcs64(t3, _mul_hi64(ms[2], mu), c)
    t4, c = _adcs64(t4, _mul_hi64(ms[3], mu), c)
    t5, c = _adcs64(t5, _mul_hi64(ms[4], mu), c)
    t6, c = _adcs64(t6, _mul_hi64(ms[5], mu), c)
    t7, _ = _adcs64(t7, bv64(0), c)

    want = z3.Concat(t7, t6, t5, t4, t3, t2, t1)
    return _load_u448_le(st.mem, e.regs[0]) == want


register_spec(ProofSpec(
    name="mako_mont6_step",
    stack_limit=64,
    setup=_setup_mont6_step,
    precond=_pre_mont6_step,
    postcond=_post_mont6_step,
))


# --- 2. mako_mont6_mul: 6-step CIOS + exact 7-limb conditional reduction -----

def _mont6_mul_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mont6_step":
        tp, ai, bp, mp, n0 = (st.regs[i] for i in range(5))
        check_mem_access(st, tp, 56, True, obligations, f"m6_t_0x{st.pc:x}")
        check_mem_access(st, bp, 48, False, obligations, f"m6_b_0x{st.pc:x}")
        check_mem_access(st, mp, 48, False, obligations, f"m6_m_0x{st.pc:x}")
        t_in = _load_u448_le(st.mem, tp)
        bv = _load_u384_le(st.mem, bp)
        mv = _load_u384_le(st.mem, mp)
        t_out = _UF_STEP6(t_in, ai, bv, mv, n0)
        for i in range(7):
            st.mem = _store_ov(
                st.mem, tp + bv64(8 * i), z3.Extract(64 * i + 63, 64 * i, t_out), 8
            )
        clobber_caller_saved(st, f"m6_s_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mont6_mul handler")


def _setup_mont6_mul(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(48), writable=True),
        MemRegion("a", st.regs[1], bv64(48), writable=False),
        MemRegion("b", st.regs[2], bv64(48), writable=False),
        MemRegion("m", st.regs[3], bv64(48), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(st.regs[0], st.regs[1], 48),
        _disjoint_or_eq(st.regs[0], st.regs[2], 48),
        _disjoint_or_eq(st.regs[0], st.regs[3], 48),
    ])


def _post_mont6_mul(e: SymState, st: SymState) -> z3.BoolRef:
    bv = _load_u384_le(e.mem, e.regs[2])
    mv = _load_u384_le(e.mem, e.regs[3])
    n0 = e.regs[4]
    t = z3.BitVecVal(0, 448)
    for i in range(6):
        ai = load_le(e.mem, e.regs[1] + bv64(8 * i), 8)
        t = _UF_STEP6(t, ai, bv, mv, n0)
    m448 = z3.ZeroExt(64, mv)
    reduced = z3.If(z3.UGE(t, m448), t - m448, t)
    return _load_u384_le(st.mem, e.regs[0]) == z3.Extract(383, 0, reduced)


register_spec(ProofSpec(
    name="mako_mont6_mul",
    stack_limit=192,
    setup=_setup_mont6_mul,
    call_handler=_mont6_mul_handler,
    postcond=_post_mont6_mul,
))
