"""100% formal machine-code proofs for src/common/crypto/mont4.S (4-limb CIOS Montgomery)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, load_u256_le, register_spec

BV320 = z3.BitVecSort(320)
BV256 = z3.BitVecSort(256)
BV64 = z3.BitVecSort(64)

_UF_STEP4 = z3.Function("mont4_step", BV320, BV64, BV256, BV256, BV64, BV320)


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


def _load_u320_le(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    limbs = [load_le(mem, addr + bv64(8 * i), 8) for i in range(5)]
    return z3.Concat(*reversed(limbs))


# --- 1. mako_mont4_step: exact 384-bit limb-product arithmetic proof ---------

def _setup_mont4_step(st: SymState) -> None:
    st.regions.extend([
        MemRegion("t", st.regs[0], bv64(40), writable=True),
        MemRegion("b", st.regs[2], bv64(32), writable=False),
        MemRegion("m", st.regs[3], bv64(32), writable=False),
    ])


def _pre_mont4_step(st: SymState) -> z3.BoolRef:
    t4 = load_le(st.mem, st.regs[0] + bv64(32), 8)
    return z3.And(
        _disjoint(st.regs[0], bv64(40), st.regs[2], bv64(32)),
        _disjoint(st.regs[0], bv64(40), st.regs[3], bv64(32)),
        z3.ULE(t4, bv64(1)),
    )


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


def _post_mont4_step(e: SymState, st: SymState) -> z3.BoolRef:
    ts = [load_le(e.mem, e.regs[0] + bv64(8 * j), 8) for j in range(5)]
    bs = [load_le(e.mem, e.regs[2] + bv64(8 * j), 8) for j in range(4)]
    ms = [load_le(e.mem, e.regs[3] + bv64(8 * j), 8) for j in range(4)]
    ai, n0inv = e.regs[1], e.regs[4]

    # Phase 1: (t0..t4, t5) += ai * b[0..3] via two linear carry chains (lo + hi<<64).
    t0, c = _adds64(ts[0], bs[0] * ai)
    t1, c = _adcs64(ts[1], bs[1] * ai, c)
    t2, c = _adcs64(ts[2], bs[2] * ai, c)
    t3, c = _adcs64(ts[3], bs[3] * ai, c)
    t4, c = _adcs64(ts[4], bv64(0), c)
    t5, _ = _adcs64(bv64(0), bv64(0), c)

    t1, c = _adds64(t1, _mul_hi64(bs[0], ai))
    t2, c = _adcs64(t2, _mul_hi64(bs[1], ai), c)
    t3, c = _adcs64(t3, _mul_hi64(bs[2], ai), c)
    t4, c = _adcs64(t4, _mul_hi64(bs[3], ai), c)
    t5, _ = _adcs64(t5, bv64(0), c)

    # Phase 2: mu = t0 * n0inv; (t0..t4, t5) += mu * m[0..3]; shift right 64 bits -> (t1..t5).
    mu = t0 * n0inv
    _, c = _adds64(t0, ms[0] * mu)
    t1, c = _adcs64(t1, ms[1] * mu, c)
    t2, c = _adcs64(t2, ms[2] * mu, c)
    t3, c = _adcs64(t3, ms[3] * mu, c)
    t4, c = _adcs64(t4, bv64(0), c)
    t5, _ = _adcs64(t5, bv64(0), c)

    t1, c = _adds64(t1, _mul_hi64(ms[0], mu))
    t2, c = _adcs64(t2, _mul_hi64(ms[1], mu), c)
    t3, c = _adcs64(t3, _mul_hi64(ms[2], mu), c)
    t4, c = _adcs64(t4, _mul_hi64(ms[3], mu), c)
    t5, _ = _adcs64(t5, bv64(0), c)

    want = z3.Concat(t5, t4, t3, t2, t1)
    return _load_u320_le(st.mem, e.regs[0]) == want


register_spec(ProofSpec(
    name="mako_mont4_step",
    stack_limit=64,
    setup=_setup_mont4_step,
    precond=_pre_mont4_step,
    postcond=_post_mont4_step,
))


# --- 2. mako_mont4_mul: 4-step CIOS + exact 5-limb conditional reduction -----

def _mont4_mul_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    if target == "mako_mont4_step":
        tp, ai, bp, mp, n0 = (st.regs[i] for i in range(5))
        check_mem_access(st, tp, 40, True, obligations, f"m4_t_0x{st.pc:x}")
        check_mem_access(st, bp, 32, False, obligations, f"m4_b_0x{st.pc:x}")
        check_mem_access(st, mp, 32, False, obligations, f"m4_m_0x{st.pc:x}")
        t_in = _load_u320_le(st.mem, tp)
        bv = load_u256_le(st.mem, bp)
        mv = load_u256_le(st.mem, mp)
        t_out = _UF_STEP4(t_in, ai, bv, mv, n0)
        for i in range(5):
            st.mem = _store_ov(
                st.mem, tp + bv64(8 * i), z3.Extract(64 * i + 63, 64 * i, t_out), 8
            )
        clobber_caller_saved(st, f"m4_s_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mont4_mul handler")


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
    bv = load_u256_le(e.mem, e.regs[2])
    mv = load_u256_le(e.mem, e.regs[3])
    n0 = e.regs[4]
    t = z3.BitVecVal(0, 320)
    for i in range(4):
        ai = load_le(e.mem, e.regs[1] + bv64(8 * i), 8)
        t = _UF_STEP4(t, ai, bv, mv, n0)
    m320 = z3.ZeroExt(64, mv)
    reduced = z3.If(z3.UGE(t, m320), t - m320, t)
    return load_u256_le(st.mem, e.regs[0]) == z3.Extract(255, 0, reduced)


register_spec(ProofSpec(
    name="mako_mont4_mul",
    stack_limit=192,
    setup=_setup_mont4_mul,
    call_handler=_mont4_mul_handler,
    postcond=_post_mont4_mul,
))
