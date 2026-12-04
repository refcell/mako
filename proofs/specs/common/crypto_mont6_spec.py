"""100% formal machine-code proofs for src/common/crypto/mont6.S
(register-resident 6-limb SOS Montgomery multiplier & symmetric 21-mul squarer)."""

from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymMem, SymState, bv64, check_mem_access, load_le
from spec_api import ProofSpec, clobber_caller_saved, register_spec

BV768 = z3.BitVecSort(768)
BV640 = z3.BitVecSort(640)
BV576 = z3.BitVecSort(576)
BV448 = z3.BitVecSort(448)
BV384 = z3.BitVecSort(384)
BV64 = z3.BitVecSort(64)

_UF_MUL6_LO3 = z3.Function("mont6_mul_lo3", BV384, BV384, BV576)
_UF_MUL6_HI3 = z3.Function("mont6_mul_hi3", BV576, BV384, BV384, BV768)
_UF_SQR6_CROSS = z3.Function("mont6_sqr_cross", BV384, BV640)
_UF_SQR6_DIAG = z3.Function("mont6_sqr_diag", BV640, BV384, BV768)
_UF_REDC6_2W = z3.Function("mont6_redc2_w", BV768, BV64, BV384, BV64, BV768)
_UF_REDC6_2K = z3.Function("mont6_redc2_k", BV768, BV64, BV384, BV64, BV64)


def _disjoint_or_eq(p1: z3.BitVecRef, p2: z3.BitVecRef, sz: int) -> z3.BoolRef:
    s = bv64(sz)
    return z3.Or(p1 == p2, z3.ULE(p1 + s, p2), z3.ULE(p2 + s, p1))


def _load_u384_le(mem: SymMem, addr: z3.BitVecRef) -> z3.BitVecRef:
    limbs = [load_le(mem, addr + bv64(8 * i), 8) for i in range(6)]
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


# --- 1. mako_mont6_mul_lo3_regs: exact a[0..5] * b[0..2] -> x4..x12 ----------


def _setup_mont6_b(st: SymState) -> None:
    st.regions.append(MemRegion("b", st.regs[1], bv64(48), writable=False))


def _post_mul_lo3(e: SymState, st: SymState) -> z3.BoolRef:
    a = [e.regs[19 + i] for i in range(6)]
    b = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(3)]

    p = [a[j] * b[0] for j in range(6)] + [bv64(0), bv64(0), bv64(0)]
    p[1], c = _adds64(p[1], _mul_hi64(a[0], b[0]))
    for j in range(1, 5):
        p[j + 1], c = _adcs64(p[j + 1], _mul_hi64(a[j], b[0]), c)
    p[6], _ = _adcs64(_mul_hi64(a[5], b[0]), bv64(0), c)

    for i in (1, 2):
        bi = b[i]
        p[i], c = _adds64(p[i], a[0] * bi)
        for j in range(1, 6):
            p[i + j], c = _adcs64(p[i + j], a[j] * bi, c)
        p[i + 6], _ = _adcs64(bv64(0), bv64(0), c)
        p[i + 1], c = _adds64(p[i + 1], _mul_hi64(a[0], bi))
        for j in range(1, 5):
            p[i + j + 1], c = _adcs64(p[i + j + 1], _mul_hi64(a[j], bi), c)
        p[i + 6], _ = _adcs64(p[i + 6], _mul_hi64(a[5], bi), c)

    return z3.And(
        st.regs[1] == e.regs[1],
        st.regs[2] == e.regs[2],
        *[st.regs[4 + k] == p[k] for k in range(9)],
    )


register_spec(ProofSpec(
    name="mako_mont6_mul_lo3_regs",
    stack_limit=64,
    setup=_setup_mont6_b,
    postcond=_post_mul_lo3,
))


# --- 2. mako_mont6_mul_hi3_regs: exact += a[0..5] * b[3..5] * 2^192 ----------


def _post_mul_hi3(e: SymState, st: SymState) -> z3.BoolRef:
    a = [e.regs[19 + i] for i in range(6)]
    b = [load_le(e.mem, e.regs[1] + bv64(8 * i), 8) for i in range(6)]
    p = [e.regs[4 + k] for k in range(9)] + [bv64(0), bv64(0), bv64(0)]

    for i in (3, 4, 5):
        bi = b[i]
        p[i], c = _adds64(p[i], a[0] * bi)
        for j in range(1, 6):
            p[i + j], c = _adcs64(p[i + j], a[j] * bi, c)
        p[i + 6], _ = _adcs64(bv64(0), bv64(0), c)
        p[i + 1], c = _adds64(p[i + 1], _mul_hi64(a[0], bi))
        for j in range(1, 5):
            p[i + j + 1], c = _adcs64(p[i + j + 1], _mul_hi64(a[j], bi), c)
        p[i + 6], _ = _adcs64(p[i + 6], _mul_hi64(a[5], bi), c)

    return z3.And(
        st.regs[2] == e.regs[2],
        *[st.regs[4 + k] == p[k] for k in range(12)],
    )


register_spec(ProofSpec(
    name="mako_mont6_mul_hi3_regs",
    stack_limit=64,
    setup=_setup_mont6_b,
    postcond=_post_mul_hi3,
))


# --- 3. mako_mont6_sqr_cross_regs: exact 15 off-diagonal cross products ------


def _post_sqr_cross(e: SymState, st: SymState) -> z3.BoolRef:
    a = [e.regs[19 + i] for i in range(6)]
    r = [bv64(0)] * 11

    # Row 0: a0 * a[1..5] -> r[1..6]
    for j in range(1, 6):
        r[j] = a[0] * a[j]
    r[2], c = _adds64(r[2], _mul_hi64(a[0], a[1]))
    for j in range(2, 5):
        r[j + 1], c = _adcs64(r[j + 1], _mul_hi64(a[0], a[j]), c)
    r[6], _ = _adcs64(_mul_hi64(a[0], a[5]), bv64(0), c)

    # Row 1: a1 * a[2..5] -> r[3..7]
    r[3], c = _adds64(r[3], a[1] * a[2])
    r[4], c = _adcs64(r[4], a[1] * a[3], c)
    r[5], c = _adcs64(r[5], a[1] * a[4], c)
    r[6], c = _adcs64(r[6], a[1] * a[5], c)
    r[7], _ = _adcs64(bv64(0), bv64(0), c)
    r[4], c = _adds64(r[4], _mul_hi64(a[1], a[2]))
    r[5], c = _adcs64(r[5], _mul_hi64(a[1], a[3]), c)
    r[6], c = _adcs64(r[6], _mul_hi64(a[1], a[4]), c)
    r[7], _ = _adcs64(r[7], _mul_hi64(a[1], a[5]), c)

    # Row 2: a2 * a[3..5] -> r[5..8]
    r[5], c = _adds64(r[5], a[2] * a[3])
    r[6], c = _adcs64(r[6], a[2] * a[4], c)
    r[7], c = _adcs64(r[7], a[2] * a[5], c)
    r[8], _ = _adcs64(bv64(0), bv64(0), c)
    r[6], c = _adds64(r[6], _mul_hi64(a[2], a[3]))
    r[7], c = _adcs64(r[7], _mul_hi64(a[2], a[4]), c)
    r[8], _ = _adcs64(r[8], _mul_hi64(a[2], a[5]), c)

    # Row 3: a3 * a[4..5] -> r[7..9]
    r[7], c = _adds64(r[7], a[3] * a[4])
    r[8], c = _adcs64(r[8], a[3] * a[5], c)
    r[9], _ = _adcs64(bv64(0), bv64(0), c)
    r[8], c = _adds64(r[8], _mul_hi64(a[3], a[4]))
    r[9], _ = _adcs64(r[9], _mul_hi64(a[3], a[5]), c)

    # Row 4: a4 * a5 -> r[9..10]
    r[9], c = _adds64(r[9], a[4] * a[5])
    r[10], _ = _adcs64(_mul_hi64(a[4], a[5]), bv64(0), c)

    return z3.And(
        st.regs[2] == e.regs[2],
        *[st.regs[4 + k] == r[k] for k in range(1, 11)],
    )


register_spec(ProofSpec(
    name="mako_mont6_sqr_cross_regs",
    stack_limit=64,
    postcond=_post_sqr_cross,
))


# --- 4. mako_mont6_sqr_diag_regs: double cross + 6 diagonal squares ----------


def _post_sqr_diag(e: SymState, st: SymState) -> z3.BoolRef:
    a = [e.regs[19 + i] for i in range(6)]
    r = [bv64(0)] + [e.regs[4 + k] for k in range(1, 11)] + [bv64(0)]

    r[1], c = _adds64(r[1], r[1])
    for j in range(2, 11):
        r[j], c = _adcs64(r[j], r[j], c)
    r[11], _ = _adcs64(bv64(0), bv64(0), c)

    r[0] = a[0] * a[0]
    r[1], c = _adds64(r[1], _mul_hi64(a[0], a[0]))
    for j in range(1, 5):
        r[2 * j], c = _adcs64(r[2 * j], a[j] * a[j], c)
        r[2 * j + 1], c = _adcs64(r[2 * j + 1], _mul_hi64(a[j], a[j]), c)
    r[10], c = _adcs64(r[10], a[5] * a[5], c)
    r[11], _ = _adcs64(r[11], _mul_hi64(a[5], a[5]), c)

    return z3.And(
        st.regs[2] == e.regs[2],
        *[st.regs[4 + k] == r[k] for k in range(12)],
    )


register_spec(ProofSpec(
    name="mako_mont6_sqr_diag_regs",
    stack_limit=64,
    postcond=_post_sqr_diag,
))


# --- 5. mako_mont6_redc2_regs: 2 rounds of 6-limb REDC + 2-limb shift --------


def _post_redc2(e: SymState, st: SymState) -> z3.BoolRef:
    m = [e.regs[19 + i] for i in range(6)]
    n0, k = e.regs[2], e.regs[3]
    w = [e.regs[4 + i] for i in range(12)]

    for i in (0, 1):
        mu = w[i] * n0
        _, c = _adds64(w[i], m[0] * mu)
        for j in range(1, 6):
            w[i + j], c = _adcs64(w[i + j], m[j] * mu, c)
        w[i + 6], c = _adcs64(w[i + 6], k, c)
        k, _ = _adcs64(bv64(0), bv64(0), c)

        w[i + 1], c = _adds64(w[i + 1], _mul_hi64(m[0], mu))
        for j in range(1, 6):
            w[i + j + 1], c = _adcs64(w[i + j + 1], _mul_hi64(m[j], mu), c)
        k, _ = _adcs64(k, bv64(0), c)

    shifted = w[2:] + [bv64(0), bv64(0)]
    return z3.And(
        st.regs[2] == e.regs[2],
        st.regs[3] == k,
        *[st.regs[4 + i] == shifted[i] for i in range(12)],
    )


register_spec(ProofSpec(
    name="mako_mont6_redc2_regs",
    stack_limit=64,
    postcond=_post_redc2,
))


# --- 6 & 7. mako_mont6_mul & mako_mont6_sqr: compositional + 7-limb sub ------


def _mont6_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]]
) -> None:
    a384 = z3.Concat(*reversed([st.regs[19 + i] for i in range(6)]))
    n0_saved = st.regs[2]
    if target == "mako_mont6_mul_lo3_regs":
        bp = st.regs[1]
        check_mem_access(st, bp, 48, False, obligations, f"m6l_b_0x{st.pc:x}")
        bv = _load_u384_le(st.mem, bp)
        out = _UF_MUL6_LO3(a384, bv)
        clobber_caller_saved(st, f"m6l_{st.steps}")
        st.regs[1], st.regs[2] = bp, n0_saved
        for i in range(9):
            st.regs[4 + i] = z3.Extract(64 * i + 63, 64 * i, out)
        return
    if target == "mako_mont6_mul_hi3_regs":
        bp = st.regs[1]
        check_mem_access(st, bp, 48, False, obligations, f"m6h_b_0x{st.pc:x}")
        bv = _load_u384_le(st.mem, bp)
        p576 = z3.Concat(*reversed([st.regs[4 + i] for i in range(9)]))
        out = _UF_MUL6_HI3(p576, a384, bv)
        clobber_caller_saved(st, f"m6h_{st.steps}")
        st.regs[2] = n0_saved
        for i in range(12):
            st.regs[4 + i] = z3.Extract(64 * i + 63, 64 * i, out)
        return
    if target == "mako_mont6_sqr_cross_regs":
        out = _UF_SQR6_CROSS(a384)
        clobber_caller_saved(st, f"m6c_{st.steps}")
        st.regs[2] = n0_saved
        for i in range(10):
            st.regs[5 + i] = z3.Extract(64 * i + 63, 64 * i, out)
        return
    if target == "mako_mont6_sqr_diag_regs":
        c640 = z3.Concat(*reversed([st.regs[5 + i] for i in range(10)]))
        out = _UF_SQR6_DIAG(c640, a384)
        clobber_caller_saved(st, f"m6d_{st.steps}")
        st.regs[2] = n0_saved
        for i in range(12):
            st.regs[4 + i] = z3.Extract(64 * i + 63, 64 * i, out)
        return
    if target == "mako_mont6_redc2_regs":
        w768 = z3.Concat(*reversed([st.regs[4 + i] for i in range(12)]))
        k_in = st.regs[3]
        w_out = _UF_REDC6_2W(w768, k_in, a384, n0_saved)
        k_out = _UF_REDC6_2K(w768, k_in, a384, n0_saved)
        clobber_caller_saved(st, f"m6r_{st.steps}")
        st.regs[2], st.regs[3] = n0_saved, k_out
        for i in range(12):
            st.regs[4 + i] = z3.Extract(64 * i + 63, 64 * i, w_out)
        return
    raise AssertionError(f"unexpected call target {target} in mont6 handler")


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
    av = _load_u384_le(e.mem, e.regs[1])
    bv = _load_u384_le(e.mem, e.regs[2])
    mv = _load_u384_le(e.mem, e.regs[3])
    n0 = e.regs[4]

    w = _UF_MUL6_HI3(_UF_MUL6_LO3(av, bv), av, bv)
    k = bv64(0)
    for _ in range(3):
        w, k = _UF_REDC6_2W(w, k, mv, n0), _UF_REDC6_2K(w, k, mv, n0)
    t448 = z3.Concat(k, z3.Extract(383, 0, w))
    m448 = z3.ZeroExt(64, mv)
    reduced = z3.If(z3.UGE(t448, m448), t448 - m448, t448)
    return _load_u384_le(st.mem, e.regs[0]) == z3.Extract(383, 0, reduced)


register_spec(ProofSpec(
    name="mako_mont6_mul",
    stack_limit=160,
    setup=_setup_mont6_mul,
    call_handler=_mont6_handler,
    postcond=_post_mont6_mul,
))


def _setup_mont6_sqr(st: SymState) -> None:
    st.regions.extend([
        MemRegion("dst", st.regs[0], bv64(48), writable=True),
        MemRegion("a", st.regs[1], bv64(48), writable=False),
        MemRegion("m", st.regs[2], bv64(48), writable=False),
    ])
    st.path_conds.extend([
        _disjoint_or_eq(st.regs[0], st.regs[1], 48),
        _disjoint_or_eq(st.regs[0], st.regs[2], 48),
    ])


def _post_mont6_sqr(e: SymState, st: SymState) -> z3.BoolRef:
    av = _load_u384_le(e.mem, e.regs[1])
    mv = _load_u384_le(e.mem, e.regs[2])
    n0 = e.regs[3]

    w = _UF_SQR6_DIAG(_UF_SQR6_CROSS(av), av)
    k = bv64(0)
    for _ in range(3):
        w, k = _UF_REDC6_2W(w, k, mv, n0), _UF_REDC6_2K(w, k, mv, n0)
    t448 = z3.Concat(k, z3.Extract(383, 0, w))
    m448 = z3.ZeroExt(64, mv)
    reduced = z3.If(z3.UGE(t448, m448), t448 - m448, t448)
    return _load_u384_le(st.mem, e.regs[0]) == z3.Extract(383, 0, reduced)


register_spec(ProofSpec(
    name="mako_mont6_sqr",
    stack_limit=160,
    setup=_setup_mont6_sqr,
    call_handler=_mont6_handler,
    postcond=_post_mont6_sqr,
))
