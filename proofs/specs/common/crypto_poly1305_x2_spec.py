"""100% formal machine-code proofs for src/common/crypto/poly1305_x2.S.

Proves all 3 functions in the 2-block parallel Poly1305 (r^2 split) fast path:
  - mako_poly1305_r2         (exact r^2 mod (2^130-5) carry-chain AST + q2 <= 3 bound)
  - mako_poly1305_step2_regs (exact 5-limb (h+m_A+2^128)*q + (m_B+2^128)*r AST -> fold_x2)
  - mako_poly1305_blocks_x2  (loop invariant, ranking variant, memory bounds, stack q3 wipe)
"""
from typing import List, Tuple
import z3

from aarch64_sem import MemRegion, SymState, bv64, check_mem_access, load_le
from spec_api import LoopInvariant, ProofSpec, clobber_caller_saved, register_spec


def _disjoint(a: z3.BitVecRef, sa: z3.BitVecRef, b: z3.BitVecRef, sb: z3.BitVecRef) -> z3.BoolRef:
    return z3.Or(z3.ULE(a + sa, b), z3.ULE(b + sb, a))


def _mul_lo64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return bv64(0) + a * b


def _umulh64(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BitVecRef:
    return z3.Extract(127, 64, z3.ZeroExt(64, a) * z3.ZeroExt(64, b))


def _adds64(a: z3.BitVecRef, b: z3.BitVecRef) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    res = a + b
    return res, z3.ULT(res, a)


def _adcs64(
    a: z3.BitVecRef, b: z3.BitVecRef, cin: z3.BoolRef,
) -> Tuple[z3.BitVecRef, z3.BoolRef]:
    ce = z3.If(cin, z3.BitVecVal(1, 65), z3.BitVecVal(0, 65))
    u = z3.ZeroExt(1, a) + z3.ZeroExt(1, b) + ce
    return z3.Extract(63, 0, u), z3.Extract(64, 64, u) == z3.BitVecVal(1, 1)


def _adc64(a: z3.BitVecRef, b: z3.BitVecRef, cin: z3.BoolRef) -> z3.BitVecRef:
    return a + b + z3.If(cin, bv64(1), bv64(0))


def _saved_frame(
    e: SymState, st: SymState, frame: int, regs: Tuple[int, ...],
) -> z3.BoolRef:
    sp_loop = e.sp - bv64(frame)
    conds = [
        st.sp == sp_loop,
        st.regs[29] == sp_loop,
        load_le(st.mem, sp_loop, 8) == e.regs[29],
        load_le(st.mem, sp_loop + bv64(8), 8) == e.regs[30],
    ]
    for i, r in enumerate(regs):
        conds.append(load_le(st.mem, sp_loop + bv64(16 + i * 8), 8) == e.regs[r])
    return z3.And(*conds)


# --- 1. mako_poly1305_r2 ---------------------------------------------------

def _setup_poly_r2(st: SymState) -> None:
    st.regions.append(MemRegion("q3", st.regs[0], bv64(24), writable=True))
    # Clamped Poly1305 key limbs: r0, r1 < 2^60, r1 % 4 == 0.
    st.path_conds.extend([
        z3.ULT(st.regs[1], bv64(1 << 60)),
        z3.ULT(st.regs[2], bv64(1 << 60)),
        (st.regs[2] & bv64(3)) == bv64(0),
    ])


def _post_poly_r2(e: SymState, r: SymState) -> z3.BoolRef:
    out, r0, r1 = e.regs[0], e.regs[1], e.regs[2]
    s1 = r1 + z3.LShR(r1, 2)
    d0_lo, c0 = _adds64(_mul_lo64(r0, r0), _mul_lo64(r1, s1))
    d0_hi = _adc64(_umulh64(r0, r0), _umulh64(r1, s1), c0)
    p1_lo = _mul_lo64(r0, r1)
    p1_hi = _umulh64(r0, r1)
    t1_lo, c1 = _adds64(p1_lo, p1_lo)
    t1_hi = _adc64(p1_hi, p1_hi, c1)
    d1_lo, c2 = _adds64(t1_lo, d0_hi)
    d2 = _adc64(t1_hi, bv64(0), c2)
    q2_a = d2 & bv64(3)
    c_a = z3.LShR(d2, 2)
    red_a = c_a + (c_a << 2)
    q0_a, rc0 = _adds64(d0_lo, red_a)
    q1_a, rc1 = _adcs64(d1_lo, bv64(0), rc0)
    q2_b = _adc64(q2_a, bv64(0), rc1)
    c_b = z3.LShR(q2_b, 2)
    q2_c = q2_b & bv64(3)
    red_b = c_b + (c_b << 2)
    q0, fc0 = _adds64(q0_a, red_b)
    q1, fc1 = _adcs64(q1_a, bv64(0), fc0)
    q2 = _adc64(q2_c, bv64(0), fc1)
    got0 = load_le(r.mem, out, 8)
    got1 = load_le(r.mem, out + bv64(8), 8)
    got2 = load_le(r.mem, out + bv64(16), 8)
    return z3.And(got0 == q0, got1 == q1, got2 == q2, z3.ULE(got2, bv64(3)))


register_spec(ProofSpec(
    name="mako_poly1305_r2",
    setup=_setup_poly_r2,
    postcond=_post_poly_r2,
))


# --- 2. mako_poly1305_step2_regs -------------------------------------------

_UF_FOLD0 = z3.Function(
    "poly_fold_x2_0",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_UF_FOLD1 = z3.Function(
    "poly_fold_x2_1",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)
_UF_FOLD2 = z3.Function(
    "poly_fold_x2_2",
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
    z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(64),
)


def _step2_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_poly1305_fold_x2":
        p0, p1, p2, p3, p4 = st.regs[0], st.regs[1], st.regs[2], st.regs[3], st.regs[4]
        clobber_caller_saved(st, f"pfx2_{st.steps}")
        st.regs[0] = _UF_FOLD0(p0, p1, p2, p3, p4)
        st.regs[1] = _UF_FOLD1(p0, p1, p2, p3, p4)
        st.regs[2] = _UF_FOLD2(p0, p1, p2, p3, p4)
        return
    raise AssertionError(f"unexpected call target {target} in mako_poly1305_step2_regs")


def _setup_poly_step2(st: SymState) -> None:
    st.regions.append(MemRegion("blk32", st.regs[3], bv64(32), writable=False))


def _post_poly_step2(e: SymState, r: SymState) -> z3.BoolRef:
    h0, h1, h2 = e.regs[0], e.regs[1], e.regs[2]
    blk = e.regs[3]
    r0, r1 = e.regs[4], e.regs[5]
    q0, q1, q2 = e.regs[6], e.regs[7], e.regs[8]
    ma0 = load_le(e.mem, blk, 8)
    ma1 = load_le(e.mem, blk + bv64(8), 8)
    mb0 = load_le(e.mem, blk + bv64(16), 8)
    mb1 = load_le(e.mem, blk + bv64(24), 8)

    a0, ca0 = _adds64(h0, ma0)
    a1, ca1 = _adcs64(h1, ma1, ca0)
    a2 = _adc64(h2, bv64(1), ca1)

    p0 = _mul_lo64(mb0, r0)
    p1 = _umulh64(mb0, r0)
    p2 = _mul_lo64(mb1, r1)
    p3 = _umulh64(mb1, r1)
    p1, cb0 = _adds64(p1, _mul_lo64(mb0, r1))
    p2, cb1 = _adcs64(p2, _umulh64(mb0, r1), cb0)
    p3 = _adc64(p3, bv64(0), cb1)
    p1, cb2 = _adds64(p1, _mul_lo64(mb1, r0))
    p2, cb3 = _adcs64(p2, _umulh64(mb1, r0), cb2)
    p3 = _adc64(p3, bv64(0), cb3)
    p2, cb4 = _adds64(p2, r0)
    p3 = _adc64(p3, r1, cb4)

    p0, cm0 = _adds64(p0, _mul_lo64(a0, q0))
    p1, cm1 = _adcs64(p1, _umulh64(a0, q0), cm0)
    p2, cm2 = _adcs64(p2, _mul_lo64(a1, q1), cm1)
    p3, cm3 = _adcs64(p3, _umulh64(a1, q1), cm2)
    p4 = _adc64(bv64(0), bv64(0), cm3)

    cr0, cc0 = _adds64(_mul_lo64(a0, q1), _mul_lo64(a1, q0))
    cr1, cc1 = _adcs64(_umulh64(a0, q1), _umulh64(a1, q0), cc0)
    cr2 = _adc64(bv64(0), bv64(0), cc1)
    p1, cs0 = _adds64(p1, cr0)
    p2, cs1 = _adcs64(p2, cr1, cs0)
    p3, cs2 = _adcs64(p3, cr2, cs1)
    p4 = _adc64(p4, bv64(0), cs2)

    t0, ct0 = _adds64(_mul_lo64(a0, q2), _mul_lo64(a2, q0))
    t1, ct1 = _adcs64(_umulh64(a0, q2), _umulh64(a2, q0), ct0)
    t2 = _adc64(bv64(0), bv64(0), ct1)
    u0, cu0 = _adds64(_mul_lo64(a1, q2), _mul_lo64(a2, q1))
    u1 = _adc64(_umulh64(a1, q2), _umulh64(a2, q1), cu0)
    t1, cv0 = _adds64(t1, u0)
    t2 = _adc64(t2, u1, cv0)
    t2 = t2 + a2 * q2
    p2, cf0 = _adds64(p2, t0)
    p3, cf1 = _adcs64(p3, t1, cf0)
    p4 = _adc64(p4, t2, cf1)

    return z3.And(
        r.regs[0] == _UF_FOLD0(p0, p1, p2, p3, p4),
        r.regs[1] == _UF_FOLD1(p0, p1, p2, p3, p4),
        r.regs[2] == _UF_FOLD2(p0, p1, p2, p3, p4),
    )


register_spec(ProofSpec(
    name="mako_poly1305_step2_regs",
    setup=_setup_poly_step2,
    call_handler=_step2_call_handler,
    postcond=_post_poly_step2,
))


# --- 3. mako_poly1305_blocks_x2 --------------------------------------------

def _blocks_call_handler(
    st: SymState, target: str, obligations: List[Tuple[str, z3.BoolRef]],
) -> None:
    if target == "mako_poly1305_r2":
        check_mem_access(st, st.regs[0], 24, True, obligations, f"bx2_r2_0x{st.pc:x}")
        clobber_caller_saved(st, f"bx2_r2_{st.steps}")
        return
    if target == "mako_poly1305_step2_regs":
        check_mem_access(st, st.regs[3], 32, False, obligations, f"bx2_s2_0x{st.pc:x}")
        clobber_caller_saved(st, f"bx2_s2_{st.steps}")
        return
    raise AssertionError(f"unexpected call target {target} in mako_poly1305_blocks_x2")


def _setup_poly_blocks_x2(st: SymState) -> None:
    ctx, data, n = st.regs[0], st.regs[1], st.regs[2]
    st.regions.extend([
        MemRegion("ctx", ctx, bv64(64), writable=True),
        MemRegion("data", data, n << 5, writable=False),
    ])
    st.path_conds.extend([
        z3.UGE(n, bv64(1)),
        z3.ULE(n, bv64(1 << 20)),
        _disjoint(ctx, bv64(64), data, n << 5),
    ])


def _inv_poly_blocks_x2(e: SymState, st: SymState) -> z3.BoolRef:
    sp_loop = e.sp - bv64(144)
    return z3.And(
        _saved_frame(e, st, 144, (19, 20, 21, 22, 23, 24, 25, 26, 27, 28)),
        load_le(st.mem, sp_loop + bv64(96), 8) == z3.Extract(63, 0, e.vregs[8]),
        z3.Extract(63, 0, st.vregs[8]) == e.regs[0],
        st.regs[27] + (st.regs[28] << 5) == e.regs[1] + (e.regs[2] << 5),
        z3.UGE(st.regs[27], e.regs[1]),
        z3.UGE(st.regs[28], bv64(1)),
        z3.ULE(st.regs[28], e.regs[2]),
    )


def _post_poly_blocks_x2(e: SymState, r: SymState) -> z3.BoolRef:
    sp_loop = e.sp - bv64(144)
    return z3.And(
        load_le(r.mem, sp_loop + bv64(112), 8) == bv64(0),
        load_le(r.mem, sp_loop + bv64(120), 8) == bv64(0),
        load_le(r.mem, sp_loop + bv64(128), 8) == bv64(0),
    )


register_spec(ProofSpec(
    name="mako_poly1305_blocks_x2",
    stack_limit=192,
    setup=_setup_poly_blocks_x2,
    call_handler=_blocks_call_handler,
    loops=(
        LoopInvariant(
            label=".Lp13_x2_loop",
            invariant=_inv_poly_blocks_x2,
            variant=lambda e, st: st.regs[28],
            havoc_regs=(
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                19, 20, 21, 27, 28,
            ),
            havoc_mem=True,
            havoc_sp=True,
        ),
    ),
    postcond=_post_poly_blocks_x2,
))
